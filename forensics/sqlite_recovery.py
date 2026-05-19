#!/usr/bin/env python3
"""
SQLite Deleted Record Recovery Tool.
Parses SQLite database files (.db, .sqlite, .db3).
Reads header, page structure, scans for unallocated pages and recoverable records.
Extracts schemas and row data from active and deleted pages via freeblock analysis.
"""

import os
import sys
import json
import struct
from datetime import datetime


# SQLite page type constants
PAGE_TYPE_INTERIOR_INDEX = 0x02
PAGE_TYPE_INTERIOR_TABLE = 0x05
PAGE_TYPE_LEAF_INDEX = 0x0A
PAGE_TYPE_LEAF_TABLE = 0x0D


def parse_varint(data, offset):
    """Parse a SQLite variable-length integer."""
    result = 0
    for i in range(8):
        if offset >= len(data):
            break
        byte = data[offset]
        result = (result << 7) | (byte & 0x7F)
        offset += 1
        if (byte & 0x80) == 0:
            return result, offset
    # 9th byte uses all 8 bits
    if offset < len(data):
        result = (result << 8) | data[offset]
        offset += 1
    return result, offset


class SQLiteRecovery:
    """SQLite database parser with deleted record recovery."""

    def __init__(self, filepath):
        self.filepath = filepath
        self.data = b""
        self.header = {}
        self.page_size = 4096
        self.schemas = {}
        self.active_records = {}
        self.deleted_records = {}
        self.freeblocks = []

    def parse(self):
        with open(self.filepath, "rb") as f:
            self.data = f.read()

        if len(self.data) < 100:
            raise ValueError("File too small to be a valid SQLite database")

        self._parse_header()
        self._parse_schema()
        self._scan_pages()

    def _parse_header(self):
        d = self.data
        h = self.header

        h["magic"] = d[0:16]
        h["magic_valid"] = d[0:16] == b"SQLite format 3\x00"
        h["page_size"] = struct.unpack_from(">H", d, 16)[0]
        if h["page_size"] == 1:
            h["page_size"] = 65536
        self.page_size = h["page_size"]

        h["write_version"] = d[18]
        h["read_version"] = d[19]
        h["reserved_space"] = d[20]
        h["max_payload_pct"] = d[21]
        h["min_payload_pct"] = d[22]
        h["leaf_payload_pct"] = d[23]
        h["file_change_counter"] = struct.unpack_from(">I", d, 24)[0]
        h["database_size_pages"] = struct.unpack_from(">I", d, 28)[0]
        h["first_freelist_page"] = struct.unpack_from(">I", d, 32)[0]
        h["total_freelist_pages"] = struct.unpack_from(">I", d, 36)[0]
        h["schema_cookie"] = struct.unpack_from(">I", d, 40)[0]
        h["schema_format"] = struct.unpack_from(">I", d, 44)[0]
        h["default_cache_size"] = struct.unpack_from(">I", d, 48)[0]
        h["largest_root_page"] = struct.unpack_from(">I", d, 52)[0]
        h["text_encoding"] = struct.unpack_from(">I", d, 56)[0]
        h["user_version"] = struct.unpack_from(">I", d, 60)[0]
        h["incremental_vacuum"] = struct.unpack_from(">I", d, 64)[0]
        h["application_id"] = struct.unpack_from(">I", d, 68)[0]
        h["reserved"] = d[72:100].hex()

        if not h["database_size_pages"]:
            h["database_size_pages"] = len(self.data) // self.page_size

        encoding_map = {1: "UTF-8", 2: "UTF-16LE", 3: "UTF-16BE"}
        h["text_encoding_str"] = encoding_map.get(h["text_encoding"], "unknown")

    def _read_page(self, page_num):
        """Read a single page from the database."""
        offset = (page_num - 1) * self.page_size
        if offset + self.page_size > len(self.data):
            return None
        return self.data[offset : offset + self.page_size]

    def _parse_schema(self):
        """Parse sqlite_schema table to get table definitions."""
        # Page 1 is the root page for schema
        page_data = self._read_page(1)
        if not page_data:
            return

        # Parse cell pointers at the end of the page
        page_type = page_data[0]
        if page_type != PAGE_TYPE_LEAF_TABLE:
            # Try to find schema table from root page
            return

        first_freeblock = struct.unpack_from(">H", page_data, 1)[0]
        num_cells = struct.unpack_from(">H", page_data, 3)[0]
        cell_content_start = struct.unpack_from(">H", page_data, 5)[0]
        num_frag_free = page_data[7]

        # Track freeblocks on page 1
        fb_offset = first_freeblock
        while fb_offset > 0 and fb_offset < self.page_size:
            fb_size = struct.unpack_from(">H", page_data, fb_offset)[0]
            fb_next = struct.unpack_from(">H", page_data, fb_offset + 2)[0]
            self.freeblocks.append({
                "page": 1,
                "offset": fb_offset,
                "size": fb_size,
                "next": fb_next,
            })
            fb_offset = fb_next

        # Read cell pointers
        cell_pointers = []
        for i in range(num_cells):
            ptr = struct.unpack_from(">H", page_data, 8 + i * 2)[0]
            cell_pointers.append(ptr)

        # Parse each cell to get schema entries
        for cell_ptr in cell_pointers:
            if cell_ptr >= len(page_data):
                continue
            row = self._parse_leaf_table_cell(page_data, cell_ptr)
            if row:
                rowid = row.get("rowid")
                values = row.get("values", [])
                if len(values) >= 5:
                    entry = {
                        "type": values[0] if isinstance(values[0], str) else "",
                        "name": values[1] if isinstance(values[1], str) else "",
                        "tbl_name": values[2] if isinstance(values[2], str) else "",
                        "rootpage": values[3] if isinstance(values[3], (int, float)) else 0,
                        "sql": values[4] if isinstance(values[4], str) else "",
                    }
                    self.schemas[entry["name"]] = entry

    def _parse_leaf_table_cell(self, page_data, cell_ptr):
        """Parse a leaf table B-tree cell."""
        try:
            offset = cell_ptr
            # Payload length (varint)
            payload_len, offset = parse_varint(page_data, offset)
            # Row ID (varint)
            rowid, offset = parse_varint(page_data, offset)
            # Payload
            payload = page_data[offset : offset + payload_len]
            return self._parse_record(payload, rowid)
        except Exception:
            return None

    def _parse_record(self, payload, rowid):
        """Parse a record given its payload."""
        if not payload:
            return {"rowid": rowid, "values": []}

        offset = 0
        # Header size (varint)
        header_size, offset = parse_varint(payload, offset)
        header_end = offset + (header_size - (offset - 0))

        # Parse serial type codes
        serial_types = []
        while offset < header_end and offset < len(payload):
            st, offset = parse_varint(payload, offset)
            serial_types.append(st)

        # Parse values based on serial types
        values = []
        for st in serial_types:
            if st == 0:
                values.append(None)
            elif st == 1:
                values.append(struct.unpack_from(">b", payload, offset)[0])
                offset += 1
            elif st == 2:
                values.append(struct.unpack_from(">h", payload, offset)[0])
                offset += 2
            elif st == 3:
                val = struct.unpack_from(">I", payload + b"\x00", offset)[0] >> 8
                values.append(val)
                offset += 3
            elif st == 4:
                values.append(struct.unpack_from(">I", payload, offset)[0])
                offset += 4
            elif st == 5:
                values.append(struct.unpack_from(">Q", payload, offset)[0])
                offset += 6
            elif st == 6:
                values.append(struct.unpack_from(">Q", payload, offset)[0])
                offset += 8
            elif st == 7:
                values.append(struct.unpack_from(">d", payload, offset)[0])
                offset += 8
            elif st == 8:
                values.append(0)
            elif st == 9:
                values.append(1)
            elif st >= 12 and st % 2 == 0:
                # Blob: (st-12)/2 bytes
                blob_len = (st - 12) // 2
                values.append(payload[offset : offset + blob_len])
                offset += blob_len
            elif st >= 13 and st % 2 == 1:
                # Text: (st-13)/2 bytes
                text_len = (st - 13) // 2
                text = payload[offset : offset + text_len].decode("utf-8", errors="replace")
                values.append(text)
                offset += text_len
            else:
                values.append(f"<unhandled_type:{st}>")

        return {"rowid": rowid, "values": values}

    def _scan_pages(self):
        """Scan all pages for active and deleted records."""
        num_pages = self.header.get("database_size_pages", 0) or (len(self.data) // self.page_size)

        # First, collect known tables and their root pages
        table_rootpages = {}
        for name, schema in self.schemas.items():
            if schema.get("type") == "table":
                rp = schema.get("rootpage", 0)
                if rp:
                    table_rootpages[name] = rp

        for page_num in range(1, num_pages + 1):
            page_data = self._read_page(page_num)
            if not page_data:
                continue

            page_type = page_data[0]

            # Unallocated page detection: page with type byte 0x00
            if page_type == 0x00:
                self.deleted_records.setdefault(f"page_{page_num}", {
                    "page": page_num,
                    "status": "unallocated",
                    "records": [],
                })
                continue

            # Parse page header
            first_freeblock = struct.unpack_from(">H", page_data, 1)[0]
            num_cells = struct.unpack_from(">H", page_data, 3)[0]
            cell_content_start = struct.unpack_from(">H", page_data, 5)[0]

            # Track freeblocks on this page
            fb_offset = first_freeblock
            while fb_offset > 0 and fb_offset < self.page_size:
                fb_size = struct.unpack_from(">H", page_data, fb_offset)[0]
                fb_next = struct.unpack_from(">H", page_data, fb_offset + 2)[0]
                self.freeblocks.append({
                    "page": page_num,
                    "offset": fb_offset,
                    "size": fb_size,
                    "next": fb_next,
                })
                fb_offset = fb_next

            # Determine which table this page belongs to
            table_name = "unknown"
            for tname, rp in table_rootpages.items():
                if rp == page_num:
                    table_name = tname
                    break
                # Also check b-tree pages that might belong to this table
                if rp and page_num >= rp:
                    table_name = tname

            # For leaf table pages, parse cells as records
            if page_type == PAGE_TYPE_LEAF_TABLE and num_cells > 0:
                cell_pointers = []
                for i in range(num_cells):
                    ptr = struct.unpack_from(">H", page_data, 8 + i * 2)[0]
                    cell_pointers.append(ptr)

                page_records = self.active_records.setdefault(table_name, [])
                for cell_ptr in cell_pointers:
                    row = self._parse_leaf_table_cell(page_data, cell_ptr)
                    if row:
                        page_records.append({
                            "page": page_num,
                            "rowid": row.get("rowid"),
                            "values": row.get("values", []),
                        })

            # Deleted record carving: look for orphaned cells in freeblocks
            # and unallocated space
            self._carve_deleted_records(page_num, page_data, table_name)

    def _carve_deleted_records(self, page_num, page_data, table_name):
        """Attempt to carve deleted records from freeblocks and unused space."""
        # Scan for SQLite record headers in the page
        # A record header starts with a varint for header size >= 2
        # and valid serial type codes

        # Check freeblocks for residual data
        first_freeblock = struct.unpack_from(">H", page_data, 1)[0]
        fb_offset = first_freeblock
        while fb_offset > 0 and fb_offset < self.page_size:
            fb_size = struct.unpack_from(">H", page_data, fb_offset)[0]
            fb_next = struct.unpack_from(">H", page_data, fb_offset + 2)[0]
            fb_data = page_data[fb_offset + 4 : fb_offset + fb_size]

            if len(fb_data) >= 8:
                # Try to find record-like patterns
                records_found = []
                for scan_off in range(0, len(fb_data) - 4, 1):
                    try:
                        hdr_size, _ = parse_varint(fb_data, scan_off)
                        if 2 <= hdr_size <= min(200, len(fb_data) - scan_off):
                            # Looks like a potential record header
                            records_found.append({
                                "offset_in_block": scan_off,
                                "header_size": hdr_size,
                                "hex_preview": fb_data[scan_off : scan_off + 32].hex(),
                            })
                    except Exception:
                        continue
                    if len(records_found) >= 3:
                        break

                if records_found:
                    deleted = self.deleted_records.setdefault(f"page_{page_num}", {
                        "page": page_num,
                        "status": "has_freeblocks",
                        "records": [],
                    })
                    for rf in records_found:
                        deleted["records"].append({
                            "table": table_name,
                            "freeblock_offset": fb_offset,
                            "freeblock_size": fb_size,
                            "record_hint": rf,
                        })
            fb_offset = fb_next

        # Also scan the "unallocated" region between cell content area and page end
        # (simplified: check for record-like patterns in the gap)
        if first_freeblock == 0:
            # No freeblocks - scan the gap between cell pointer area and content start
            # Cell pointers end at 8 + num_cells*2, content starts at cell_content_start
            ptr_area_end = 8 + struct.unpack_from(">H", page_data, 3)[0] * 2
            gap_start = ptr_area_end
            gap_end = cell_content_start if cell_content_start > 0 else self.page_size

            if gap_end > gap_start and (gap_end - gap_start) >= 16:
                gap_data = page_data[gap_start:gap_end]
                # Look for record patterns
                for scan_off in range(0, len(gap_data) - 4, 4):
                    try:
                        hdr_size, _ = parse_varint(gap_data, scan_off)
                        if 2 <= hdr_size <= 50:
                            deleted = self.deleted_records.setdefault(f"page_{page_num}", {
                                "page": page_num,
                                "status": "has_unallocated_gap",
                                "records": [],
                            })
                            deleted["records"].append({
                                "table": table_name,
                                "gap_offset": gap_start + scan_off,
                                "header_size": hdr_size,
                                "hex_preview": gap_data[scan_off:scan_off + 32].hex(),
                            })
                            break
                    except Exception:
                        continue

    def _reconstruct_table_schema_from_page(self, page_num, page_data):
        """Try to reconstruct table schema from a page's cell data structure."""
        # This is a simplified heuristic for schema recovery
        num_cells = struct.unpack_from(">H", page_data, 3)[0]
        if num_cells == 0:
            return None

        # Check a few cells to determine column count (first cell's serial types)
        first_cell_ptr = struct.unpack_from(">H", page_data, 8)[0]
        if first_cell_ptr >= len(page_data):
            return None

        try:
            offset = first_cell_ptr
            payload_len, offset = parse_varint(page_data, offset)
            rowid, offset = parse_varint(page_data, offset)
            payload = page_data[offset : offset + payload_len]
            if not payload:
                return None

            # Count serial types
            hdr_size, poff = parse_varint(payload, 0)
            types = []
            while poff < hdr_size and poff < len(payload):
                st, poff = parse_varint(payload, poff)
                types.append(st)

            return {"possible_column_count": len(types), "serial_types": types}
        except Exception:
            return None


def main():
    print("=" * 60)
    print("  SQLite Deleted Record Recovery Tool")
    print("=" * 60)

    if len(sys.argv) < 2:
        print("Usage: python sqlite_recovery.py <database.db>")
        sys.exit(1)

    filepath = sys.argv[1]
    if not os.path.isfile(filepath):
        print(f"[!] File not found: {filepath}")
        sys.exit(1)

    print(f"[*] Database: {filepath}")
    print(f"[*] File size: {os.path.getsize(filepath):,} bytes\n")

    try:
        sq = SQLiteRecovery(filepath)
        sq.parse()
    except Exception as e:
        print(f"[!] Parse failed: {e}")
        sys.exit(1)

    print(f"{'=' * 60}")
    print("  Database Header")
    print(f"{'=' * 60}")
    h = sq.header
    print(f"  SQLite Format Valid:  {h.get('magic_valid', False)}")
    print(f"  Page Size:            {h.get('page_size', 0):,} bytes")
    print(f"  Database Size:        {h.get('database_size_pages', 0):,} pages "
          f"({h.get('database_size_pages', 0) * h.get('page_size', 0):,} bytes)")
    print(f"  Text Encoding:        {h.get('text_encoding_str', '?')}")
    print(f"  Application ID:       0x{h.get('application_id', 0):08X}")
    print(f"  Schema Cookie:        {h.get('schema_cookie', 0)}")
    print(f"  Free List Pages:      {h.get('total_freelist_pages', 0)}")
    print(f"  First Free List Page: {h.get('first_freelist_page', 0)}")
    print(f"  Largest Root Page:    {h.get('largest_root_page', 0)}")

    print(f"\n{'=' * 60}")
    print("  Schema / Tables")
    print(f"{'=' * 60}")
    if sq.schemas:
        for name, schema in sq.schemas.items():
            stype = schema.get("type", "?")
            tbl = schema.get("tbl_name", "?")
            rp = schema.get("rootpage", 0)
            sql = schema.get("sql", "")[:80]
            print(f"  {stype:8s} {name:30s} root={rp:5d}  {sql}")
        print(f"\n  Total tables/views: {len(sq.schemas)}")
    else:
        print("  No schema found (database may be corrupted or empty)")

    print(f"\n{'=' * 60}")
    print("  Active Records by Table")
    print(f"{'=' * 60}")
    total_active = 0
    for table, records in sorted(sq.active_records.items()):
        if records:
            total_active += len(records)
            print(f"  Table '{table}': {len(records)} records")
            for rec in records[:3]:
                print(f"    RowID={rec.get('rowid')}: {rec.get('values', [])[:6]}")
            if len(records) > 3:
                print(f"    ... and {len(records) - 3} more")
    print(f"\n  Total active records: {total_active}")

    print(f"\n{'=' * 60}")
    print("  Deleted / Recoverable Records")
    print(f"{'=' * 60}")
    if sq.deleted_records:
        for page_key, page_info in sorted(sq.deleted_records.items()):
            recs = page_info.get("records", [])
            print(f"  Page {page_info['page']} ({page_info['status']}): {len(recs)} potential records")
            for rec in recs[:3]:
                rh = rec.get("record_hint", {})
                print(f"    Table: {rec.get('table', '?')}, "
                      f"Offset: {rh.get('offset_in_block', rh.get('gap_offset', '?'))}, "
                      f"HdrSize: {rh.get('header_size', '?')}, "
                      f"Preview: {rh.get('hex_preview', '')[:32]}")
            if len(recs) > 3:
                print(f"    ... and {len(recs) - 3} more")
    else:
        print("  No recoverable deleted records found")

    print(f"\n{'=' * 60}")
    print("  Freeblock Analysis")
    print(f"{'=' * 60}")
    if sq.freeblocks:
        total_fb_size = sum(fb.get("size", 0) for fb in sq.freeblocks)
        print(f"  Total freeblocks: {len(sq.freeblocks)}")
        print(f"  Total freeblock size: {total_fb_size:,} bytes")
        for fb in sq.freeblocks[:10]:
            print(f"    Page {fb['page']:5d}  Offset {fb['offset']:5d}  Size {fb['size']:5d}  Next {fb['next']}")
        if len(sq.freeblocks) > 10:
            print(f"    ... and {len(sq.freeblocks) - 10} more")
    else:
        print("  No freeblocks found")

    # Export JSON
    json_path = "sqlite_recovery_results.json"

    def convert_for_json(obj):
        if isinstance(obj, bytes):
            return obj.hex()
        return obj

    output = {
        "parser": "sqlite_recovery",
        "source_file": filepath,
        "file_size": os.path.getsize(filepath),
        "header": sq.header,
        "schemas": {k: v for k, v in sq.schemas.items()},
        "active_records": {
            table: [
                {
                    "page": r.get("page"),
                    "rowid": r.get("rowid"),
                    "values": [convert_for_json(v) for v in r.get("values", [])],
                }
                for r in records
            ]
            for table, records in sq.active_records.items()
        },
        "deleted_records": sq.deleted_records,
        "freeblocks": sq.freeblocks,
    }
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(output, f, indent=2, default=str)
    print(f"\n[*] Results exported to {json_path}")


if __name__ == "__main__":
    main()
