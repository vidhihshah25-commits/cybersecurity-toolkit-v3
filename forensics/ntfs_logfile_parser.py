#!/usr/bin/env python3
"""
NTFS $LogFile Parser.
Parses the restart area and logging area of NTFS $LogFile.
Extracts log records showing file system operations:
file creation, deletion, renaming, data writes.
Reconstructs file system transactions. Outputs timeline.
"""

import os
import sys
import json
import struct
from datetime import datetime, timezone
from collections import defaultdict


# Log record client major codes
MAJOR_CODES = {
    0: "NONE",
    1: "COMPENSATE_LOG_RECORD",
    2: "INITIALIZE_FILE_RECORD_SEGMENT",
    3: "DELETION",
    4: "OLD_ALLOCATED_SIZE_CHANGE",
    5: "OLD_FILE_NAME",
    6: "OLD_ATTRIBUTE",
    7: "INDEX_ENTRY",
    8: "DIRENT",
    9: "OLD_INDEX_ALLOCATION_HEADER",
    10: "OLD_INDEX_ROOT",
    11: "OLD_INDEX_ATTRIBUTE",
    12: "PAGING_FILE",
    13: "HOTFIX",
    14: "ATTRIBUTE",
    15: "DATA",
    16: "UPDATE_RECORD_DATA",
    17: "REATTRIBUTE",
    18: "SIGNING",
    19: "BACKWARD_CREATE",
    20: "FORWARD_CREATE",
    21: "DIRENT_AND_FILENAME",
}

# Minor codes (operation types)
MINOR_CODES = {
    0: "NONE",
    1: "MODIFY",
    2: "SET_NEW",
    3: "ADD",
    4: "DELETE",
    5: "RENAME",
    6: "SET_OLD",
}


class NTFSLogFile:
    """NTFS $LogFile parser."""

    def __init__(self, filepath):
        self.filepath = filepath
        self.data = b""
        self.restart_area = {}
        self.log_records = []
        self.transactions = []
        self.timeline = []
        self.page_size = 4096  # Default

    def parse(self):
        with open(self.filepath, "rb") as f:
            self.data = f.read()

        if len(self.data) < 4096:
            raise ValueError("File too small for $LogFile")

        self._parse_restart_area()
        self._parse_logging_area()
        self._build_transactions()
        self._build_timeline()

    def _parse_restart_area(self):
        """Parse the restart area of $LogFile."""
        d = self.data
        ra = self.restart_area

        # The restart area typically starts at page 2 (8192) or can be at page 0
        # Look for the RSTR_MAGIC "RSTR" at the start of the log or at page boundaries
        rstr_offsets = []
        for offset in range(0, min(len(d), 65536), self.page_size):
            if d[offset:offset+4] == b"RSTR":
                rstr_offsets.append(offset)

        if not rstr_offsets:
            # Try harder: scan for RSTR anywhere in first 256KB
            for offset in range(0, min(len(d), 262144), 512):
                if d[offset:offset+4] == b"RSTR":
                    rstr_offsets.append(offset)
                    if len(rstr_offsets) >= 3:
                        break

        if not rstr_offsets:
            ra["error"] = "No restart area (RSTR) found"
            return

        ra["rstr_offsets"] = rstr_offsets
        ra["rstr_count"] = len(rstr_offsets)

        # Parse the first valid restart area
        for rstr_off in rstr_offsets:
            try:
                rstr_data = d[rstr_off:rstr_off + 256]
                if len(rstr_data) < 72:
                    continue

                # Restart area structure
                ra["offset"] = rstr_off
                ra["magic"] = rstr_data[0:4].decode("ascii", errors="replace")

                # Chunk checksum at offset 4 (2 bytes)
                ra["chunk_checksum"] = struct.unpack_from("<H", rstr_data, 4)[0]

                # System page size at offset 48 (4 bytes)
                page_size = struct.unpack_from("<I", rstr_data, 48)[0]
                if page_size in (512, 1024, 2048, 4096, 8192, 16384, 32768, 65536):
                    self.page_size = page_size
                    ra["system_page_size"] = page_size

                # Log page size at offset 52 (4 bytes)
                ra["log_page_size"] = struct.unpack_from("<I", rstr_data, 52)[0]

                # Restart area offset at offset 56 (4 bytes)
                ra["restart_area_offset"] = struct.unpack_from("<I", rstr_data, 56)[0]

                # Minor version at offset 60 (2 bytes)
                # Major version at offset 62 (2 bytes)
                ra["minor_version"] = struct.unpack_from("<H", rstr_data, 60)[0]
                ra["major_version"] = struct.unpack_from("<H", rstr_data, 62)[0]

                # Usn journal ID at offset 64 (8 bytes)
                ra["usn_journal_id"] = struct.unpack_from("<Q", rstr_data, 64)[0]

                # Last LSN at offset 72 (8 bytes)
                ra["last_lsn"] = struct.unpack_from("<Q", rstr_data, 72)[0]

                # Flags at offset 80 (2 bytes)
                ra["flags"] = struct.unpack_from("<H", rstr_data, 80)[0]

                # Restart area length at offset 84 (2 bytes)
                ra["restart_area_length"] = struct.unpack_from("<H", rstr_data, 84)[0]

                # Client array offset at offset 92 (4 bytes)
                ra["client_array_offset"] = struct.unpack_from("<I", rstr_data, 92)[0]
                ra["client_array_size"] = struct.unpack_from("<I", rstr_data, 96)[0]

                # File system type at offset 100 (4 bytes)
                ra["file_system_type"] = struct.unpack_from("<I", rstr_data, 100)[0]
                fs_map = {0: "Unknown", 1: "NTFS"}
                ra["file_system_type_str"] = fs_map.get(ra["file_system_type"], f"Type_{ra['file_system_type']}")

                # Max log file size at offset 104 (8 bytes)
                ra["max_log_file_size"] = struct.unpack_from("<Q", rstr_data, 104)[0]

                # Validate
                ra["valid"] = (ra["magic"] == "RSTR" and
                               self.page_size in (512, 1024, 2048, 4096, 8192))

                if ra["valid"]:
                    break
            except Exception as e:
                continue

    def _parse_logging_area(self):
        """Parse the logging area for log records."""
        if not self.data:
            return

        # Scan for RCRD (log record) magic
        # Log records can be anywhere in the file
        records_found = []
        scan_size = min(len(self.data), 50 * 1024 * 1024)  # First 50MB

        for offset in range(0, scan_size - 48, 512):
            if self.data[offset:offset+4] == b"RCRD":
                record = self._parse_log_record(offset)
                if record:
                    records_found.append(record)
                    if len(records_found) >= 200:
                        break

        self.log_records = records_found

    def _parse_log_record(self, offset):
        """Parse a single log record at offset."""
        d = self.data
        if offset + 48 > len(d):
            return None

        record = {}
        try:
            record["offset"] = offset
            record["magic"] = d[offset:offset+4].decode("ascii", errors="replace")

            # Record size at offset 8 (2 bytes)
            record_size = struct.unpack_from("<H", d, offset + 8)[0]
            if record_size < 48 or record_size > 100000:
                return None
            record["record_size"] = record_size

            # LSN at offset 4 (8 bytes)
            record["lsn"] = struct.unpack_from("<Q", d, offset + 4)[0]

            # Sequence number at offset 10 (2 bytes)
            record["sequence_number"] = struct.unpack_from("<H", d, offset + 10)[0]

            # Client data length at offset 12 (2 bytes)
            record["client_data_length"] = struct.unpack_from("<H", d, offset + 12)[0]

            # Client data offset at offset 14 (2 bytes) - relative to start of this record
            client_data_offset = struct.unpack_from("<H", d, offset + 14)[0]
            record["client_data_offset"] = client_data_offset

            # Previous LSN at offset 16 (8 bytes)
            record["prev_lsn"] = struct.unpack_from("<Q", d, offset + 16)[0]

            # Undo-next LSN at offset 24 (8 bytes)
            record["undo_next_lsn"] = struct.unpack_from("<Q", d, offset + 24)[0]

            # Target attribute at offset 40 (4 bytes)
            record["target_attribute"] = struct.unpack_from("<I", d, offset + 40)[0]

            # Flags at offset 44 (2 bytes)
            record["flags"] = struct.unpack_from("<H", d, offset + 44)[0]
            flags_str = []
            if record["flags"] & 0x01:
                flags_str.append("MULTI_PAGE")
            if record["flags"] & 0x02:
                flags_str.append("SMALL_RECORD")
            record["flags_str"] = "|".join(flags_str) if flags_str else "NONE"

            # Client data - contains the actual operation info
            if client_data_offset > 0 and client_data_offset + 32 <= record_size:
                cd_offset = offset + client_data_offset
                cd = d[cd_offset : cd_offset + 32]

                # Client record header
                record["redo_operation"] = struct.unpack_from("<H", cd, 0)[0]
                record["undo_operation"] = struct.unpack_from("<H", cd, 2)[0]

                # Major code (offset 6, 2 bytes)
                major_code = struct.unpack_from("<H", cd, 6)[0]
                record["major_code"] = major_code
                record["major_code_str"] = MAJOR_CODES.get(major_code, f"UNKNOWN_{major_code}")

                # Minor code (offset 8, 2 bytes)
                minor_code = struct.unpack_from("<H", cd, 8)[0]
                record["minor_code"] = minor_code
                record["minor_code_str"] = MINOR_CODES.get(minor_code, f"MINOR_{minor_code}")

                # Target MFT reference (offset 16, 8 bytes)
                record["target_mft"] = struct.unpack_from("<Q", cd, 16)[0]
                record["target_mft_seq"] = struct.unpack_from("<H", cd, 24)[0]

                # LCN (Logical Cluster Number) at offset 32 (8 bytes)
                if len(cd) >= 40:
                    record["lcn"] = struct.unpack_from("<Q", cd, 32)[0]

                # Try to extract file name from client data
                record = self._extract_filename(d, offset, record_size, record)

            # Get hex preview
            record["hex_preview"] = d[offset:offset + min(64, record_size)].hex()

        except Exception as e:
            record["error"] = str(e)

        return record

    def _extract_filename(self, d, offset, record_size, record):
        """Try to extract filename from log record data."""
        try:
            # Filenames in log records are typically stored after the client data header
            # as UTF-16LE strings
            data_start = offset + 64  # Skip record header
            data_end = min(offset + record_size, len(d))

            if data_end <= data_start:
                return record

            record_data = d[data_start:data_end]

            # Look for valid UTF-16LE filename patterns
            # File names are typically found after the fixed headers
            for scan in range(0, min(len(record_data) - 4, 128), 2):
                # Try to decode possible filenames at this offset
                try:
                    candidate = record_data[scan:scan + 200]
                    decoded = candidate.decode("utf-16-le", errors="replace")
                    # Filter: must have printable ASCII chars, no nulls, reasonable length
                    clean = decoded.strip("\x00").strip()
                    if 2 <= len(clean) <= 255 and all(32 <= ord(c) <= 126 or c in "._- " for c in clean):
                        if not any(c in clean for c in "\x00\x01\x02"):
                            record["filename"] = clean
                            break
                except Exception:
                    continue
        except Exception:
            pass

        return record

    def _build_transactions(self):
        """Reconstruct transactions from log records."""
        txn_map = defaultdict(list)

        for rec in self.log_records:
            # Group by previous LSN chain to reconstruct transactions
            prev_lsn = rec.get("prev_lsn", 0)
            txn_id = prev_lsn
            if prev_lsn == 0xFFFFFFFFFFFFFFFF or prev_lsn == 0:
                # Start of a transaction
                txn_id = rec.get("lsn", 0)
            txn_map[txn_id].append(rec)

        self.transactions = []
        for txn_id, records in sorted(txn_map.items(), key=lambda x: x[0]):
            if len(records) > 0:
                self.transactions.append({
                    "transaction_id": txn_id,
                    "record_count": len(records),
                    "records": records,
                    "operation_types": list(set(r.get("major_code_str", "?") for r in records)),
                })

    def _build_timeline(self):
        """Build a sorted timeline of file system operations."""
        timeline = []

        for rec in self.log_records:
            event = {
                "lsn": rec.get("lsn", 0),
                "offset": rec.get("offset", 0),
                "operation": rec.get("major_code_str", "?"),
                "sub_operation": rec.get("minor_code_str", "?"),
                "target_mft": rec.get("target_mft", 0),
                "target_mft_seq": rec.get("target_mft_seq", 0),
                "filename": rec.get("filename", ""),
                "flags": rec.get("flags_str", ""),
                "record_size": rec.get("record_size", 0),
            }
            timeline.append(event)

        # Sort by LSN (Log Sequence Number)
        timeline.sort(key=lambda x: x.get("lsn", 0))
        self.timeline = timeline

    def summarize(self):
        """Generate summary statistics."""
        major_counts = defaultdict(int)
        minor_counts = defaultdict(int)
        filename_ops = []

        for rec in self.log_records:
            major_counts[rec.get("major_code_str", "?")] += 1
            minor_counts[rec.get("minor_code_str", "?")] += 1
            if rec.get("filename"):
                filename_ops.append({
                    "filename": rec["filename"],
                    "operation": rec.get("major_code_str", "?"),
                    "sub_op": rec.get("minor_code_str", "?"),
                    "lsn": rec.get("lsn", 0),
                    "mft": rec.get("target_mft", 0),
                })

        return {
            "total_records": len(self.log_records),
            "total_transactions": len(self.transactions),
            "total_timeline_events": len(self.timeline),
            "operation_counts": dict(major_counts),
            "sub_operation_counts": dict(minor_counts),
            "filenames_found": len(filename_ops),
            "filename_operations": filename_ops[:50],
            "restart_area": self.restart_area,
        }


def main():
    print("=" * 60)
    print("  NTFS $LogFile Parser")
    print("=" * 60)

    if len(sys.argv) < 2:
        print("Usage: python ntfs_logfile_parser.py <path_to_LogFile>")
        print("  Example: python ntfs_logfile_parser.py C:\\$LogFile")
        print("  Copy $LogFile from volume root first (e.g., C:\\$LogFile)")
        sys.exit(1)

    filepath = sys.argv[1]
    if not os.path.isfile(filepath):
        print(f"[!] File not found: {filepath}")
        sys.exit(1)

    print(f"[*] Analyzing: {filepath}")
    print(f"[*] File size: {os.path.getsize(filepath):,} bytes\n")

    try:
        lf = NTFSLogFile(filepath)
        lf.parse()
    except Exception as e:
        print(f"[!] Parse failed: {e}")
        sys.exit(1)

    summary = lf.summarize()

    print(f"{'=' * 60}")
    print("  Restart Area")
    print(f"{'=' * 60}")
    ra = lf.restart_area
    if ra.get("error"):
        print(f"  [!] {ra['error']}")
    else:
        print(f"  RSTR Count:             {ra.get('rstr_count', 0)}")
        print(f"  System Page Size:       {ra.get('system_page_size', '?')} bytes")
        print(f"  Log Page Size:          {ra.get('log_page_size', '?')} bytes")
        print(f"  Version:                {ra.get('major_version', '?')}.{ra.get('minor_version', '?')}")
        print(f"  Last LSN:               0x{ra.get('last_lsn', 0):016X}")
        print(f"  Flags:                  0x{ra.get('flags', 0):04X}")
        print(f"  File System Type:       {ra.get('file_system_type_str', '?')}")
        print(f"  Max Log File Size:      {ra.get('max_log_file_size', 0):,} bytes")
        print(f"  USN Journal ID:         0x{ra.get('usn_journal_id', 0):016X}")
        print(f"  Valid:                  {ra.get('valid', False)}")

    print(f"\n{'=' * 60}")
    print("  Log Records Overview")
    print(f"{'=' * 60}")
    print(f"  Total log records parsed: {summary['total_records']}")
    print(f"  Total transactions:       {summary['total_transactions']}")
    print(f"  Filenames extracted:      {summary['filenames_found']}")

    print(f"\n{'=' * 60}")
    print("  Operation Breakdown (Major Codes)")
    print(f"{'=' * 60}")
    for op, count in sorted(summary["operation_counts"].items(), key=lambda x: -x[1]):
        print(f"  {op:40s} {count:6d}")

    print(f"\n{'=' * 60}")
    print("  Sub-Operation Breakdown (Minor Codes)")
    print(f"{'=' * 60}")
    for op, count in sorted(summary["sub_operation_counts"].items(), key=lambda x: -x[1]):
        print(f"  {op:40s} {count:6d}")

    print(f"\n{'=' * 60}")
    print("  File System Transaction Timeline (first 20)")
    print(f"{'=' * 60}")
    for event in lf.timeline[:20]:
        mft = event.get("target_mft", 0)
        fname = event.get("filename", "")
        op = event.get("operation", "?")
        sub = event.get("sub_operation", "?")
        lsn = event.get("lsn", 0)
        line = f"  LSN 0x{lsn:016X}  {op:30s} {sub:15s} MFT={mft:8d}"
        if fname:
            line += f"  [{fname}]"
        print(line)
    if len(lf.timeline) > 20:
        print(f"  ... and {len(lf.timeline) - 20} more events")

    if summary["filename_operations"]:
        print(f"\n{'=' * 60}")
        print("  File Operations by Filename")
        print(f"{'=' * 60}")
        for fo in summary["filename_operations"][:30]:
            print(f"  File: {fo['filename']:40s}  Op: {fo['operation']:30s}  "
                  f"Sub: {fo['sub_op']:10s}  MFT: {fo['mft']}")

    # Export JSON
    json_path = "ntfs_logfile_results.json"

    # Limit output size for large files
    output = {
        "parser": "ntfs_logfile_parser",
        "source_file": filepath,
        "file_size": os.path.getsize(filepath),
        "restart_area": lf.restart_area,
        "summary": summary,
        "transactions": [
            {
                "id": t.get("transaction_id"),
                "record_count": t.get("record_count"),
                "operations": t.get("operation_types"),
            }
            for t in lf.transactions[:100]
        ],
        "timeline": lf.timeline[:500],
    }
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(output, f, indent=2, default=str)
    print(f"\n[*] Results exported to {json_path}")


if __name__ == "__main__":
    main()
