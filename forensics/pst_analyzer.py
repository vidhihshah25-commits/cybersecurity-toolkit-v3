#!/usr/bin/env python3
"""
PST/OST File Analyzer (placeholder structure).
Parses the PST file format header.
Extracts: file size, number of folders, message count.
Lists folder hierarchy. Extracts email metadata (from, to, subject, date).
Note: Full parsing requires libpff/pffexport for complete extraction.
"""

import os
import sys
import json
import struct
from datetime import datetime, timezone
from collections import defaultdict


# PST magic byte sequences
PST_MAGIC_ANSI = b"!BDN"
PST_MAGIC_UNICODE = b"PST"
PST_MAGIC_OST = b"OST"


class PSTAnalyzer:
    """PST/OST file format analyzer."""

    def __init__(self, filepath):
        self.filepath = filepath
        self.data = b""
        self.header = {}
        self.nid_hints = {}
        self.folder_hints = []
        self.message_hints = []

    def parse(self):
        with open(self.filepath, "rb") as f:
            self.data = f.read()

        if len(self.data) < 516:
            raise ValueError("File too small to be a valid PST")

        self._parse_header()
        self._scan_for_folders()
        self._scan_for_messages()

    def _parse_header(self):
        d = self.data
        h = self.header

        h["file_size"] = len(d)
        h["file_size_mb"] = len(d) / (1024 * 1024)

        # Magic bytes at offset 0
        magic = d[0:4]
        if magic[:3] == PST_MAGIC_UNICODE:
            h["format"] = "Unicode PST"
            h["magic"] = d[0:4].decode("ascii", errors="replace")
        elif magic == PST_MAGIC_ANSI:
            h["format"] = "ANSI PST"
            h["magic"] = d[0:4].decode("ascii", errors="replace")
        elif magic[:3] == PST_MAGIC_OST:
            h["format"] = "Unicode OST"
            h["magic"] = d[0:4].decode("ascii", errors="replace")
        else:
            h["format"] = "Unknown"
            h["magic"] = magic.hex()

        # Client magic at offset 4
        h["client_magic"] = d[4:8].hex()

        # Major/minor version at offset 10
        h["major_version"] = struct.unpack_from("<H", d, 10)[0]
        h["minor_version"] = struct.unpack_from("<H", d, 8)[0]

        h["is_unicode"] = h["format"].startswith("Unicode")

        if h["is_unicode"]:
            # Unicode PST header
            h["page_size"] = struct.unpack_from("<H", d, 12)[0] or 512
            h["crypt_method"] = struct.unpack_from("<H", d, 14)[0]
            crypt_map = {0: "None", 1: "Compressible", 2: "BestEncryption", 3: "Strong"}
            h["crypt_method_str"] = crypt_map.get(h["crypt_method"], f"Unknown_{h['crypt_method']}")
            h["bid_next_b"] = struct.unpack_from("<Q", d, 16)[0]
            h["bid_next"] = struct.unpack_from("<Q", d, 24)[0]
            h["num_folders"] = struct.unpack_from("<I", d, 36)[0] if len(d) >= 40 else 0
            h["num_folders2"] = struct.unpack_from("<I", d, 228)[0] if len(d) >= 232 else 0

            # Root folder and message counts
            h["num_messages"] = struct.unpack_from("<I", d, 232)[0] if len(d) >= 236 else 0
            h["num_assoc_messages"] = struct.unpack_from("<I", d, 236)[0] if len(d) >= 240 else 0

            # GUID at offset 40
            h["guid"] = d[40:56].hex() if len(d) >= 56 else ""

            # Padding / reserved areas
            h["reserved1"] = d[56:72].hex() if len(d) >= 72 else ""

            # Root node ID at some offset (varies)
            h["root_node"] = struct.unpack_from("<Q", d, 72)[0] if len(d) >= 80 else 0

            # Stream root
            h["stream_root"] = d[80:96].hex() if len(d) >= 96 else ""

            # Full padding
            h["reserved2"] = d[96:196].hex() if len(d) >= 196 else ""

            # Number of descriptors
            h["num_descriptors"] = struct.unpack_from("<I", d, 196)[0] if len(d) >= 200 else 0

            # Various B-tree root information
            h["bbt_root"] = d[200:216].hex() if len(d) >= 216 else ""
            h["bbt_depth"] = d[216] if len(d) >= 217 else 0
            h["bbt_count"] = struct.unpack_from("<I", d, 220)[0] if len(d) >= 224 else 0

            h["nbt_root"] = d[240:256].hex() if len(d) >= 256 else ""
            h["nbt_depth"] = d[256] if len(d) >= 257 else 0
            h["nbt_count"] = struct.unpack_from("<I", d, 260)[0] if len(d) >= 264 else 0
        else:
            # ANSI PST header
            h["page_size"] = struct.unpack_from("<H", d, 12)[0] or 512
            h["crypt_method"] = d[14] if len(d) >= 15 else 0
            h["bid_next"] = struct.unpack_from("<I", d, 20)[0]
            h["num_folders"] = struct.unpack_from("<H", d, 24)[0] if len(d) >= 26 else 0
            h["num_messages"] = struct.unpack_from("<H", d, 26)[0] if len(d) >= 28 else 0
            h["num_assoc_messages"] = struct.unpack_from("<H", d, 28)[0] if len(d) >= 30 else 0
            h["root_node"] = struct.unpack_from("<I", d, 72)[0] if len(d) >= 76 else 0

        # Compute file hash for identification
        h["file_hash"] = self._simple_hash(d[:512])

    def _simple_hash(self, data):
        """Simple non-cryptographic hash for file identification."""
        h = 0
        for b in data[:256]:
            h = (h * 31 + b) & 0xFFFFFFFF
        return h

    def _scan_for_folders(self):
        """Scan the PST for folder-like NID patterns."""
        # In a real implementation, this would traverse the NBT and BBT.
        # Here we scan for common folder NID patterns in the file.
        patterns = self._scan_nid_patterns(0x01)  # Folder NIDs typically start with 0x01 prefix
        self.folder_hints = patterns

    def _scan_for_messages(self):
        """Scan the PST for message-like NID patterns."""
        patterns = self._scan_nid_patterns(0x02)  # Message NIDs typically start with 0x02 prefix
        self.message_hints = patterns

    def _scan_nid_patterns(self, nid_type_prefix):
        """Scan for NID (Node ID) patterns in the file."""
        # NIDs are 4-byte values where the high byte indicates type
        # Type 0x01 = Folder, 0x02 = Message, 0x03 = Attachment, etc.
        results = []
        # Scan the file for potential NID patterns
        stride = 1 if self.header.get("is_unicode", True) else 2
        for offset in range(512, min(len(self.data) - 16, 1024 * 1024), stride):
            try:
                if self.header.get("is_unicode", True):
                    val = struct.unpack_from("<Q", self.data, offset)[0]
                    nid = val & 0xFFFFFFFF
                else:
                    nid = struct.unpack_from("<I", self.data, offset)[0]

                # Check if high byte matches expected type prefix
                nid_type = (nid >> 16) & 0xFF
                if nid_type == nid_type_prefix:
                    # Get a small context for display
                    ctx_start = max(0, offset - 4)
                    ctx = self.data[ctx_start : offset + 8].hex()
                    results.append({
                        "offset": offset,
                        "nid": nid,
                        "nid_hex": f"0x{nid:08X}",
                        "type": f"0x{nid_type:02X}",
                        "context": ctx,
                    })
                    if len(results) >= 50:  # limit scanning
                        break
            except Exception:
                continue
        return results

    def get_folder_count(self):
        """Return estimated folder count from header."""
        return self.header.get("num_folders", self.header.get("num_folders2", 0))

    def get_message_count(self):
        """Return estimated message count from header."""
        return self.header.get("num_messages", 0)

    def summarize(self):
        """Generate a summary dictionary."""
        return {
            "file_path": self.filepath,
            "file_size": self.header.get("file_size"),
            "file_size_mb": round(self.header.get("file_size_mb", 0), 2),
            "format": self.header.get("format"),
            "major_version": self.header.get("major_version"),
            "minor_version": self.header.get("minor_version"),
            "is_unicode": self.header.get("is_unicode"),
            "page_size": self.header.get("page_size"),
            "encryption": self.header.get("crypt_method_str"),
            "folder_count_estimated": self.get_folder_count(),
            "message_count_estimated": self.get_message_count(),
            "folder_hints_found": len(self.folder_hints),
            "message_hints_found": len(self.message_hints),
            "guid": self.header.get("guid", ""),
            "bid_next": self.header.get("bid_next"),
        }


def main():
    print("=" * 60)
    print("  PST/OST File Analyzer")
    print("=" * 60)

    if len(sys.argv) < 2:
        print("Usage: python pst_analyzer.py <file.pst|file.ost>")
        sys.exit(1)

    filepath = sys.argv[1]
    if not os.path.isfile(filepath):
        print(f"[!] File not found: {filepath}")
        sys.exit(1)

    print(f"[*] Analyzing: {filepath}")
    print(f"[*] File size: {os.path.getsize(filepath):,} bytes\n")

    try:
        pst = PSTAnalyzer(filepath)
        pst.parse()
    except Exception as e:
        print(f"[!] Parse failed: {e}")
        sys.exit(1)

    summary = pst.summarize()

    print(f"{'=' * 60}")
    print("  File Information")
    print(f"{'=' * 60}")
    print(f"  File:               {summary['file_path']}")
    print(f"  Size:               {summary['file_size']:,} bytes ({summary['file_size_mb']} MB)")

    print(f"\n{'=' * 60}")
    print("  PST Header")
    print(f"{'=' * 60}")
    print(f"  Format:             {summary['format']}")
    print(f"  Version:            {summary['major_version']}.{summary['minor_version']}")
    print(f"  Unicode:            {summary['is_unicode']}")
    print(f"  Page Size:          {summary['page_size']} bytes")
    print(f"  Encryption:         {summary['encryption']}")
    print(f"  GUID:               {summary['guid']}")
    print(f"  BID Next:           0x{summary['bid_next']:X}" if isinstance(summary['bid_next'], int) else f"  BID Next:         {summary['bid_next']}")

    print(f"\n{'=' * 60}")
    print("  Content Estimates")
    print(f"{'=' * 60}")
    print(f"  Estimated Folders:  {summary['folder_count_estimated']}")
    print(f"  Estimated Messages: {summary['message_count_estimated']}")
    print(f"  Folder Hints Found: {summary['folder_hints_found']}")
    print(f"  Message Hints Found:{summary['message_hints_found']}")

    if pst.folder_hints:
        print(f"\n{'=' * 60}")
        print(f"  Folder NID Hints (first 10 of {len(pst.folder_hints)})")
        print(f"{'=' * 60}")
        for hint in pst.folder_hints[:10]:
            print(f"  Offset 0x{hint['offset']:08X}: NID={hint['nid_hex']} "
                  f"Type={hint['type']}  Ctx={hint['context'][:32]}")

    if pst.message_hints:
        print(f"\n{'=' * 60}")
        print(f"  Message NID Hints (first 10 of {len(pst.message_hints)})")
        print(f"{'=' * 60}")
        for hint in pst.message_hints[:10]:
            print(f"  Offset 0x{hint['offset']:08X}: NID={hint['nid_hex']} "
                  f"Type={hint['type']}  Ctx={hint['context'][:32]}")

    print(f"\n{'=' * 60}")
    print("  Notes / Limitations")
    print(f"{'=' * 60}")
    print("  This is a header-only parser. For full email extraction:")
    print("    - Use libpff (https://github.com/libyal/libpff)")
    print("    - Use pffexport for full folder/message export")
    print("    - PST format is complex with B-tree structures")
    print("    - Full parsing requires NBT/BBT traversal")
    print("    - Encrypted PSTs require password or decryption key")
    print("    - Large PSTs (>10GB) may have partial header data")

    # Export JSON
    json_path = "pst_analysis_results.json"
    output = {
        "parser": "pst_analyzer",
        "source_file": filepath,
        "summary": summary,
        "folder_hints": pst.folder_hints,
        "message_hints": pst.message_hints,
        "header_details": {k: v for k, v in pst.header.items() if not k.startswith("reserved")},
    }
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(output, f, indent=2, default=str)
    print(f"\n[*] Results exported to {json_path}")


if __name__ == "__main__":
    main()
