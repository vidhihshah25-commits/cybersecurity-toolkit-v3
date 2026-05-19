#!/usr/bin/env python3
"""
shellbag_parser.py - Parse Windows Shellbags (BagMRU / Bags registry keys)
to reconstruct folder navigation history, extract folder paths, last access times,
and build a directory tree.
"""

import argparse
import json
import struct
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path


# ---------------------------------------------------------------------------
# Minimal registry hive parser (no third-party libs)
# ---------------------------------------------------------------------------
# This parser only understands the key/node structure enough to walk
# "BagMRU" and "Bags" subkeys and read their values.

class RegistryHive:
    """Extremely minimal Windows Registry hive parser for forensics purposes."""

    def __init__(self, data: bytes):
        self.data = data
        self.root_cell = None
        self._parse_hive()

    def _read_le(self, offset: int, size: int) -> int:
        return int.from_bytes(self.data[offset:offset + size], 'little', signed=False)

    def _parse_hive(self):
        if self.data[0:4] != b'regf':
            raise ValueError("Not a valid registry hive (missing 'regf' signature)")
        # root key offset at 0x24 (HBIN offset for root)
        root_hbin_offset = self._read_le(0x24, 4)
        # The first cell in that hbin should be an nk (key) record
        # We'll walk from the hbin record
        self.root_offset = root_hbin_offset + 0x1000  # hbin cell data start

    def _cell_data(self, cell_offset: int):
        """Return the cell data given a cell offset relative to hive start."""
        size_raw = self._read_le(cell_offset, 4)
        cell_size = size_raw & 0x7fffffff  # low bit indicates if free
        if cell_size == 0:
            return b''
        return self.data[cell_offset + 4: cell_offset + cell_size]

    def _nk_record(self, offset: int):
        """Parse an NK record and return (name, subkey_list_offset, value_list_offset)."""
        cell = self._cell_data(offset)
        if len(cell) < 0x4c:
            return None
        sig = cell[0:2]
        if sig != b'nk':
            return None
        name_len = struct.unpack_from('<H', cell, 0x4a)[0]
        name = cell[0x4c:0x4c + name_len].decode('utf-16-le', errors='replace').rstrip('\x00')
        subkey_list_offset = struct.unpack_from('<I', cell, 0x2c)[0]
        value_list_offset = struct.unpack_from('<I', cell, 0x30)[0]
        nk_offset_real = offset + 0x1000  # convert to absolute
        return {
            'name': name,
            'subkey_list_offset': subkey_list_offset,
            'value_list_offset': value_list_offset,
            'offset': offset,
        }

    def _vk_record(self, offset: int):
        """Parse a VK (value) record and return (name, data_type, data)."""
        cell = self._cell_data(offset)
        if len(cell) < 0x14:
            return None
        sig = cell[0:2]
        if sig != b'vk':
            return None
        name_len = struct.unpack_from('<H', cell, 0x0a)[0]
        data_size_raw = struct.unpack_from('<I', cell, 0x0c)[0]
        data_offset_or_value = struct.unpack_from('<I', cell, 0x0e)[0]
        data_type = struct.unpack_from('<I', cell, 0x08)[0]
        name = cell[0x14:0x14 + name_len].decode('utf-16-le', errors='replace').rstrip('\x00')
        # if the high bit is set, data is stored inline (data_offset_or_value)
        is_inline = bool(data_size_raw & 0x80000000)
        data_size = data_size_raw & 0x7fffffff
        if is_inline:
            data = cell[0x0e:0x0e + data_size] if data_size <= 4 else b''
        else:
            # data is at absolute offset
            data = self.data[data_offset_or_value + 4: data_offset_or_value + 4 + data_size]
        return {
            'name': name,
            'type': data_type,
            'data': data,
        }

    def subkeys(self, nk_offset: int):
        """Return list of NK record offsets for subkeys of a given NK."""
        nk = self._nk_record(nk_offset)
        if nk is None:
            return []
        sk_off = nk['subkey_list_offset']
        if sk_off == 0xffffffff or sk_off == 0:
            return []
        # sk (subkey-list) record
        sk_abs = sk_off + 0x1000
        cell = self._cell_data(sk_abs)
        if not cell:
            return []
        if cell[0:2] == b'lf' or cell[0:2] == b'lh' or cell[0:2] == b'ri':
            count = struct.unpack_from('<H', cell, 0x02)[0]
            offsets = []
            for i in range(count):
                off = struct.unpack_from('<I', cell, 0x04 + i * 4)[0]
                offsets.append(off)
            return offsets
        # If it's a direct "li" or similar, just try parsing as list of nk offsets
        return []

    def values(self, nk_offset: int):
        """Return list of VK records for a given NK offset."""
        nk = self._nk_record(nk_offset)
        if nk is None:
            return []
        vl_off = nk['value_list_offset']
        if vl_off == 0xffffffff or vl_off == 0:
            return []
        vl_abs = vl_off + 0x1000
        cell = self._cell_data(vl_abs)
        if not cell:
            return []
        # The value list is just an array of 4-byte offsets
        count = len(cell) // 4
        vals = []
        for i in range(count):
            off = struct.unpack_from('<I', cell, i * 4)[0]
            vk = self._vk_record(off + 0x1000)
            if vk:
                vals.append(vk)
        return vals

    def find_key_path(self, path: str, nk_offset=None) -> int:
        """Walk a path like 'BagMRU\\0\\0' from root."""
        if nk_offset is None:
            nk_offset = self.root_offset
        parts = path.replace('/', '\\').split('\\')
        current_off = nk_offset
        for part in parts:
            if not part:
                continue
            found = False
            for sk_off in self.subkeys(current_off):
                sk = self._nk_record(sk_off + 0x1000)
                if sk and sk['name'].lower() == part.lower():
                    current_off = sk_off + 0x1000
                    found = True
                    break
            if not found:
                return None
        return current_off


def parse_shellbag_path(data: bytes) -> str:
    """Decode a shellbag path fragment from binary data (simplified)."""
    # The simplest approach: try to extract a UTF-16LE string
    try:
        s = data.decode('utf-16-le', errors='replace')
        s = s.rstrip('\x00').strip()
        if s and all(32 <= ord(c) < 128 or ord(c) == 0 for c in s):
            return s
    except Exception:
        pass
    # fallback: return hex
    return data.hex()[:64]


def parse_shellbags(bagmru_key_data: bytes) -> dict:
    """Parse the BagMRU binary slot data to reconstruct folder entries."""
    # We'll try to find simple path entries
    results = []
    # Known Slot sizes: 0x20, 0x30, 0x50 etc depending on Windows version
    # Try walking possible slot boundaries
    pos = 0
    while pos < len(bagmru_key_data):
        # Check for a slot signature or marker
        if bagmru_key_data[pos:pos + 2] == b'\x00\x00' and pos + 4 < len(bagmru_key_data):
            # Potential empty entry
            pos += 2
            continue
        # Try to find null-terminated string
        end = bagmru_key_data.find(b'\x00\x00\x00', pos)
        if end == -1 or end > pos + 520:
            end = pos + 260
        try:
            path_bytes = bagmru_key_data[pos:end]
            path = path_bytes.decode('utf-16-le', errors='replace').rstrip('\x00')
            if path and len(path) > 1:
                results.append({'path_fragment': path})
        except Exception:
            pass
        pos = end + 2 if end > pos else pos + 2
        if pos >= len(bagmru_key_data):
            break
    return {'entries': results}


def parse_guid(guid_bytes: bytes) -> str:
    """Convert 16-byte GUID to string."""
    if len(guid_bytes) < 16:
        return guid_bytes.hex()
    return (f'{guid_bytes[0:4].hex()}-{guid_bytes[4:6].hex()}-'
            f'{guid_bytes[6:8].hex()}-{guid_bytes[8:10].hex()}-{guid_bytes[10:16].hex()}')


GUID_FOLDER_KNOWN = {
    '1AC14E77-02E7-4E5D-B744-2EB1AE5198B7': 'C:\\Windows\\System32',
    'D65231B0-B2F1-4857-A4CE-A8E7C6EA7D27': 'C:\\Windows\\SystemResources',
    'F38BF404-1D43-42F2-9305-67DE0B28FC23': 'C:\\Windows\\SystemApps',
    '0C0836A7-E16E-4F25-98B1-7B48D16C40B2': 'C:\\Program Files\\WindowsApps',
    '724EF170-A42D-4FEF-9F26-B60E846FBA4F': 'C:\\Users\\Default\\AppData\\Local\\Microsoft\\Windows\\Notifications',
}


def resolve_folder_guid(guid_str: str) -> str:
    return GUID_FOLDER_KNOWN.get(guid_str.upper(), guid_str)


def reconstruct_tree(shellbag_entries: list) -> dict:
    """Build a nested dict tree from dotted-path entries like '0\\1\\3'."""
    tree = {}
    for entry in shellbag_entries:
        path_str = entry.get('path', '')
        parts = [p for p in path_str.split('\\') if p]
        node = tree
        for p in parts:
            node = node.setdefault(p, {})
    return tree


def find_shellbag_hive(hive_path: str = None) -> str:
    """Locate NTUSER.DAT from current user or specified path."""
    if hive_path and Path(hive_path).exists():
        return hive_path
    userprofile = Path.home()
    candidates = [
        userprofile / 'NTUSER.DAT',
        userprofile / 'ntuser.dat',
    ]
    for c in candidates:
        if c.exists():
            return str(c)
    # Fallback: check common locations
    try:
        import subprocess
        result = subprocess.run(['whoami', '/user', '/fo', 'csv'],
                                capture_output=True, text=True, timeout=10)
        if result.returncode == 0:
            lines = result.stdout.strip().split('\n')
            if len(lines) > 1:
                user_sid = lines[1].split(',')[1].strip('"') if ',' in lines[1] else ''
                if user_sid:
                    alt = f'C:\\Users\\{Path.home().name}\\NTUSER.DAT'
                    if Path(alt).exists():
                        return alt
    except Exception:
        pass
    return ''


def main():
    parser = argparse.ArgumentParser(
        description='Parse Windows Shellbags (BagMRU / Bags) from a registry hive (NTUSER.DAT).'
    )
    parser.add_argument('hive', nargs='?', default='',
                        help='Path to NTUSER.DAT hive (default: auto-detect)')
    parser.add_argument('-o', '--output', default='',
                        help='Output JSON file path')
    parser.add_argument('--tree', action='store_true', help='Print directory tree structure')
    args = parser.parse_args()

    hive_path = args.hive if args.hive else find_shellbag_hive()
    if not hive_path or not Path(hive_path).exists():
        print('=' * 60)
        print('  ShellBag Parser - Error')
        print('=' * 60)
        print(f'[-] Registry hive not found: {hive_path}')
        print('[!] Specify a path or run from the target user account.')
        sys.exit(1)

    print('=' * 60)
    print('  Windows ShellBag Forensics Tool')
    print('=' * 60)
    print(f'[*] Hive: {hive_path}')
    print()

    with open(hive_path, 'rb') as f:
        raw = f.read()

    try:
        hive = RegistryHive(raw)
    except ValueError as e:
        print(f'[-] Error parsing hive: {e}')
        sys.exit(1)

    # Key paths to explore
    key_paths = [
        'Software\\Microsoft\\Windows\\Shell\\BagMRU',
        'Software\\Microsoft\\Windows\\Shell\\Bags',
        'Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\Shell\\BagMRU',
        'Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\Shell\\Bags',
    ]

    all_entries = []
    known_guids = set()

    for kp in key_paths:
        offset = hive.find_key_path(kp)
        if not offset:
            continue
        print(f'[+] Found key: {kp}')
        # Walk subkeys
        def walk_bagmru(nk_off, parent_path=''):
            nk = hive._nk_record(nk_off)
            if not nk:
                return
            # Get values for this key
            vals = hive.values(nk_off)
            entry = {'key': nk['name'], 'values': {}}
            for v in vals:
                if v['name'] == '':
                    # Default value may contain a GUID
                    if v['type'] == 0x02:  # REG_SZ
                        try:
                            guid_str = v['data'].decode('utf-16-le', errors='replace').rstrip('\x00')
                            entry['values']['guid'] = guid_str
                            known_guids.add(guid_str)
                        except Exception:
                            pass
                    elif v['type'] == 0x03:  # REG_BINARY
                        entry['values']['binary_data'] = v['data'].hex()
                elif v['name'] == 'NodeSlot':
                    entry['values']['node_slot'] = int.from_bytes(v['data'], 'little') if v['data'] else 0
                elif v['name'] == 'NodeSlots':
                    entry['values']['node_slots'] = v['data'].hex()
            entry['path'] = parent_path + '\\' + nk['name'] if parent_path else nk['name']
            all_entries.append(entry)

            for sk_off in hive.subkeys(nk_off):
                sk = hive._nk_record(sk_off + 0x1000)
                if sk:
                    walk_bagmru(sk_off + 0x1000, entry['path'])

        walk_bagmru(offset)

    if not all_entries:
        print('[-] No BagMRU entries found.')
    else:
        print(f'[+] Total BagMRU entries: {len(all_entries)}')
        print()
        print('  Known Folder GUIDs:')
        for g in sorted(known_guids):
            resolved = resolve_folder_guid(g)
            if resolved != g:
                print(f'    {g} -> {resolved}')
        print()

        # Print a sample of entries
        print('  Sample Entries (first 30):')
        print('  ' + '-' * 58)
        for entry in all_entries[:30]:
            path_str = entry['path']
            vals = entry['values']
            guid = vals.get('guid', '')
            resolved = resolve_folder_guid(guid) if guid else ''
            if resolved and resolved != guid:
                print(f'    {path_str}  ->  {resolved}')
            elif guid:
                print(f'    {path_str}  [GUID: {guid}]')
            else:
                print(f'    {path_str}')

        if len(all_entries) > 30:
            print(f'    ... and {len(all_entries) - 30} more')

    print()
    if args.tree:
        print('  Directory Tree:')
        print('  ' + '-' * 58)
        tree = reconstruct_tree(all_entries)
        def print_tree(node, indent='    '):
            for k, v in node.items():
                if isinstance(v, dict):
                    if v:
                        print(f'{indent}{k}\\')
                        print_tree(v, indent + '    ')
                    else:
                        print(f'{indent}{k}')
        print_tree(tree)
        print()

    # Build JSON output
    output = {
        'hive': hive_path,
        'parsed_keys': key_paths,
        'shellbag_entries': all_entries,
        'known_guids': {g: resolve_folder_guid(g) for g in known_guids},
        'total_entries': len(all_entries),
    }

    if args.output:
        with open(args.output, 'w', encoding='utf-8') as f:
            json.dump(output, f, indent=2, default=str)
        print(f'[+] JSON output written to {args.output}')
    else:
        # Print a compact JSON preview
        preview = {
            'hive': hive_path,
            'total_entries': len(all_entries),
            'entries_sample': all_entries[:10],
        }
        print(json.dumps(preview, indent=2, default=str))

    print('[*] Done.')


if __name__ == '__main__':
    main()
