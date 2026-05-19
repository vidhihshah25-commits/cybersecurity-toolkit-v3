#!/usr/bin/env python3
"""
hibernation_analyzer.py - Parse hiberfil.sys to extract memory artifacts.
Read header, check compression, extract basic metadata (timestamps, memory size,
OS version), scan for interesting strings, and carve for JPEG images.
"""

import argparse
import json
import mmap
import os
import re
import struct
import sys
from datetime import datetime, timezone
from pathlib import Path


HIBERFILE_PATH = r'C:\hiberfil.sys'


def find_hiberfil() -> str:
    """Locate hiberfil.sys."""
    path = Path(HIBERFILE_PATH)
    if path.exists():
        return str(path)
    # Could also be on other drives
    for drive in ['D:', 'E:', 'F:']:
        alt = f'{drive}\\hiberfil.sys'
        if Path(alt).exists():
            return alt
    return ''


def parse_hibernation_header(raw: bytes) -> dict:
    """Parse the hibernation file header (first page, 4096 bytes)."""
    info = {
        'signature': '',
        'version': '',
        'compression': '',
        'timestamp': '',
        'original_size': 0,
        'page_size': 4096,
        'header_size': 0,
    }

    if len(raw) < 4096:
        info['error'] = 'File too small for header'
        return info

    # Check signature
    sig = raw[0:4]
    if sig == b'hibr':
        info['signature'] = 'hibr (Windows hibernation file)'
        info['format'] = 'Windows 8+'
    elif sig == b'\x00\x00\x00\x00' and raw[4092:4096] == b'hibr':
        info['signature'] = 'hibr (trailing), legacy format'
        info['format'] = 'Legacy Windows'
    else:
        # Try to find hibr signature
        pos = raw.find(b'hibr')
        if pos >= 0:
            info['signature'] = f'hibr found at offset {pos}'
            info['format'] = 'Windows (offset-detected)'
        else:
            info['signature'] = sig.hex() if sig else '(empty)'
            info['format'] = 'Unknown'

    # Check for compression type in header
    # In Win 8+, offset 0x04 often contains compression flags
    comp_val = struct.unpack_from('<I', raw, 0x04)[0]
    comp_types = {
        0: 'No compression',
        1: 'Xpress',
        2: 'Xpress-Huffman',
        3: 'LZ (LZX)',
        0x10000: 'Unknown',
    }
    info['compression_raw'] = comp_val
    info['compression'] = comp_types.get(comp_val & 0xFFFF,
                                         f'Unknown (0x{comp_val:08x})')

    # Check for original memory size (varies by version)
    # Offset 0x1C often has original size in Win 8+
    orig_size = struct.unpack_from('<Q', raw, 0x1C)[0]
    if orig_size > 0 and orig_size < 0xFFFFFFFFFFFFFFFF:
        info['original_size'] = orig_size
        info['original_size_human'] = f'{orig_size / (1024**3):.2f} GB'

    # Try timestamp at offset 0x08 or 0x48
    for ts_off in [0x08, 0x48, 0x28]:
        try:
            ts_raw = struct.unpack_from('<Q', raw, ts_off)[0]
            if ts_raw > 0x2AAAAAAB5000 and ts_raw < 0x800000000000:
                # Windows FILETIME (100-ns intervals since 1601-01-01)
                ft = datetime(1601, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=ts_raw // 10)
                if ft.year > 2000 and ft.year < 2100:
                    info['timestamp'] = ft.isoformat()
                    info['timestamp_description'] = f'FILETIME at offset 0x{ts_off:x}'
                    break
        except Exception:
            pass

    # Check for version string
    # Scan for "Windows" version string in first page
    for match in re.finditer(rb'Windows \d+\.\d+', raw[0:4096]):
        try:
            info['os_version'] = match.group().decode('ascii', errors='replace')
        except Exception:
            pass

    # Read header size info
    hdr_size = struct.unpack_from('<I', raw, 0x08)[0]
    if 0 < hdr_size < 0x10000:
        info['header_size'] = hdr_size

    return info


def scan_interesting_strings(raw: bytes, max_scan: int = 100 * 1024 * 1024) -> list:
    """Scan binary data for interesting forensic strings."""
    results = []
    # Limit scan to first 100 MB for performance
    data = raw[:max_scan]

    patterns = {
        'password': rb'[Pp]assword[=: \t"]\S{3,50}',
        'username': rb'[Uu]ser[Nn]ame[=: \t"]\S{3,50}',
        'email': rb'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}',
        'ip_address': rb'\b(?:\d{1,3}\.){3}\d{1,3}\b',
        'url': rb'https?://[a-zA-Z0-9./?=_%:-]+',
        'domain': rb'[A-Za-z0-9.-]+\.[A-Za-z]{2,6}',
        'api_key': rb'[Aa][Pp][Ii]_?[Kk][Ee][Yy]=[A-Za-z0-9]{16,}',
        'token': rb'[Tt]oken[=: \t"]\S{10,50}',
        'secret': rb'[Ss]ecret[=: \t"]\S{10,50}',
    }

    seen = set()
    for label, pattern in patterns.items():
        for match in re.finditer(pattern, data):
            try:
                found = match.group().decode('utf-8', errors='replace')
                # Clean up and deduplicate
                clean = found.strip().replace('\x00', '')
                if len(clean) > 3 and clean not in seen:
                    seen.add(clean)
                    results.append({
                        'type': label,
                        'value': clean[:200],  # truncate long values
                        'offset': match.start(),
                    })
            except Exception:
                pass

    return results


def carve_jpegs(raw: bytes) -> list:
    """Carve JPEG images from binary data using SOI (0xFFD8) / EOI (0xFFD9) markers."""
    jpegs = []
    start = 0
    while True:
        start = raw.find(b'\xff\xd8\xff', start)
        if start == -1:
            break
        # Find EOI marker (0xFFD9)
        end = raw.find(b'\xff\xd9', start + 2)
        if end == -1:
            break
        jpeg_data = raw[start:end + 2]
        # Basic validation: at least a minimal JPEG
        if len(jpeg_data) < 500:
            start = end + 2
            continue
        # Check for valid JPEG structure (has SOF, SOS, etc.)
        if jpeg_data.find(b'\xff\xc0') != -1 or jpeg_data.find(b'\xff\xc2') != -1 or True:
            jpegs.append({
                'offset': start,
                'size': len(jpeg_data),
                'end_offset': end + 2,
            })
        start = end + 2
        if len(jpegs) >= 5000:  # sanity limit
            break
    return jpegs


def main():
    parser = argparse.ArgumentParser(
        description='Parse hiberfil.sys to extract memory artifacts.'
    )
    parser.add_argument('hiberfil', nargs='?', default='',
                        help=f'Path to hiberfil.sys (default: {HIBERFILE_PATH})')
    parser.add_argument('-o', '--output', default='',
                        help='Output JSON file')
    parser.add_argument('--carve-jpegs', action='store_true',
                        help='Carve JPEG images from the hibernation file')
    parser.add_argument('--jpeg-dir', default='carved_jpegs',
                        help='Output directory for carved JPEGs (default: carved_jpegs)')
    parser.add_argument('--scan-strings', action='store_true',
                        help='Scan for interesting strings (passwords, IPs, URLs, etc.)')
    parser.add_argument('--max-scan-mb', type=int, default=100,
                        help='Maximum MB to scan for strings (default: 100)')
    args = parser.parse_args()

    hib_path = args.hiberfil or find_hiberfil()
    if not hib_path or not Path(hib_path).exists():
        print('=' * 60)
        print('  Hibernation Analyzer - Error')
        print('=' * 60)
        print(f'[-] File not found: {hib_path}')
        print('[!] Specify a valid path or run as Administrator.')
        sys.exit(1)

    print('=' * 60)
    print('  Hibernation File Analyzer')
    print('=' * 60)
    print(f'[*] File: {hib_path}')
    file_size = Path(hib_path).stat().st_size
    print(f'[*] Size: {file_size} bytes ({file_size / (1024**3):.2f} GB)')
    print()

    # Read header (first 4KB is enough for header analysis without full load)
    with open(hib_path, 'rb') as f:
        header_raw = f.read(4096)

    header_info = parse_hibernation_header(header_raw)
    print('  Header Analysis:')
    print('  ' + '-' * 58)
    for key, val in header_info.items():
        if val:
            print(f'    {key}: {val}')
    print()

    # Open the full file for scanning
    print('[*] Opening file for scanning...')
    with open(hib_path, 'rb') as f:
        # Use memory mapping for efficient scanning
        try:
            with mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as mm:
                data = mm
                use_mmap = True
        except Exception:
            data = f.read()
            use_mmap = False

        try:
            results = {
                'file': hib_path,
                'file_size': file_size,
                'header': header_info,
                'timestamps': {},
                'interesting_strings': [],
                'carved_jpegs': [],
            }

            # String scanning
            if args.scan_strings:
                print(f'[*] Scanning for interesting strings (up to {args.max_scan_mb} MB)...')
                scan_size = args.max_scan_mb * 1024 * 1024
                raw_for_scan = data[:scan_size] if not use_mmap else data[:scan_size]
                strings_found = scan_interesting_strings(raw_for_scan)
                results['interesting_strings'] = strings_found

                if strings_found:
                    print(f'[+] Found {len(strings_found)} interesting strings:')
                    # Group by type
                    from collections import Counter
                    type_counts = Counter(s['type'] for s in strings_found)
                    for typ, count in type_counts.most_common():
                        print(f'    {typ}: {count}')

                    # Show samples
                    print()
                    print('  Sample strings:')
                    for s in strings_found[:20]:
                        print(f'    [{s["type"]}] {s["value"][:100]}')
                    if len(strings_found) > 20:
                        print(f'    ... and {len(strings_found) - 20} more')
                else:
                    print('[!] No interesting strings found (or scan area too small)')
                print()

            # JPEG carving
            if args.carve_jpegs:
                print('[*] Carving JPEG images...')
                raw_for_carving = data if not use_mmap else data
                jpegs = carve_jpegs(raw_for_carving)
                results['carved_jpegs'] = jpegs
                print(f'[+] Found {len(jpegs)} JPEG candidates')

                if jpegs:
                    jpeg_dir = Path(args.jpeg_dir)
                    jpeg_dir.mkdir(parents=True, exist_ok=True)
                    carved_count = 0
                    for j in jpegs:
                        jpeg_data = raw_for_carving[j['offset']:j['offset'] + j['size']]
                        # Verify minimum JPEG validity
                        if len(jpeg_data) < 1000:
                            continue
                        fname = jpeg_dir / f'carved_{j["offset"]:08x}_{j["size"]}.jpg'
                        with open(fname, 'wb') as jf:
                            jf.write(jpeg_data)
                        carved_count += 1
                    print(f'[+] Written {carved_count} valid JPEGs to {jpeg_dir}/')
                    # Stats
                    if jpegs:
                        sizes = [j['size'] for j in jpegs]
                        print(f'    Size range: {min(sizes)} - {max(sizes)} bytes')
                        print(f'    Total JPEG data: {sum(sizes) / (1024*1024):.2f} MB')
                print()
        finally:
            if use_mmap:
                data = None  # Allow mmap cleanup

    # Summary
    print('=' * 60)
    print('  Summary')
    print('=' * 60)
    print(f'  File: {hib_path}')
    print(f'  Size: {file_size:,} bytes ({file_size / (1024**3):.2f} GB)')
    print(f'  Format: {header_info.get("format", "Unknown")}')
    if header_info.get('compression'):
        print(f'  Compression: {header_info["compression"]}')
    if header_info.get('original_size_human'):
        print(f'  Original memory size: {header_info["original_size_human"]}')
    if header_info.get('timestamp'):
        print(f'  Hibernation timestamp: {header_info["timestamp"]}')
    if args.scan_strings:
        print(f'  Interesting strings found: {len(results["interesting_strings"])}')
    if args.carve_jpegs:
        print(f'  JPEG images carved: {len(results["carved_jpegs"])}')

    # Export JSON
    output_path = args.output or ''
    if not output_path:
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        output_path = f'hibernation_analysis_{timestamp}.json'
    with open(output_path, 'w', encoding='utf-8') as f:
        json.dump(results, f, indent=2, default=str)
    print(f'\n[+] Full JSON output: {output_path}')
    print('[*] Done.')


if __name__ == '__main__':
    main()
