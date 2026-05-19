#!/usr/bin/env python3
"""
thumbnail_extractor.py - Extract image thumbnails from thumbcache_*.db files
in C:\\Users\\<user>\\AppData\\Local\\Microsoft\\Windows\\Explorer.
Parses the database format to extract thumbnail images and writes them to
an output directory.
"""

import argparse
import json
import os
import sqlite3
import struct
import sys
from datetime import datetime
from pathlib import Path


THUMBCACHE_DIR = Path.home() / 'AppData' / 'Local' / 'Microsoft' / 'Windows' / 'Explorer'


def find_thumbcache_dbs() -> list:
    """Find all thumbcache_*.db files in the Explorer directory."""
    if not THUMBCACHE_DIR.exists():
        return []
    return sorted(str(p) for p in THUMBCACHE_DIR.glob('thumbcache_*.db')
                  if p.is_file())


def parse_thumbcache_256(path: str) -> list:
    """
    Attempt to parse a thumbcache DB as SQLite-based (Windows 10+).
    Returns list of extracted thumbnails with metadata.
    """
    thumbnails = []

    try:
        conn = sqlite3.connect(path)
        cursor = conn.cursor()

        # Get tables
        cursor.execute("SELECT name FROM sqlite_master WHERE type='table'")
        tables = [row[0] for row in cursor.fetchall()]

        for table in tables:
            try:
                cursor.execute(f"PRAGMA table_info('{table}')")
                columns = [row[1] for row in cursor.fetchall()]
            except Exception:
                continue

            # Try to find blob columns
            if 'thumbnail' in columns or 'data' in columns:
                # Found thumbnail-like table
                blob_col = 'thumbnail' if 'thumbnail' in columns else 'data'
                id_col = columns[0]  # first column is usually the ID

                try:
                    cursor.execute(f"SELECT * FROM '{table}' LIMIT 500")
                    for row in cursor.fetchall():
                        row_dict = dict(zip(columns, row))
                        thumb_data = row_dict.get(blob_col, b'')
                        if thumb_data and isinstance(thumb_data, bytes) and len(thumb_data) >= 100:
                            # Detect image type from magic bytes
                            img_type = 'unknown'
                            if thumb_data[:2] == b'\xff\xd8':
                                img_type = 'jpg'
                            elif thumb_data[:4] == b'\x89PNG':
                                img_type = 'png'
                            elif thumb_data[:4] == b'GIF8':
                                img_type = 'gif'
                            elif thumb_data[:2] == b'BM':
                                img_type = 'bmp'

                            entry = {
                                'table': table,
                                'id': row_dict[id_col] if id_col in row_dict else '',
                                'size': len(thumb_data),
                                'image_type': img_type,
                                'data_hex_prefix': thumb_data[:32].hex(),
                            }
                            if 'hash' in columns:
                                h = row_dict.get('hash', '')
                                if isinstance(h, bytes):
                                    h = h.hex()
                                entry['hash'] = str(h)
                            thumbnails.append({
                                'metadata': entry,
                                'data': thumb_data,
                            })
                except sqlite3.Error:
                    continue

        conn.close()
    except sqlite3.Error:
        return []  # Not SQLite format
    except Exception:
        return []

    return thumbnails


def parse_thumbcache_binary(path: str) -> list:
    """
    Parse older thumbcache format (binary, not SQLite).
    Windows 7/8 use a proprietary binary format.
    """
    thumbnails = []

    try:
        with open(path, 'rb') as f:
            raw = f.read()
    except Exception as e:
        return [{'error': str(e)}]

    info = {
        'db_path': path,
        'file_size': len(raw),
        'format': 'binary',
    }

    # Check header signature
    if raw[:4] == b'MMTh':
        info['header_signature'] = 'MMTh (Windows thumbnail cache)'
        # Parse header
        header_size = struct.unpack_from('<I', raw, 0x04)[0]
        version = struct.unpack_from('<I', raw, 0x08)[0]
        info['header_size'] = header_size
        info['version'] = version

        # Entries follow the header
        offset = header_size
        entry_count = 0

        while offset + 24 <= len(raw):
            # Try to find JPEG/PNG headers
            if raw[offset:offset + 2] == b'\xff\xd8':
                # JPEG entry
                end = raw.find(b'\xff\xd9', offset + 2)
                if end == -1:
                    break
                jpeg_data = raw[offset:end + 2]
                # Find a potential cache entry header (8 bytes before JPEG)
                cache_entry = {
                    'offset': offset,
                    'size': len(jpeg_data),
                    'image_type': 'jpg',
                }
                thumbnails.append({
                    'metadata': cache_entry,
                    'data': jpeg_data,
                })
                entry_count += 1
                offset = end + 2
            elif raw[offset:offset + 4] == b'\x89PNG':
                # PNG entry
                end = raw.find(b'IEND', offset + 4)
                if end == -1:
                    break
                end += 8  # include IEND chunk + CRC
                png_data = raw[offset:end]
                cache_entry = {
                    'offset': offset,
                    'size': len(png_data),
                    'image_type': 'png',
                }
                thumbnails.append({
                    'metadata': cache_entry,
                    'data': png_data,
                })
                entry_count += 1
                offset = end
            else:
                offset += 1

            if entry_count >= 2000:  # safety limit
                break

        info['entries_found'] = entry_count
    else:
        info['header_signature'] = raw[:4].hex() if raw[:4] else '(empty)'
        info['note'] = 'Unrecognized format'

    return thumbnails


def extract_thumbnails(db_path: str, output_dir: str) -> dict:
    """Main extraction function."""
    result = {
        'db_path': db_path,
        'total_extracted': 0,
        'thumbnails': [],
        'format': '',
    }

    # Try SQLite first
    print(f'[*] Trying SQLite parsing for {Path(db_path).name}...')
    thumbs = parse_thumbcache_256(db_path)
    if thumbs:
        result['format'] = 'SQLite'
        result['total_extracted'] = len(thumbs)
        result['thumbnails'] = [t['metadata'] for t in thumbs]

        # Write thumbnails
        out_dir = Path(output_dir)
        out_dir.mkdir(parents=True, exist_ok=True)

        written = 0
        for t in thumbs:
            meta = t['metadata']
            ext = meta.get('image_type', 'bin') or 'bin'
            fname = f'thumb_{meta["id"]}_{meta["size"]}.{ext}' if meta.get('id') else f'thumb_{meta["size"]:08x}.{ext}'
            fpath = out_dir / fname
            try:
                with open(fpath, 'wb') as f:
                    f.write(t['data'])
                written += 1
            except Exception as e:
                print(f'[-] Error writing {fname}: {e}')

        result['files_written'] = written
        return result

    # Try binary format
    print(f'[*] Trying binary parsing for {Path(db_path).name}...')
    thumbs = parse_thumbcache_binary(db_path)
    if thumbs:
        result['format'] = 'Binary (legacy)'
        result['total_extracted'] = len(thumbs)
        result['thumbnails'] = [t['metadata'] for t in thumbs]

        out_dir = Path(output_dir)
        out_dir.mkdir(parents=True, exist_ok=True)

        written = 0
        for t in thumbs:
            meta = t['metadata']
            ext = meta.get('image_type', 'bin') or 'bin'
            fname = f'thumb_{meta.get("offset", 0):08x}_{meta.get("size", 0)}.{ext}'
            fpath = out_dir / fname
            try:
                with open(fpath, 'wb') as f:
                    f.write(t['data'])
                written += 1
            except Exception as e:
                print(f'[-] Error writing {fname}: {e}')

        result['files_written'] = written
        return result

    # Fallback: basic binary scan
    print(f'[*] No structured data found. Trying raw binary scan...')
    with open(db_path, 'rb') as f:
        raw = f.read()

    jpeg_count = 0
    png_count = 0

    out_dir = Path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    # Carve JPEGs
    pos = 0
    while jpeg_count < 500:
        start = raw.find(b'\xff\xd8\xff', pos)
        if start == -1:
            break
        end = raw.find(b'\xff\xd9', start + 2)
        if end == -1:
            break
        jpeg_data = raw[start:end + 2]
        if len(jpeg_data) > 500:
            fname = out_dir / f'carved_jpeg_{start:08x}_{len(jpeg_data)}.jpg'
            with open(fname, 'wb') as jf:
                jf.write(jpeg_data)
            jpeg_count += 1
        pos = end + 2

    # Carve PNGs
    pos = 0
    while png_count < 500:
        start = raw.find(b'\x89PNG', pos)
        if start == -1:
            break
        end = raw.find(b'IEND', start + 4)
        if end == -1:
            break
        end += 8
        png_data = raw[start:end]
        if len(png_data) > 100:
            fname = out_dir / f'carved_png_{start:08x}_{len(png_data)}.png'
            with open(fname, 'wb') as pf:
                pf.write(png_data)
            png_count += 1
        pos = end

    result['format'] = 'Raw carve'
    result['total_extracted'] = jpeg_count + png_count
    result['carved_jpegs'] = jpeg_count
    result['carved_pngs'] = png_count
    result['files_written'] = jpeg_count + png_count

    return result


def main():
    parser = argparse.ArgumentParser(
        description='Extract thumbnails from Windows thumbcache_*.db files.'
    )
    parser.add_argument('db_path', nargs='?', default='',
                        help='Path to thumbcache_*.db (default: auto-detect)')
    parser.add_argument('-o', '--output-dir', default='extracted_thumbnails',
                        help='Output directory for extracted thumbnails')
    parser.add_argument('--json', default='',
                        help='Output metadata JSON file')
    parser.add_argument('--scan-all', action='store_true',
                        help='Process all thumbcache files in the directory')
    args = parser.parse_args()

    # Find target files
    if args.scan_all:
        db_files = find_thumbcache_dbs()
        if not db_files:
            print('=' * 60)
            print('  Thumbnail Extractor - Error')
            print('=' * 60)
            print(f'[-] No thumbcache files found in {THUMBCACHE_DIR}')
            sys.exit(1)
        print(f'[+] Found {len(db_files)} thumbcache files')
    elif args.db_path:
        db_files = [args.db_path]
    else:
        db_files = find_thumbcache_dbs()
        if not db_files:
            print('=' * 60)
            print('  Thumbnail Extractor - Error')
            print('=' * 60)
            print(f'[-] No thumbcache files found')
            print('[!] Specify a path or use --scan-all')
            sys.exit(1)

    print('=' * 60)
    print('  Windows Thumbnail Cache Extractor')
    print('=' * 60)
    print(f'[*] Output directory: {args.output_dir}')
    print()

    all_results = []

    for db_path in db_files:
        if not Path(db_path).exists():
            print(f'[-] File not found: {db_path}')
            continue

        print(f'[*] Processing: {db_path}')
        print(f'    Size: {Path(db_path).stat().st_size:,} bytes')
        result = extract_thumbnails(db_path, args.output_dir)
        all_results.append(result)

        fmt = result.get('format', 'Unknown')
        total = result.get('total_extracted', 0)
        written = result.get('files_written', 0)
        print(f'    Format: {fmt}')
        print(f'    Thumbnails found: {total}')
        print(f'    Files written: {written}')
        print()

    # Summary
    print('=' * 60)
    print('  Summary')
    print('=' * 60)
    total_found = sum(r.get('total_extracted', 0) for r in all_results)
    total_written = sum(r.get('files_written', 0) for r in all_results)
    total_files = len(all_results)
    print(f'  Processed: {total_files} file(s)')
    print(f'  Total thumbnails found: {total_found}')
    print(f'  Total files written: {total_written}')
    print(f'  Output directory: {args.output_dir}')

    # Export JSON metadata
    json_path = args.json or ''
    if not json_path:
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        json_path = f'thumbnail_extraction_{timestamp}.json'

    json_output = {
        'timestamp': datetime.now().isoformat(),
        'output_directory': args.output_dir,
        'results': all_results,
        'total_thumbnails_found': total_found,
        'total_files_written': total_written,
    }
    with open(json_path, 'w', encoding='utf-8') as f:
        json.dump(json_output, f, indent=2, default=str)

    print(f'\n[+] Metadata JSON: {json_path}')
    print('[*] Done.')


if __name__ == '__main__':
    main()
