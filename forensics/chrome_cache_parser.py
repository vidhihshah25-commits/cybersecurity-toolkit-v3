#!/usr/bin/env python3
"""
chrome_cache_parser.py - Parse Chrome disk cache from
C:\\Users\\<user>\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Cache\\
and Code Cache\\.
Read index files, extract cached URLs, response headers, and recover cached
content (images, HTML, JS).
"""

import argparse
import json
import os
import re
import struct
import sys
from datetime import datetime, timezone
from pathlib import Path


CHROME_CACHE_DIR = (
    Path.home() / 'AppData' / 'Local' / 'Google' / 'Chrome' / 'User Data' / 'Default'
)
CHROME_CACHE_SUBDIRS = ['Cache', 'Code Cache', 'Cache_Data']


def find_chrome_cache_dirs() -> list:
    """Find Chrome cache directories."""
    dirs = []
    for sub in CHROME_CACHE_SUBDIRS:
        p = CHROME_CACHE_DIR / sub
        if p.exists():
            dirs.append(p)
    # Also check for 'Cache\\Cache_Data' style
    cache_data = CHROME_CACHE_DIR / 'Cache' / 'Cache_Data'
    if cache_data.exists() and cache_data not in dirs:
        dirs.append(cache_data)
    return dirs


def parse_index_file(index_path: str) -> dict:
    """Parse Chrome's index file (stored in cache directory)."""
    info = {
        'path': index_path,
        'entries': [],
        'error': '',
        'version': '',
    }

    try:
        with open(index_path, 'rb') as f:
            raw = f.read()
    except Exception as e:
        info['error'] = str(e)
        return info

    if not raw:
        info['error'] = 'Empty file'
        return info

    file_size = len(raw)
    info['file_size'] = file_size

    # Chrome disk cache index format:
    # Header: magic 'DISK_CACHE_MAGIC' or similar
    # Simple file format for older versions

    # Check for simple index format
    # Try to identify as a Chrome index file
    if raw[:4] == b'\xde\xc0\xad\xde':
        info['version'] = 'Simple Cache (dec0adde)'
    elif raw[0:4] in [b'sbim', b'index']:
        info['version'] = 'Blockfile Cache'
    else:
        # Check for common Chrome cache marker
        if b'http' in raw[:100] or b'HTTP' in raw[:100]:
            info['version'] = 'Unknown (HTTP data detected)'
        else:
            info['version'] = 'Unknown'

    # Scan for HTTP URLs in the index
    url_pattern = re.compile(rb'https?://[^\x00\r\n\s]{10,500}')
    seen_urls = set()
    for match in url_pattern.finditer(raw):
        try:
            url = match.group().decode('utf-8', errors='replace')
            if url not in seen_urls and len(url) > 15:
                seen_urls.add(url)
                info['entries'].append({
                    'url': url,
                    'offset': match.start(),
                })
        except Exception:
            pass

    # Sort by offset
    info['entries'].sort(key=lambda x: x['offset'])

    return info


def parse_cache_entry(base_dir: str, entry_id: str) -> dict:
    """Parse an individual cache entry file (simple cache format)."""
    result = {
        'id': entry_id,
        'url': '',
        'response_headers': {},
        'content_type': '',
        'content_size': 0,
        'file_path': '',
    }

    # Check various naming patterns in the cache directory
    base = Path(base_dir)
    candidates = []

    # Simple Cache: files named like 'f_XXXXX', 'd_XXXXX'
    for prefix in ['f_', 'd_', '']:
        candidates.append(base / f'{prefix}{entry_id}')
    # Blockfile Cache: index and data files
    candidates.append(base / f'{entry_id}')

    entry_file = None
    for c in candidates:
        if c.exists() and c.is_file():
            entry_file = c
            break

    if entry_file is None:
        # Search recursively
        for f in base.rglob(entry_id):
            if f.is_file():
                entry_file = f
                break

    if entry_file is None:
        result['error'] = 'Entry file not found'
        return result

    result['file_path'] = str(entry_file)
    try:
        with open(entry_file, 'rb') as f:
            raw = f.read()
    except Exception as e:
        result['error'] = f'Read error: {e}'
        return result

    result['content_size'] = len(raw)

    # Try to extract URL from the entry
    url_match = re.search(rb'(https?://[^\x00\r\n]{10,1000})', raw[:2000])
    if url_match:
        try:
            result['url'] = url_match.group(1).decode('utf-8', errors='replace')
        except Exception:
            pass

    # Try to extract HTTP response headers
    http_match = re.search(rb'(HTTP/\d\.\d \d{3}.*?)\r\n\r\n', raw, re.DOTALL)
    if http_match:
        headers_raw = http_match.group(1)
        # Parse headers
        header_lines = headers_raw.decode('latin-1', errors='replace').split('\r\n')
        if header_lines:
            result['response_headers']['status_line'] = header_lines[0]
            for line in header_lines[1:]:
                if ':' in line:
                    k, _, v = line.partition(':')
                    result['response_headers'][k.strip()] = v.strip()

        # Get content type
        ct = result['response_headers'].get('Content-Type', '')
        if not ct:
            ct = result['response_headers'].get('content-type', '')
        result['content_type'] = ct

        # Extract the content body (after headers)
        body_start = raw.find(b'\r\n\r\n', http_match.start())
        if body_start != -1:
            body = raw[body_start + 4:]
            result['content_size'] = len(body)
            # Detect file extension from content type
            if 'image/' in ct:
                result['is_image'] = True
                ext_map = {
                    'image/jpeg': 'jpg', 'image/png': 'png',
                    'image/gif': 'gif', 'image/webp': 'webp',
                    'image/bmp': 'bmp', 'image/svg+xml': 'svg',
                    'image/x-icon': 'ico',
                }
                for mt, ext in ext_map.items():
                    if mt in ct:
                        result['extension'] = ext
                        break
            elif 'text/html' in ct:
                result['extension'] = 'html'
                result['is_html'] = True
                result['html_preview'] = body[:500].decode('utf-8', errors='replace')
            elif 'javascript' in ct or 'ecmascript' in ct:
                result['extension'] = 'js'
                result['is_javascript'] = True
            elif 'text/css' in ct:
                result['extension'] = 'css'
            elif 'application/json' in ct:
                result['extension'] = 'json'
            elif 'application/pdf' in ct:
                result['extension'] = 'pdf'

    return result


def scan_cache_directory(cache_dir: str, max_files: int = 5000) -> list:
    """
    Scan a cache directory for all cache entry files and extract
    basic information.
    """
    results = []
    cache_path = Path(cache_dir)
    if not cache_path.exists():
        return results

    # Process index file if present
    for index_name in ['index', 'index-dir', 'index.txt']:
        idx_path = cache_path / index_name
        if idx_path.exists():
            idx_data = parse_index_file(str(idx_path))
            if idx_data['entries']:
                result = {
                    'type': 'index',
                    'file': str(idx_path),
                    'version': idx_data['version'],
                    'urls_found': len(idx_data['entries']),
                    'sample_urls': [e['url'] for e in idx_data['entries'][:30]],
                }
                results.append(result)

    # Process data files (f_* files in Simple Cache)
    f_files = sorted(cache_path.glob('f_*'))[:max_files]
    if f_files:
        print(f'[*] Found {len(f_files)} simple cache entries in {cache_path.name}')
        for i, fp in enumerate(f_files):
            if i >= 200:  # Limit detailed parsing
                break
            try:
                data = fp.read_bytes()
                entry = {
                    'file': str(fp),
                    'size': len(data),
                }
                # Quick URL extraction
                url_m = re.search(rb'(https?://[^\x00\r\n]{10,800})', data[:2000])
                if url_m:
                    try:
                        entry['url'] = url_m.group(1).decode('utf-8', errors='replace')
                    except Exception:
                        pass
                # Content type from HTTP headers
                ct_m = re.search(rb'Content-Type:\s*([^\r\n]+)', data[:3000], re.IGNORECASE)
                if ct_m:
                    try:
                        entry['content_type'] = ct_m.group(1).decode('latin-1', errors='replace')
                    except Exception:
                        pass
                results.append(entry)
            except Exception:
                continue

    # Also check data files in data subdirectory
    data_dir = cache_path / 'data'
    if data_dir.exists():
        for fp in sorted(data_dir.glob('*'))[:max_files]:
            if fp.is_file():
                try:
                    data = fp.read_bytes()
                    entry = {
                        'file': str(fp),
                        'size': len(data),
                    }
                    url_m = re.search(rb'(https?://[^\x00\r\n]{10,800})', data[:2000])
                    if url_m:
                        try:
                            entry['url'] = url_m.group(1).decode('utf-8', errors='replace')
                        except Exception:
                            pass
                    results.append(entry)
                except Exception:
                    continue

    return results


def recover_cached_content(cache_dir: str, output_dir: str, max_items: int = 200):
    """Recover cached content files (images, HTML, JS) to output directory."""
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)

    recovered = []
    cache_path = Path(cache_dir)

    for fp in sorted(cache_path.glob('f_*'))[:max_items]:
        try:
            data = fp.read_bytes()
            if len(data) < 100:
                continue

            # Check for image magic bytes
            ext = None
            if data[:2] == b'\xff\xd8':
                ext = 'jpg'
            elif data[:4] == b'\x89PNG':
                ext = 'png'
            elif data[:4] == b'GIF8':
                ext = 'gif'
            elif data[:4] == b'RIFF' and data[8:12] == b'WEBP':
                ext = 'webp'

            if ext:
                # Extract URL for filename
                url_match = re.search(rb'(https?://[^\x00\r\n]+)', data[:2000])
                if url_match:
                    try:
                        url = url_match.group(1).decode('utf-8', errors='replace')
                        url_part = url.split('/')[-1].split('?')[0][:60]
                        if not url_part:
                            url_part = url.split('/')[-2][:30] if '/' in url else 'unknown'
                    except Exception:
                        url_part = 'unknown'
                else:
                    url_part = 'unknown'
                fname = f'{fp.stem}_{url_part}.{ext}'
                # Sanitize filename
                fname = re.sub(r'[^\w\.\-]', '_', fname)
                out_path = out / fname
                with open(out_path, 'wb') as wf:
                    wf.write(data)
                recovered.append({
                    'file': str(fp),
                    'output': str(out_path),
                    'type': ext,
                    'size': len(data),
                })
        except Exception:
            continue

    return recovered


def main():
    parser = argparse.ArgumentParser(
        description='Parse Chrome disk cache - extract URLs, headers, and content.'
    )
    parser.add_argument('cache_dir', nargs='?', default='',
                        help='Chrome cache directory (default: auto-detect)')
    parser.add_argument('-o', '--output', default='',
                        help='Output JSON file')
    parser.add_argument('--recover', default='',
                        help='Recover cached content to specified directory')
    parser.add_argument('--scan-all', action='store_true',
                        help='Scan all Chrome cache directories found')
    parser.add_argument('--limit', type=int, default=1000,
                        help='Max entries to scan (default: 1000)')
    args = parser.parse_args()

    cache_dirs = []
    if args.cache_dir:
        cache_dirs = [Path(args.cache_dir)]
    else:
        found = find_chrome_cache_dirs()
        cache_dirs = found
        if not found:
            print('=' * 60)
            print('  Chrome Cache Parser - Error')
            print('=' * 60)
            print(f'[-] No Chrome cache directories found')
            print(f'[!] Expected: {CHROME_CACHE_DIR / "Cache"}')
            sys.exit(1)

    if args.scan_all:
        # Also check for additional cache dirs
        for sub in ['Cache', 'Code Cache', 'Cache_Data',
                     'Media Cache', 'Service Worker/CacheStorage']:
            p = CHROME_CACHE_DIR / sub
            if p.exists() and p not in cache_dirs:
                cache_dirs.append(p)

    print('=' * 60)
    print('  Chrome Disk Cache Parser')
    print('=' * 60)
    print(f'[*] Directories to scan: {len(cache_dirs)}')
    for d in cache_dirs:
        print(f'    - {d}')
    print()

    all_results = {
        'directories': [],
        'entries': [],
        'urls_found': [],
        'recovered_content': [],
    }

    # Global URL dedup
    global_urls = set()
    url_count = 0

    for cache_dir in cache_dirs:
        cache_str = str(cache_dir)
        print(f'[*] Scanning: {cache_str}')
        if not cache_dir.exists():
            print(f'[-] Directory does not exist')
            continue

        entries = scan_cache_directory(cache_str, max_files=args.limit)

        # Collect unique URLs
        for entry in entries:
            url = entry.get('url', '')
            if url and url not in global_urls:
                global_urls.add(url)
                url_count += 1
                all_results['urls_found'].append({
                    'url': url,
                    'source': cache_str,
                })

        dir_result = {
            'cache_dir': cache_str,
            'total_files_scanned': len(entries),
            'sample_entries': entries[:30],
            'total_entries': len(entries),
        }
        all_results['directories'].append(dir_result)
        all_results['entries'].extend(entries)

        print(f'[+] Scanned {len(entries)} entries')
        index_urls = [e for e in entries if e.get('type') == 'index']
        if index_urls:
            total_idx = sum(i.get('urls_found', 0) for i in index_urls)
            print(f'    Index files found: {len(index_urls)} ({total_idx} URLs)')
        if entries:
            ct_types = {}
            for e in entries:
                ct = e.get('content_type', 'unknown')
                main_ct = ct.split('/')[0] if ct else 'unknown'
                ct_types[main_ct] = ct_types.get(main_ct, 0) + 1
            if ct_types:
                print(f'    Content types: {dict(list(ct_types.items())[:10])}')
        print()

    # Content recovery
    recovered = []
    if args.recover:
        print(f'[*] Recovering cached content to: {args.recover}')
        for cache_dir in cache_dirs:
            if cache_dir.exists():
                print(f'[*] Recovering from: {cache_dir}')
                rec = recover_cached_content(str(cache_dir), args.recover,
                                              max_items=args.limit)
                recovered.extend(rec)
                print(f'    Recovered: {len(rec)} files')

        all_results['recovered_content'] = recovered

    # Print summary
    print('=' * 60)
    print('  Summary')
    print('=' * 60)
    print(f'  Cache directories scanned: {len(cache_dirs)}')
    print(f'  Total entries scanned: {len(all_results["entries"])}')
    print(f'  Unique URLs found: {url_count}')

    if all_results['urls_found']:
        print()
        print('  Sample URLs (first 20):')
        print('  ' + '-' * 58)
        for u in all_results['urls_found'][:20]:
            print(f'    {u["url"][:120]}')

    if recovered:
        print(f'\n  Recovered content: {len(recovered)} files')
        print(f'  Output directory: {args.recover}')
        ct_sum = {}
        for r in recovered:
            t = r.get('type', 'bin')
            ct_sum[t] = ct_sum.get(t, 0) + 1
        for t, c in ct_sum.items():
            print(f'    .{t}: {c} files')

    # Export JSON
    output_path = args.output or ''
    if not output_path:
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        output_path = f'chrome_cache_parser_{timestamp}.json'

    with open(output_path, 'w', encoding='utf-8') as f:
        json.dump(all_results, f, indent=2, default=str)
    print(f'\n[+] JSON output: {output_path}')
    print('[*] Done.')


if __name__ == '__main__':
    main()
