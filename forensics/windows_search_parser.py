#!/usr/bin/env python3
"""
windows_search_parser.py - Parse Windows.edb (Windows Search database) at
C:\\ProgramData\\Microsoft\\Search\\Data\\Applications\\Windows\\Windows.edb.
Extract searched terms, indexed files, paths, and metadata using esentutl
or PowerShell as fallback.
"""

import argparse
import csv
import json
import os
import re
import sqlite3
import subprocess
import sys
import tempfile
from datetime import datetime
from pathlib import Path


WINDOWS_EDB_PATH = (
    r'C:\ProgramData\Microsoft\Search\Data\Applications\Windows\Windows.edb'
)


def find_windows_edb() -> str:
    """Locate Windows.edb."""
    path = Path(WINDOWS_EDB_PATH)
    if path.exists():
        return str(path)

    # Check alternative paths
    alt_paths = [
        r'C:\ProgramData\Microsoft\Search\Data\Applications\Windows\Windows.edb',
    ]
    for ap in alt_paths:
        if Path(ap).exists():
            return ap

    return ''


def parse_edb_esentutl(db_path: str) -> dict:
    """
    Use esentutl.exe to dump Windows.edb tables and content.
    Windows.edb is an Extensible Storage Engine (ESE) database.
    """
    results = {
        'db_path': db_path,
        'method': 'esentutl',
        'tables': [],
        'entries': [],
        'error': '',
    }

    temp_dir = tempfile.mkdtemp(prefix='edb_')

    try:
        # Step 1: Get table list using esentutl /mh (dump header)
        proc = subprocess.run(
            ['esentutl.exe', '/mh', db_path],
            capture_output=True, text=True, timeout=60
        )
        if proc.returncode == 0:
            results['raw_header'] = proc.stdout[:5000]  # First 5K chars
        else:
            results['error'] += f' esentutl /mh error: {proc.stderr[:200]}'

        # Step 2: Dump table names using /ds (dump schema)
        proc = subprocess.run(
            ['esentutl.exe', '/ds', db_path],
            capture_output=True, text=True, timeout=60
        )
        if proc.returncode == 0:
            schema = proc.stdout
            results['raw_schema'] = schema[:10000]

            # Parse table names from schema output
            for line in schema.splitlines():
                if 'Table name:' in line:
                    tbl = line.split('Table name:')[1].strip()
                    if tbl and tbl not in results['tables']:
                        results['tables'].append(tbl)
        else:
            results['error'] += f' esentutl /ds error: {proc.stderr[:200]}'

        # Step 3: Try to dump each table
        for table in results['tables'][:10]:  # Limit to 10 tables
            try:
                csv_file = os.path.join(temp_dir, f'{table}.csv')
                proc = subprocess.run(
                    ['esentutl.exe', '/y', db_path, '/t', table, '/d', csv_file],
                    capture_output=True, text=True, timeout=120
                )
                if proc.returncode == 0 and os.path.exists(csv_file):
                    with open(csv_file, 'r', encoding='utf-8', errors='replace') as f:
                        reader = csv.DictReader(f)
                        rows = []
                        for i, row in enumerate(reader):
                            if i >= 100:  # Limit rows per table
                                break
                            rows.append(row)
                        results['entries'].append({
                            'table': table,
                            'row_count': len(rows),
                            'sample_rows': rows[:20],
                        })
            except Exception as e:
                results['error'] += f' Table {table} error: {e}'

    except subprocess.TimeoutExpired:
        results['error'] += ' esentutl timed out'
    except FileNotFoundError:
        results['error'] += ' esentutl.exe not found'
    except Exception as e:
        results['error'] += f' General error: {e}'

    return results


def parse_edb_powershell_fallback(db_path: str) -> dict:
    """
    Fallback: use PowerShell to read Windows Search database via
    Microsoft.Search COM interface or registry queries.
    """
    results = {
        'db_path': db_path,
        'method': 'powershell',
        'searched_terms': [],
        'indexed_paths': [],
        'error': '',
    }

    ps_script = r"""
$output = @{
    searchedTerms = @()
    indexedPaths = @()
    catalogInfo = @{}
}

try {
    # Try to use the Windows Search COM object
    $search = New-Object -ComObject "Microsoft.Search.Query" -ErrorAction SilentlyContinue
    if (-not $search) {
        $search = New-Object -ComObject "SearchApi" -ErrorAction SilentlyContinue
    }
} catch {
    $output.error = "COM object not available: " + $_.Exception.Message
}

# Alternative: query the registry for search configuration
try {
    $paths = Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows Search\CrawlScopeManager\Windows\SystemIndex\DefaultCrawlScope" -ErrorAction SilentlyContinue
    if ($paths) {
        foreach ($prop in $paths.PSObject.Properties) {
            $output.indexedPaths += @{
                path = $prop.Name
                value = $prop.Value
            }
        }
    }
} catch {
    $output.error += " Registry query failed: " + $_.Exception.Message
}

# Get search catalog info from registry
try {
    $catalog = Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows Search\Setup" -ErrorAction SilentlyContinue
    if ($catalog) {
        $output.catalogInfo = @{
            version = $catalog.Version
            schemaVersion = $catalog.SchemaVersion
            installationDirectory = $catalog.InstallationDirectory
        }
    }
} catch {}

# Try WMI query for indexed paths
try {
    $indexed = Get-WmiObject -Namespace "root\Microsoft\Windows\Search" -Class "SearchIndexedPaths" -ErrorAction SilentlyContinue
    if ($indexed) {
        foreach ($idx in $indexed) {
            $output.indexedPaths += @{
                path = $idx.Path
                indexed = $true
            }
        }
    }
} catch {}

ConvertTo-Json -InputObject $output -Depth 3 -Compress
"""
    try:
        proc = subprocess.run(
            ['powershell.exe', '-NoProfile', '-Command', ps_script],
            capture_output=True, text=True, timeout=120
        )
        if proc.returncode == 0 and proc.stdout.strip():
            data = json.loads(proc.stdout)
            results['searched_terms'] = data.get('searchedTerms', [])
            results['indexed_paths'] = data.get('indexedPaths', [])
            results['catalog_info'] = data.get('catalogInfo', {})
            if data.get('error'):
                results['error'] = data['error']
        else:
            results['error'] = proc.stderr.strip() or 'No output from PowerShell'
    except subprocess.TimeoutExpired:
        results['error'] = 'PowerShell timed out'
    except json.JSONDecodeError as e:
        results['error'] = f'JSON decode error: {e}'
    except Exception as e:
        results['error'] = f'PowerShell error: {e}'

    return results


def parse_edb_via_esentutl_basic(db_path: str) -> dict:
    """
    Alternative approach: use esentutl to defrag / repair the DB into a
    temporary copy and then read it.
    """
    results = {
        'db_path': db_path,
        'method': 'esentutl_repair',
        'info': {},
        'error': '',
    }

    temp_dir = tempfile.mkdtemp(prefix='edb_')
    temp_db = os.path.join(temp_dir, 'Windows_repair.edb')

    # Try to defrag into a temp file
    try:
        proc = subprocess.run(
            ['esentutl.exe', '/d', db_path, '/o', '/8'],
            capture_output=True, text=True, timeout=300
        )
        results['raw_output'] = proc.stdout[:2000]
        if proc.returncode == 0:
            results['info']['repair_status'] = 'Success'
        else:
            results['info']['repair_status'] = 'Failed'
            results['error'] = proc.stderr[:500]
    except subprocess.TimeoutExpired:
        results['error'] = 'esentutl /d timed out'
    except FileNotFoundError:
        results['error'] = 'esentutl.exe not found'
    except Exception as e:
        results['error'] = str(e)

    return results


def scan_edb_binary(raw: bytes) -> dict:
    """Perform a basic binary scan of the EDB file for strings and structure."""
    info = {
        'file_size': len(raw),
        'format': '',
        'found_tables': [],
        'found_paths': [],
        'found_terms': [],
    }

    # Check signature
    if raw[:4] == b'\xef\xcd\xab\x89':
        info['format'] = 'ESE Database (ESENT)'
    else:
        info['format'] = 'Unknown'

    # Scan for null-terminated paths
    path_pattern = re.compile(rb'[A-Z]:\\(?:[^\x00\\]+\\)*[^\x00]*', re.IGNORECASE)
    seen_paths = set()
    for match in path_pattern.finditer(raw[:len(raw)]):
        try:
            p = match.group().decode('utf-8', errors='replace').rstrip('\x00')
            if p not in seen_paths and len(p) > 5:
                seen_paths.add(p)
                info['found_paths'].append(p)
        except Exception:
            pass
    # Deduplicate and limit
    info['found_paths'] = list(dict.fromkeys(info['found_paths']))[:200]

    # Scan for table names
    table_pattern = re.compile(rb'[A-Z][A-Za-z0-9_]{3,59}')
    seen_tables = set()
    for match in table_pattern.finditer(raw[:min(len(raw), 50 * 1024 * 1024)]):
        try:
            t = match.group().decode('ascii', errors='replace')
            if t.isidentifier() and t[0].isupper() and len(t) > 3:
                if t not in seen_tables:
                    seen_tables.add(t)
                    info['found_tables'].append(t)
        except Exception:
            pass
    info['found_tables'] = list(dict.fromkeys(info['found_tables']))[:50]

    # Search query terms
    term_pattern = re.compile(rb'[A-Za-z]\w{2,40}')
    seen_terms = set()
    for match in term_pattern.finditer(raw[:min(len(raw), 10 * 1024 * 1024)]):
        try:
            t = match.group().decode('ascii', errors='replace')
            if t.lower() not in seen_terms and len(t) > 2:
                seen_terms.add(t.lower())
        except Exception:
            pass

    return info


def main():
    parser = argparse.ArgumentParser(
        description='Parse Windows Search database (Windows.edb).'
    )
    parser.add_argument('db_path', nargs='?', default='',
                        help=f'Path to Windows.edb (default: {WINDOWS_EDB_PATH})')
    parser.add_argument('-o', '--output', default='',
                        help='Output JSON file')
    parser.add_argument('--no-esentutl', action='store_true',
                        help='Skip esentutl-based parsing')
    parser.add_argument('--binary-scan', action='store_true',
                        help='Perform comprehensive binary scan')
    parser.add_argument('--scan-size', type=int, default=50,
                        help='Binary scan size in MB (default: 50)')
    args = parser.parse_args()

    db_path = args.db_path or find_windows_edb()
    if not db_path or not Path(db_path).exists():
        print('=' * 60)
        print('  Windows Search Parser - Error')
        print('=' * 60)
        print(f'[-] File not found: {db_path}')
        print('[!] Specify a path to Windows.edb')
        sys.exit(1)

    print('=' * 60)
    print('  Windows Search (Windows.edb) Parser')
    print('=' * 60)
    print(f'[*] Database: {db_path}')
    file_size = Path(db_path).stat().st_size
    print(f'[*] Size: {file_size:,} bytes ({file_size / (1024**3):.2f} GB)')
    print()

    all_data = {
        'db_path': db_path,
        'file_size': file_size,
        'parsing_methods': {},
    }

    # Method 1: esentutl
    if not args.no_esentutl:
        print('[*] Attempting esentutl parsing...')
        esentutl_data = parse_edb_esentutl(db_path)
        all_data['parsing_methods']['esentutl'] = esentutl_data
        if esentutl_data['tables']:
            print(f'[+] Tables found: {", ".join(esentutl_data["tables"][:15])}')
            if len(esentutl_data['tables']) > 15:
                print(f'    ... and {len(esentutl_data["tables"]) - 15} more')
        else:
            print('[!] No tables found via esentutl')
        if esentutl_data['error']:
            print(f'[!] esentutl warnings: {esentutl_data["error"][:200]}')
        print()

        # Display sample entries
        for entry_set in esentutl_data.get('entries', []):
            table = entry_set.get('table', '')
            rows = entry_set.get('sample_rows', [])
            if rows:
                print(f'  Table: {table} ({entry_set.get("row_count", 0)} rows sampled)')
                print('  ' + '-' * 58)
                for i, row in enumerate(rows[:5]):
                    print(f'  Row {i + 1}:')
                    for k, v in list(row.items())[:8]:
                        val = str(v)[:120]
                        if val:
                            print(f'    {k}: {val}')
                    if len(row) > 8:
                        print(f'    ... ({len(row) - 8} more columns)')
                    print()
                if len(rows) > 5:
                    print(f'  ... {len(rows) - 5} more rows')
                print()
    else:
        print('[!] esentutl parsing disabled')
        print()

    # Method 2: PowerShell fallback
    print('[*] Attempting PowerShell fallback...')
    ps_data = parse_edb_powershell_fallback(db_path)
    all_data['parsing_methods']['powershell'] = ps_data
    if ps_data.get('indexed_paths') or ps_data.get('catalog_info'):
        print(f'[+] PowerShell retrieved indexed paths: {len(ps_data.get("indexed_paths", []))}')
        catalog = ps_data.get('catalog_info', {})
        if catalog:
            print(f'    Search catalog version: {catalog.get("version", "?")}')
        if ps_data.get('indexed_paths'):
            print('  Indexed paths (sample):')
            for p in ps_data['indexed_paths'][:10]:
                path_val = p.get('path', p.get('value', ''))
                if path_val:
                    print(f'    - {path_val}')
    else:
        print('[!] No data from PowerShell fallback')
    if ps_data.get('error'):
        print(f'[!] PowerShell error: {ps_data["error"][:200]}')
    print()

    # Method 3: Binary scan
    if args.binary_scan:
        scan_size = args.scan_size * 1024 * 1024
        print(f'[*] Performing binary scan (up to {args.scan_size} MB)...')
        with open(db_path, 'rb') as f:
            raw = f.read(scan_size)
        bin_info = scan_edb_binary(raw)
        all_data['parsing_methods']['binary_scan'] = bin_info

        print(f'  Format: {bin_info["format"]}')
        print(f'  Found {len(bin_info["found_tables"])} potential table names')
        if bin_info['found_tables']:
            print(f'  Sample: {", ".join(bin_info["found_tables"][:20])}')
        print(f'  Found {len(bin_info["found_paths"])} file paths')
        if bin_info['found_paths']:
            print('  Sample paths:')
            for p in bin_info['found_paths'][:10]:
                print(f'    {p}')
        print()

    # Summary
    print('=' * 60)
    print('  Summary')
    print('=' * 60)
    es = all_data['parsing_methods'].get('esentutl', {})
    if es.get('tables'):
        print(f'  Tables found via esentutl: {len(es["tables"])}')
    if args.binary_scan:
        bi = all_data['parsing_methods'].get('binary_scan', {})
        print(f'  File format: {bi.get("format", "?")}')
        print(f'  File paths in binary: {len(bi.get("found_paths", []))}')
        print(f'  Table names in binary: {len(bi.get("found_tables", []))}')

    # Export JSON
    output_path = args.output or ''
    if not output_path:
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        output_path = f'windows_search_parser_{timestamp}.json'

    with open(output_path, 'w', encoding='utf-8') as f:
        json.dump(all_data, f, indent=2, default=str)
    print(f'\n[+] Full JSON output: {output_path}')
    print('[*] Done.')


if __name__ == '__main__':
    main()
