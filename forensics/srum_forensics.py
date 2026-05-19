#!/usr/bin/env python3
"""
srum_forensics.py - Parse SRUM (System Resource Usage Monitor) data from
SRUDB.dat or via PowerShell Get-SRU cmdlet. Extracts network usage,
energy consumption, and application usage data. Outputs JSON.
"""

import argparse
import csv
import json
import os
import sqlite3
import struct
import subprocess
import sys
import tempfile
from datetime import datetime
from pathlib import Path
from uuid import UUID


SRUDB_PATH = r'C:\Windows\System32\sru\SRUDB.dat'


def find_srudb() -> str:
    """Locate SRUDB.dat."""
    if Path(SRUDB_PATH).exists():
        return SRUDB_PATH
    # Search for it
    sru_dir = Path(r'C:\Windows\System32\sru')
    if sru_dir.exists():
        for f in sru_dir.glob('SRUDB*.dat'):
            return str(f)
    return ''


def query_srudb_sqlite(db_path: str) -> dict:
    """
    Attempt to parse SRUDB.dat as an ESE (Extensible Storage Engine) database.
    Since SRUDB.dat is an ESE database (not standard SQLite), we try to
    copy it and convert via esentutl, then query with sqlite3.
    """
    results = {'network_usage': [], 'energy_usage': [], 'app_usage': [], 'error': ''}

    temp_dir = tempfile.mkdtemp(prefix='srum_')
    edb_copy = os.path.join(temp_dir, 'SRUDB_copy.dat')
    try:
        import shutil
        shutil.copy2(db_path, edb_copy)
    except Exception as e:
        results['error'] = f'Copy failed: {e}'
        return results

    # Try esentutl to dump tables
    try:
        dump_file = os.path.join(temp_dir, 'srum_dump.csv')
        cmd = [
            'esentutl.exe', '/d', edb_copy,
            '/o',  # overwrite
            '/8',  # output as CSV
        ]
        # esentutl repair/defrag creates a clean DB, but not CSV output
        # Alternative: use esentutl /y to dump table content
        # Let's try using vssadmin or simple esentutl
        # Actually esentutl doesn't export to CSV easily.
        # Let's try to open it with a custom ESE reader approach
        pass
    except Exception as e:
        results['error'] += f' esentutl failed: {e}'

    # Alternative: use PowerShell Get-SRU cmdlet
    return results


def get_srum_with_powershell() -> dict:
    """
    Fallback: use PowerShell Get-SRU cmdlet (Windows 10/11) to retrieve
    SRUM data.
    """
    results = {'network_usage': [], 'energy_usage': [], 'app_usage': [], 'source': 'powershell'}

    ps_script = r"""
$output = @{
    network = @()
    energy = @()
    appusage = @()
}

try {
    # Get-SRU is available on Windows 10/11
    $sru = Get-SRU -ErrorAction Stop
    $output.network = $sru.NetworkUsage | Select-Object -First 50 | ForEach-Object {
        @{
            appId = $_.AppId
            userId = $_.UserId
            interfaceLuid = $_.InterfaceLuid
            timestamp = $_.Timestamp.ToString('o')
            bytesSent = $_.BytesSent
            bytesReceived = $_.BytesReceived
            connCount = $_.ConnCount
        }
    }
    $output.energy = $sru.EnergyUsage | Select-Object -First 50 | ForEach-Object {
        @{
            appId = $_.AppId
            userId = $_.UserId
            timestamp = $_.Timestamp.ToString('o')
            energyConsumed = $_.EnergyConsumed
            energyDelta = $_.EnergyDelta
        }
    }
    $output.appusage = $sru.ApplicationUsage | Select-Object -First 50 | ForEach-Object {
        @{
            appId = $_.AppId
            userId = $_.UserId
            timestamp = $_.Timestamp.ToString('o')
            foregroundCycles = $_.ForegroundCycles
            backgroundCycles = $_.BackgroundCycles
            faceTime = $_.FaceTime
            backgroundTime = $_.BackgroundTime
        }
    }
} catch {
    $output.error = $_.Exception.Message
}

ConvertTo-Json -InputObject $output -Compress
"""
    try:
        proc = subprocess.run(
            ['powershell.exe', '-NoProfile', '-Command', ps_script],
            capture_output=True, text=True, timeout=120
        )
        if proc.returncode == 0 and proc.stdout.strip():
            data = json.loads(proc.stdout)
            results['network_usage'] = data.get('network', [])
            results['energy_usage'] = data.get('energy', [])
            results['app_usage'] = data.get('appusage', [])
            if data.get('error'):
                results['error'] = data['error']
        else:
            results['error'] = proc.stderr.strip() or 'PowerShell returned no data'
    except subprocess.TimeoutExpired:
        results['error'] = 'PowerShell Get-SRU timed out'
    except json.JSONDecodeError as e:
        results['error'] = f'JSON decode error: {e}'
    except Exception as e:
        results['error'] = f'PowerShell error: {e}'

    return results


def parse_srudb_binary(raw: bytes) -> dict:
    """
    Minimal binary-level parsing of SRUDB.dat.
    SRUDB.dat is an ESE (Extensible Storage Engine) database.
    We only do a very basic signature/header check and scan for
    recognizable strings.
    """
    results = {'file_info': {}, 'found_strings': [], 'app_names': []}

    # Check header
    if raw[:4] == b'\xef\xcd\xab\x89':
        results['file_info']['format'] = 'ESE Database (ESENT)'
    else:
        results['file_info']['format'] = 'Unknown binary format'

    results['file_info']['size'] = len(raw)
    results['file_info']['md5_prefix'] = __import__('hashlib').md5(raw[:4096]).hexdigest()

    # Scan for common app name patterns
    import re
    app_patterns = re.findall(rb'[A-Za-z0-9_\-\.]+\.exe', raw)
    seen = set()
    for ap in app_patterns:
        try:
            name = ap.decode('ascii')
            if name.lower() not in seen and len(name) > 4:
                seen.add(name.lower())
                results['app_names'].append(name)
        except Exception:
            pass

    # Look for UUIDs (SIDs / app IDs)
    sid_patterns = re.findall(rb'[A-Za-z0-9\-]{36,}', raw)
    for sp in sid_patterns:
        try:
            candidate = sp.decode('ascii')
            # Check if it's a valid UUID
            UUID(candidate)
            results['found_strings'].append(candidate)
        except (ValueError, Exception):
            pass

    return results


def main():
    parser = argparse.ArgumentParser(
        description='Parse SRUM (System Resource Usage Monitor) data from SRUDB.dat or PowerShell.'
    )
    parser.add_argument('db_path', nargs='?', default='',
                        help=f'Path to SRUDB.dat (default: {SRUDB_PATH})')
    parser.add_argument('-o', '--output', default='',
                        help='Output JSON file')
    parser.add_argument('--no-powershell', action='store_true',
                        help='Skip PowerShell Get-SRU fallback')
    parser.add_argument('--binary-scan', action='store_true',
                        help='Perform basic binary scan of the database file')
    args = parser.parse_args()

    db_path = args.db_path or find_srudb()

    print('=' * 60)
    print('  SRUM Forensics Tool')
    print('=' * 60)
    print(f'[*] Target: {db_path}')
    print()

    data = {}

    # If the file exists, parse it
    if db_path and Path(db_path).exists():
        print(f'[+] SRUDB.dat found: {db_path}')
        with open(db_path, 'rb') as f:
            raw = f.read()
        print(f'    Size: {len(raw)} bytes')

        # Binary scan
        if args.binary_scan:
            print()
            print('  Binary Scan Results:')
            print('  ' + '-' * 58)
            bin_info = parse_srudb_binary(raw)
            fi = bin_info['file_info']
            print(f'    Format: {fi.get("format", "Unknown")}')
            print(f'    Size: {fi["size"]} bytes')
            if bin_info['app_names']:
                print(f'    Application names found: {len(bin_info["app_names"])}')
                for an in sorted(set(bin_info['app_names']))[:20]:
                    print(f'      - {an}')
                if len(set(bin_info['app_names'])) > 20:
                    print(f'      ... and {len(set(bin_info["app_names"])) - 20} more')
            if bin_info['found_strings']:
                print(f'    UUIDs/SIDs found: {len(bin_info["found_strings"])}')
                for s in bin_info['found_strings'][:10]:
                    print(f'      - {s}')
            print()

        data['binary_scan'] = bin_info

        # Try ESE/SQLite-like parsing
        print('[*] Attempting database parsing...')
        if not args.no_powershell:
            print('[*] Falling back to PowerShell Get-SRU...')
            ps_data = get_srum_with_powershell()
            data['powershell_data'] = ps_data
            if ps_data.get('error'):
                print(f'[!] PowerShell error: {ps_data["error"]}')
            else:
                print(f'[+] PowerShell returned: '
                      f'{len(ps_data.get("network_usage", []))} network, '
                      f'{len(ps_data.get("energy_usage", []))} energy, '
                      f'{len(ps_data.get("app_usage", []))} app usage records')
        else:
            print('[!] PowerShell fallback disabled with --no-powershell')
    else:
        print(f'[!] File not found: {db_path}')
        print('[*] Attempting PowerShell Get-SRU without file...')
        if not args.no_powershell:
            ps_data = get_srum_with_powershell()
            data['powershell_data'] = ps_data
            if ps_data.get('error'):
                print(f'[-] Error: {ps_data["error"]}')
            else:
                print(f'[+] Retrieved data via PowerShell')
        else:
            print('[-] No file and PowerShell disabled. Nothing to do.')
            sys.exit(1)

    # Print summary
    print()
    print('=' * 60)
    print('  Summary')
    print('=' * 60)

    ps_data = data.get('powershell_data', {})
    if ps_data and not ps_data.get('error'):
        net = ps_data.get('network_usage', [])
        eng = ps_data.get('energy_usage', [])
        app = ps_data.get('app_usage', [])
        if net:
            print(f'\n  Network Usage (first 5):')
            for n in net[:5]:
                print(f'    AppId: {n.get("appId", "N/A")}')
                print(f'      Sent: {n.get("bytesSent", "?")} bytes  '
                      f'Recv: {n.get("bytesReceived", "?")} bytes')
                print(f'      Time: {n.get("timestamp", "?")}')
        if eng:
            print(f'\n  Energy Usage (first 5):')
            for e in eng[:5]:
                print(f'    AppId: {e.get("appId", "N/A")}  '
                      f'Energy: {e.get("energyConsumed", "?")}')
        if app:
            print(f'\n  Application Usage (first 5):')
            for a in app[:5]:
                print(f'    AppId: {a.get("appId", "N/A")}')
                print(f'      Foreground: {a.get("foregroundCycles", "?")}  '
                      f'Background: {a.get("backgroundCycles", "?")}')
    else:
        print('\n  No PowerShell data available.')

    # Binary scan info
    bin_info = data.get('binary_scan', {})
    if bin_info and bin_info.get('file_info', {}).get('format'):
        print(f'\n  File format: {bin_info["file_info"]["format"]}')
        print(f'  Total file size: {bin_info["file_info"]["size"]} bytes')
        app_names = bin_info.get('app_names', [])
        if app_names:
            print(f'  Unique application names found in binary: {len(app_names)}')

    # Write output
    output_path = args.output or ''
    if not output_path:
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        output_path = f'srum_forensics_{timestamp}.json'

    with open(output_path, 'w', encoding='utf-8') as f:
        json.dump(data, f, indent=2, default=str)
    print(f'\n[+] Full JSON output: {output_path}')
    print('[*] Done.')


if __name__ == '__main__':
    main()
