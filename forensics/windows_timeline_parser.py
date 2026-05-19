#!/usr/bin/env python3
"""
windows_timeline_parser.py - Parse ActivitiesCache.db (Windows 10/11 timeline)
Extract app activity, clipboard, timeline entries from the SQLite database at:
  C:\\Users\\<user>\\AppData\\Local\\ConnectedDevicesPlatform\\<account>\\ActivitiesCache.db
"""

import argparse
import json
import os
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path


def find_activities_db() -> str:
    """Locate ActivitiesCache.db for the current user."""
    userprofile = Path.home()
    cdp_base = userprofile / 'AppData' / 'Local' / 'ConnectedDevicesPlatform'
    if not cdp_base.exists():
        return ''

    # Find subdirectories (account-specific)
    for subdir in cdp_base.iterdir():
        if subdir.is_dir():
            db_path = subdir / 'ActivitiesCache.db'
            if db_path.exists():
                return str(db_path)

    # Fallback: search recursively
    for db_path in cdp_base.rglob('ActivitiesCache.db'):
        return str(db_path)

    return ''


def parse_timeline_db(db_path: str) -> dict:
    """Parse the ActivitiesCache.db SQLite database."""
    results = {
        'db_path': db_path,
        'activities': [],
        'clipboard': [],
        'device_info': {},
        'error': '',
    }

    if not Path(db_path).exists():
        results['error'] = 'File not found'
        return results

    try:
        conn = sqlite3.connect(db_path)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()

        # Get schema info
        cursor.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")
        tables = [row['name'] for row in cursor.fetchall()]
        results['tables'] = tables

        # Activities (primary timeline table)
        if 'Activity' in tables:
            try:
                cursor.execute("PRAGMA table_info('Activity')")
                columns = [row['name'] for row in cursor.fetchall()]
                results['activity_columns'] = columns
            except Exception:
                columns = []

            try:
                cursor.execute("SELECT * FROM Activity ORDER BY LastModifiedTimeUTC DESC LIMIT 200")
                for row in cursor.fetchall():
                    entry = dict(row)
                    # Convert datetime objects to strings
                    for k, v in entry.items():
                        if isinstance(v, datetime):
                            try:
                                entry[k] = v.isoformat()
                            except Exception:
                                entry[k] = str(v)
                        elif isinstance(v, bytes):
                            try:
                                entry[k] = v.hex()
                            except Exception:
                                entry[k] = str(v)
                    results['activities'].append(entry)
            except sqlite3.Error as e:
                results['error'] += f' Activity query error: {e}'

        # Clipboard data
        if 'Clipboard' in tables:
            try:
                cursor.execute("SELECT * FROM Clipboard ORDER BY Timestamp DESC LIMIT 100")
                for row in cursor.fetchall():
                    entry = dict(row)
                    for k, v in entry.items():
                        if isinstance(v, datetime):
                            try:
                                entry[k] = v.isoformat()
                            except Exception:
                                entry[k] = str(v)
                        elif isinstance(v, bytes):
                            try:
                                entry[k] = v.hex()
                            except Exception:
                                entry[k] = str(v)
                    results['clipboard'].append(entry)
            except sqlite3.Error as e:
                results['error'] += f' Clipboard query error: {e}'

        # Device metadata
        if 'DeviceMetadata' in tables:
            try:
                cursor.execute("SELECT * FROM DeviceMetadata")
                for row in cursor.fetchall():
                    results['device_info'] = dict(row)
            except sqlite3.Error:
                pass

        # ActivityPackageId table (app info)
        if 'ActivityPackageId' in tables:
            try:
                cursor.execute("SELECT * FROM ActivityPackageId LIMIT 100")
                rows = cursor.fetchall()
                results['app_packages'] = [dict(r) for r in rows]
            except sqlite3.Error:
                pass

        conn.close()

    except sqlite3.Error as e:
        results['error'] = f'SQLite error: {e}'
        # Try with URI mode
        try:
            conn = sqlite3.connect(f'file:{db_path}?mode=ro', uri=True)
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()
            cursor.execute("SELECT name FROM sqlite_master")
            tables = [row['name'] for row in cursor.fetchall()]
            results['tables'] = tables
            conn.close()
        except Exception as e2:
            results['error'] += f' | Fallback error: {e2}'

    return results


def format_activity_entry(entry: dict) -> str:
    """Format a timeline activity entry for display."""
    lines = []
    app_id = entry.get('AppId', '')
    activity_type = entry.get('ActivityType', '')
    activity_status = entry.get('ActivityStatus', '')
    group = entry.get('Group', '')
    tag = entry.get('Tag', '')

    # Try to get a readable name from the AppId
    if app_id:
        # AppId format: often something like
        # Microsoft.Windows.Photos_8wekyb3d8bbwe!App
        parts = app_id.split('!')
        if len(parts) > 1:
            app_name = parts[1]
        else:
            app_name = app_id.split('_')[0] if '_' in app_id else app_id
        lines.append(f'    App: {app_name}')
        if parts[0]:
            lines.append(f'      Package: {parts[0]}')

    if activity_type:
        lines.append(f'      Type: {activity_type}')
    if activity_status:
        lines.append(f'      Status: {activity_status}')
    if group:
        lines.append(f'      Group: {group}')
    if tag:
        lines.append(f'      Tag: {tag}')

    # Timestamps
    for ts_field in ['LastModifiedTimeUTC', 'StartTimeUTC', 'EndTimeUTC']:
        val = entry.get(ts_field, '')
        if val:
            lines.append(f'      {ts_field}: {val}')

    # Content URI (what was being accessed)
    content_uri = entry.get('ContentUri', entry.get('ContentURL', ''))
    if content_uri:
        lines.append(f'      Content: {content_uri[:200]}')

    # Payload (contains rich data)
    payload = entry.get('Payload', '')
    if payload and len(payload) > 10:
        lines.append(f'      Payload (hex prefix): {payload[:64]}...')

    return '\n'.join(lines)


def main():
    parser = argparse.ArgumentParser(
        description='Parse Windows 10/11 Timeline (ActivitiesCache.db).'
    )
    parser.add_argument('db_path', nargs='?', default='',
                        help='Path to ActivitiesCache.db')
    parser.add_argument('-o', '--output', default='',
                        help='Output JSON file')
    parser.add_argument('--no-decode', action='store_true',
                        help='Skip binary field decoding')
    parser.add_argument('--limit', type=int, default=50,
                        help='Max timeline entries to display (default: 50)')
    args = parser.parse_args()

    db_path = args.db_path or find_activities_db()
    if not db_path or not Path(db_path).exists():
        print('=' * 60)
        print('  Windows Timeline Parser - Error')
        print('=' * 60)
        print(f'[-] File not found: {db_path}')
        print('[!] Specify a path to ActivitiesCache.db')
        sys.exit(1)

    print('=' * 60)
    print('  Windows Timeline (ActivitiesCache) Parser')
    print('=' * 60)
    print(f'[*] Database: {db_path}')
    print()

    result = parse_timeline_db(db_path)

    if result['error']:
        print(f'[!] Warnings/Errors: {result["error"][:200]}')

    # Show tables found
    tables = result.get('tables', [])
    if tables:
        print(f'[+] Tables found: {", ".join(tables)}')
    else:
        print('[-] No tables found')
    print()

    # Display activities
    activities = result.get('activities', [])
    print(f'  Timeline Activities ({len(activities)} total):')
    print('  ' + '=' * 58)

    for i, entry in enumerate(activities[:args.limit]):
        print(f'\n  Entry {i + 1}:')
        print(format_activity_entry(entry))
        print('  ' + '-' * 58)

    if len(activities) > args.limit:
        print(f'\n  ... and {len(activities) - args.limit} more activities')

    # Display clipboard entries
    clipboard = result.get('clipboard', [])
    if clipboard:
        print(f'\n  Clipboard Entries ({len(clipboard)} total):')
        print('  ' + '=' * 58)
        for i, entry in enumerate(clipboard[:20]):
            print(f'\n  Clipboard {i + 1}:')
            for k, v in entry.items():
                if v and v != '0':
                    val_str = str(v)[:200]
                    print(f'    {k}: {val_str}')

    # Display device info
    dev_info = result.get('device_info', {})
    if dev_info:
        print(f'\n  Device Info:')
        print('  ' + '=' * 58)
        for k, v in dev_info.items():
            print(f'    {k}: {v}')

    # Display app packages
    app_pkgs = result.get('app_packages', [])
    if app_pkgs:
        print(f'\n  App Packages ({len(app_pkgs)}):')
        print('  ' + '=' * 58)
        for pkg in app_pkgs[:10]:
            pkg_id = pkg.get('PackageId', pkg.get('Id', 'N/A'))
            print(f'    {pkg_id}')
        if len(app_pkgs) > 10:
            print(f'    ... and {len(app_pkgs) - 10} more')

    # Export JSON
    output_path = args.output or ''
    if not output_path:
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        output_path = f'windows_timeline_{timestamp}.json'

    with open(output_path, 'w', encoding='utf-8') as f:
        json.dump(result, f, indent=2, default=str)
    print(f'\n[+] Full JSON output: {output_path}')
    print('[*] Done.')


if __name__ == '__main__':
    main()
