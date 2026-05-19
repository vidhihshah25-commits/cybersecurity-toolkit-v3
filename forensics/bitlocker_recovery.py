#!/usr/bin/env python3
"""
bitlocker_recovery.py - Extract BitLocker recovery keys and volume status
using PowerShell Get-BitLockerVolume, manage-bde, and Active Directory backup.
"""

import argparse
import json
import subprocess
import sys
from datetime import datetime
from pathlib import Path


def run_powershell(script: str, timeout: int = 60) -> tuple:
    """Run a PowerShell script and return (stdout, stderr, returncode)."""
    try:
        proc = subprocess.run(
            ['powershell.exe', '-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', script],
            capture_output=True, text=True, timeout=timeout
        )
        return proc.stdout.strip(), proc.stderr.strip(), proc.returncode
    except subprocess.TimeoutExpired:
        return '', 'PowerShell timed out', -1
    except FileNotFoundError:
        return '', 'PowerShell not found', -1


def get_bitlocker_volumes_powershell() -> list:
    """Get BitLocker volume info via Get-BitLockerVolume cmdlet."""
    ps_script = r"""
$volumes = Get-BitLockerVolume -ErrorAction SilentlyContinue
if (-not $volumes) {
    Write-Output '[]'
    exit
}
$result = @()
foreach ($vol in $volumes) {
    $protectors = @()
    if ($vol.KeyProtector) {
        foreach ($kp in $vol.KeyProtector) {
            $protectors += @{
                Id = $kp.KeyProtectorId
                Type = $kp.KeyProtectorType.ToString()
                Key = $kp.RecoveryPassword
            }
        }
    }
    $result += @{
        MountPoint = $vol.MountPoint
        VolumeType = $vol.VolumeType.ToString()
        ProtectionStatus = $vol.ProtectionStatus.ToString()
        EncryptionMethod = $vol.EncryptionMethod.ToString()
        EncryptionPercentage = $vol.EncryptionPercentage
        ConversionStatus = $vol.ConversionStatus.ToString()
        KeyProtectors = $protectors
    }
}
ConvertTo-Json -InputObject $result -Depth 3 -Compress
"""
    stdout, stderr, rc = run_powershell(ps_script, timeout=30)
    if rc != 0 or not stdout:
        return []
    try:
        return json.loads(stdout)
    except json.JSONDecodeError:
        return []


def get_bitlocker_manage_bde() -> list:
    """Get BitLocker status via manage-bde.exe -status and -protectors."""
    volumes = []

    # Get volume list
    stdout, stderr, rc = run_powershell(
        'Get-BitLockerVolume | Select-Object -ExpandProperty MountPoint',
        timeout=15
    )
    mount_points = []
    if rc == 0 and stdout:
        mount_points = [line.strip() for line in stdout.splitlines() if line.strip()]

    # If no volumes via PowerShell, check common drive letters
    if not mount_points:
        import string
        for letter in string.ascii_uppercase:
            mp = f'{letter}:'
            proc = subprocess.run(
                ['manage-bde.exe', '-status', mp],
                capture_output=True, text=True, timeout=15
            )
            if proc.returncode == 0 and 'BitLocker' in proc.stdout:
                mount_points.append(mp)

    for mp in mount_points:
        # Status
        try:
            status_proc = subprocess.run(
                ['manage-bde.exe', '-status', mp],
                capture_output=True, text=True, timeout=15
            )
            status_output = status_proc.stdout if status_proc.returncode == 0 else ''
        except Exception:
            status_output = ''

        # Protectors
        try:
            prot_proc = subprocess.run(
                ['manage-bde.exe', '-protectors', '-get', mp],
                capture_output=True, text=True, timeout=15
            )
            prot_output = prot_proc.stdout if prot_proc.returncode == 0 else ''
        except Exception:
            prot_output = ''

        vol_info = parse_manage_bde_output(mp, status_output, prot_output)
        if vol_info:
            volumes.append(vol_info)

    return volumes


def parse_manage_bde_output(mount_point: str, status: str, protectors: str) -> dict:
    """Parse manage-bde text output into structured dict."""
    vol = {
        'MountPoint': mount_point,
        'Source': 'manage-bde',
        'RawStatus': status,
        'RawProtectors': protectors,
    }

    # Parse status lines
    for line in status.splitlines():
        line = line.strip()
        if ':' not in line:
            continue
        key, _, val = line.partition(':')
        key = key.strip().lower()
        val = val.strip()
        if 'conversion status' in key:
            vol['ConversionStatus'] = val
        elif 'percentage' in key:
            vol['EncryptionPercentage'] = val
        elif 'encryption method' in key:
            vol['EncryptionMethod'] = val
        elif 'protection status' in key:
            vol['ProtectionStatus'] = val
        elif 'volume type' in key:
            vol['VolumeType'] = val

    # Parse protectors for recovery passwords
    passwords = []
    for line in protectors.splitlines():
        line = line.strip()
        if line.startswith('ID:'):
            pass
        if 'Recovery Password' in line or 'Numerical Password' in line:
            # Next line should contain the password
            pass
    # Simpler: scan for patterns like XXXXXX-XXXXXX-XXXXXX-XXXXXX-XXXXXX-XXXXXX-XXXXXX-XXXXXX
    import re
    rp_pattern = re.findall(
        r'\d{6}-\d{6}-\d{6}-\d{6}-\d{6}-\d{6}-\d{6}-\d{6}',
        protectors
    )
    if rp_pattern:
        vol['RecoveryPasswords'] = list(set(rp_pattern))

    return vol


def backup_to_ad(volume_mount: str, recovery_password: str) -> dict:
    """Attempt to back up a recovery password to Active Directory."""
    result = {'success': False, 'message': ''}

    ps_script = f"""
try {{
    $vol = Get-BitLockerVolume -MountPoint '{volume_mount}' -ErrorAction Stop
    Backup-BitLockerKeyProtector -MountPoint '{volume_mount}' -KeyProtectorId $vol.KeyProtector[0].KeyProtectorId -ErrorAction Stop
    Write-Output 'SUCCESS'
}} catch {{
    Write-Output "ERROR: $($_.Exception.Message)"
}}
"""
    stdout, stderr, rc = run_powershell(ps_script, timeout=30)
    if 'SUCCESS' in stdout:
        result['success'] = True
        result['message'] = 'Key backed up to AD successfully'
    else:
        result['message'] = stdout if stdout else stderr

    return result


def main():
    parser = argparse.ArgumentParser(
        description='Extract BitLocker recovery keys and volume status.'
    )
    parser.add_argument('volume', nargs='?', default='',
                        help='Specific volume to query (e.g. C:). Queries all if empty.')
    parser.add_argument('-o', '--output', default='',
                        help='Output JSON file')
    parser.add_argument('--backup-ad', action='store_true',
                        help='Backup recovery keys to Active Directory')
    parser.add_argument('--no-manage-bde', action='store_true',
                        help='Skip manage-bde fallback')
    parser.add_argument('--recovery-password', type=str, default='',
                        help='Recovery password to back up (used with --backup-ad)')
    args = parser.parse_args()

    print('=' * 60)
    print('  BitLocker Recovery Key Extractor')
    print('=' * 60)
    print(f'[*] Target volume: {args.volume if args.volume else "ALL"}')
    print()

    # Method 1: PowerShell Get-BitLockerVolume
    print('[*] Querying Get-BitLockerVolume...')
    ps_volumes = get_bitlocker_volumes_powershell()
    if ps_volumes:
        print(f'[+] Found {len(ps_volumes)} volume(s) via PowerShell')
    else:
        print('[!] No results from Get-BitLockerVolume')

    # Method 2: manage-bde fallback
    mgmt_volumes = []
    if not args.no_manage_bde:
        print('[*] Querying manage-bde...')
        mgmt_volumes = get_bitlocker_manage_bde()
        if mgmt_volumes:
            print(f'[+] Found {len(mgmt_volumes)} volume(s) via manage-bde')
        else:
            print('[!] No results from manage-bde')
    else:
        print('[!] manage-bde disabled')

    # Merge results
    all_volumes = ps_volumes + mgmt_volumes
    if args.volume:
        all_volumes = [v for v in all_volumes
                       if v.get('MountPoint', '').upper().startswith(args.volume.upper())]

    if not all_volumes:
        print('[-] No BitLocker volumes found.')
        # Try running as admin check
        print('[!] Note: Administrator privileges may be required.')
        sys.exit(1)

    # Display results
    print()
    print('=' * 60)
    print('  BitLocker Volume Summary')
    print('=' * 60)

    for vol in all_volumes:
        print()
        print(f'  Volume: {vol.get("MountPoint", "Unknown")}')
        print(f'  {"=" * 56}')
        print(f'    Protection Status: {vol.get("ProtectionStatus", "N/A")}')
        print(f'    Conversion Status: {vol.get("ConversionStatus", vol.get("ConversionStatus", "N/A"))}')
        print(f'    Encryption Method: {vol.get("EncryptionMethod", vol.get("EncryptionMethod", "N/A"))}')
        print(f'    Encryption %:      {vol.get("EncryptionPercentage", "N/A")}')
        print(f'    Volume Type:       {vol.get("VolumeType", vol.get("VolumeType", "N/A"))}')

        # Recovery passwords
        rec_ps = vol.get('KeyProtectors', [])
        if not rec_ps and 'RecoveryPasswords' in vol:
            rec_ps = [{'Type': 'RecoveryPassword', 'Key': pw}
                      for pw in vol.get('RecoveryPasswords', [])]

        passwords_found = [kp for kp in rec_ps
                           if 'password' in kp.get('Type', '').lower()
                           or kp.get('Key', '').count('-') >= 3]

        if passwords_found:
            print(f'    Recovery Passwords ({len(passwords_found)} found):')
            for pw in passwords_found:
                key = pw.get('Key', pw.get('RecoveryPassword', ''))
                if key:
                    print(f'      {key}')
        else:
            print('    Recovery Passwords: None found')
        print()

    # Backup to AD if requested
    if args.backup_ad:
        print('=' * 60)
        print('  Active Directory Backup')
        print('=' * 60)
        target_volume = args.volume
        if not target_volume and all_volumes:
            target_volume = all_volumes[0].get('MountPoint', '')
        recovery_pw = args.recovery_password

        if not recovery_pw:
            # Find first recovery password
            for vol in all_volumes:
                protectors = vol.get('KeyProtectors', [])
                for kp in protectors:
                    key = kp.get('Key', kp.get('RecoveryPassword', ''))
                    if key and '-' in key and len(key) > 20:
                        recovery_pw = key
                        target_volume = vol.get('MountPoint', target_volume)
                        break
                if recovery_pw:
                    break

        if target_volume and recovery_pw:
            print(f'[*] Backing up recovery key for {target_volume} to AD...')
            result = backup_to_ad(target_volume, recovery_pw)
            if result['success']:
                print(f'[+] {result["message"]}')
            else:
                print(f'[-] Backup failed: {result["message"]}')
                print('[!] Ensure the computer is domain-joined and you have AD permissions.')
        else:
            print('[-] No recovery password specified or found for AD backup.')

    # Write output
    output_data = {
        'timestamp': datetime.now().isoformat(),
        'volumes': all_volumes,
        'total_volumes': len(all_volumes),
    }

    output_path = args.output or ''
    if not output_path:
        output_path = f'bitlocker_recovery_{datetime.now():%Y%m%d_%H%M%S}.json'
    with open(output_path, 'w', encoding='utf-8') as f:
        json.dump(output_data, f, indent=2, default=str)
    print(f'\n[+] JSON output: {output_path}')
    print('[*] Done.')


if __name__ == '__main__':
    main()
