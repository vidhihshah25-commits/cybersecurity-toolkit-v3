import sys
import json
import re
import subprocess
import socket
from datetime import datetime
from collections import defaultdict


SNMP_SYSTEM_OIDS = {
    'sysDescr':       '1.3.6.1.2.1.1.1.0',
    'sysObjectID':    '1.3.6.1.2.1.1.2.0',
    'sysUpTime':      '1.3.6.1.2.1.1.3.0',
    'sysContact':     '1.3.6.1.2.1.1.4.0',
    'sysName':        '1.3.6.1.2.1.1.5.0',
    'sysLocation':    '1.3.6.1.2.1.1.6.0',
    'sysServices':    '1.3.6.1.2.1.1.7.0',
}

SNMP_INTERFACE_TABLE = '1.3.6.1.2.1.2.2.1'
SNMP_PROCESSTABLE = '1.3.6.1.2.1.25.4.2.1'
SNMP_SOFTWARE_TABLE = '1.3.6.1.2.1.25.6.3.1'
SNMP_PORT_TABLE = '1.3.6.1.2.1.6.13.1'
SNMP_STORAGE_TABLE = '1.3.6.1.2.1.25.2.3.1'


def find_snmpwalk():
    for exe in ['snmpwalk', 'snmpwalk.exe']:
        try:
            r = subprocess.run([exe, '--version'], capture_output=True, text=True, timeout=5)
            if r.returncode == 0 or r.returncode == 1:
                return exe
        except FileNotFoundError:
            continue
    return None


def find_snmpget():
    for exe in ['snmpget', 'snmpget.exe']:
        try:
            r = subprocess.run([exe, '--version'], capture_output=True, text=True, timeout=5)
            if r.returncode == 0 or r.returncode == 1:
                return exe
        except FileNotFoundError:
            continue
    return None


def snmp_walk(target, community, oid, version='2c', timeout=10):
    snmpwalk = find_snmpwalk()
    if not snmpwalk:
        raise RuntimeError("snmpwalk not found. Install net-snmp or put snmpwalk in PATH.")

    ver_flag = '-v2c' if version == '2c' else '-v1'
    cmd = [snmpwalk, ver_flag, '-c', community, '-t', str(timeout), '-Oqv', target, oid]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout + 5)
    if r.returncode != 0 and r.stderr:
        if 'Timeout' in r.stderr or 'No response' in r.stderr:
            return None
        if r.returncode != 0 and not r.stdout:
            raise RuntimeError(f"snmpwalk error: {r.stderr.strip()}")
    results = [line.strip().strip('"') for line in r.stdout.split('\n') if line.strip()]
    return results if results else None


def snmp_get(target, community, oid, version='2c', timeout=10):
    snmpget = find_snmpget()
    if not snmpget:
        raise RuntimeError("snmpget not found. Install net-snmp.")

    ver_flag = '-v2c' if version == '2c' else '-v1'
    cmd = [snmpget, ver_flag, '-c', community, '-t', str(timeout), '-Oqv', target, oid]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout + 5)
    if r.returncode != 0:
        return None
    return r.stdout.strip().strip('"')


def enumerate_system(target, community, version='2c'):
    print("  Enumerating system information...")
    info = {}
    for name, oid in SNMP_SYSTEM_OIDS.items():
        val = snmp_get(target, community, oid, version)
        if val:
            info[name] = val
    return info


def enumerate_interfaces(target, community, version='2c'):
    print("  Enumerating network interfaces...")
    results = snmp_walk(target, community, SNMP_INTERFACE_TABLE, version)
    if results is None:
        return None

    interfaces = defaultdict(dict)
    idx = 0
    desc = None
    for val in results:
        if val.startswith('STRING: '):
            val = val[8:].strip('"')
        idx += 1
        if idx % 2 == 0:
            interfaces[str(idx // 2)]['desc'] = val
        else:
            interfaces[str(idx // 2 + 1)]['index'] = val

    return dict(interfaces) if interfaces else None


def enumerate_processes(target, community, version='2c'):
    print("  Enumerating running processes...")
    results = snmp_walk(target, community, SNMP_PROCESSTABLE, version)
    if results is None:
        return None

    processes = []
    for val in results:
        v = val.strip('"')
        if v and v not in processes:
            processes.append(v)
    return processes[:100]


def enumerate_software(target, community, version='2c'):
    print("  Enumerating installed software...")
    results = snmp_walk(target, community, SNMP_SOFTWARE_TABLE, version)
    if results is None:
        return None

    software = []
    for val in results:
        v = val.strip('"')
        if v and v not in software:
            software.append(v)
    return software[:200]


def enumerate_open_ports(target, community, version='2c'):
    print("  Enumerating open ports...")
    results = snmp_walk(target, community, SNMP_PORT_TABLE, version)
    if results is None:
        return None

    ports = []
    for val in results:
        match = re.search(r'(\d+)\.(\d+)\.(\d+)\.(\d+)\.(\d+)\.(\d+)', val)
        if match:
            ip = '.'.join(match.groups()[:4])
            port = int(match.groups()[4]) * 256 + int(match.groups()[5])
            ports.append({'ip': ip, 'port': port})

    if not ports:
        raw_ports = re.findall(r'\d+', ' '.join(results))
        ports = [int(p) for p in raw_ports if 1 <= int(p) <= 65535]

    return ports[:100]


def enumerate_storage(target, community, version='2c'):
    print("  Enumerating storage...")
    results = snmp_walk(target, community, SNMP_STORAGE_TABLE, version)
    if results is None:
        return None
    storage = []
    for val in results:
        v = val.strip('"')
        if v:
            storage.append(v)
    return storage[:50]


def try_community_strings(target, communities=None, version='2c'):
    if communities is None:
        communities = ['public', 'private', 'community', 'snmp', 'manager',
                       'admin', 'read', 'write', 'secret', 'cisco', 'router']

    print(f"  Brute-forcing community strings...")
    working = []
    for community in communities:
        try:
            val = snmp_get(target, community, '1.3.6.1.2.1.1.1.0', version, timeout=3)
            if val:
                working.append(community)
                print(f"    [+] '{community}' - works: {val[:60]}")
        except (RuntimeError, subprocess.TimeoutExpired):
            pass
    return working


def resolve_host(host):
    try:
        return socket.gethostbyname(host)
    except socket.gaierror:
        return host


def main():
    if len(sys.argv) < 2 or sys.argv[1] in ('-h', '--help'):
        print("=== SNMP Enumeration Tool ===")
        print("Usage:")
        print("  python snmp_enumeration.py <host> [community] [version]")
        print("  python snmp_enumeration.py <host> --brute [version]")
        print("")
        print("  community: SNMP community string (default: public)")
        print("  version:   SNMP version - 1 or 2c (default: 2c)")
        print("")
        print("Requires snmpwalk/snmpget from net-snmp in PATH.")
        return

    print("=== SNMP Enumeration ===")
    host = sys.argv[1]
    version = sys.argv[3] if len(sys.argv) > 3 and sys.argv[2] != '--brute' else \
              sys.argv[3] if len(sys.argv) > 3 else '2c'
    version = '1' if version == '1' else '2c'

    ip = resolve_host(host)
    print(f"  Target: {host} ({ip})")
    print(f"  Version: SNMPv{version}")

    if not find_snmpwalk():
        print("Error: snmpwalk not found. Install net-snmp (https://www.net-snmp.org).")
        sys.exit(1)

    if not find_snmpget():
        print("Error: snmpget not found. Install net-snmp (https://www.net-snmp.org).")
        sys.exit(1)

    if len(sys.argv) > 2 and sys.argv[2] == '--brute':
        communities = sys.argv[4].split(',') if len(sys.argv) > 4 else None
        working = try_community_strings(ip, communities, version)
        if working:
            print(f"\n  Working community strings: {working}")
            community = working[0]
        else:
            print("  No working community strings found.")
            sys.exit(1)
    else:
        community = sys.argv[2] if len(sys.argv) > 2 else 'public'

    print(f"  Community: '{community}'")
    print()

    results = {
        'target': host,
        'ip': ip,
        'version': f'v{version}',
        'community': community,
        'timestamp': datetime.now().isoformat(),
        'system': {},
        'interfaces': [],
        'processes': [],
        'software': [],
        'open_ports': [],
        'storage': [],
    }

    try:
        results['system'] = enumerate_system(ip, community, version)
        if results['system']:
            print(f"\n  System Information:")
            for k, v in results['system'].items():
                print(f"    {k}: {v}")
        else:
            print("  [No system info retrieved - SNMP may not be configured]")
    except Exception as e:
        print(f"  Error enumerating system: {e}")

    try:
        ifaces = enumerate_interfaces(ip, community, version)
        if ifaces:
            results['interfaces'] = ifaces
            print(f"\n  Interfaces: {len(ifaces)} found")
    except Exception as e:
        print(f"  Error enumerating interfaces: {e}")

    try:
        procs = enumerate_processes(ip, community, version)
        if procs:
            results['processes'] = procs
            print(f"  Processes: {len(procs)}")
            for p in procs[:10]:
                print(f"    {p[:60]}")
    except Exception as e:
        print(f"  Error enumerating processes: {e}")

    try:
        software = enumerate_software(ip, community, version)
        if software:
            results['software'] = software
            print(f"  Installed Software: {len(software)}")
            for s in software[:10]:
                print(f"    {s[:60]}")
    except Exception as e:
        print(f"  Error enumerating software: {e}")

    try:
        ports = enumerate_open_ports(ip, community, version)
        if ports:
            results['open_ports'] = ports
            print(f"  Open Ports: {len(ports)}")
            for p in ports[:10]:
                if isinstance(p, dict):
                    print(f"    {p['ip']}:{p['port']}")
                else:
                    print(f"    Port {p}")
    except Exception as e:
        print(f"  Error enumerating ports: {e}")

    try:
        storage = enumerate_storage(ip, community, version)
        if storage:
            results['storage'] = storage
            print(f"  Storage: {len(storage)} entries")
    except Exception as e:
        print(f"  Error enumerating storage: {e}")

    output_path = f"snmp_enum_{host}_{datetime.now():%Y%m%d_%H%M%S}.json"
    with open(output_path, 'w') as f:
        json.dump(results, f, indent=2, default=str)
    print(f"\n  JSON report: {output_path}")


if __name__ == '__main__':
    main()
