import sys
import json
import socket
import ssl
import struct
import re
from datetime import datetime
from collections import OrderedDict


CIPHER_SUITES = OrderedDict([
    ('TLS_AES_256_GCM_SHA384',       {0x13, 0x02}),
    ('TLS_AES_128_GCM_SHA256',       {0x13, 0x01}),
    ('TLS_CHACHA20_POLY1305_SHA256', {0x13, 0x03}),
    ('TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384',   {0xC0, 0x2C}),
    ('TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256',   {0xC0, 0x2B}),
    ('TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384',     {0xC0, 0x30}),
    ('TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256',     {0xC0, 0x2F}),
    ('TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256', {0xCC, 0xA8}),
    ('TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256', {0xCC, 0xA9}),
    ('TLS_DHE_RSA_WITH_AES_256_GCM_SHA384',       {0x00, 0x9F}),
    ('TLS_DHE_RSA_WITH_AES_128_GCM_SHA256',       {0x00, 0x9E}),
    ('TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384',     {0xC0, 0x28}),
    ('TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256',     {0xC0, 0x27}),
    ('TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA',        {0xC0, 0x14}),
    ('TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA',        {0xC0, 0x13}),
    ('TLS_DHE_RSA_WITH_AES_256_CBC_SHA',          {0x00, 0x39}),
    ('TLS_DHE_RSA_WITH_AES_128_CBC_SHA',          {0x00, 0x33}),
    ('TLS_RSA_WITH_AES_256_GCM_SHA384',           {0x00, 0x9D}),
    ('TLS_RSA_WITH_AES_128_GCM_SHA256',           {0x00, 0x9C}),
    ('TLS_RSA_WITH_AES_256_CBC_SHA',              {0x00, 0x35}),
    ('TLS_RSA_WITH_AES_128_CBC_SHA',              {0x00, 0x2F}),
    ('TLS_RSA_WITH_3DES_EDE_CBC_SHA',             {0x00, 0x0A}),
    ('TLS_RSA_WITH_RC4_128_SHA',                  {0x00, 0x05}),
    ('TLS_RSA_WITH_RC4_128_MD5',                  {0x00, 0x04}),
    ('TLS_RSA_WITH_NULL_SHA',                     {0x00, 0x02}),
    ('TLS_RSA_WITH_NULL_MD5',                     {0x00, 0x01}),
    ('TLS_ECDH_anon_WITH_AES_128_CBC_SHA',         {0xC0, 0x16}),
    ('TLS_DH_anon_WITH_AES_128_CBC_SHA',           {0x00, 0x34}),
    ('TLS_DH_anon_WITH_RC4_128_MD5',               {0x00, 0x18}),
    ('TLS_ECDHE_ECDSA_WITH_NULL_SHA',              {0xC0, 0x06}),
    ('TLS_ECDHE_RSA_WITH_NULL_SHA',                {0xC0, 0x0A}),
    ('TLS_RSA_WITH_NULL_SHA256',                   {0x00, 0x3B}),
])

WEAK_CIPHERS = {
    'TLS_RSA_WITH_RC4_128_SHA', 'TLS_RSA_WITH_RC4_128_MD5',
    'TLS_RSA_WITH_NULL_SHA', 'TLS_RSA_WITH_NULL_MD5',
    'TLS_DH_anon_WITH_RC4_128_MD5', 'TLS_DH_anon_WITH_AES_128_CBC_SHA',
    'TLS_ECDH_anon_WITH_AES_128_CBC_SHA',
    'TLS_ECDHE_ECDSA_WITH_NULL_SHA', 'TLS_ECDHE_RSA_WITH_NULL_SHA',
    'TLS_DHE_RSA_WITH_AES_128_CBC_SHA', 'TLS_DHE_RSA_WITH_AES_256_CBC_SHA',
    'TLS_RSA_WITH_3DES_EDE_CBC_SHA',
    'TLS_RSA_WITH_AES_128_CBC_SHA', 'TLS_RSA_WITH_AES_256_CBC_SHA',
    'TLS_RSA_WITH_NULL_SHA256',
}

STRONG_CIPHERS = {
    'TLS_AES_256_GCM_SHA384', 'TLS_AES_128_GCM_SHA256',
    'TLS_CHACHA20_POLY1305_SHA256',
    'TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384',
    'TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256',
    'TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384',
    'TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256',
    'TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256',
    'TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256',
    'TLS_DHE_RSA_WITH_AES_256_GCM_SHA384',
    'TLS_DHE_RSA_WITH_AES_128_GCM_SHA256',
}

TLS_VERSIONS = {
    'TLSv1.0': ssl.TLSVersion.TLSv1,
    'TLSv1.1': ssl.TLSVersion.TLSv1_1,
    'TLSv1.2': ssl.TLSVersion.TLSv1_2,
    'TLSv1.3': ssl.TLSVersion.TLSv1_3,
}


def check_tls_version(host, port, version_name, version_enum, timeout=5):
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.minimum_version = version_enum
        ctx.maximum_version = version_enum

        sock = socket.create_connection((host, port), timeout=timeout)
        with ctx.wrap_socket(sock, server_hostname=host) as ssock:
            cipher = ssock.cipher()
            return {
                'supported': True,
                'cipher': cipher[0] if cipher else 'unknown',
                'protocol': ssock.version(),
            }
    except (ssl.SSLError, ssl.SSLEOFError, OSError, socket.timeout, socket.error) as e:
        return {'supported': False, 'error': str(e)[:60]}
    except Exception as e:
        return {'supported': False, 'error': str(e)[:60]}


def try_cipher_suite(host, port, cipher_name, cipher_bytes, timeout=5):
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.maximum_version = ssl.TLSVersion.TLSv1_2

        try:
            ctx.set_ciphers(cipher_name)
        except ssl.SSLError:
            return {'supported': False, 'error': 'not_available'}

        sock = socket.create_connection((host, port), timeout=timeout)
        with ctx.wrap_socket(sock, server_hostname=host) as ssock:
            cipher = ssock.cipher()
            return {
                'supported': True,
                'cipher': cipher[0] if cipher else cipher_name,
                'protocol': ssock.version(),
                'key_exchange': cipher[1] if cipher else None,
            }
    except (ssl.SSLError, ssl.SSLEOFError, OSError, socket.timeout, socket.error):
        return {'supported': False, 'error': 'handshake_failed'}
    except Exception as e:
        return {'supported': False, 'error': str(e)[:60]}


def check_tls_13_only(host, port, timeout=5):
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.maximum_version = ssl.TLSVersion.TLSv1_3

        sock = socket.create_connection((host, port), timeout=timeout)
        with ctx.wrap_socket(sock, server_hostname=host) as ssock:
            return {'supported': True, 'cipher': ssock.cipher()[0] if ssock.cipher() else 'unknown'}
    except Exception:
        return {'supported': False}


def grade_cipher_suite(name):
    if name in WEAK_CIPHERS:
        return 'WEAK'
    if name in STRONG_CIPHERS:
        if 'GCM' in name or 'CHACHA20' in name:
            return 'STRONG'
        return 'MODERATE'
    if 'GCM' in name or 'CHACHA20' in name:
        return 'STRONG'
    if 'CBC' in name and 'SHA' in name:
        return 'MODERATE'
    if 'RC4' in name or 'NULL' in name or 'anon' in name:
        return 'WEAK'
    if '3DES' in name:
        return 'WEAK'
    return 'UNKNOWN'


def resolve_host(host):
    try:
        return socket.gethostbyname(host)
    except socket.gaierror:
        return host


def main():
    if len(sys.argv) < 2 or sys.argv[1] in ('-h', '--help'):
        print("=== SSL/TLS Cipher Suite Checker ===")
        print("Check SSL/TLS cipher suite support for a server.")
        print("Usage: python ssl_cipher_checker.py <hostname> [port]")
        print("  port: default 443")
        return

    print("=== SSL/TLS Cipher Suite Checker ===")
    host = sys.argv[1]
    port = int(sys.argv[2]) if len(sys.argv) > 2 and sys.argv[2].isdigit() else 443

    ip = resolve_host(host)
    print(f"  Target: {host} ({ip})")
    print(f"  Port: {port}")
    print()

    print(f"{'='*50}")
    print("  TLS Version Detection")
    print(f"{'='*50}")

    tls_results = {}
    for ver_name, ver_enum in TLS_VERSIONS.items():
        result = check_tls_version(host, port, ver_name, ver_enum)
        tls_results[ver_name] = result
        status = '+' if result['supported'] else '-'
        extra = f" - {result.get('cipher', '')}" if result.get('cipher') else ''
        extra += f" ({result.get('protocol', '')})" if result.get('protocol') else ''
        print(f"  [{status}] {ver_name}{extra}")

    tls13_result = check_tls_13_only(host, port)
    if tls13_result['supported']:
        tls_results['TLSv1.3'] = tls13_result

    print()
    print(f"{'='*50}")
    print("  Cipher Suite Scan")
    print(f"{'='*50}")

    cipher_results = {}
    supported_count = 0
    weak_count = 0
    strong_count = 0

    for cname, cbytes in CIPHER_SUITES.items():
        result = try_cipher_suite(host, port, cname, cbytes)
        cipher_results[cname] = result

        grade = grade_cipher_suite(cname)
        result['grade'] = grade

        if result['supported']:
            supported_count += 1
            if grade == 'STRONG':
                strong_count += 1
            elif grade == 'WEAK':
                weak_count += 1
            marker = '+' if grade == 'STRONG' else '~' if grade == 'MODERATE' else 'x'
            print(f"  [{marker}] {cname:<55} {grade:<10} {result.get('protocol', ''):<8}")

    print()
    print(f"{'='*50}")
    print("  Summary")
    print(f"{'='*50}")
    print(f"  TLS versions supported:")
    for ver_name, result in tls_results.items():
        print(f"    {'+' if result['supported'] else '-'} {ver_name}")

    print(f"\n  Cipher suites tested: {len(CIPHER_SUITES)}")
    print(f"  Supported:          {supported_count}")
    print(f"  Weak ciphers:       {weak_count}")
    print(f"  Strong ciphers:     {strong_count}")

    if weak_count > 0:
        print(f"\n  [!] WARNING: {weak_count} weak cipher(s) enabled!")
        print(f"      Recommended: disable RC4, NULL, anon, 3DES ciphers.")

    if tls_results.get('TLSv1.0', {}).get('supported') or tls_results.get('TLSv1.1', {}).get('supported'):
        print(f"\n  [!] WARNING: Deprecated TLS 1.0/1.1 enabled!")

    output = {
        'target': host,
        'ip': ip,
        'port': port,
        'timestamp': datetime.now().isoformat(),
        'tls_versions': {k: {
            'supported': v.get('supported', False),
            'cipher': v.get('cipher', ''),
            'protocol': v.get('protocol', ''),
            'error': v.get('error', ''),
        } for k, v in tls_results.items()},
        'cipher_suites': {k: {
            'supported': v.get('supported', False),
            'grade': v.get('grade', 'UNKNOWN'),
            'protocol': v.get('protocol', ''),
            'cipher': v.get('cipher', ''),
        } for k, v in cipher_results.items()},
        'summary': {
            'total_tested': len(CIPHER_SUITES),
            'supported': supported_count,
            'weak': weak_count,
            'strong': strong_count,
        },
    }

    json_path = f"ssl_cipher_{host}_{port}_{datetime.now():%Y%m%d_%H%M%S}.json"
    with open(json_path, 'w') as f:
        json.dump(output, f, indent=2)
    print(f"\n  JSON report: {json_path}")


if __name__ == '__main__':
    main()
