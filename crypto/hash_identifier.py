import sys
import json
import re
import math
import hashlib
from collections import defaultdict
from pathlib import Path


HASH_SIGNATURES = []


def sig(length, name, examples=None, prefix=None, suffix=None, charset='hex',
         category=None, pattern=None):
    entry = {
        'length': length,
        'name': name,
        'prefix': prefix,
        'suffix': suffix,
        'charset': charset,
        'pattern': pattern,
        'examples': examples or [],
        'category': category or 'Unknown',
    }
    HASH_SIGNATURES.append(entry)


sig(32, 'MD4', ['d79c0a00c7cffb09bdb1b8e1e1c3c1e0'],
    category='Hash', charset='hex')
sig(32, 'MD5', ['5d41402abc4b2a76b9719d911017c592'],
    category='Hash', charset='hex')
sig(40, 'SHA1', ['aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d'],
    category='Hash', charset='hex')
sig(56, 'SHA224', ['d14a028c2a3a2bc9476102bb288234c415a2b01f828ea62ac5b3e42f'],
    category='Hash', charset='hex')
sig(64, 'SHA256', ['2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824'],
    category='Hash', charset='hex')
sig(96, 'SHA384', ['38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b'],
    category='Hash', charset='hex')
sig(128, 'SHA512', ['cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e'],
    category='Hash', charset='hex')

sig(32, 'NTLM', [], prefix=None, suffix=None,
    category='Windows', charset='hex')
sig(32, 'LM', [], prefix=None, suffix=None,
    category='Windows', charset='hex',
    pattern=r'^[0-9A-Fa-f]{32}$')

sig(16, 'CRC32', [], category='Checksum', charset='hex')
sig(8, 'Adler32', [], category='Checksum', charset='hex')

sig(128, 'GOST', [], category='Hash', charset='hex')
sig(128, 'Whirlpool', [], category='Hash', charset='hex')
sig(128, 'Snefru-256', [], category='Hash', charset='hex')

sig(64, 'SHA3-256', [], category='Hash', charset='hex')
sig(56, 'SHA3-224', [], category='Hash', charset='hex')
sig(96, 'SHA3-384', [], category='Hash', charset='hex')
sig(128, 'SHA3-512', [], category='Hash', charset='hex')

sig(40, 'RIPEMD-160', [], category='Hash', charset='hex')
sig(32, 'RIPEMD-128', [], category='Hash', charset='hex')
sig(64, 'RIPEMD-256', [], category='Hash', charset='hex')
sig(128, 'RIPEMD-320', [], category='Hash', charset='hex')

sig(None, 'bcrypt', [], prefix='$2', category='Password',
    charset='base64_dot', pattern=r'^\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}$')
sig(None, 'bcrypt', [], prefix='$2', category='Password',
    charset='base64_dot', pattern=r'^\$2[aby]\$\d{2}\$[./A-Za-z0-9]{31}$')
sig(None, 'scrypt', [], prefix='$7', category='Password',
    pattern=r'^\$7\$[A-Za-z0-9./+]+')
sig(None, 'Argon2', [], prefix='$argon2', category='Password',
    pattern=r'^\$argon2[di]?\$v=\d+\$m=\d+,t=\d+,p=\d+\$[A-Za-z0-9+/]+$')
sig(None, 'Argon2', [], prefix='$argon2', category='Password',
    pattern=r'^\$argon2[di]?\$v=\d+\$m=\d+,t=\d+,p=\d+\$[A-Za-z0-9+/]+\$[A-Za-z0-9+/]+$')

sig(41, 'MySQL < 4.1', [], prefix=None, category='Database',
     pattern=r'^[0-9a-f]{16}$')
sig(41, 'MySQL 4.1+', [], prefix='*', category='Database',
     pattern=r'^\*[0-9A-Fa-f]{40}$')
sig(32, 'MySQL 5.7+', [], prefix=None, category='Database',
     pattern=r'^[0-9a-f]{32}$')
sig(None, 'PostgreSQL MD5', [], prefix='md5', category='Database',
     pattern=r'^md5[0-9a-f]{32}$')
sig(None, 'PostgreSQL SCRAM-SHA-256', [], prefix='SCRAM-SHA-256',
     category='Database',
     pattern=r'^SCRAM-SHA-256\$[A-Za-z0-9+/=]+:[A-Za-z0-9+/=]+=[A-Za-z0-9+/=]+')
sig(None, 'MSSQL', [], prefix='0x', category='Database',
     pattern=r'^0x[0-9A-Fa-f]{40}$')

sig(None, 'BLAKE2b', [], category='Hash', charset='hex')
sig(None, 'BLAKE2s', [], category='Hash', charset='hex')

sig(34, 'CRC64', [], category='Checksum', charset='hex')


CHARSET_HEX = set('0123456789abcdefABCDEF')
CHARSET_BASE64 = set('ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/')
CHARSET_BASE64_DOT = set('./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789')
CHARSET_NUMERIC = set('0123456789')
CHARSET_ALPHA = set('ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz')
CHARSET_PRINTABLE = set(chr(i) for i in range(32, 127))


def detect_charset(hash_str):
    chars = set(hash_str)
    if chars.issubset(CHARSET_HEX):
        return 'hex'
    if chars.issubset(CHARSET_BASE64_DOT):
        if '.' in chars or '/' in chars:
            return 'base64_dot'
    if chars.issubset(CHARSET_BASE64):
        return 'base64'
    if chars.issubset(CHARSET_NUMERIC):
        return 'numeric'
    if chars.issubset(CHARSET_ALPHA):
        return 'alpha'
    return 'other'


def shannon_entropy(s):
    if not s:
        return 0
    freq = defaultdict(int)
    for c in s:
        freq[c] += 1
    entropy = 0
    length = len(s)
    for count in freq.values():
        p = count / length
        if p > 0:
            entropy -= p * math.log2(p)
    return entropy


def identify(hash_str):
    candidates = []
    raw = hash_str.strip()
    length = len(raw)
    detected_charset = detect_charset(raw)
    entropy = shannon_entropy(raw)

    for sig_entry in HASH_SIGNATURES:
        score = 0
        reasons = []

        if sig_entry['pattern']:
            if re.match(sig_entry['pattern'], raw):
                score += 90
                reasons.append('pattern_match')
        else:
            if sig_entry['length'] and length == sig_entry['length']:
                score += 40
                reasons.append(f'length_{length}')
            elif sig_entry['length'] and length != sig_entry['length']:
                continue

        if sig_entry['prefix'] and raw.startswith(sig_entry['prefix']):
            score += 30
            reasons.append(f'prefix_{sig_entry["prefix"]}')

        if sig_entry['suffix'] and raw.endswith(sig_entry['suffix']):
            score += 10
            reasons.append(f'suffix_{sig_entry["suffix"]}')

        if sig_entry['charset'] == 'hex' and detected_charset == 'hex':
            score += 10
            reasons.append('hex_charset')
        elif sig_entry['charset'] == 'base64_dot' and detected_charset == 'base64_dot':
            score += 10
            reasons.append('base64_dot_charset')
        elif sig_entry['charset'] == 'base64' and detected_charset == 'base64':
            score += 10
            reasons.append('base64_charset')

        if sig_entry['length'] is None:
            score -= 5

        if score > 0:
            candidates.append({
                'name': sig_entry['name'],
                'category': sig_entry['category'],
                'score': min(score, 100),
                'confidence': 'HIGH' if score >= 70 else 'MEDIUM' if score >= 40 else 'LOW',
                'reasons': reasons,
                'length': length,
                'expected_length': sig_entry['length'],
            })

    if not candidates:
        return [{
            'name': 'Unknown',
            'category': 'Unknown',
            'score': 0,
            'confidence': 'NONE',
            'reasons': ['no_matching_signatures'],
            'length': length,
            'expected_length': None,
        }]

    candidates.sort(key=lambda x: x['score'], reverse=True)

    if detected_charset == 'hex':
        verify_results = verify_common_hashes(raw)
        for v in verify_results:
            for c in candidates:
                if c['name'] == v['name']:
                    c['verified'] = v['verified']
                    break

    return candidates


def verify_common_hashes(hash_str):
    raw = hash_str.strip().lower()
    results = [
        {'name': 'MD5', 'verified': False},
        {'name': 'SHA1', 'verified': False},
        {'name': 'SHA224', 'verified': False},
        {'name': 'SHA256', 'verified': False},
        {'name': 'SHA384', 'verified': False},
        {'name': 'SHA512', 'verified': False},
    ]

    test_strings = ['', 'test', 'password', 'admin', 'hello', '123456']

    if len(raw) == 32:
        for ts in test_strings:
            if hashlib.md5(ts.encode()).hexdigest() == raw:
                results[0]['verified'] = True
                results[0]['test_input'] = ts
                break

    if len(raw) == 40:
        for ts in test_strings:
            if hashlib.sha1(ts.encode()).hexdigest() == raw:
                results[1]['verified'] = True
                results[1]['test_input'] = ts
                break

    if len(raw) == 56:
        for ts in test_strings:
            if hashlib.sha224(ts.encode()).hexdigest() == raw:
                results[2]['verified'] = True
                results[2]['test_input'] = ts
                break

    if len(raw) == 64:
        for ts in test_strings:
            if hashlib.sha256(ts.encode()).hexdigest() == raw:
                results[3]['verified'] = True
                results[3]['test_input'] = ts
                break

    if len(raw) == 96:
        for ts in test_strings:
            if hashlib.sha384(ts.encode()).hexdigest() == raw:
                results[4]['verified'] = True
                results[4]['test_input'] = ts
                break

    if len(raw) == 128:
        for ts in test_strings:
            if hashlib.sha512(ts.encode()).hexdigest() == raw:
                results[5]['verified'] = True
                results[5]['test_input'] = ts
                break

    return results


def main():
    if len(sys.argv) < 2 or sys.argv[1] in ('-h', '--help'):
        print("=== Hash Identifier ===")
        print("Usage: python hash_identifier.py <hash_string>")
        print("       python hash_identifier.py <hash_string> --json")
        print("")
        print("Supported: MD4, MD5, SHA1, SHA224, SHA256, SHA384, SHA512,")
        print("  NTLM, LM, bcrypt, scrypt, Argon2, MySQL, PostgreSQL,")
        print("  CRC32, Adler32, CRC64, GOST, Whirlpool, RIPEMD, BLAKE2, Snefru, SHA3")
        return

    print("=== Hash Identifier ===")
    hash_str = sys.argv[1]
    output_json = '--json' in sys.argv

    print(f"  Input: {hash_str[:50]}{'...' if len(hash_str) > 50 else ''}")
    print(f"  Length: {len(hash_str)}")
    print(f"  Charset: {detect_charset(hash_str)}")
    print(f"  Entropy: {shannon_entropy(hash_str):.2f} bits")
    print()

    results = identify(hash_str)

    print(f"  {'='*50}")
    print(f"  Identification Results")
    print(f"  {'='*50}")
    print(f"  {'Name':<25} {'Score':>6} {'Confidence':<12} {'Verified':<10}")
    print(f"  {'-'*53}")

    for r in results[:10]:
        verified = r.get('verified', False)
        verified_str = 'YES' if verified else 'N/A'
        print(f"  {r['name']:<25} {r['score']:>6}  {r['confidence']:<12} {verified_str:<10}")

    print(f"\n  Top match: {results[0]['name']} (score: {results[0]['score']}%)")

    if output_json:
        output = {
            'input': hash_str,
            'length': len(hash_str),
            'charset': detect_charset(hash_str),
            'entropy': round(shannon_entropy(hash_str), 2),
            'candidates': results[:10],
        }
        print(json.dumps(output, indent=2))


if __name__ == '__main__':
    main()
