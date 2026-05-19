import sys
import json
import math
import base64
import struct
import re
from pathlib import Path


ASN1_CLASS_UNIVERSAL = 0x00
ASN1_TAG_INTEGER = 0x02
ASN1_TAG_BIT_STRING = 0x03
ASN1_TAG_OCTET_STRING = 0x04
ASN1_TAG_NULL = 0x05
ASN1_TAG_OID = 0x06
ASN1_TAG_SEQUENCE = 0x10
ASN1_TAG_SET = 0x11
ASN1_TAG_PRINTABLE_STRING = 0x13
ASN1_TAG_UTF8_STRING = 0x0c
ASN1_TAG_CONSTRUCTED = 0x20

RSA_OID = bytes([0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01])


class ASN1ParseError(Exception):
    pass


def read_asn1_length(data, offset):
    if offset >= len(data):
        raise ASN1ParseError("Unexpected end: reading length")
    b = data[offset]
    if b < 0x80:
        return b, offset + 1
    num_bytes = b & 0x7f
    if num_bytes == 0:
        raise ASN1ParseError("Indefinite length not supported")
    if offset + 1 + num_bytes > len(data):
        raise ASN1ParseError("Unexpected end: length bytes")
    length = 0
    for i in range(num_bytes):
        length = (length << 8) | data[offset + 1 + i]
    return length, offset + 1 + num_bytes


def parse_asn1_element(data, offset=0):
    if offset >= len(data):
        raise ASN1ParseError("Unexpected end of data")
    tag = data[offset]
    offset += 1
    length, offset = read_asn1_length(data, offset)
    if offset + length > len(data):
        raise ASN1ParseError(f"Element length {length} exceeds data")
    value = data[offset:offset + length]
    return tag, length, value, offset + length


def parse_asn1_integer(data, offset=0):
    tag, length, value, next_off = parse_asn1_element(data, offset)
    if tag != ASN1_TAG_INTEGER:
        raise ASN1ParseError(f"Expected INTEGER tag 0x02, got 0x{tag:02x}")
    return int.from_bytes(value, 'big', signed=True), next_off


def parse_asn1_sequence(data, offset=0):
    tag, length, value, next_off = parse_asn1_element(data, offset)
    expected_tag = ASN1_TAG_CONSTRUCTED | ASN1_TAG_SEQUENCE
    if tag != expected_tag:
        raise ASN1ParseError(f"Expected SEQUENCE tag 0x{expected_tag:02x}, got 0x{tag:02x}")
    return value, next_off


def parse_pkcs1_public(der_data):
    seq_data, _ = parse_asn1_sequence(der_data)
    n, off = parse_asn1_integer(seq_data, 0)
    e, _ = parse_asn1_integer(seq_data, off)
    return n, e, None, None, None


def parse_pkcs1_private(der_data):
    seq_data, _ = parse_asn1_sequence(der_data)
    version, off = parse_asn1_integer(seq_data, 0)
    n, off = parse_asn1_integer(seq_data, off)
    e, off = parse_asn1_integer(seq_data, off)
    d, off = parse_asn1_integer(seq_data, off)
    p, off = parse_asn1_integer(seq_data, off)
    q, off = parse_asn1_integer(seq_data, off)
    return n, e, d, p, q


def parse_spki_public(der_data):
    seq_data, _ = parse_asn1_sequence(der_data)
    algo_seq, algo_end = parse_asn1_sequence(seq_data, 0)
    oid_tag, oid_len, oid_val, oid_end = parse_asn1_element(algo_seq, 0)
    if oid_val != RSA_OID:
        raise ASN1ParseError(f"Not an RSA key (OID: {oid_val.hex()})")
    bit_string_data = seq_data[algo_end:]
    btag, blen, bval, bnext = parse_asn1_element(bit_string_data, 0)
    if btag != ASN1_TAG_BIT_STRING:
        raise ASN1ParseError(f"Expected BIT STRING, got 0x{btag:02x}")
    unused_bits = bval[0]
    rsa_der = bval[1:]
    return parse_pkcs1_public(rsa_der)


def load_pem(path):
    with open(path, 'rb') as f:
        data = f.read()

    text = data.decode('utf-8', errors='replace')
    b64_match = re.search(r'-----BEGIN.*?-----\s*(.*?)\s*-----END', text, re.DOTALL)
    if not b64_match:
        return data

    b64_data = b64_match.group(1)
    b64_data = re.sub(r'\s', '', b64_data)
    return base64.b64decode(b64_data)


def load_key(path):
    der = load_pem(path)
    if der.startswith(b'\x30\x82'):
        return der
    raise ValueError("Unsupported key format")


def load_der(path):
    with open(path, 'rb') as f:
        return f.read()


def is_prime_naive(n):
    if n < 2:
        return False
    small_primes = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37]
    for p in small_primes:
        if n % p == 0:
            return n == p
    d = n - 1
    s = 0
    while d % 2 == 0:
        d //= 2
        s += 1

    def miller_rabin_test(a):
        if pow(a, d, n) == 1:
            return True
        for r in range(s):
            if pow(a, (1 << r) * d, n) == n - 1:
                return True
        return False

    for a in [2, 3, 5, 7, 11, 13, 17]:
        if a >= n:
            continue
        if not miller_rabin_test(a):
            return False
    return True


def gcd(a, b):
    while b:
        a, b = b, a % b
    return a


def check_roca_vulnerability(n, e=65537):
    roca_primes = [3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 79, 83, 89, 97, 101, 103, 107, 109, 113, 127, 131, 137, 139, 149, 151, 157, 163, 167, 173, 179, 181, 191, 193, 197, 199, 211, 223, 227, 229, 233, 239, 241, 251, 257, 263, 269, 271, 277, 281, 283, 293, 307, 311, 313, 317, 331, 337, 347, 349, 353, 359, 367, 373, 379, 383, 389, 397, 401, 409, 419, 421, 431, 433, 439, 443, 449, 457, 461, 463, 467, 479, 487, 491, 499, 503, 509, 521, 523, 541, 547, 557, 563, 569, 571, 577, 587, 593, 599, 601, 607, 613, 617, 619, 631, 641, 643, 647, 653, 659, 661, 673, 677, 683, 691, 701, 709, 719, 727, 733, 739, 743, 751, 757, 761, 769, 773, 787, 797, 809, 811, 821, 823, 827, 829, 839, 853, 857, 859, 863, 877, 881, 883, 887, 907, 911, 919, 929, 937, 941, 947, 953, 967, 971, 977, 983, 991, 997]
    if not n or not e:
        return False, []
    vulnerable_for = []
    for p in roca_primes:
        if pow(2, n % p, p) == 1:
            vulnerable_for.append(p)
    if len(vulnerable_for) > 10:
        return True, vulnerable_for[:20]
    return False, []


def assess_key_strength(n_bits, e, d=None, p=None, q=None):
    issues = []
    score = 100

    if n_bits < 1024:
        issues.append(f"CRITICAL: Key too short ({n_bits} bits). Minimum 2048 recommended.")
        score -= 50
    elif n_bits < 2048:
        issues.append(f"WARNING: Key length {n_bits} bits is weak. 2048+ recommended.")
        score -= 25
    elif n_bits < 3072:
        issues.append(f"INFO: Key length {n_bits} bits is acceptable. 3072+ recommended for long-term.")
        score -= 5
    else:
        issues.append(f"GOOD: Key length {n_bits} bits is strong.")

    if e is not None:
        if e < 65537:
            issues.append(f"WARNING: Small public exponent e={e}. e=65537 recommended.")
            score -= 15
        elif e == 3:
            issues.append(f"CRITICAL: Very small exponent e=3. Vulnerable to padding attacks.")
            score -= 30
        elif e == 65537:
            issues.append("GOOD: Public exponent e=65537 (standard).")

        if e % 2 == 0:
            issues.append(f"CRITICAL: e is even ({e}) - not a valid RSA exponent.")
            score -= 40

    if d is not None:
        if n_bits > 0 and d < 2 ** (n_bits // 4):
            issues.append("WARNING: Small private exponent d - vulnerable to Wiener attack.")
            score -= 25

        d_bits = d.bit_length()
        if d_bits < n_bits * 0.7:
            issues.append(f"INFO: d is {d_bits} bits ({n_bits} bit modulus) - suboptimal.")

    if p is not None and q is not None:
        if p == q:
            issues.append("CRITICAL: p == q! Key is trivially broken.")
            score -= 80

        diff = abs(p - q)
        if diff < 2 ** (n_bits // 4):
            issues.append("WARNING: |p-q| is small - vulnerable to Fermat factorization.")
            score -= 20

        if not is_prime_naive(p):
            issues.append("CRITICAL: p is not prime!")
            score -= 50
        else:
            issues.append("GOOD: p passes primality check.")

        if not is_prime_naive(q):
            issues.append("CRITICAL: q is not prime!")
            score -= 50
        else:
            issues.append("GOOD: q passes primality check.")

    roca_vuln, roca_primes = check_roca_vulnerability(p if p else n if n else None, e)
    if roca_vuln:
        issues.append(f"CRITICAL: Key is vulnerable to ROCA (CVE-2017-15361). Found {len(roca_primes)} indicators.")
        score -= 60

    return max(0, score), issues


def try_parse_as_public_key(der):
    try:
        return parse_pkcs1_public(der)
    except Exception:
        pass
    try:
        return parse_spki_public(der)
    except Exception:
        pass
    return None, None, None, None, None


def try_parse_as_private_key(der):
    try:
        return parse_pkcs1_private(der)
    except Exception:
        pass
    return None, None, None, None, None


def main():
    if len(sys.argv) < 2 or sys.argv[1] in ('-h', '--help'):
        print("=== RSA Key Analyzer ===")
        print("Analyzes RSA public/private keys from PEM/DER files.")
        print("Usage: python rsa_key_analyzer.py <key_file>")
        print("       python rsa_key_analyzer.py <key_file> --json")
        return

    print("=== RSA Key Analyzer ===")
    key_path = sys.argv[1]
    output_json = '--json' in sys.argv

    if not Path(key_path).exists():
        print(f"Error: File not found: {key_path}")
        sys.exit(1)

    print(f"  Loading key: {key_path}")

    try:
        der = load_key(key_path)
    except (ValueError, UnicodeDecodeError, Exception) as e:
        try:
            der = load_der(key_path)
        except Exception as e2:
            print(f"Error: Cannot load key: {e}")
            sys.exit(1)

    key_type = "Unknown"
    n = e = d = p = q = None

    n, e, d, p, q = try_parse_as_private_key(der)
    if n is not None:
        key_type = "RSA Private Key (PKCS#1)"
    else:
        n, e, d, p, q = try_parse_as_public_key(der)
        if n is not None:
            key_type = "RSA Public Key"

    if n is None:
        print("Error: Could not parse RSA key from file.")
        print("  Supported formats: PEM (-----BEGIN RSA PUBLIC KEY-----")
        print("    -----BEGIN RSA PRIVATE KEY-----")
        print("    -----BEGIN PUBLIC KEY-----)")
        print("    and raw DER.")
        sys.exit(1)

    n_bits = n.bit_length()
    print(f"  Key type: {key_type}")
    print(f"  Modulus n: {n_bits} bits")
    print(f"  Public exponent e: {e}")
    if d:
        print(f"  Private exponent d: {d.bit_length()} bits")
    if p and q:
        print(f"  Prime p: {p.bit_length()} bits")
        print(f"  Prime q: {q.bit_length()} bits")
        print(f"  Product n == p*q: {n == p * q}")
        if n == p * q:
            phi = (p - 1) * (q - 1)
            print(f"  Phi(n): {phi.bit_length()} bits")
            if d:
                print(f"  d*e mod phi == 1: {(d * e) % phi == 1}")

    print(f"\n{'='*50}")
    print("  Security Assessment")
    print(f"{'='*50}")

    score, issues = assess_key_strength(n_bits, e, d, p, q)
    print(f"  Security Score: {score}/100")
    print(f"  Grade: {'A' if score >= 90 else 'B' if score >= 70 else 'C' if score >= 50 else 'D' if score >= 30 else 'F'}")

    print(f"\n  Findings:")
    for issue in issues:
        print(f"    {issue}")

    if score < 50:
        print(f"\n  Overall: INSECURE - Do not use this key.")
    elif score < 70:
        print(f"\n  Overall: WEAK - Replace with a stronger key.")
    elif score < 90:
        print(f"\n  Overall: MODERATE - Acceptable for non-critical use.")
    else:
        print(f"\n  Overall: SECURE - Key meets current security standards.")

    result = {
        'key_path': key_path,
        'key_type': key_type,
        'n_bits': n_bits,
        'n_hex': hex(n)[:80] + '...' if n_bits > 256 else hex(n),
        'e': e,
        'd_present': d is not None,
        'd_bits': d.bit_length() if d else None,
        'p_bits': p.bit_length() if p else None,
        'q_bits': q.bit_length() if q else None,
        'primes_available': p is not None,
        'security_score': score,
        'grade': 'A' if score >= 90 else 'B' if score >= 70 else 'C' if score >= 50 else 'D' if score >= 30 else 'F',
        'findings': issues,
    }

    if output_json:
        print(json.dumps(result, indent=2))
    else:
        json_path = key_path.rsplit('.', 1)[0] + '_analysis.json'
        with open(json_path, 'w') as f:
            json.dump(result, f, indent=2)
        print(f"\n  JSON report: {json_path}")


if __name__ == '__main__':
    main()
