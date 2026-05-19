import sys
import json
import re
import math
from collections import Counter


ENGLISH_FREQ = {
    'a': 8.167, 'b': 1.492, 'c': 2.782, 'd': 4.253, 'e': 12.702,
    'f': 2.228, 'g': 2.015, 'h': 6.094, 'i': 6.966, 'j': 0.153,
    'k': 0.772, 'l': 4.025, 'm': 2.406, 'n': 6.749, 'o': 7.507,
    'p': 1.929, 'q': 0.095, 'r': 5.987, 's': 6.327, 't': 9.056,
    'u': 2.758, 'v': 0.978, 'w': 2.360, 'x': 0.150, 'y': 1.974,
    'z': 0.074,
}

ENGLISH_FREQ_ORDER = 'etaoinshrdlcumwfgypbvkjxqz'

INDEX_OF_COINCIDENCE_ENGLISH = 0.0667
INDEX_OF_COINCIDENCE_RANDOM = 0.0385


def clean_text(text):
    return re.sub(r'[^a-zA-Z]', '', text).upper()


def index_of_coincidence(text):
    n = len(text)
    if n < 2:
        return 0
    freq = Counter(text)
    ic = sum(f * (f - 1) for f in freq.values()) / (n * (n - 1))
    return ic


def friedman_test(text):
    n = len(text)
    if n < 2:
        return 0
    ic = index_of_coincidence(text)
    k = 0.0265 * n / ((n - 1) * ic - 0.0385 * n + 0.065)
    return max(1, round(k))


def kasiski_examination(text, max_key_len=20):
    text = clean_text(text)
    trigrams = {}
    positions = {}

    for i in range(len(text) - 3):
        tri = text[i:i+3]
        if tri not in positions:
            positions[tri] = []
        positions[tri].append(i)

    distances = []
    for tri, pos_list in positions.items():
        if len(pos_list) > 1:
            for i in range(len(pos_list)):
                for j in range(i+1, len(pos_list)):
                    d = pos_list[j] - pos_list[i]
                    if d > 0:
                        distances.append(d)

    if not distances:
        return list(range(2, max_key_len + 1))

    factor_counts = Counter()
    for d in distances:
        for k in range(2, min(max_key_len + 1, d + 1)):
            if d % k == 0:
                factor_counts[k] += 1

    if not factor_counts:
        return list(range(2, max_key_len + 1))

    sorted_factors = [k for k, _ in factor_counts.most_common(max_key_len)]
    return sorted_factors


def chi_squared(observed_freq):
    total = sum(observed_freq.values())
    if total == 0:
        return float('inf')

    chi2 = 0
    for letter in 'abcdefghijklmnopqrstuvwxyz':
        observed = observed_freq.get(letter, 0) / total * 100
        expected = ENGLISH_FREQ.get(letter, 0)
        if expected > 0:
            chi2 += ((observed - expected) ** 2) / expected
    return chi2


def decrypt_with_key(ciphertext, key):
    ciphertext = clean_text(ciphertext)
    plain = []
    key_idx = 0
    key_upper = key.upper()

    for c in ciphertext:
        if c.isalpha():
            shift = ord(key_upper[key_idx % len(key_upper)]) - ord('A')
            p = chr((ord(c) - ord('A') - shift) % 26 + ord('A'))
            plain.append(p)
            key_idx += 1
        else:
            plain.append(c)

    return ''.join(plain)


def find_key_for_shift(text, key_len):
    text = clean_text(text)
    groups = ['' for _ in range(key_len)]
    for i, c in enumerate(text):
        groups[i % key_len] += c

    key = []
    for g in groups:
        best_shift = 0
        best_chi2 = float('inf')

        for shift in range(26):
            decrypted = ''
            for c in g:
                decrypted += chr((ord(c) - ord('A') - shift) % 26 + ord('A'))

            freq = Counter(decrypted)
            chi2 = chi_squared(freq)
            if chi2 < best_chi2:
                best_chi2 = chi2
                best_shift = shift

        key.append(chr(best_shift + ord('A')))

    return ''.join(key)


def crack_vigenere(ciphertext, max_key_len=20):
    text = clean_text(ciphertext)
    print(f"  Cleaned text length: {len(text)} chars")
    print(f"  Index of Coincidence: {index_of_coincidence(text):.4f}")
    print(f"  Friedman estimate key length: {friedman_test(text)}")

    cand_key_lens = kasiski_examination(ciphertext, max_key_len)
    cand_key_lens = [k for k in cand_key_lens if 2 <= k <= max_key_len]

    if friedman_test(text) not in cand_key_lens and friedman_test(text) <= max_key_len:
        cand_key_lens.insert(0, friedman_test(text))

    cand_key_lens = list(dict.fromkeys(cand_key_lens))
    cand_key_lens = cand_key_lens[:8]

    print(f"  Candidate key lengths: {cand_key_lens}")
    print()

    results = []
    for key_len in cand_key_lens:
        key = find_key_for_shift(ciphertext, key_len)
        plain = decrypt_with_key(ciphertext, key)
        plain_text = plain[:200]
        ic = index_of_coincidence(plain)

        freq = Counter(plain.lower())
        chi2 = chi_squared(freq)

        results.append({
            'key_length': key_len,
            'key': key,
            'ic': round(ic, 4),
            'chi_squared': round(chi2, 2),
            'plaintext_preview': plain_text,
            'full_plaintext': plain,
        })

    results.sort(key=lambda x: x['chi_squared'])

    return results


def letter_frequency_histogram(text):
    text = clean_text(text)
    freq = Counter(text)
    total = len(text) if text else 1

    print(f"\n{'='*50}")
    print("  Letter Frequency Distribution")
    print(f"{'='*50}")
    print(f"  {'Letter':<8} {'Count':<8} {'%':<8} {'Bar':<30}")
    print(f"  {'-'*54}")

    for letter in ENGLISH_FREQ_ORDER:
        count = freq.get(letter.upper(), 0)
        pct = (count / total) * 100
        bar_len = int(pct * 2)
        print(f"  {letter:<8} {count:<8} {pct:<8.2f} {'#' * bar_len:<30}")

    print(f"\n  Total letters: {total}")


def main():
    if len(sys.argv) < 2 or sys.argv[1] in ('-h', '--help'):
        print("=== Vigenere Cipher Cracker ===")
        print("Uses frequency analysis & Kasiski examination to break Vigenere ciphers.")
        print("Usage: python vigenere_cracker.py <ciphertext> [max_key_length]")
        print("       python vigenere_cracker.py --file <ciphertext_file> [max_key_length]")
        print("       python vigenere_cracker.py <ciphertext> --hist")
        return

    print("=== Vigenere Cipher Cracker ===")

    ciphertext = ''
    max_key_len = 20
    show_hist = '--hist' in sys.argv

    if '--file' in sys.argv:
        idx = sys.argv.index('--file') + 1
        if idx < len(sys.argv):
            try:
                with open(sys.argv[idx], 'r') as f:
                    ciphertext = f.read()
            except FileNotFoundError:
                print(f"Error: File not found: {sys.argv[idx]}")
                sys.exit(1)
            if len(sys.argv) > idx + 1 and sys.argv[idx + 1].isdigit():
                max_key_len = int(sys.argv[idx + 1])
        else:
            print("Error: --file requires a file path")
            sys.exit(1)
    else:
        ciphertext = sys.argv[1]
        if len(sys.argv) > 2 and sys.argv[2].isdigit() and sys.argv[2] != '--hist':
            max_key_len = int(sys.argv[2])
        elif len(sys.argv) > 2 and not sys.argv[2].isdigit() and sys.argv[2] != '--hist':
            ciphertext = sys.argv[2]
            if len(sys.argv) > 3 and sys.argv[3].isdigit():
                max_key_len = int(sys.argv[3])

    if len(ciphertext) < 20:
        print("Error: Ciphertext too short (min 20 chars)")
        sys.exit(1)

    print(f"  Max key length: {max_key_len}")

    if show_hist:
        letter_frequency_histogram(ciphertext)

    print(f"\n  Analyzing ciphertext...")
    results = crack_vigenere(ciphertext, max_key_len)

    print(f"\n{'='*50}")
    print("  Cracking Results (sorted by chi-squared fit)")
    print(f"{'='*50}")

    best = results[0]

    for i, r in enumerate(results[:5]):
        print(f"\n  Result #{i+1}:")
        print(f"  Key Length: {r['key_length']}")
        print(f"  Key:        {r['key']}")
        print(f"  IC:         {r['ic']}")
        print(f"  Chi2:       {r['chi_squared']}")
        print(f"  Preview:    {r['plaintext_preview'][:100]}...")

    print(f"\n{'='*50}")
    print(f"  Best Result:")
    print(f"  Key: {best['key']}")
    print(f"  Key Length: {best['key_length']}")
    print(f"  Decrypted text ({len(best['full_plaintext'])} chars):")
    print(f"{'='*50}")
    print(best['full_plaintext'])
    print(f"{'='*50}")

    letter_frequency_histogram(best['full_plaintext'])

    output = {
        'ciphertext': ciphertext,
        'best_key': best['key'],
        'best_key_length': best['key_length'],
        'best_ic': best['ic'],
        'plaintext': best['full_plaintext'],
        'all_results': [
            {
                'key_length': r['key_length'],
                'key': r['key'],
                'ic': r['ic'],
                'chi_squared': r['chi_squared'],
            }
            for r in results
        ],
    }

    json_path = 'vigenere_crack_result.json'
    with open(json_path, 'w') as f:
        json.dump(output, f, indent=2)
    print(f"\n  JSON result saved: {json_path}")


if __name__ == '__main__':
    main()
