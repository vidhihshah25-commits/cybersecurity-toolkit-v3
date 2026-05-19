import requests
import sys
import json
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse

TIMEOUT = 10

REDIRECT_PARAMS = ['url', 'redirect', 'next', 'return', 'return_to', 'return_url',
                   'redirect_uri', 'redirect_url', 'rurl', 'dest', 'destination',
                   'target', 'out', 'view', 'to', 'link', 'goto', 'domain', 'proxy']

TEST_PATTERNS = [
    'http://evil.com',
    'https://evil.com',
    '//evil.com',
    'http://evil.com:8080',
    'https://evil.com/',
    'http://evil.com/phish',
    'https://evil.com/phish',
    '//evil.com/phish',
    '@evil.com',
    'http://evil.com@trusted.com',
    'https://evil.com@trusted.com',
    '\\\\evil.com',
    'http:evil.com',
    'https:evil.com',
    '///evil.com',
    '//evil.com@trusted.com',
    'http://evil.com%2ftrusted.com',
    'http://trusted.com@evil.com',
    '/evil.com',
    'javascript:alert(1)',
]


def get_params(url):
    parsed = urlparse(url)
    params = parse_qs(parsed.query)

    found_params = []
    for p in params:
        if p.lower() in REDIRECT_PARAMS:
            found_params.append(p)

    if not found_params:
        for candidate in REDIRECT_PARAMS[:5]:
            params[candidate] = ['test']
            found_params.append(candidate)

    return found_params, params, parsed


def inject(url, param, value):
    parsed = urlparse(url)
    params = parse_qs(parsed.query)
    params[param] = [value]
    new_query = urlencode(params, doseq=True)
    new_url = urlunparse(parsed._replace(query=new_url))
    return new_url


def test_redirect(url, param, pattern):
    parsed = urlparse(url)
    params = parse_qs(parsed.query)
    params[param] = [pattern]
    new_query = urlencode(params, doseq=True)
    new_url = urlunparse(parsed._replace(query=new_query))

    try:
        r = requests.get(new_url, timeout=TIMEOUT, allow_redirects=False)
        location = r.headers.get('Location', '')
        return r.status_code, location
    except requests.exceptions.RequestException as e:
        return None, str(e)


def scan_url(url):
    print('=' * 60)
    print('OPEN REDIRECT SCANNER')
    print('=' * 60)
    print(f'Target: {url}')
    print()

    found_params, existing_params, parsed = get_params(url)
    results = {
        'url': url,
        'vulnerable_params': [],
        'tested_params': found_params,
        'summary': {},
    }

    for param in found_params:
        print(f'[*] Testing parameter: {param}')
        for pattern in TEST_PATTERNS:
            status, location = test_redirect(url, param, pattern)
            if location and ('evil.com' in location or '@evil' in location):
                print(f'  [+] OPEN REDIRECT via \'{param}\'')
                print(f'      Pattern: {pattern}')
                print(f'      Location: {location}')
                results['vulnerable_params'].append({
                    'parameter': param,
                    'pattern': pattern,
                    'location': location,
                    'status_code': status,
                })
                break

    print()
    if results['vulnerable_params']:
        unique_params = set(e['parameter'] for e in results['vulnerable_params'])
        print(f'[+] Found open redirect in parameters: {", ".join(unique_params)}')
        results['summary']['vulnerable'] = True
        results['summary']['count'] = len(results['vulnerable_params'])
    else:
        print('[-] No open redirect vulnerabilities detected')
        results['summary']['vulnerable'] = False

    print()
    print('=' * 60)
    print(json.dumps(results, indent=2))
    print('=' * 60)

    return results


def main():
    if len(sys.argv) < 2:
        print('Usage: python open_redirect_scanner.py <url>')
        sys.exit(1)
    url = sys.argv[1]
    scan_url(url)


if __name__ == '__main__':
    main()
