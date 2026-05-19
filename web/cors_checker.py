import requests
import sys
import json

TIMEOUT = 10

EVIL_ORIGINS = [
    'https://evil.com',
    'null',
    'https://sub.evil.com',
    'http://evil.com',
    'https://evil.com:8080',
]


def check_cors(url):
    print('=' * 60)
    print('CORS MISCONFIGURATION TESTER')
    print('=' * 60)
    print(f'Target: {url}')
    print()

    results = {
        'url': url,
        'tests': [],
        'misconfigurations': [],
        'summary': {},
    }

    for origin in EVIL_ORIGINS:
        print(f'[*] Testing Origin: {origin}')

        headers = {'Origin': origin}
        test = {'origin': origin, 'allow_origin': None, 'allow_credentials': None, 'vulnerable': False}

        try:
            r = requests.get(url, headers=headers, timeout=TIMEOUT, allow_redirects=False)
            ao = r.headers.get('Access-Control-Allow-Origin', '')
            ac = r.headers.get('Access-Control-Allow-Credentials', '')

            test['status_code'] = r.status_code
            test['allow_origin'] = ao
            test['allow_credentials'] = ac

            if ao == origin or (origin == 'null' and ao == 'null'):
                test['vulnerable'] = True
                msg = f'  [+] VULNERABLE: Origin reflected in ACAO header'
                print(msg)
                results['misconfigurations'].append({
                    'type': 'origin_reflection',
                    'origin': origin,
                    'acao': ao,
                    'credentials': ac,
                })
            elif ao == '*':
                test['vulnerable'] = True
                msg = f'  [!] WILDCARD ACAO: Access-Control-Allow-Origin: *'
                print(msg)
                results['misconfigurations'].append({
                    'type': 'wildcard_origin',
                    'origin': origin,
                    'acao': ao,
                    'credentials': ac,
                })
            elif ao:
                print(f'  [*] ACAO: {ao} (not reflective)')
            else:
                print(f'  [-] No ACAO header')
        except requests.exceptions.RequestException as e:
            test['error'] = str(e)
            print(f'  [!] Error: {e}')

        results['tests'].append(test)

        try:
            r2 = requests.options(url, headers=headers, timeout=TIMEOUT, allow_redirects=False)
            po = r2.headers.get('Access-Control-Allow-Origin', '')
            pm = r2.headers.get('Access-Control-Allow-Methods', '')
            if po:
                print(f'  [*] PREFLIGHT OPTIONS: ACAO={po}, Methods={pm}')
                test['preflight_acao'] = po
                test['preflight_methods'] = pm
        except requests.exceptions.RequestException:
            pass

        print()

    print()
    if results['misconfigurations']:
        print(f'[+] Found {len(results["misconfigurations"])} CORS misconfiguration(s)')
        results['summary']['vulnerable'] = True
        results['summary']['count'] = len(results['misconfigurations'])
    else:
        print('[-] No CORS misconfigurations detected')
        results['summary']['vulnerable'] = False

    print()
    print('=' * 60)
    print(json.dumps(results, indent=2))
    print('=' * 60)

    return results


def main():
    if len(sys.argv) < 2:
        print('Usage: python cors_checker.py <url>')
        sys.exit(1)
    url = sys.argv[1]
    check_cors(url)


if __name__ == '__main__':
    main()
