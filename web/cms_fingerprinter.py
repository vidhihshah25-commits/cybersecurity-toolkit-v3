import requests
import sys
import json
import re

TIMEOUT = 10

CMS_SIGNATURES = {
    'WordPress': {
        'paths': [
            '/wp-admin/',
            '/wp-content/',
            '/wp-includes/',
            '/wp-json/',
            '/wp-login.php',
            '/xmlrpc.php',
        ],
        'indicators': [
            'generator" content="WordPress',
            'generator" content=\'WordPress',
            '/wp-content/themes/',
            '/wp-content/plugins/',
            'wp-emoji-release.min.js',
        ],
        'headers': [],
    },
    'Joomla': {
        'paths': [
            '/administrator/',
            '/components/',
            '/modules/',
            '/plugins/',
            '/templates/',
            '/media/system/js/',
            '/index.php?option=',
        ],
        'indicators': [
            'generator" content="Joomla',
            'com_content',
            'com_k2',
            'joomla',
        ],
        'headers': ['X-Joomla-SessionId', 'x-joomla-sessionid'],
    },
    'Drupal': {
        'paths': [
            '/sites/default/',
            '/sites/all/',
            '/core/',
            '/includes/',
            '/misc/drupal.js',
            '/node/',
            '/user/login',
        ],
        'indicators': [
            'Drupal.settings',
            'Drupal.js',
            'drupal',
            'node/add',
        ],
        'headers': ['X-Drupal-Cache', 'x-drupal-cache', 'X-Drupal-Dynamic-Cache'],
    },
    'Magento': {
        'paths': [
            '/skin/',
            '/js/mage/',
            '/lib/',
            '/app/',
            '/media/',
            '/downloader/',
        ],
        'indicators': [
            'Magento',
            'mage/',
            'VarienForm',
            'Product.Zoom',
        ],
        'headers': ['X-Magento-Vary', 'x-magento-vary', 'X-Magento-Cache-Debug'],
    },
    'Shopify': {
        'paths': [
            '/admin/',
            '/cart',
            '/collections/',
            '/products/',
            '/pages/',
        ],
        'indicators': [
            'Shopify',
            'shopify',
            'myshopify.com',
            'cdn.shopify.com',
        ],
        'headers': ['X-ShopId', 'X-Shopify-Stage'],
    },
    'Squarespace': {
        'paths': [],
        'indicators': [
            'squarespace.com',
            'Squarespace',
            'static1.squarespace.com',
            'assets.squarespace.com',
        ],
        'headers': ['X-Served-By', 'x-served-by'],
    },
}


def fingerprint_url(url):
    print('=' * 60)
    print('CMS FINGERPRINTER')
    print('=' * 60)
    print(f'Target: {url}')
    print()

    parsed_url = url.rstrip('/')
    results = {'url': url, 'detected': []}
    headers = {}
    body = ''

    try:
        r = requests.get(parsed_url, timeout=TIMEOUT, allow_redirects=True)
        headers = r.headers
        body = r.text
        print(f'[*] Response: {r.status_code} ({len(body)} bytes)')
    except requests.exceptions.RequestException as e:
        print(f'[!] Error fetching page: {e}')
        print()
        print(json.dumps(results, indent=2))
        return results

    print()

    for cms_name, sigs in CMS_SIGNATURES.items():
        print(f'[*] Checking {cms_name}...')
        score = 0
        evidence = []

        for path in sigs['paths']:
            test_url = parsed_url.rstrip('/') + path
            try:
                pr = requests.get(test_url, timeout=TIMEOUT, allow_redirects=False)
                if pr.status_code < 500:
                    score += 1
                    evidence.append(f'Path exists: {path} ({pr.status_code})')
                    print(f'    [+] Path: {path} -> {pr.status_code}')
            except requests.exceptions.RequestException:
                pass

        for indicator in sigs['indicators']:
            if indicator.lower() in body.lower():
                score += 2
                evidence.append(f'Body indicator: "{indicator}"')
                print(f'    [+] Body match: {indicator}')

        for header in sigs['headers']:
            h_lower = header.lower()
            for h_key in headers:
                if h_lower == h_key.lower():
                    score += 2
                    evidence.append(f'Header: {header}: {headers[h_key]}')
                    print(f'    [+] Header: {header}: {headers[h_key]}')

        if score >= 3:
            confidence = min(100, score * 15)
            results['detected'].append({
                'cms': cms_name,
                'confidence': confidence,
                'score': score,
                'evidence': evidence,
            })
            print(f'    [+] DETECTED: {cms_name} (confidence: {confidence}%)')
        else:
            print(f'    [-] Not detected (score: {score})')

        print()

    print('-' * 40)
    if results['detected']:
        best = max(results['detected'], key=lambda x: x['confidence'])
        print(f'[+] Most likely CMS: {best["cms"]} ({best["confidence"]}% confidence)')
    else:
        print('[-] No CMS detected')

    print()
    print('=' * 60)
    print(json.dumps(results, indent=2))
    print('=' * 60)

    return results


def main():
    if len(sys.argv) < 2:
        print('Usage: python cms_fingerprinter.py <url>')
        sys.exit(1)
    url = sys.argv[1]
    fingerprint_url(url)


if __name__ == '__main__':
    main()
