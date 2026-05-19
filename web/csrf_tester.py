import requests
import sys
import json
import os
import tempfile
from urllib.parse import urlparse, parse_qs

TIMEOUT = 10


def parse_form_from_url(url):
    try:
        r = requests.get(url, timeout=TIMEOUT)
        html = r.text
    except requests.exceptions.RequestException:
        html = ''

    forms = []
    while '<form' in html.lower():
        start = html.lower().find('<form')
        end = html.lower().find('</form>', start)
        if end == -1:
            break
        form_html = html[start:end + 7]
        html = html[end + 7:]

        action = ''
        method = 'GET'
        if 'action=' in form_html.lower():
            a_idx = form_html.lower().find('action=')
            quote = form_html[a_idx + 7]
            end_q = form_html.find(quote, a_idx + 8)
            if end_q != -1:
                action = form_html[a_idx + 8:end_q]
        if 'method=' in form_html.lower():
            m_idx = form_html.lower().find('method=')
            quote = form_html[m_idx + 7]
            end_q = form_html.find(quote, m_idx + 8)
            if end_q != -1:
                method = form_html[m_idx + 8:end_q].upper()

        inputs = []
        remaining = form_html
        while '<input' in remaining.lower():
            i_start = remaining.lower().find('<input')
            i_end = remaining.find('>', i_start)
            if i_end == -1:
                break
            tag = remaining[i_start:i_end + 1]
            remaining = remaining[i_end + 1:]
            name = ''
            value = ''
            if 'name=' in tag.lower():
                n_idx = tag.lower().find('name=')
                quote = tag[n_idx + 5]
                end_n = tag.find(quote, n_idx + 6)
                if end_n != -1:
                    name = tag[n_idx + 6:end_n]
            if 'value=' in tag.lower():
                v_idx = tag.lower().find('value=')
                quote = tag[v_idx + 6]
                end_v = tag.find(quote, v_idx + 7)
                if end_v != -1:
                    value = tag[v_idx + 7:end_v]
            if name:
                inputs.append({'name': name, 'value': value})

        forms.append({'action': action, 'method': method, 'inputs': inputs})

    return forms


def generate_poc_html(url, forms):
    parsed = urlparse(url)
    base = f'{parsed.scheme}://{parsed.netloc}'

    html_parts = []
    html_parts.append('<!DOCTYPE html>')
    html_parts.append('<html>')
    html_parts.append('<head><title>CSRF PoC</title></head>')
    html_parts.append('<body>')
    html_parts.append('<h1>CSRF Proof of Concept</h1>')

    for i, form in enumerate(forms):
        action_url = form['action']
        if action_url and not action_url.startswith('http'):
            if action_url.startswith('/'):
                action_url = base + action_url
            else:
                action_url = base + '/' + action_url
        if not action_url:
            action_url = url

        html_parts.append(f'<h3>Form {i + 1}</h3>')
        html_parts.append(f'<form action="{action_url}" method="{form["method"]}">')
        for inp in form['inputs']:
            html_parts.append(f'  <input name="{inp["name"]}" value="{inp["value"]}">')
        html_parts.append('  <input type="submit" value="Submit">')
        html_parts.append('</form>')
        html_parts.append(f'<p>Method: {form["method"]} | Action: {action_url}</p>')

    html_parts.append('<script>history.pushState("", "", "/")</script>')
    html_parts.append('</body>')
    html_parts.append('</html>')

    return '\n'.join(html_parts)


def test_csrf(url, forms):
    print('=' * 60)
    print('CSRF TESTER')
    print('=' * 60)
    print(f'Target: {url}')
    print()

    results = {
        'url': url,
        'forms_found': len(forms),
        'risk_level': 'Unknown',
        'details': [],
        'poc_html': '',
    }

    if not forms:
        print('[-] No forms found on the page')
        results['risk_level'] = 'None'
        print()
        print(json.dumps(results, indent=2))
        return results

    results['poc_html'] = generate_poc_html(url, forms)

    for i, form in enumerate(forms):
        print(f'[*] Testing form {i + 1}: method={form["method"]}, action={form["action"]}')
        detail = {
            'form_index': i,
            'method': form['method'],
            'action': form['action'],
            'has_origin_check': None,
            'has_referer_check': None,
            'csrf_protected': False,
        }

        if form['method'] == 'GET':
            print(f'  [!] GET form - inherently vulnerable to CSRF')
            detail['csrf_protected'] = False
        else:
            parsed = urlparse(url)
            action_url = form['action']
            if action_url and not action_url.startswith('http'):
                base = f'{parsed.scheme}://{parsed.netloc}'
                if action_url.startswith('/'):
                    action_url = base + action_url
                else:
                    action_url = base + '/' + action_url
            if not action_url:
                action_url = url

            try:
                r = requests.get(action_url, timeout=TIMEOUT)
                print(f'  [*] {action_url} returned {r.status_code}')
                detail['csrf_protected'] = False
            except requests.exceptions.RequestException:
                print(f'  [!] Could not reach {action_url}')
                detail['csrf_protected'] = 'Unknown'

        results['details'].append(detail)

    if any(d.get('csrf_protected') == False for d in results['details']):
        results['risk_level'] = 'HIGH - CSRF likely possible'
    elif any(d.get('csrf_protected') == 'Unknown' for d in results['details']):
        results['risk_level'] = 'MEDIUM - Unable to fully assess'
    else:
        results['risk_level'] = 'LOW - Forms appear protected'

    print()
    print(f'[+] Risk Assessment: {results["risk_level"]}')
    print(f'[+] Detected {len(forms)} form(s)')
    print()

    poc_path = os.path.join(tempfile.gettempdir(), f'csrf_poc_{hash(url)}.html')
    with open(poc_path, 'w') as f:
        f.write(results['poc_html'])
    print(f'[+] PoC HTML written to: {poc_path}')
    print()

    print('=' * 60)
    print(json.dumps({k: v for k, v in results.items() if k != 'poc_html'}, indent=2))
    print('=' * 60)

    return results


def main():
    if len(sys.argv) < 2:
        print('Usage: python csrf_tester.py <url>')
        sys.exit(1)
    url = sys.argv[1]
    forms = parse_form_from_url(url)
    test_csrf(url, forms)


if __name__ == '__main__':
    main()
