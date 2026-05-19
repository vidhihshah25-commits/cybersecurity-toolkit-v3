import sys
import json
import socket
import concurrent.futures
from urllib.parse import urlparse

WORDLIST = [
    'www', 'mail', 'ftp', 'admin', 'api', 'dev', 'test', 'staging', 'beta',
    'blog', 'cdn', 'm', 'mobile', 'app', 'web', 'webmail', 'smtp', 'pop3',
    'imap', 'vpn', 'secure', 'portal', 'shop', 'store', 'login', 'register',
    'support', 'help', 'docs', 'wiki', 'forum', 'community', 'news', 'media',
    'static', 'assets', 'images', 'img', 'video', 'download', 'upload',
    'backup', 'db', 'database', 'mysql', 'phpmyadmin', 'sql', 'proxy',
    'remote', 'access', 'gateway', 'router', 'switch', 'ns1', 'ns2', 'dns',
    'dns1', 'dns2', 'mx1', 'mx2', 'server', 'server1', 'node', 'cluster',
    'monitor', 'analytics', 'tracking', 'stats', 'status', 'uptime',
    'demo', 'trial', 'sandbox', 'jenkins', 'git', 'svn', 'jira', 'confluence',
    'redis', 'memcache', 'elastic', 'kibana', 'grafana', 'prometheus',
    'stage', 'prod', 'production', 'development', 'testing', 'qa', 'uat',
    'intranet', 'internal', 'corp', 'hr', 'payroll', 'invoice', 'billing',
    'api-dev', 'api-staging', 'api-v1', 'api-v2', 'api-v3', 'graphql',
    'websocket', 'chat', 'video', 'conference', 'meet', 'calendar',
    'autodiscover', 'lyncdiscover', 'sip', 'lync', 'exchange', 'owa',
    'outlook', 'webaccess', 'rpc', 'tunnel', 'direct', 'connect',
    'edge', 'cloud', 'aws', 'azure', 'gcp', 'google', 'amazon',
    'firewall', 'ids', 'ips', 'waf', 'loadbalancer', 'lb', 'health',
    'service', 'services', 'system', 'systems', 'manage', 'management',
    'config', 'configuration', 'setup', 'install', 'update', 'upgrade',
    'partner', 'partners', 'vendors', 'clients', 'customers', 'client',
    'devops', 'ops', 'operations', 'sre', 'infra', 'infrastructure',
    'docker', 'k8s', 'kubernetes', 'swarm', 'mesos', 'nomad',
    'sonar', 'nexus', 'artifactory', 'harbor', 'registry', 'repo',
    'repo1', 'repo2', 'maven', 'npm', 'pypi', 'rubygems', 'nuget',
    'team', 'teams', 'group', 'groups', 'department', 'dept',
    'school', 'academy', 'learn', 'training', 'edu', 'education',
    'research', 'lab', 'labs', 'innovation', 'incubator',
    'archive', 'legacy', 'old', 'new', 'current', 'previous',
    'v1', 'v2', 'v3', 'api-v4', 'v4', 'version', 'ver1', 'ver2',
    'eu', 'us', 'asia', 'apac', 'emea', 'americas', 'na', 'sa',
    'uk', 'de', 'fr', 'jp', 'cn', 'br', 'in', 'au', 'ca',
    'nyc', 'lax', 'sfo', 'ord', 'dfw', 'sea', 'mia', 'bos',
    'dc', 'ash', 'sat', 'phx', 'den', 'atl', 'iag',
]


def resolve_subdomain(subdomain, domain):
    hostname = f'{subdomain}.{domain}'
    try:
        ip = socket.gethostbyname(hostname)
        return (subdomain, ip)
    except socket.gaierror:
        return None


def enumerate_subdomains(domain, max_workers=20):
    print('=' * 60)
    print('SUBDOMAIN ENUMERATION')
    print('=' * 60)
    print(f'Target domain: {domain}')
    print(f'Wordlist size: {len(WORDLIST)}')
    print(f'Threads: {max_workers}')
    print()

    found = []

    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
        futures = {executor.submit(resolve_subdomain, sub, domain): sub for sub in WORDLIST}
        for i, future in enumerate(concurrent.futures.as_completed(futures), 1):
            result = future.result()
            if result:
                sub, ip = result
                found.append({'subdomain': f'{sub}.{domain}', 'ip': ip, 'type': 'A'})
                print(f'  [+] {sub}.{domain} -> {ip}')

            if i % 100 == 0:
                print(f'  [*] Progress: {i}/{len(WORDLIST)}')

    print()
    print(f'[+] Found {len(found)} subdomain(s)')
    print()

    print('=' * 60)
    result_data = {
        'domain': domain,
        'total_checked': len(WORDLIST),
        'found': found,
        'count': len(found),
    }
    print(json.dumps(result_data, indent=2))
    print('=' * 60)

    return result_data


def main():
    if len(sys.argv) < 2:
        print('Usage: python subdomain_enum.py <domain> [max_workers]')
        sys.exit(1)

    raw = sys.argv[1]
    parsed = urlparse(raw)
    domain = parsed.netloc or parsed.path
    domain = domain.strip('/').lower()

    max_workers = 20
    if len(sys.argv) >= 3:
        max_workers = int(sys.argv[2])

    enumerate_subdomains(domain, max_workers)


if __name__ == '__main__':
    main()
