import sys
import json
import re
import struct
import os
from datetime import datetime
from collections import defaultdict, Counter


PCAP_MAGIC_NUMBER = 0xa1b2c3d4
PCAP_MAGIC_NUMBER_SWAPPED = 0xd4c3b2a1
ETHERNET_TYPE_IPV4 = 0x0800
IP_PROTOCOL_TCP = 6


class PCAPParser:
    def __init__(self, path):
        self.path = path
        self.endian = '<'
        self.packets = []
        self.http_requests = []
        self.http_responses = []

    def parse(self):
        with open(self.path, 'rb') as f:
            data = f.read()

        magic = struct.unpack_from('<I', data, 0)[0]
        if magic == PCAP_MAGIC_NUMBER:
            self.endian = '<'
        elif magic == PCAP_MAGIC_NUMBER_SWAPPED:
            self.endian = '>'
        else:
            raise ValueError(f"Not a pcap file (magic: 0x{magic:08x})")

        ver_major = struct.unpack_from(f'{self.endian}H', data, 4)[0]
        ver_minor = struct.unpack_from(f'{self.endian}H', data, 6)[0]
        snaplen = struct.unpack_from(f'{self.endian}I', data, 16)[0]

        offset = 24
        while offset + 16 <= len(data):
            ts_sec = struct.unpack_from(f'{self.endian}I', data, offset)[0]
            ts_usec = struct.unpack_from(f'{self.endian}I', data, offset + 4)[0]
            incl_len = struct.unpack_from(f'{self.endian}I', data, offset + 8)[0]
            orig_len = struct.unpack_from(f'{self.endian}I', data, offset + 12)[0]

            offset += 16
            if offset + incl_len > len(data):
                break

            pkt_data = data[offset:offset + incl_len]
            offset += incl_len

            self.packets.append({
                'ts': ts_sec + ts_usec / 1_000_000,
                'len': orig_len,
                'data': pkt_data,
            })

    def parse_ethernet(self, data):
        if len(data) < 14:
            return None
        dst_mac = ':'.join(f'{b:02x}' for b in data[:6])
        src_mac = ':'.join(f'{b:02x}' for b in data[6:12])
        eth_type = struct.unpack_from('>H', data, 12)[0]
        return {'dst_mac': dst_mac, 'src_mac': src_mac, 'eth_type': eth_type, 'payload': data[14:]}

    def parse_ipv4(self, data):
        if len(data) < 20:
            return None
        version_ihl = data[0]
        ihl = (version_ihl & 0x0f) * 4
        if ihl < 20 or ihl > len(data):
            return None
        total_length = struct.unpack_from('>H', data, 2)[0]
        protocol = data[9]
        src = '.'.join(str(b) for b in data[12:16])
        dst = '.'.join(str(b) for b in data[16:20])
        return {
            'src': src, 'dst': dst, 'protocol': protocol,
            'total_length': total_length, 'ihl': ihl,
            'payload': data[ihl:],
        }

    def parse_tcp(self, data):
        if len(data) < 20:
            return None
        src_port = struct.unpack_from('>H', data, 0)[0]
        dst_port = struct.unpack_from('>H', data, 2)[0]
        seq = struct.unpack_from('>I', data, 4)[0]
        ack = struct.unpack_from('>I', data, 8)[0]
        data_offset = (data[12] >> 4) * 4
        if data_offset < 20 or data_offset > len(data):
            return None
        flags = struct.unpack_from('>H', data, 12)[0] & 0x3ff
        payload = data[data_offset:]
        return {
            'src_port': src_port, 'dst_port': dst_port,
            'seq': seq, 'ack': ack, 'flags': flags,
            'payload': payload,
        }

    def parse_http_request(self, payload):
        try:
            text = payload.decode('utf-8', errors='replace')
        except Exception:
            return None

        method_re = re.compile(r'^(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS|CONNECT|TRACE) (\S+) (HTTP/\d\.\d)', re.MULTILINE)
        m = method_re.search(text)
        if not m:
            return None

        headers = {}
        for line in text.split('\r\n')[1:]:
            if ':' in line:
                k, v = line.split(':', 1)
                headers[k.strip().lower()] = v.strip()

        return {
            'method': m.group(1),
            'url': m.group(2),
            'version': m.group(3),
            'host': headers.get('host', ''),
            'user_agent': headers.get('user-agent', ''),
            'content_type': headers.get('content-type', ''),
            'referer': headers.get('referer', ''),
            'authorization': headers.get('authorization', '')[:20] + '...' if 'authorization' in headers else '',
            'cookie': headers.get('cookie', '')[:30] + '...' if 'cookie' in headers else '',
            'raw_headers': dict(headers),
        }

    def parse_http_response(self, payload):
        try:
            text = payload.decode('utf-8', errors='replace')
        except Exception:
            return None

        status_re = re.compile(r'^(HTTP/\d\.\d) (\d{3}) (.+)', re.MULTILINE)
        m = status_re.search(text)
        if not m:
            return None

        headers = {}
        for line in text.split('\r\n')[1:]:
            if ':' in line:
                k, v = line.split(':', 1)
                headers[k.strip().lower()] = v.strip()

        return {
            'version': m.group(1),
            'status_code': int(m.group(2)),
            'reason': m.group(3),
            'content_type': headers.get('content-type', ''),
            'server': headers.get('server', ''),
            'content_length': headers.get('content-length', ''),
            'location': headers.get('location', ''),
            'set_cookie': headers.get('set-cookie', '')[:50] + '...' if 'set-cookie' in headers else '',
            'raw_headers': dict(headers),
        }

    SUSPICIOUS_EXTENSIONS = {'.asp', '.aspx', '.php', '.jsp', '.cgi', '.pl', '.py'}
    SUSPICIOUS_KEYWORDS = [
        'admin', 'login', 'wp-admin', 'sql', 'cmd', 'exec',
        'eval', '../', '..\\', 'passwd', 'config', 'db_',
        'union', 'select', 'drop', 'insert', 'delete',
    ]

    def is_suspicious_request(self, req):
        reasons = []
        ext = os.path.splitext(req['url'].split('?')[0].split('#')[0])[1].lower()
        if ext in self.SUSPICIOUS_EXTENSIONS and req['method'] in ('POST', 'PUT'):
            reasons.append(f"Script endpoint ({ext})")

        if req['method'] in ('OPTIONS', 'TRACE', 'CONNECT'):
            reasons.append(f"Uncommon method: {req['method']}")

        for kw in self.SUSPICIOUS_KEYWORDS:
            if kw.lower() in req['url'].lower():
                reasons.append(f"Keyword '{kw}' in URL")
                break

        if 'sql' in req['url'].lower() or any(
            ch in req['url'] for ch in ["'", '"', '--', '/*', '*/']
        ):
            reasons.append("Possible SQL injection pattern")

        if '<' in req['url'] or '>' in req['url'] or '%3C' in req['url'] or '%3E' in req['url']:
            reasons.append("Possible XSS pattern")

        return reasons if reasons else None


def analyze_pcap(pcap_path):
    print(f"  Loading pcap: {pcap_path}")
    parser = PCAPParser(pcap_path)
    try:
        parser.parse()
    except Exception as e:
        print(f"  Error parsing pcap: {e}")
        return None

    print(f"  Packets: {len(parser.packets)}")
    print(f"  Parsing HTTP traffic...")

    tcp_streams = defaultdict(list)
    for pkt in parser.packets:
        eth = parser.parse_ethernet(pkt['data'])
        if not eth or eth['eth_type'] != ETHERNET_TYPE_IPV4:
            continue
        ip = parser.parse_ipv4(eth['payload'])
        if not ip or ip['protocol'] != IP_PROTOCOL_TCP:
            continue
        tcp = parser.parse_tcp(ip['payload'])
        if not tcp:
            continue
        if tcp['src_port'] == 80 or tcp['dst_port'] == 80 or tcp['src_port'] == 8080 or tcp['dst_port'] == 8080:
            stream_key = (ip['src'], tcp['src_port'], ip['dst'], tcp['dst_port'])
            tcp_streams[stream_key].append({
                'ts': pkt['ts'],
                'src': ip['src'], 'dst': ip['dst'],
                'sport': tcp['src_port'], 'dport': tcp['dst_port'],
                'payload': tcp['payload'],
                'flags': tcp['flags'],
            })

    for stream_id, packets in tcp_streams.items():
        client_data = b''
        server_data = b''
        for p in packets:
            if p['sport'] == 80 or p['sport'] == 8080:
                server_data += p['payload']
            else:
                client_data += p['payload']

        if client_data:
            req = parser.parse_http_request(client_data)
            if req:
                parser.http_requests.append(req)

        if server_data:
            resp = parser.parse_http_response(server_data)
            if resp:
                parser.http_responses.append(resp)

    return parser


def generate_report(parser):
    print(f"\n{'='*50}")
    print("  HTTP Traffic Analysis Report")
    print(f"{'='*50}")

    if not parser.http_requests and not parser.http_responses:
        print("  No HTTP traffic found.")
        return

    method_stats = Counter(r['method'] for r in parser.http_requests)
    status_stats = Counter(r['status_code'] for r in parser.http_responses)
    host_stats = Counter(r.get('host', '') for r in parser.http_requests if r.get('host'))
    ua_stats = Counter(
        r.get('user_agent', 'Unknown')[:50] for r in parser.http_requests
    )
    content_stats = Counter(
        r.get('content_type', 'unknown').split(';')[0]
        for r in parser.http_responses if r.get('content_type')
    )

    print(f"\n  Requests: {len(parser.http_requests)}  Responses: {len(parser.http_responses)}")
    print(f"\n  --- Methods ---")
    for method, count in method_stats.most_common():
        print(f"    {method:<10} {count:>6}")

    print(f"\n  --- Status Codes ---")
    for code, count in status_stats.most_common():
        print(f"    {code:<10} {count:>6}")

    print(f"\n  --- Top Hosts ---")
    for host, count in host_stats.most_common(10):
        print(f"    {host[:50]:<50} {count:>6}")

    print(f"\n  --- Top User Agents ---")
    for ua, count in ua_stats.most_common(10):
        print(f"    {ua[:50]:<50} {count:>6}")

    print(f"\n  --- Content Types (Responses) ---")
    for ct, count in content_stats.most_common(10):
        print(f"    {ct[:40]:<40} {count:>6}")

    suspicious = []
    for req in parser.http_requests:
        reasons = parser.is_suspicious_request(req)
        if reasons:
            suspicious.append({
                'method': req['method'],
                'url': req['url'],
                'host': req.get('host', ''),
                'user_agent': req.get('user_agent', '')[:50],
                'reasons': reasons,
            })

    print(f"\n  --- Suspicious Requests ({len(suspicious)}) ---")
    for s in suspicious:
        print(f"    [{s['method']}] {s['url'][:80]}")
        for reason in s['reasons']:
            print(f"      -> {reason}")

    report = {
        'summary': {
            'total_packets': len(parser.packets),
            'http_requests': len(parser.http_requests),
            'http_responses': len(parser.http_responses),
            'suspicious_requests': len(suspicious),
        },
        'methods': dict(method_stats.most_common()),
        'status_codes': dict(status_stats.most_common()),
        'hosts': dict(host_stats.most_common(20)),
        'user_agents': dict(ua_stats.most_common(20)),
        'content_types': dict(content_stats.most_common(20)),
        'suspicious': suspicious,
        'all_requests': [
            {'method': r['method'], 'url': r['url'], 'host': r.get('host', ''),
             'user_agent': r.get('user_agent', '')[:50]}
            for r in parser.http_requests
        ],
    }

    return report


def main():
    if len(sys.argv) < 2 or sys.argv[1] in ('-h', '--help'):
        print("=== HTTP Traffic Analyzer ===")
        print("Analyze HTTP traffic from pcap files.")
        print("Usage: python http_traffic_analyzer.py <pcap_file> [output_json]")
        return

    pcap_path = sys.argv[1]
    if not os.path.exists(pcap_path):
        print(f"Error: File not found: {pcap_path}")
        sys.exit(1)

    print("=== HTTP Traffic Analyzer ===")
    parser = analyze_pcap(pcap_path)
    if parser is None:
        sys.exit(1)

    report = generate_report(parser)

    output_path = sys.argv[2] if len(sys.argv) > 2 else pcap_path.rsplit('.', 1)[0] + '_http_report.json'
    with open(output_path, 'w') as f:
        json.dump(report, f, indent=2, default=str)

    print(f"\n  JSON report saved: {output_path}")


if __name__ == '__main__':
    main()
