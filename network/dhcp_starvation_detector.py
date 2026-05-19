import sys
import json
import time
import re
from datetime import datetime
from collections import defaultdict, Counter

try:
    from scapy.all import sniff, IP, UDP, BOOTP, DHCP
    HAVE_SCAPY = True
except ImportError:
    HAVE_SCAPY = False

try:
    import psutil
    HAVE_PSUTIL = True
except ImportError:
    HAVE_PSUTIL = False


DHCPDISCOVER = 1
DHCPOFFER = 2
DHCPREQUEST = 3
DHCPDECLINE = 4
DHCPACK = 5
DHCPNAK = 6
DHCPRELEASE = 7
DHCPINFORM = 8

DHCP_MSG_TYPES = {
    DHCPDISCOVER: 'DISCOVER', DHCPOFFER: 'OFFER',
    DHCPREQUEST: 'REQUEST', DHCPDECLINE: 'DECLINE',
    DHCPACK: 'ACK', DHCPNAK: 'NAK',
    DHCPRELEASE: 'RELEASE', DHCPINFORM: 'INFORM',
}


class DHCPStarvationDetector:
    def __init__(self, discover_threshold=10, window_sec=10, ack_exhaustion_threshold=100):
        self.discover_threshold = discover_threshold
        self.window_sec = window_sec
        self.ack_exhaustion_threshold = ack_exhaustion_threshold
        self.mac_discover_count = Counter()
        self.mac_discover_times = defaultdict(list)
        self.total_discovers = 0
        self.total_acks = 0
        self.alerts = []
        self.packets = []

    def extract_mac(self, packet):
        if BOOTP in packet:
            raw = packet[BOOTP].chaddr[:6]
            return ':'.join(f'{b:02x}' for b in raw)
        return None

    def get_dhcp_msg_type(self, packet):
        if DHCP in packet:
            for opt in packet[DHCP].options:
                if isinstance(opt, tuple) and opt[0] == 'message-type':
                    return opt[1]
        return None

    def handle_packet(self, packet):
        if not (IP in packet and UDP in packet and BOOTP in packet):
            return

        mac = self.extract_mac(packet)
        msg_type = self.get_dhcp_msg_type(packet)
        if mac is None or msg_type is None:
            return

        now = time.time()
        self.packets.append({
            'time': datetime.now().isoformat(),
            'mac': mac,
            'type': DHCP_MSG_TYPES.get(msg_type, str(msg_type)),
            'src': packet[IP].src,
            'dst': packet[IP].dst,
        })

        if msg_type == DHCPDISCOVER:
            self.total_discovers += 1
            self.mac_discover_count[mac] += 1
            self.mac_discover_times[mac].append(now)
            self.mac_discover_times[mac] = [
                t for t in self.mac_discover_times[mac] if now - t <= self.window_sec
            ]

            recent = len(self.mac_discover_times[mac])
            if recent >= self.discover_threshold:
                alert = {
                    'time': datetime.now().isoformat(),
                    'type': 'HIGH_FREQUENCY_DISCOVER',
                    'mac': mac,
                    'count_in_window': recent,
                    'window_sec': self.window_sec,
                    'threshold': self.discover_threshold,
                    'severity': 'CRITICAL' if recent >= self.discover_threshold * 2 else 'WARNING',
                    'message': f"MAC {mac} sent {recent} DHCPDISCOVER in {self.window_sec}s"
                }
                self.alerts.append(alert)
                print(f"  [ALERT] {alert['severity']}: {alert['message']}")

        elif msg_type == DHCPACK:
            self.total_acks += 1

        elif msg_type == DHCPNAK:
            alert = {
                'time': datetime.now().isoformat(),
                'type': 'DHCP_NAK_RECEIVED',
                'mac': mac,
                'severity': 'INFO',
                'message': f"DHCP NAK for MAC {mac}"
            }
            self.alerts.append(alert)

    def check_exhaustion(self):
        if self.total_discovers > 0 and self.total_acks > 0:
            ratio = self.total_discovers / max(self.total_acks, 1)
            if ratio > self.ack_exhaustion_threshold:
                alert = {
                    'time': datetime.now().isoformat(),
                    'type': 'DHCP_ACK_EXHAUSTION',
                    'severity': 'CRITICAL',
                    'total_discovers': self.total_discovers,
                    'total_acks': self.total_acks,
                    'ratio': round(ratio, 2),
                    'threshold': self.ack_exhaustion_threshold,
                    'message': f"ACK exhaustion: DISCOVER/ACK ratio {ratio:.2f} (>{self.ack_exhaustion_threshold})"
                }
                self.alerts.append(alert)
                print(f"  [ALERT] CRITICAL: {alert['message']}")

    def get_stats(self):
        mac_freq = {}
        for mac in self.mac_discover_count:
            mac_freq[mac] = {
                'total_discovers': self.mac_discover_count[mac],
                'recent_in_window': len(self.mac_discover_times.get(mac, [])),
            }

        return {
            'total_packets_captured': len(self.packets),
            'total_dhcp_discovers': self.total_discovers,
            'total_dhcp_acks': self.total_acks,
            'active_macs': len(mac_freq),
            'mac_frequencies': dict(sorted(mac_freq.items(), key=lambda x: x[1]['total_discovers'], reverse=True)[:20]),
            'alerts': self.alerts,
            'alert_count': len(self.alerts),
        }

    def write_json(self, path):
        with open(path, 'w') as f:
            json.dump({
                'summary': self.get_stats(),
                'all_packets': self.packets[-1000:],
            }, f, indent=2, default=str)

    def parse_syslog(self, log_path):
        print(f"  Parsing syslog: {log_path}")
        discover_pattern = re.compile(r'DHCPDISCOVER', re.IGNORECASE)
        ack_pattern = re.compile(r'DHCPACK', re.IGNORECASE)
        nak_pattern = re.compile(r'DHCPNAK', re.IGNORECASE)
        mac_pattern = re.compile(r'([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})')

        discovers = 0
        acks = 0
        naks = 0
        macs = Counter()

        try:
            with open(log_path, 'r', errors='ignore') as f:
                for line in f:
                    if discover_pattern.search(line):
                        discovers += 1
                        m = mac_pattern.search(line)
                        if m:
                            macs[m.group()] += 1
                    if ack_pattern.search(line):
                        acks += 1
                    if nak_pattern.search(line):
                        naks += 1
        except FileNotFoundError:
            print(f"  Log file not found: {log_path}")
            return None
        except Exception as e:
            print(f"  Error reading log: {e}")
            return None

        log_stats = {
            'discovers_in_log': discovers,
            'acks_in_log': acks,
            'naks_in_log': naks,
            'unique_macs_in_log': len(macs),
            'top_macs_in_log': macs.most_common(10),
        }

        if discovers > 0 and acks > 0:
            ratio = discovers / acks
            log_stats['discover_ack_ratio'] = round(ratio, 2)
            if ratio > self.ack_exhaustion_threshold:
                print(f"  [ALERT] Log analysis: DISCOVER/ACK ratio {ratio:.2f} - possible starvation")

        return log_stats


def main():
    if len(sys.argv) > 1 and sys.argv[1] in ('-h', '--help'):
        print("=== DHCP Starvation Detector ===")
        print("Usage:")
        print("  python dhcp_starvation_detector.py live [threshold] [window_sec]")
        print("  python dhcp_starvation_detector.py log <path_to_syslog>")
        print("  python dhcp_starvation_detector.py analyze <pcap_file>")
        print("")
        print("  threshold:  DISCOVER count to trigger alert (default: 10)")
        print("  window_sec: time window in seconds (default: 10)")
        return

    print("=== DHCP Starvation Detector ===")

    if len(sys.argv) < 2:
        print("Error: Specify 'live', 'log', or 'analyze' mode")
        sys.exit(1)

    mode = sys.argv[1]
    threshold = int(sys.argv[2]) if len(sys.argv) > 2 and sys.argv[2].isdigit() else 10
    window = int(sys.argv[3]) if len(sys.argv) > 3 and sys.argv[3].isdigit() else 10

    detector = DHCPStarvationDetector(
        discover_threshold=threshold,
        window_sec=window,
    )

    if mode == 'live':
        if not HAVE_SCAPY:
            print("Error: scapy required for live capture. pip install scapy")
            sys.exit(1)

        iface = sys.argv[4] if len(sys.argv) > 4 else None
        duration = int(sys.argv[5]) if len(sys.argv) > 5 and sys.argv[5].isdigit() else 60

        print(f"  Interface: {iface or 'default'}")
        print(f"  Duration: {duration}s")
        print(f"  Threshold: {threshold} DISCOVERs in {window}s")
        print(f"  Listening for DHCP traffic...")

        def pkt_cb(pkt):
            detector.handle_packet(pkt)
            detector.check_exhaustion()

        sniff(
            iface=iface,
            filter="udp and (port 67 or port 68)",
            prn=pkt_cb,
            timeout=duration,
            store=False,
        )

        stats = detector.get_stats()
        json_path = f"dhcp_starvation_report_{datetime.now():%Y%m%d_%H%M%S}.json"
        detector.write_json(json_path)

        print(f"\n{'='*50}")
        print("  Detection Summary")
        print(f"{'='*50}")
        print(f"  Packets captured: {stats['total_packets_captured']}")
        print(f"  DHCP DISCOVERs:   {stats['total_dhcp_discovers']}")
        print(f"  DHCP ACKs:        {stats['total_dhcp_acks']}")
        print(f"  Unique MACs:      {stats['active_macs']}")
        print(f"  Total alerts:     {stats['alert_count']}")
        print(f"  Report: {json_path}")

    elif mode == 'log':
        if len(sys.argv) < 3:
            print("Error: Specify log file path")
            sys.exit(1)
        log_path = sys.argv[2]
        log_stats = detector.parse_syslog(log_path)
        if log_stats:
            json_path = log_path + '_dhcp_analysis.json'
            with open(json_path, 'w') as f:
                json.dump(log_stats, f, indent=2)
            print(f"\n  Log Analysis:")
            print(f"  DISCOVERs: {log_stats['discovers_in_log']}")
            print(f"  ACKs:      {log_stats['acks_in_log']}")
            print(f"  NAKs:      {log_stats['naks_in_log']}")
            print(f"  Unique MACs: {log_stats['unique_macs_in_log']}")
            if 'discover_ack_ratio' in log_stats:
                print(f"  DISCOVER/ACK Ratio: {log_stats['discover_ack_ratio']}")
            print(f"  Report: {json_path}")

    elif mode == 'analyze':
        if not HAVE_SCAPY:
            print("Error: scapy required for pcap analysis. pip install scapy")
            sys.exit(1)
        if len(sys.argv) < 3:
            print("Error: Specify pcap file path")
            sys.exit(1)

        pcap_path = sys.argv[2]
        print(f"  Analyzing pcap: {pcap_path}")

        try:
            from scapy.all import rdpcap
            packets = rdpcap(pcap_path)
            print(f"  Loaded {len(packets)} packets")
            for pkt in packets:
                detector.handle_packet(pkt)
        except Exception as e:
            print(f"  Error reading pcap: {e}")
            sys.exit(1)

        stats = detector.get_stats()
        json_path = pcap_path.rsplit('.', 1)[0] + '_dhcp_analysis.json'
        detector.write_json(json_path)

        print(f"\n{'='*50}")
        print("  Analysis Summary")
        print(f"{'='*50}")
        for alert in stats['alerts']:
            print(f"  [{alert['severity']}] {alert['message']}")
        print(f"\n  Total alerts: {stats['alert_count']}")
        print(f"  Top MACs by DISCOVER count:")
        for mac, info in list(stats['mac_frequencies'].items())[:10]:
            print(f"    {mac}: {info['total_discovers']} discovers")
        print(f"  Report: {json_path}")

    else:
        print(f"Unknown mode: {mode}. Use 'live', 'log', or 'analyze'")
        sys.exit(1)


if __name__ == '__main__':
    main()
