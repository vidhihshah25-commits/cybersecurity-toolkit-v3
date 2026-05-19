import sys
import json
import time
import csv
import os
from datetime import datetime
from collections import defaultdict

try:
    import psutil
except ImportError:
    print("Error: psutil not installed. Run: pip install psutil")
    sys.exit(1)


def format_bits(bps):
    if bps >= 1_000_000_000:
        return f"{bps / 1_000_000_000:.2f} Gbps"
    elif bps >= 1_000_000:
        return f"{bps / 1_000_000:.2f} Mbps"
    elif bps >= 1_000:
        return f"{bps / 1_000:.2f} Kbps"
    return f"{bps:.2f} bps"


def format_bytes(b):
    if b >= 1_073_741_824:
        return f"{b / 1_073_741_824:.2f} GiB"
    if b >= 1_048_576:
        return f"{b / 1_048_576:.2f} MiB"
    if b >= 1_024:
        return f"{b / 1_024:.2f} KiB"
    return f"{b} B"


def get_top_processes():
    procs = []
    for proc in psutil.process_iter(['pid', 'name']):
        try:
            io = proc.io_counters()
            if io:
                procs.append({
                    'pid': proc.info['pid'],
                    'name': proc.info['name'] or 'Unknown',
                    'read_bytes': io.read_bytes,
                    'write_bytes': io.write_bytes,
                })
        except (psutil.NoSuchProcess, psutil.AccessDenied, AttributeError):
            pass
    procs.sort(key=lambda x: x['read_bytes'] + x['write_bytes'], reverse=True)
    return procs[:10]


def main():
    if len(sys.argv) > 1 and sys.argv[1] in ('-h', '--help'):
        print("=== Network Bandwidth Monitor ===")
        print("Usage: python network_bandwidth_monitor.py [duration_sec]")
        return

    print("=== Network Bandwidth Monitor ===")
    duration = None
    if len(sys.argv) > 1:
        try:
            duration = int(sys.argv[1])
            print(f"Monitoring for {duration} seconds...")
        except ValueError:
            print(f"Invalid duration: {sys.argv[1]}")
            sys.exit(1)
    else:
        print("Monitoring continuously (Ctrl+C to stop)...")

    counters = psutil.net_io_counters(pernic=True)
    prev = {}
    for name, c in counters.items():
        prev[name] = {
            'sent': c.bytes_sent, 'recv': c.bytes_recv,
            'psent': c.packets_sent, 'precv': c.packets_recv,
            'errin': c.errin, 'errout': c.errout,
            'dropin': c.dropin, 'dropout': c.dropout,
            'time': time.time()
        }

    csv_path = f"bandwidth_{datetime.now():%Y%m%d_%H%M%S}.csv"
    with open(csv_path, 'w', newline='') as f:
        w = csv.writer(f)
        w.writerow(['ts', 'iface', 'dl_mbps', 'ul_mbps',
                     'total_dl_gb', 'total_ul_gb',
                     'err_in', 'err_out', 'drop_in', 'drop_out'])

    results = {'interfaces': {}, 'top_processes': []}
    start = time.time()

    try:
        while True:
            if duration and (time.time() - start) >= duration:
                break
            time.sleep(1)

            cur = psutil.net_io_counters(pernic=True)
            now = time.time()

            print(f"\n{'='*50}")
            print(f"  {datetime.now():%Y-%m-%d %H:%M:%S}")
            print(f"{'='*50}")

            for iface in sorted(cur):
                if iface not in prev:
                    continue
                c, p = cur[iface], prev[iface]
                elapsed = max(now - p['time'], 0.001)

                dl_bps = (c.bytes_recv - p['recv']) * 8 / elapsed
                ul_bps = (c.bytes_sent - p['sent']) * 8 / elapsed
                dl_mbps = dl_bps / 1_000_000
                ul_mbps = ul_bps / 1_000_000

                bar_len = 40
                dl_bar = int(dl_mbps / 10) if dl_mbps < 400 else bar_len
                ul_bar = int(ul_mbps / 10) if ul_mbps < 400 else bar_len
                print(f"  [{iface}]")
                print(f"    DOWN {'#' * min(dl_bar, bar_len):<{bar_len}} {dl_mbps:7.2f} Mbps ({format_bits(dl_bps)})")
                print(f"    UP   {'#' * min(ul_bar, bar_len):<{bar_len}} {ul_mbps:7.2f} Mbps ({format_bits(ul_bps)})")
                print(f"    Total DL: {format_bytes(c.bytes_recv)}  UL: {format_bytes(c.bytes_sent)}")
                print(f"    Err IN:{c.errin-p['errin']} OUT:{c.errout-p['errout']} Drop IN:{c.dropin-p['dropin']} OUT:{c.dropout-p['dropout']}")

                results['interfaces'][iface] = {
                    'dl_mbps': round(dl_mbps, 2),
                    'ul_mbps': round(ul_mbps, 2),
                    'total_dl_bytes': c.bytes_recv,
                    'total_ul_bytes': c.bytes_sent,
                }

                with open(csv_path, 'a', newline='') as f:
                    csv.writer(f).writerow([
                        datetime.now().isoformat(), iface,
                        f"{dl_mbps:.2f}", f"{ul_mbps:.2f}",
                        f"{c.bytes_recv/1_073_741_824:.4f}",
                        f"{c.bytes_sent/1_073_741_824:.4f}",
                        c.errin - p['errin'], c.errout - p['errout'],
                        c.dropin - p['dropin'], c.dropout - p['dropout'],
                    ])

                prev[iface] = {
                    'sent': c.bytes_sent, 'recv': c.bytes_recv,
                    'psent': c.packets_sent, 'precv': c.packets_recv,
                    'errin': c.errin, 'errout': c.errout,
                    'dropin': c.dropin, 'dropout': c.dropout,
                    'time': now,
                }

            top = get_top_processes()
            results['top_processes'] = [
                {'pid': p['pid'], 'name': p['name'],
                 'read_bytes': p['read_bytes'], 'write_bytes': p['write_bytes']}
                for p in top
            ]
            print(f"\n  Top I/O Processes:")
            for i, p in enumerate(top[:5], 1):
                total = format_bytes(p['read_bytes'] + p['write_bytes'])
                print(f"  {i}. PID {p['pid']:>6}  {p['name'][:35]:<35} {total:>10}")

    except KeyboardInterrupt:
        print(f"\n\nStopped. Log: {csv_path}")
    except Exception as e:
        print(f"Error: {e}")
        sys.exit(1)

    json_path = csv_path.replace('.csv', '.json')
    with open(json_path, 'w') as f:
        json.dump(results, f, indent=2, default=str)
    print(f"Report: {json_path}")


if __name__ == '__main__':
    main()
