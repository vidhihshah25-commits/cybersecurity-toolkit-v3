#!/usr/bin/env python3
"""
TCP/UDP Port Monitoring Tool.

Scan specified ports on target hosts at configurable intervals. Track port
state changes (open -> closed, closed -> open). Log all state transitions
with timestamps. Multi-host support. Export historical state data as CSV.

Dependencies:
  - standard library only (socket, csv, json, argparse, threading, time)
"""

import argparse
import csv
import json
import os
import socket
import sys
import time
import threading
from datetime import datetime, timezone
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor, as_completed


PORT_STATE_OPEN = "open"
PORT_STATE_CLOSED = "closed"
PORT_STATE_FILTERED = "filtered"
PORT_STATE_ERROR = "error"


def check_tcp_port(host: str, port: int, timeout: float) -> str:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        result = s.connect_ex((host, port))
        s.close()
        if result == 0:
            return PORT_STATE_OPEN
        return PORT_STATE_CLOSED
    except socket.gaierror:
        return PORT_STATE_ERROR
    except Exception:
        return PORT_STATE_FILTERED


def check_udp_port(host: str, port: int, timeout: float) -> str:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(timeout)
        s.sendto(b"", (host, port))
        try:
            _, _ = s.recvfrom(1024)
            s.close()
            return PORT_STATE_OPEN
        except socket.timeout:
            s.close()
            return PORT_STATE_OPEN
        except ConnectionResetError:
            s.close()
            return PORT_STATE_CLOSED
        except Exception:
            s.close()
            return PORT_STATE_FILTERED
    except Exception:
        return PORT_STATE_ERROR


def scan_ports(host: str, ports: list, proto: str, timeout: float,
               max_threads: int) -> list:
    results = []
    check_fn = check_tcp_port if proto == "tcp" else check_udp_port

    with ThreadPoolExecutor(max_workers=max_threads) as exec:
        fut_map = {exec.submit(check_fn, host, p, timeout): p for p in ports}
        for fut in as_completed(fut_map):
            port = fut_map[fut]
            try:
                state = fut.result()
            except Exception:
                state = PORT_STATE_ERROR
            results.append({"port": port, "protocol": proto, "state": state})

    results.sort(key=lambda x: x["port"])
    return results


class PortMonitor:
    def __init__(self, config: dict):
        self.hosts = config.get("hosts", [])
        self.ports = config.get("ports", [80, 443, 22])
        self.protocol = config.get("protocol", "tcp")
        self.timeout = config.get("timeout", 3.0)
        self.interval = config.get("interval", 60)
        self.max_threads = config.get("threads", 20)
        self.log_file = config.get("log_file", "port_monitor_log.json")
        self.csv_file = config.get("csv_file", "port_monitor_history.csv")
        self.history = self._load_history()
        self._running = False

    def _load_history(self) -> dict:
        history_file = Path(self.log_file)
        if history_file.exists():
            try:
                return json.loads(history_file.read_text(encoding="utf-8"))
            except Exception:
                pass
        return {"transitions": [], "states": {}}

    def _save_history(self):
        Path(self.log_file).write_text(
            json.dumps(self.history, indent=2, default=str), encoding="utf-8"
        )

    def _append_csv(self, timestamp: str, host: str, port: int, proto: str, state: str):
        file_exists = Path(self.csv_file).exists()
        with open(self.csv_file, "a", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            if not file_exists:
                writer.writerow(["timestamp", "host", "port", "protocol", "state"])
            writer.writerow([timestamp, host, port, proto, state])

    def _get_prev_state(self, host: str, port: int, proto: str) -> str:
        key = f"{host}:{port}/{proto}"
        return self.history.get("states", {}).get(key)

    def _set_prev_state(self, host: str, port: int, proto: str, state: str):
        key = f"{host}:{port}/{proto}"
        self.history.setdefault("states", {})[key] = state

    def _log_transition(self, host: str, port: int, proto: str,
                        old_state: str, new_state: str):
        ts = datetime.now(timezone.utc).isoformat()
        entry = {
            "timestamp": ts,
            "host": host,
            "port": port,
            "protocol": proto,
            "old_state": old_state,
            "new_state": new_state,
        }
        self.history.setdefault("transitions", []).append(entry)
        print(f"  [{ts}] {host}:{port}/{proto} {old_state} -> {new_state}")
        self._append_csv(ts, host, port, proto, new_state)

    def scan_once(self) -> list:
        all_results = []
        for host in self.hosts:
            print(f"[*] Scanning {host} ({len(self.ports)} ports {self.protocol})...")
            try:
                ip = socket.gethostbyname(host)
            except socket.gaierror:
                print(f"[!] Cannot resolve host: {host}")
                continue
            raw = scan_ports(host, self.ports, self.protocol, self.timeout,
                             self.max_threads)
            for r in raw:
                prev = self._get_prev_state(host, r["port"], r["protocol"])
                self._set_prev_state(host, r["port"], r["protocol"], r["state"])
                if prev is not None and prev != r["state"]:
                    self._log_transition(host, r["port"], r["protocol"], prev, r["state"])
                r["host"] = host
                r["resolved_ip"] = ip
            all_results.extend(raw)
        self._save_history()
        return all_results

    def run_continuous(self):
        self._running = True
        print(f"[*] Continuous monitoring started (interval={self.interval}s)")
        print(f"[*] Press Ctrl+C to stop")
        print(f"[*] Log file: {self.log_file}")
        print(f"[*] CSV export: {self.csv_file}")
        print()

        try:
            while self._running:
                print(f"\n{'='*60}")
                print(f"  Scan at {datetime.now(timezone.utc).isoformat()}")
                print(f"{'='*60}")
                results = self.scan_once()
                open_count = sum(1 for r in results if r["state"] == PORT_STATE_OPEN)
                print(f"[+] Open ports: {open_count}/{len(results)}")
                self._save_history()
                for i in range(self.interval):
                    if not self._running:
                        break
                    time.sleep(1)
        except KeyboardInterrupt:
            print("\n[*] Monitoring stopped.")
        finally:
            self._running = False
            self._save_history()

    def stop(self):
        self._running = False

    def print_summary(self):
        print(f"\n{'='*60}")
        print(f"  Port Monitor Summary")
        print(f"{'='*60}")
        print(f"  Hosts:         {', '.join(self.hosts)}")
        print(f"  Ports:         {len(self.ports)}")
        print(f"  Protocol:      {self.protocol.upper()}")
        print(f"  Interval:      {self.interval}s")
        print(f"  Log file:      {self.log_file}")
        print(f"  CSV file:      {self.csv_file}")
        transitions = self.history.get("transitions", [])
        print(f"  Transitions:   {len(transitions)}")
        print(f"{'='*60}\n")


def print_scan_results(results: list, elapsed: float):
    print(f"\n{'='*60}")
    print(f"  Port Scan Results")
    print(f"{'='*60}")
    hosts = sorted(set(r["host"] for r in results))
    for host in hosts:
        host_results = [r for r in results if r["host"] == host]
        open_ports = [r for r in host_results if r["state"] == PORT_STATE_OPEN]
        closed = [r for r in host_results if r["state"] == PORT_STATE_CLOSED]
        filtered = [r for r in host_results if r["state"] == PORT_STATE_FILTERED]
        print(f"\n  {host} ({host_results[0].get('resolved_ip', '?')}):")
        print(f"    Open:     {len(open_ports)}")
        print(f"    Closed:   {len(closed)}")
        print(f"    Filtered: {len(filtered)}")
        if open_ports:
            for r in sorted(open_ports, key=lambda x: x["port"]):
                print(f"      OPEN  {r['port']:5d}/{r['protocol'].upper()}")
    print(f"\n  Time: {elapsed:.2f}s")
    print(f"{'='*60}\n")


def main():
    parser = argparse.ArgumentParser(
        description="TCP/UDP Port Monitoring Tool"
    )
    parser.add_argument("hosts", nargs="+",
                        help="Target host(s) (IP or hostname)")
    parser.add_argument("--ports", "-p", type=str,
                        default="21,22,23,25,53,80,110,143,443,445,993,995,1433,1521,2049,3306,3389,5432,5900,8080,8443,27017",
                        help="Comma-separated ports (default: common service ports)")
    parser.add_argument("--protocol", "-P", type=str, choices=["tcp", "udp"],
                        default="tcp",
                        help="Protocol (default: tcp)")
    parser.add_argument("--timeout", type=float, default=3.0,
                        help="Socket timeout (default: 3.0s)")
    parser.add_argument("--interval", "-i", type=int, default=60,
                        help="Monitoring interval in seconds (default: 60)")
    parser.add_argument("--threads", "-t", type=int, default=20,
                        help="Scan threads (default: 20)")
    parser.add_argument("--continuous", "-c", action="store_true",
                        help="Run in continuous monitoring mode")
    parser.add_argument("--log", "-l", type=str, default="port_monitor_log.json",
                        help="JSON log file (default: port_monitor_log.json)")
    parser.add_argument("--csv", type=str, default="port_monitor_history.csv",
                        help="CSV output file (default: port_monitor_history.csv)")
    parser.add_argument("--json", "-j", action="store_true",
                        help="Output last scan as JSON")
    parser.add_argument("--output", "-o", type=str, default=None,
                        help="Save scan output to file")
    parser.add_argument("--show-history", action="store_true",
                        help="Show transition history from log file")
    args = parser.parse_args()

    port_list = []
    for part in args.ports.split(","):
        part = part.strip()
        if "-" in part:
            lo, hi = part.split("-", 1)
            port_list.extend(range(int(lo), int(hi) + 1))
        else:
            port_list.append(int(part))

    config = {
        "hosts": args.hosts,
        "ports": port_list,
        "protocol": args.protocol,
        "timeout": args.timeout,
        "interval": args.interval,
        "threads": args.threads,
        "log_file": args.log,
        "csv_file": args.csv,
    }

    monitor = PortMonitor(config)

    if args.show_history:
        transitions = monitor.history.get("transitions", [])
        print(f"\n{'='*60}")
        print(f"  Port Transition History ({len(transitions)} events)")
        print(f"{'='*60}")
        for t in transitions[-50:]:
            print(f"  [{t['timestamp']}] {t['host']}:{t['port']}/{t['protocol']}  "
                  f"{t['old_state']} -> {t['new_state']}")
        print(f"{'='*60}\n")
        return

    if args.continuous:
        monitor.print_summary()
        monitor.run_continuous()
    else:
        start = time.time()
        results = monitor.scan_once()
        elapsed = time.time() - start

        if args.json or args.output:
            output = json.dumps(results, indent=2)
            if args.output:
                Path(args.output).write_text(output, encoding="utf-8")
                print(f"[+] Results saved to {args.output}")
            else:
                print(output)
        else:
            print_scan_results(results, elapsed)


if __name__ == "__main__":
    main()
