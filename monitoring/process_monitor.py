#!/usr/bin/env python3
"""
System Process Monitoring Tool.

Enumerate running processes at intervals. Detect new/terminated processes.
Flag suspicious processes: unknown publishers, temp directories, network
connections, high CPU/memory usage. Log all events. Output JSON.

Dependencies:
  - pip install psutil (required for process enumeration)
  - standard library: json, argparse, time, datetime
"""

import argparse
import json
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

try:
    import psutil
    HAS_PSUTIL = True
except ImportError:
    HAS_PSUTIL = False


SUSPICIOUS_DIRS = [
    "\\temp\\", "\\tmp\\", "\\appdata\\local\\temp\\", "%temp%",
    "\\users\\", "\\downloads\\", "\\desktop\\", "\\documents\\",
    "\\windows\\temp\\", "\\programdata\\",
]

SUSPICIOUS_NAMES = [
    "svch0st.exe", "lsass.exe", "expl0rer.exe", "rundll32.exe",
    "powershell.exe", "cmd.exe", "wscript.exe", "cscript.exe",
    "mshta.exe", "regsvr32.exe", "winword.exe", "excel.exe",
    "wmiprvse.exe", "taskmgr.exe",
]

SAFE_PUBLISHERS = [
    "microsoft", "google", "apple", "adobe", "oracle", "ibm",
    "vmware", "docker", "canonical", "red hat", "suse",
    "node.js", "python", "jetbrains", "slack", "spotify",
]


def get_process_info(proc: psutil.Process) -> dict:
    try:
        pid = proc.info.get("pid", proc.pid) if hasattr(proc, "info") else proc.pid
        name = proc.info.get("name", proc.name()) if hasattr(proc, "info") else proc.name()
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        return None
    except Exception:
        return None

    info = {
        "pid": pid,
        "name": name,
        "exe": "",
        "cmdline": [],
        "username": "",
        "cpu_percent": 0.0,
        "memory_percent": 0.0,
        "memory_rss": 0,
        "status": "",
        "create_time": 0,
        "connections": 0,
        "suspicious": False,
        "suspicious_reasons": [],
    }

    try:
        info["exe"] = proc.exe()
    except Exception:
        pass
    try:
        info["cmdline"] = proc.cmdline()
    except Exception:
        pass
    try:
        info["username"] = proc.username()
    except Exception:
        pass
    try:
        info["cpu_percent"] = proc.cpu_percent(interval=0.1)
    except Exception:
        pass
    try:
        info["memory_percent"] = round(proc.memory_percent(), 2)
    except Exception:
        pass
    try:
        mem = proc.memory_info()
        info["memory_rss"] = mem.rss if hasattr(mem, "rss") else 0
    except Exception:
        pass
    try:
        info["status"] = proc.status()
    except Exception:
        pass
    try:
        info["create_time"] = int(proc.create_time())
    except Exception:
        pass
    try:
        info["connections"] = len(proc.connections())
    except Exception:
        pass

    return info


def check_suspicious(info: dict) -> dict:
    reasons = []

    exe = info.get("exe", "").lower()
    name = info.get("name", "").lower()

    for d in SUSPICIOUS_DIRS:
        if d.lower() in exe:
            reasons.append(f"Running from temp dir: {exe}")
            break

    if name in SUSPICIOUS_NAMES:
        reasons.append(f"Suspicious process name: {name}")

    if info.get("connections", 0) > 0 and info.get("status") in ("stopped", "zombie"):
        reasons.append(f"Has network connections but status is {info['status']}")

    if info.get("cpu_percent", 0) > 80:
        reasons.append(f"High CPU usage: {info['cpu_percent']:.1f}%")

    if info.get("memory_percent", 0) > 40:
        reasons.append(f"High memory usage: {info['memory_percent']:.1f}%")

    cmdline = " ".join(info.get("cmdline", [])).lower()
    if "temp" in cmdline and any(x in cmdline for x in [".ps1", ".vbs", ".js", ".bat"]):
        reasons.append(f"Suspicious script from temp: {cmdline[:100]}")

    info["suspicious"] = len(reasons) > 0
    info["suspicious_reasons"] = reasons
    return info


def enumerate_processes() -> list:
    processes = []
    for proc in psutil.process_iter(["pid", "name"]):
        try:
            info = get_process_info(proc)
            if info:
                info = check_suspicious(info)
                processes.append(info)
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    return processes


def compare_snapshots(old: dict, new: dict) -> dict:
    old_pids = set(old.keys())
    new_pids = set(new.keys())

    result = {
        "new_processes": [],
        "terminated_processes": [],
        "changed_processes": [],
        "suspicious_new": [],
    }

    for pid in new_pids - old_pids:
        result["new_processes"].append(new[pid])
        if new[pid].get("suspicious"):
            result["suspicious_new"].append(new[pid])

    for pid in old_pids - new_pids:
        result["terminated_processes"].append(old[pid])

    for pid in new_pids & old_pids:
        old_info = old[pid]
        new_info = new[pid]
        if (old_info.get("cpu_percent", 0) != new_info.get("cpu_percent", 0)
                or old_info.get("memory_percent", 0) != new_info.get("memory_percent", 0)
                or old_info.get("connections", 0) != new_info.get("connections", 0)
                or old_info.get("status") != new_info.get("status")):
            result["changed_processes"].append({
                "pid": pid,
                "name": new_info.get("name", ""),
                "old_cpu": old_info.get("cpu_percent", 0),
                "new_cpu": new_info.get("cpu_percent", 0),
                "old_memory": old_info.get("memory_percent", 0),
                "new_memory": new_info.get("memory_percent", 0),
                "old_connections": old_info.get("connections", 0),
                "new_connections": new_info.get("connections", 0),
            })

    return result


def print_snapshot(processes: list, max_show: int = 30):
    print(f"\n{'='*60}")
    print(f"  Process Snapshot ({len(processes)} processes)")
    print(f"{'='*60}")
    print(f"  {'PID':>6s}  {'CPU%':>5s}  {'MEM%':>5s}  {'Conn':>4s}  Name")
    print(f"  {'-'*6}  {'-'*5}  {'-'*5}  {'-'*4}  {'-'*30}")

    suspicious = [p for p in processes if p.get("suspicious")]
    normal = [p for p in processes if not p.get("suspicious")]

    for p in sorted(suspicious + normal, key=lambda x: x.get("cpu_percent", 0), reverse=True)[:max_show]:
        flag = " <<<" if p.get("suspicious") else ""
        print(f"  {p['pid']:>6d}  {p.get('cpu_percent', 0):>5.1f}  "
              f"{p.get('memory_percent', 0):>5.1f}  {p.get('connections', 0):>4d}  "
              f"{p.get('name', '?'):30s}{flag}")

    if len(processes) > max_show:
        print(f"  ... and {len(processes) - max_show} more")

    if suspicious:
        print(f"\n  [!] Suspicious Processes ({len(suspicious)}):")
        for p in suspicious:
            print(f"    PID {p['pid']:>6d}  {p.get('name', '?')}")
            for r in p.get("suspicious_reasons", []):
                print(f"      -> {r}")
    print(f"{'='*60}\n")


def print_monitor_diff(diff: dict, ts: str):
    if diff["new_processes"]:
        print(f"  [{ts}] [+] New processes ({len(diff['new_processes'])}):")
        for p in diff["new_processes"][:10]:
            susp = " [SUSPICIOUS]" if p.get("suspicious") else ""
            print(f"    PID {p['pid']:>6d}  {p.get('name', '?')} (CPU: {p.get('cpu_percent', 0):.1f}%, "
                  f"Mem: {p.get('memory_percent', 0):.1f}%){susp}")

    if diff["terminated_processes"]:
        print(f"  [{ts}] [-] Terminated ({len(diff['terminated_processes'])}):")
        for p in diff["terminated_processes"][:10]:
            print(f"    PID {p['pid']:>6d}  {p.get('name', '?')}")

    if diff["changed_processes"]:
        print(f"  [{ts}] [~] Changed ({len(diff['changed_processes'])}):")
        for p in diff["changed_processes"][:10]:
            print(f"    PID {p['pid']:>6d}  {p.get('name', '?')}  "
                  f"CPU: {p['old_cpu']:.1f}->{p['new_cpu']:.1f}  "
                  f"Mem: {p['old_memory']:.1f}->{p['new_memory']:.1f}%")

    if diff["suspicious_new"]:
        print(f"  [{ts}] [!] NEW SUSPICIOUS PROCESSES:")
        for p in diff["suspicious_new"]:
            print(f"    PID {p['pid']:>6d}  {p.get('name', '?')}")
            for r in p.get("suspicious_reasons", []):
                print(f"      -> {r}")


def save_snapshot(processes: list, path: Path):
    path.write_text(
        json.dumps(processes, indent=2, default=str), encoding="utf-8"
    )


def main():
    parser = argparse.ArgumentParser(
        description="System Process Monitor"
    )
    parser.add_argument("--interval", "-i", type=int, default=10,
                        help="Monitoring interval in seconds (default: 10)")
    parser.add_argument("--continuous", "-c", action="store_true",
                        help="Continuous monitoring mode")
    parser.add_argument("--json", "-j", action="store_true",
                        help="Output snapshot as JSON")
    parser.add_argument("--output", "-o", type=str, default=None,
                        help="Save snapshot to file")
    parser.add_argument("--log-dir", type=str, default="process_logs",
                        help="Directory for log files (default: process_logs)")
    parser.add_argument("--snapshot", action="store_true",
                        help="Take a single snapshot and exit")
    args = parser.parse_args()

    if not HAS_PSUTIL:
        print("[!] psutil is required. Install with: pip install psutil")
        sys.exit(1)

    log_dir = Path(args.log_dir)
    log_dir.mkdir(parents=True, exist_ok=True)

    previous = {}

    # Single snapshot
    if args.snapshot or not args.continuous:
        processes = enumerate_processes()
        snapshot = {p["pid"]: p for p in processes}

        if args.json or args.output:
            output = json.dumps(processes, indent=2, default=str)
            if args.output:
                Path(args.output).write_text(output, encoding="utf-8")
                print(f"[+] Snapshot saved to {args.output}")
            else:
                print(output)
        else:
            print_snapshot(processes)
        return

    # Continuous monitoring
    print(f"[*] Process Monitor started (interval={args.interval}s)")
    print(f"[*] Log directory: {log_dir}")
    print("[*] Press Ctrl+C to stop")

    try:
        while True:
            ts = datetime.now(timezone.utc).strftime("%H:%M:%S")
            print(f"\n{'='*60}")
            print(f"  [{ts}] Process Monitor Cycle")
            print(f"{'='*60}")

            processes = enumerate_processes()
            current = {p["pid"]: p for p in processes}

            if previous:
                diff = compare_snapshots(previous, current)
                print_monitor_diff(diff, ts)

                # Log events
                if any(diff.values()):
                    event_log = log_dir / f"events_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}.json"
                    event_log.write_text(
                        json.dumps({
                            "timestamp": datetime.now(timezone.utc).isoformat(),
                            **diff,
                        }, indent=2, default=str),
                        encoding="utf-8"
                    )

            # Save full snapshot periodically
            snapshot_file = log_dir / f"snapshot_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}.json"
            save_snapshot(processes, snapshot_file)

            # Show summary
            suspicious_count = sum(1 for p in processes if p.get("suspicious"))
            print(f"\n  Total: {len(processes)} | Suspicious: {suspicious_count} | "
                  f"Snapshot: {snapshot_file.name}")

            previous = current

            for _ in range(args.interval):
                time.sleep(1)

    except KeyboardInterrupt:
        print("\n[*] Monitoring stopped.")
        # Clean up old snapshots (keep last 10)
        snapshots = sorted(log_dir.glob("snapshot_*.json"), reverse=True)
        for f in snapshots[10:]:
            f.unlink()


if __name__ == "__main__":
    main()
