#!/usr/bin/env python3
"""
File Integrity Monitor (FIM).

Scan a directory tree, compute SHA-256 hashes for all files, store baseline
in JSON. Compare current state to baseline on subsequent runs. Report added,
deleted, modified files. Optional watch mode using watchdog (or polling).

Dependencies:
  - pip install watchdog (optional, for real-time monitoring)
  - standard library: hashlib, json, argparse, time, threading
"""

import argparse
import hashlib
import json
import os
import sys
import time
import threading
from pathlib import Path
from datetime import datetime, timezone


try:
    from watchdog.observers import Observer
    from watchdog.events import FileSystemEventHandler
    HAS_WATCHDOG = True
except ImportError:
    HAS_WATCHDOG = False


HASH_BLOCK_SIZE = 65536


def file_hash(path: Path) -> str:
    h = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            while True:
                block = f.read(HASH_BLOCK_SIZE)
                if not block:
                    break
                h.update(block)
        return h.hexdigest()
    except (PermissionError, OSError) as e:
        return f"[error: {e}]"


IGNORE_DIRS = {".git", "__pycache__", "node_modules", ".svn", ".hg", ".venv",
               "venv", ".opencode", ".idea", ".vscode", "bin", "obj",
               "build", "dist", ".next", "target", "vendor"}

IGNORE_FILES = {".DS_Store", "Thumbs.db", "desktop.ini"}


def scan_directory(directory: Path, ignore_dirs: set = None, ignore_files: set = None) -> dict:
    if ignore_dirs is None:
        ignore_dirs = IGNORE_DIRS
    if ignore_files is None:
        ignore_files = IGNORE_FILES

    manifest = {}
    for root, dirs, files in os.walk(directory):
        dirs[:] = [d for d in dirs if d not in ignore_dirs]
        for fname in files:
            if fname in ignore_files:
                continue
            fpath = Path(root) / fname
            try:
                rel_path = str(fpath.relative_to(directory))
            except ValueError:
                rel_path = str(fpath)
            manifest[rel_path] = file_hash(fpath)
    return manifest


def save_baseline(baseline: dict, path: Path):
    data = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "files": baseline,
    }
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")


def load_baseline(path: Path) -> dict:
    if not path.exists():
        return {}
    data = json.loads(path.read_text(encoding="utf-8"))
    return data.get("files", {})


def compare_baselines(current: dict, baseline: dict) -> dict:
    result = {
        "added": [],
        "removed": [],
        "modified": [],
        "unchanged": 0,
    }
    current_set = set(current.keys())
    baseline_set = set(baseline.keys())

    result["added"] = sorted(current_set - baseline_set)
    result["removed"] = sorted(baseline_set - current_set)

    for f in sorted(current_set & baseline_set):
        if current[f] != baseline[f]:
            result["modified"].append(f)
        else:
            result["unchanged"] += 1

    return result


def print_scan_results(result: dict, elapsed: float):
    print(f"\n{'='*60}")
    print(f"  File Integrity Monitor - Scan Results")
    print(f"{'='*60}")
    print(f"  Total: {len(result['added']) + len(result['removed']) + len(result['modified']) + result['unchanged']} files")
    print(f"  Added:    {len(result['added']):5d}")
    print(f"  Removed:  {len(result['removed']):5d}")
    print(f"  Modified: {len(result['modified']):5d}")
    print(f"  Unchanged:{result['unchanged']:5d}")
    print(f"  Time:     {elapsed:.2f}s")
    print(f"{'='*60}")

    if result["added"]:
        print(f"\n  [+] Added files ({len(result['added'])}):")
        for f in result["added"][:20]:
            print(f"    + {f}")
        if len(result["added"]) > 20:
            print(f"    ... and {len(result['added']) - 20} more")

    if result["removed"]:
        print(f"\n  [-] Removed files ({len(result['removed'])}):")
        for f in result["removed"][:20]:
            print(f"    - {f}")
        if len(result["removed"]) > 20:
            print(f"    ... and {len(result['removed']) - 20} more")

    if result["modified"]:
        print(f"\n  [~] Modified files ({len(result['modified'])}):")
        for f in result["modified"][:20]:
            print(f"    ~ {f}")
        if len(result["modified"]) > 20:
            print(f"    ... and {len(result['modified']) - 20} more")

    print(f"\n{'='*60}\n")


def run_scan(args):
    target = Path(args.directory).resolve()
    if not target.is_dir():
        print(f"[!] Directory not found: {target}")
        sys.exit(1)

    baseline_file = Path(args.baseline)

    print(f"[*] Scanning: {target}")
    start = time.time()
    current = scan_directory(target)
    elapsed = time.time() - start

    if args.init:
        save_baseline(current, baseline_file)
        print(f"[+] Baseline saved ({len(current)} files) -> {baseline_file}")
        return

    baseline = load_baseline(baseline_file)
    if not baseline:
        print("[!] No baseline found. Use --init to create one.")
        sys.exit(1)

    result = compare_baselines(current, baseline)

    if args.json or args.output:
        output_data = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "directory": str(target),
            "elapsed_seconds": round(elapsed, 3),
            **result,
        }
        output = json.dumps(output_data, indent=2)
        if args.output:
            Path(args.output).write_text(output, encoding="utf-8")
            print(f"[+] Results saved to {args.output}")
        else:
            print(output)
    else:
        print_scan_results(result, elapsed)

    return current, baseline


class FimEventHandler(FileSystemEventHandler):
    def __init__(self, callback):
        super().__init__()
        self.callback = callback

    def on_any_event(self, event):
        if event.is_directory:
            return
        src = event.src_path
        for ign in IGNORE_DIRS:
            if ign in src.split(os.sep):
                return
        for ign in IGNORE_FILES:
            if src.endswith(ign):
                return
        self.callback(event)


def run_watch(args):
    if not HAS_WATCHDOG:
        print("[!] watchdog not installed. Falling back to polling mode.")
        run_watch_polling(args)
        return

    target = Path(args.directory).resolve()
    if not target.is_dir():
        print(f"[!] Directory not found: {target}")
        sys.exit(1)

    print(f"[*] Watch mode enabled on: {target}")
    print("[*] Press Ctrl+C to stop")

    baseline_file = Path(args.baseline)
    baseline = load_baseline(baseline_file)

    def on_change(event):
        nonlocal baseline
        current = scan_directory(target)
        result = compare_baselines(current, baseline)
        ts = datetime.now(timezone.utc).strftime("%H:%M:%S")
        for f in result["added"]:
            print(f"[{ts}] [+] ADDED    {f}")
        for f in result["removed"]:
            print(f"[{ts}] [-] REMOVED  {f}")
        for f in result["modified"]:
            print(f"[{ts}] [~] MODIFIED {f}")
        baseline = current
        save_baseline(baseline, baseline_file)

    event_handler = FimEventHandler(on_change)
    observer = Observer()
    observer.schedule(event_handler, str(target), recursive=True)
    observer.start()

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        observer.stop()
    observer.join()
    print("\n[*] Watch stopped.")


def run_watch_polling(args):
    target = Path(args.directory).resolve()
    baseline_file = Path(args.baseline)
    baseline = load_baseline(baseline_file)
    interval = args.interval or 10

    print(f"[*] Polling watch mode (interval={interval}s) on: {target}")
    print("[*] Press Ctrl+C to stop")

    try:
        while True:
            current = scan_directory(target)
            if baseline:
                result = compare_baselines(current, baseline)
                ts = datetime.now(timezone.utc).strftime("%H:%M:%S")
                for f in result["added"]:
                    print(f"[{ts}] [+] ADDED    {f}")
                for f in result["removed"]:
                    print(f"[{ts}] [-] REMOVED  {f}")
                for f in result["modified"]:
                    print(f"[{ts}] [~] MODIFIED {f}")
            baseline = current
            save_baseline(baseline, baseline_file)
            time.sleep(interval)
    except KeyboardInterrupt:
        print("\n[*] Polling stopped.")


def main():
    parser = argparse.ArgumentParser(
        description="File Integrity Monitor"
    )
    parser.add_argument("directory", nargs="?", default=".",
                        help="Directory to monitor")
    parser.add_argument("--init", action="store_true",
                        help="Initialize baseline (scan + save, no comparison)")
    parser.add_argument("--baseline", "-b", type=str, default="fim_baseline.json",
                        help="Baseline file path (default: fim_baseline.json)")
    parser.add_argument("--watch", "-w", action="store_true",
                        help="Watch mode - monitor for real-time changes")
    parser.add_argument("--interval", type=int, default=None,
                        help="Polling interval in seconds (default: 10, for polling fallback)")
    parser.add_argument("--json", "-j", action="store_true",
                        help="Output JSON")
    parser.add_argument("--output", "-o", type=str, default=None,
                        help="Save output to file")
    args = parser.parse_args()

    if args.watch:
        run_watch(args)
    else:
        run_scan(args)


if __name__ == "__main__":
    main()
