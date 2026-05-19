#!/usr/bin/env python3
"""
Log Aggregation Tool.

Collect and aggregate logs from multiple sources: Windows Event Log, syslog
files, application logs, IIS logs. Parse each log format, normalize to a
common schema (timestamp, source, severity, message). Filter, search,
deduplicate. Output unified JSON. Support real-time tail mode.

Dependencies:
  - pip install python-dateutil (optional, for flexible date parsing)
  - Windows: pywin32 (optional, for Windows Event Log)
  - standard library: json, argparse, re, csv, time
"""

import argparse
import csv
import json
import os
import re
import sys
import time
from collections import OrderedDict
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

try:
    from dateutil import parser as dateparser
    HAS_DATEUTIL = True
except ImportError:
    HAS_DATEUTIL = False

try:
    import win32evtlog
    HAS_WINEVT = True
except ImportError:
    HAS_WINEVT = False


SEVERITY_MAP = {
    "emerg": "CRITICAL", "alert": "CRITICAL", "crit": "CRITICAL", "critical": "CRITICAL",
    "error": "ERROR", "err": "ERROR",
    "warning": "WARNING", "warn": "WARNING",
    "notice": "INFO", "info": "INFO",
    "debug": "DEBUG", "trace": "DEBUG",
    "1": "CRITICAL", "2": "CRITICAL", "3": "ERROR",
    "4": "WARNING", "5": "NOTICE", "6": "INFO", "7": "DEBUG",
}

SYSLOG_PATTERN = re.compile(
    r'(?:<(\d+)>)?'
    r'(\w{3}\s+\d+\s+\d+:\d+:\d+|\d{4}[-/]\d{2}[-/]\d{2}[T ]\d{2}:\d{2}:\d{2})'
    r'(?:\.\d+)?(?:[+-]\d{2}:?\d{2})?\s+'
    r'(\S+)\s+'
    r'(\S+?(?:\[\d+\])?)\s*'
    r'[:-]\s*(.*)'
)

IIS_PATTERN = re.compile(
    r'(\d{4}[-/]\d{2}[-/]\d{2})\s+'
    r'(\d{2}:\d{2}:\d{2})\s+'
    r'(\S+)\s+'
    r'(\S+)\s+'
    r'(\S+)\s+'
    r'(\S+)\s+'
    r'(\d+)\s+'
    r'(\d+)\s+'
    r'(\d+)\s+'
    r'(\d+)\s+'
    r'(\S+)'
)

COMMON_TIMESTAMPS = [
    # ISO 8601
    re.compile(r'\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?'),
    # Syslog style: "Jan 15 10:30:45"
    re.compile(r'\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}'),
    # IIS: "2024-01-15 10:30:45"
    re.compile(r'\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}'),
    # Unambiguous: "01/15/2024 10:30:45"
    re.compile(r'\d{2}/\d{2}/\d{4}\s+\d{2}:\d{2}:\d{2}'),
]

LogEntry = OrderedDict


def parse_timestamp(ts_str: str) -> str:
    if not ts_str:
        return datetime.now(timezone.utc).isoformat()
    try:
        if HAS_DATEUTIL:
            dt = dateparser.parse(ts_str)
            if dt:
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                return dt.isoformat()
        else:
            for fmt in [
                "%Y-%m-%dT%H:%M:%S",
                "%Y-%m-%dT%H:%M:%S.%f",
                "%Y-%m-%dT%H:%M:%S%z",
                "%Y-%m-%dT%H:%M:%S.%f%z",
                "%Y-%m-%d %H:%M:%S",
                "%Y-%m-%d %H:%M:%S.%f",
                "%b %d %H:%M:%S",
                "%m/%d/%Y %H:%M:%S",
                "%d/%b/%Y:%H:%M:%S",
            ]:
                try:
                    dt = datetime.strptime(ts_str, fmt)
                    return dt.replace(tzinfo=timezone.utc).isoformat()
                except ValueError:
                    continue
    except Exception:
        pass
    return ts_str


def parse_severity(raw: str, level: Optional[str] = None) -> str:
    if level:
        return SEVERITY_MAP.get(level.lower(), level.upper() if level else "INFO")
    return "INFO"


def parse_syslog_line(line: str) -> Optional[LogEntry]:
    m = SYSLOG_PATTERN.match(line.strip())
    if not m:
        return None
    prio, ts, host, proc, msg = m.groups()
    entry = LogEntry()
    entry["timestamp"] = parse_timestamp(ts)
    entry["source"] = "syslog"
    entry["host"] = host
    entry["process"] = proc
    entry["severity"] = parse_severity(proc)
    entry["message"] = msg.strip()
    entry["raw"] = line.rstrip()
    return entry


def parse_iis_line(line: str) -> Optional[LogEntry]:
    if line.startswith("#") or line.startswith("//") or not line.strip():
        return None
    m = IIS_PATTERN.match(line.strip())
    if not m:
        return None
    date, time_str, cs_uri_stem, cs_uri_query, cs_method, cs_user_agent, \
        sc_status, sc_substatus, sc_win32_status, time_taken, cs_host = m.groups()

    entry = LogEntry()
    entry["timestamp"] = parse_timestamp(f"{date} {time_str}")
    entry["source"] = "iis"
    entry["severity"] = "ERROR" if int(sc_status) >= 400 else "INFO"
    entry["message"] = f"{cs_method} {cs_uri_stem} -> {sc_status} ({time_taken}ms)"
    entry["uri_stem"] = cs_uri_stem
    entry["uri_query"] = cs_uri_query
    entry["method"] = cs_method
    entry["status"] = int(sc_status)
    entry["time_taken_ms"] = int(time_taken)
    entry["host"] = cs_host
    entry["raw"] = line.rstrip()
    return entry


def parse_json_line(line: str) -> Optional[LogEntry]:
    try:
        data = json.loads(line)
        if isinstance(data, dict):
            entry = LogEntry()
            entry["timestamp"] = parse_timestamp(
                str(data.get("timestamp", data.get("time", data.get("@timestamp", ""))))
            )
            entry["source"] = str(data.get("source", data.get("logger", data.get("app", "json"))))
            entry["severity"] = parse_severity("", data.get("level", data.get("severity", data.get("loglevel", ""))))
            entry["message"] = str(data.get("message", data.get("msg", data.get("log", line))))
            entry["raw"] = line.rstrip()
            for k, v in data.items():
                if k not in entry:
                    entry[k] = v
            return entry
    except json.JSONDecodeError:
        pass
    return None


def parse_winevt(source: str, log_type: str = "System", max_events: int = 1000) -> list:
    if not HAS_WINEVT:
        return [LogEntry([
            ("timestamp", datetime.now(timezone.utc).isoformat()),
            ("source", "windows_event_log"),
            ("severity", "ERROR"),
            ("message", "pywin32 not available for Windows Event Log access"),
        ])]
    entries = []
    try:
        hand = win32evtlog.OpenEventLog(source, log_type)
        flags = win32evtlog.EVENTLOG_BACKWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ
        events = win32evtlog.ReadEventLog(hand, flags, 0)
        count = 0
        for ev in events:
            if count >= max_events:
                break
            entry = LogEntry()
            entry["timestamp"] = parse_timestamp(str(ev.TimeGenerated))
            entry["source"] = f"windows_event_log/{log_type}"
            entry["event_id"] = ev.EventID
            entry["event_category"] = ev.EventCategory
            entry["event_type"] = ev.EventType
            severity_map = {
                win32evtlog.EVENTLOG_ERROR_TYPE: "ERROR",
                win32evtlog.EVENTLOG_WARNING_TYPE: "WARNING",
                win32evtlog.EVENTLOG_INFORMATION_TYPE: "INFO",
                win32evtlog.EVENTLOG_AUDIT_SUCCESS: "INFO",
                win32evtlog.EVENTLOG_AUDIT_FAILURE: "ERROR",
            }
            entry["severity"] = severity_map.get(ev.EventType, "INFO")
            entry["message"] = str(ev.StringInserts) if ev.StringInserts else str(ev)
            entry["raw"] = str(ev)
            entries.append(entry)
            count += 1
        win32evtlog.CloseEventLog(hand)
    except Exception as e:
        entries.append(LogEntry([
            ("timestamp", datetime.now(timezone.utc).isoformat()),
            ("source", "windows_event_log"),
            ("severity", "ERROR"),
            ("message", f"Failed to read event log: {e}"),
        ]))
    return entries


def parse_generic_text(line: str, source_name: str = "text") -> Optional[LogEntry]:
    line = line.strip()
    if not line:
        return None

    entry = LogEntry()
    entry["source"] = source_name

    # Try to extract timestamp
    ts = ""
    for pattern in COMMON_TIMESTAMPS:
        m = pattern.search(line)
        if m:
            ts = m.group()
            break
    entry["timestamp"] = parse_timestamp(ts) if ts else datetime.now(timezone.utc).isoformat()

    # Try to detect severity
    severity = "INFO"
    severity_match = re.search(
        r'\b(CRITICAL|ERROR|WARNING|INFO|DEBUG|TRACE|FATAL|WARN|ERR|NOTICE)\b',
        line, re.I
    )
    if severity_match:
        severity = parse_severity("", severity_match.group(1))
    entry["severity"] = severity
    entry["message"] = line[:1024]
    entry["raw"] = line
    return entry


def parse_log_file(path: Path) -> list:
    entries = []
    suffix = path.suffix.lower()

    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            lines = f.readlines()
    except Exception as e:
        return [LogEntry([
            ("timestamp", datetime.now(timezone.utc).isoformat()),
            ("source", str(path)),
            ("severity", "ERROR"),
            ("message", f"Cannot read file: {e}"),
        ])]

    if suffix == ".json" or suffix == ".jsonl":
        for line in lines:
            entry = parse_json_line(line)
            if entry:
                entries.append(entry)
    elif path.name.startswith("u_ex") or "iis" in suffix or "log" in str(path).lower():
        in_fields = False
        fields = []
        for line in lines:
            if line.startswith("#Fields:"):
                in_fields = True
                fields = re.split(r'\s+', line.strip().replace("#Fields: ", ""))
                continue
            if line.startswith("#"):
                continue
            if in_fields and fields:
                parts = re.split(r'\s+', line.strip(), maxsplit=len(fields)-1)
                if len(parts) == len(fields):
                    entry = LogEntry()
                    entry["timestamp"] = parse_timestamp(parts[0])
                    entry["source"] = str(path)
                    entry["severity"] = "INFO"
                    data = dict(zip(fields, parts))
                    entry["message"] = str(data)
                    entry["raw"] = line.rstrip()
                    entries.append(entry)
                continue
            entry = parse_iis_line(line)
            if entry:
                entry["source"] = str(path)
                entries.append(entry)
            else:
                entry = parse_generic_text(line, str(path))
                if entry:
                    entries.append(entry)
    else:
        for line in lines:
            entry = parse_syslog_line(line)
            if not entry:
                entry = parse_generic_text(line, str(path))
            if entry:
                entries.append(entry)

    return entries


def deduplicate(entries: list) -> list:
    seen = set()
    unique = []
    for e in entries:
        key = (e.get("timestamp", ""), e.get("message", ""), e.get("source", ""))
        if key not in seen:
            seen.add(key)
            unique.append(e)
    return unique


def filter_entries(entries: list, severity: str = None, search: str = None,
                   source: str = None, after: str = None, before: str = None,
                   max_results: int = None) -> list:
    result = entries

    if severity:
        result = [e for e in result if e.get("severity", "").upper() == severity.upper()]
    if source:
        result = [e for e in result if source.lower() in e.get("source", "").lower()]
    if search:
        result = [e for e in result if search.lower() in e.get("message", "").lower()]
    if after:
        result = [e for e in result if e.get("timestamp", "") >= after]
    if before:
        result = [e for e in result if e.get("timestamp", "") <= before]
    if max_results:
        result = result[:max_results]

    return result


def follow_file(path: Path, callback):
    """Tail a file in real-time."""
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            f.seek(0, os.SEEK_END)
            while True:
                line = f.readline()
                if line:
                    for parser in [parse_syslog_line, parse_json_line, parse_generic_text]:
                        entry = parser(line)
                        if entry:
                            callback(entry)
                            break
                else:
                    time.sleep(0.5)
    except KeyboardInterrupt:
        pass
    except Exception as e:
        print(f"[!] Follow error {path}: {e}")


def print_entries(entries: list):
    print(f"\n{'='*60}")
    print(f"  Log Entries: {len(entries)}")
    print(f"{'='*60}")
    for i, e in enumerate(entries, 1):
        ts = e.get("timestamp", "?")[:23]
        src = e.get("source", "?")[:30]
        sev = e.get("severity", "?")[:7]
        msg = e.get("message", "")[:90]
        print(f"  [{ts}] [{sev:7s}] [{src:30s}] {msg}")
        if i >= 200:
            print(f"  ... and {len(entries) - 200} more entries")
            break
    print(f"{'='*60}\n")


def main():
    parser = argparse.ArgumentParser(
        description="Log Aggregation Tool"
    )
    parser.add_argument("sources", nargs="*",
                        help="Log files, directories, or 'winevt:System' for Windows Event Log")
    parser.add_argument("--directory", "-d", type=str, default=None,
                        help="Scan a directory for log files (*.log, *.txt, *.json)")
    parser.add_argument("--recursive", "-r", action="store_true",
                        help="Recurse into subdirectories")
    parser.add_argument("--follow", "-f", action="store_true",
                        help="Follow/tail mode for files")
    parser.add_argument("--severity", "-s", type=str, default=None,
                        help="Filter by severity (CRITICAL, ERROR, WARNING, INFO, DEBUG)")
    parser.add_argument("--search", type=str, default=None,
                        help="Search term in message")
    parser.add_argument("--source-filter", type=str, default=None,
                        help="Filter by source")
    parser.add_argument("--after", type=str, default=None,
                        help="Only entries after this timestamp")
    parser.add_argument("--before", type=str, default=None,
                        help="Only entries before this timestamp")
    parser.add_argument("--max", type=int, default=None,
                        help="Maximum number of entries to output")
    parser.add_argument("--dedup", action="store_true",
                        help="Deduplicate entries")
    parser.add_argument("--json", "-j", action="store_true",
                        help="Output as JSON")
    parser.add_argument("--output", "-o", type=str, default=None,
                        help="Save output to JSON file")
    args = parser.parse_args()

    all_entries = []

    # Collect source paths
    source_paths = list(args.sources)

    if args.directory:
        dir_path = Path(args.directory)
        if dir_path.is_dir():
            pattern = "**/*" if args.recursive else "*"
            for f in dir_path.glob(pattern):
                if f.is_file() and f.suffix.lower() in (".log", ".txt", ".json", ".jsonl"):
                    source_paths.append(str(f))

    if not source_paths:
        # Default: try to read from stdin
        if not sys.stdin.isatty():
            print("[*] Reading from stdin...", file=sys.stderr)
            for line in sys.stdin:
                entry = parse_generic_text(line, "stdin")
                if entry:
                    all_entries.append(entry)
        else:
            print("[!] No sources specified. Provide file paths or use --directory.")
            sys.exit(1)

    # Process each source
    for src in source_paths:
        if src.startswith("winevt:"):
            log_type = src.split(":", 1)[1] if ":" in src else "System"
            if not HAS_WINEVT:
                print(f"[!] pywin32 required for Windows Event Log access", file=sys.stderr)
                continue
            print(f"[*] Reading Windows Event Log: {log_type}", file=sys.stderr)
            entries = parse_winevt(".", log_type)
            all_entries.extend(entries)
            continue

        path = Path(src)
        if not path.exists():
            print(f"[!] Source not found: {path}", file=sys.stderr)
            continue

        if args.follow:
            print(f"[*] Following: {path}", file=sys.stderr)
            print("[*] Press Ctrl+C to stop", file=sys.stderr)

            def output_entry(entry):
                ts = entry.get("timestamp", "?")[:23]
                sev = entry.get("severity", "?")[:7]
                msg = entry.get("message", "")[:120]
                if args.json:
                    print(json.dumps(entry, default=str))
                else:
                    print(f"[{ts}] [{sev}] {msg}")

            follow_file(path, output_entry)
            return

        if path.is_dir():
            pattern = "**/*" if args.recursive else "*"
            for f in sorted(path.rglob("*") if args.recursive else path.glob("*")):
                if f.is_file():
                    print(f"[*] Parsing: {f}", file=sys.stderr)
                    all_entries.extend(parse_log_file(f))
        else:
            print(f"[*] Parsing: {path}", file=sys.stderr)
            all_entries.extend(parse_log_file(path))

    # Deduplicate
    if args.dedup:
        before = len(all_entries)
        all_entries = deduplicate(all_entries)
        removed = before - len(all_entries)
        if removed:
            print(f"[*] Removed {removed} duplicates", file=sys.stderr)

    # Apply filters
    all_entries = filter_entries(
        all_entries,
        severity=args.severity,
        search=args.search,
        source=args.source_filter,
        after=args.after,
        before=args.before,
        max_results=args.max,
    )

    # Sort by timestamp
    all_entries.sort(key=lambda e: e.get("timestamp", ""))

    # Output
    if args.json or args.output:
        output = json.dumps(all_entries, indent=2, default=str)
        if args.output:
            Path(args.output).write_text(output, encoding="utf-8")
            print(f"[+] Output saved to {args.output}", file=sys.stderr)
        else:
            print(output)
    else:
        print_entries(all_entries)


if __name__ == "__main__":
    main()
