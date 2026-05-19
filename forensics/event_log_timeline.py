#!/usr/bin/env python3
"""
Event Log Timeline Creator.
Parses .evtx files from a directory, normalizes timestamps,
combines into sorted timeline, outputs CSV and JSON.
Supports filtering by Event ID, severity, source.
"""

import os
import sys
import json
import csv
import glob
from datetime import datetime, timezone
from collections import defaultdict


# Severity level mapping
SEVERITY_MAP = {
    0: "INFO",
    1: "ERROR",
    2: "WARNING",
    3: "INFO",
    4: "VERBOSE",
}


def parse_evtx_binary(filepath):
    """Parse a .evtx file using basic binary structures."""
    events = []
    try:
        with open(filepath, "rb") as f:
            data = f.read()

        # Basic EVTX binary parsing
        # EVTX files use a chunk-based structure with event records

        # Check for the ELF (Event Log File) magic
        elf_magic_check = data[0:4]
        if elf_magic_check in (b"ElfF", b"elfF"):
            pass  # Valid EVTX

        # Parse chunks (each chunk typically starts with 0x0000 or similar)
        chunk_size = 65536  # 64KB typical chunk size
        chunk_offset = 0
        chunks_parsed = 0

        while chunk_offset + 128 < len(data):
            # Check if this looks like a chunk start
            # EVTX chunks start with a 64KB-aligned boundary
            if chunk_offset % chunk_size == 0:
                # Try to parse event records within this chunk
                chunk_data = data[chunk_offset : chunk_offset + chunk_size]
                if len(chunk_data) < 128:
                    break

                # Chunk header
                # First 8 bytes: chunk magic
                chunk_magic = chunk_data[:4]
                if chunk_magic not in (b"ElfC", b"elfc"):
                    chunk_offset += 128  # Skip ahead even if not aligned
                    continue

                # Parse event records from chunk data
                chunk_events, _ = _parse_chunk_events(chunk_data)
                events.extend(chunk_events)
                chunks_parsed += 1

            chunk_offset += chunk_size
            if chunks_parsed > 500:
                break  # Safety limit

    except Exception as e:
        events.append({
            "source_file": str(filepath),
            "error": str(e),
            "EventId": -1,
            "Timestamp": datetime.now(timezone.utc).isoformat(),
            "Level": 0,
            "Provider": "PARSER",
            "Message": f"Parse error: {e}",
        })

    return events


def _parse_chunk_events(chunk_data):
    """Parse event records from a single EVTX chunk."""
    events = []
    offset = 128  # Skip chunk header

    try:
        # Parse event records (variable length)
        while offset + 48 < len(chunk_data):
            # Event record header
            # Magic at offset: 0x2A2A002A for start of event
            event_magic = chunk_data[offset : offset + 4]

            if event_magic != b"\x2A\x2A\x00\x2A":
                # Not an event record start - try to find next alignment
                offset += 8
                continue

            # Event size at offset 4 (4 bytes)
            event_size = struct_unpack_or_default(chunk_data, offset + 4, "<I", 0)
            if event_size < 64 or event_size > 100000:
                offset += 4
                continue

            if offset + event_size > len(chunk_data):
                break

            event_data = chunk_data[offset : offset + event_size]
            event = _parse_single_event(event_data, offset)
            if event:
                events.append(event)

            offset += event_size

            if len(events) >= 100:  # Safety limit per chunk
                break

    except Exception:
        pass

    return events, offset


def struct_unpack_or_default(data, offset, fmt, default=0):
    """Safely unpack struct with default on failure."""
    try:
        size = struct.calcsize(fmt)
        if offset + size <= len(data):
            return struct.unpack_from(fmt, data, offset)[0]
    except Exception:
        pass
    return default


def _parse_single_event(event_data, abs_offset):
    """Parse a single EVTX event record."""
    event = {}

    try:
        # Event size
        event_size = struct_unpack_or_default(event_data, 4, "<I", 0)
        event["EventSize"] = event_size

        # Reserved
        reserved = struct_unpack_or_default(event_data, 8, "<I", 0)

        # Event ID
        event_id = struct_unpack_or_default(event_data, 12, "<I", 0)
        event["EventId"] = event_id

        # Version
        version = struct_unpack_or_default(event_data, 20, "<H", 0)
        event["Version"] = version

        # Level/Severity (byte 24)
        level = event_data[24] if len(event_data) > 24 else 0
        event["Level"] = level
        event["Severity"] = SEVERITY_MAP.get(level, f"LEVEL_{level}")

        # Opcode (byte 25)
        event["Opcode"] = event_data[25] if len(event_data) > 25 else 0

        # Task (2 bytes at 26)
        event["Task"] = struct_unpack_or_default(event_data, 26, "<H", 0)

        # Keywords (8 bytes at 28)
        event["Keywords"] = struct_unpack_or_default(event_data, 28, "<Q", 0)

        # Timestamp (8 bytes at 32) - Windows FILETIME
        ft_raw = struct_unpack_or_default(event_data, 32, "<Q", 0)
        if ft_raw > 0:
            try:
                ft_seconds = ft_raw / 10000000.0
                dt = datetime(1601, 1, 1, tzinfo=timezone.utc) + __import__("datetime").timedelta(seconds=ft_seconds)
                event["Timestamp"] = dt.isoformat()
                event["TimestampUnix"] = dt.timestamp()
            except Exception:
                event["Timestamp"] = str(ft_raw)
                event["TimestampUnix"] = 0
        else:
            event["Timestamp"] = ""
            event["TimestampUnix"] = 0

        # Provider ID (GUID) at offset 40
        if len(event_data) >= 56:
            guid_bytes = event_data[40:56]
            try:
                guid = f"{guid_bytes[0:4].hex()}-{guid_bytes[4:6].hex()}-{guid_bytes[6:8].hex()}-{guid_bytes[8:10].hex()}-{guid_bytes[10:16].hex()}"
                event["ProviderGuid"] = guid
            except Exception:
                event["ProviderGuid"] = ""

        # Try to find the XML/event data portion
        # EVTX stores event data as binary XML
        # We'll extract a text preview from the latter part
        text_start = 56
        if event_size > text_start + 16:
            text_data = event_data[text_start:event_size]
            # Try to find readable strings
            readable = text_data.decode("utf-16-le", errors="replace")
            event["Message"] = readable[:256].strip("\x00").strip()
            if not event["Message"]:
                readable = text_data.decode("utf-8", errors="replace")
                event["Message"] = readable[:256].strip("\x00").strip()

    except Exception as e:
        event["error"] = str(e)

    return event


def parse_evtx_python_evtx(filepath):
    """Try to parse EVTX using python-evtx if available."""
    try:
        import xml.etree.ElementTree as ET
        import subprocess
        result = subprocess.run(
            [sys.executable, "-c",
             "import evtx; print('evtx available')"],
            capture_output=True, text=True, timeout=5
        )
        if "evtx available" not in result.stdout:
            return None

        # Use python-evtx if installed
        from evtx import PyEvtxParser
        parser = PyEvtxParser(str(filepath))
        events = []
        for record in parser.records():
            try:
                xml_data = record.get("data", "")
                event = {
                    "EventId": record.get("event_id", 0),
                    "Timestamp": record.get("timestamp", ""),
                    "source_file": str(filepath),
                }
                # Basic XML parsing
                if xml_data:
                    root = ET.fromstring(xml_data)
                    for elem in root.iter():
                        tag = elem.tag.split("}")[-1]
                        text = (elem.text or "").strip()
                        if text:
                            event[tag] = text
                    event["raw_xml"] = xml_data[:500]
                events.append(event)
            except Exception:
                continue
        return events
    except ImportError:
        return None
    except Exception:
        return None


def collect_evtx_files(directory):
    """Collect all .evtx files from a directory."""
    path = Path(directory) if isinstance(directory, str) else directory
    evtx_files = []
    if path.is_dir():
        evtx_files.extend(path.rglob("*.evtx"))
        evtx_files.extend(path.rglob("*.EVTX"))
    elif path.is_file():
        evtx_files.append(path)
    return sorted(set(evtx_files))


def build_timeline(all_events):
    """Build a sorted timeline from all events."""
    # Sort by timestamp
    valid = [e for e in all_events if e.get("Timestamp")]
    valid.sort(key=lambda x: x.get("TimestampUnix", 0) if isinstance(x.get("TimestampUnix"), (int, float)) else 0)
    return valid


def filter_events(events, event_ids=None, severities=None, sources=None):
    """Filter events by Event ID, severity, or source."""
    filtered = events

    if event_ids:
        event_ids = set(int(x) for x in event_ids)
        filtered = [e for e in filtered if e.get("EventId") in event_ids]

    if severities:
        severities = set(s.upper() for s in severities)
        filtered = [e for e in filtered if e.get("Severity", "").upper() in severities]

    if sources:
        sources = set(str(s).lower() for s in sources)
        filtered = [
            e for e in filtered
            if any(str(e.get("Provider", "")).lower().startswith(s) for s in sources)
            or any(str(e.get(k, "")).lower().startswith(s) for k in ["Provider", "ProviderName"])
            for s in sources
        ]

    return filtered


def export_csv(events, output_path):
    """Export events to CSV."""
    if not events:
        return

    # Collect all keys
    fieldnames = ["Timestamp", "EventId", "Severity", "Level", "Provider", "Message",
                  "ProviderGuid", "Task", "Opcode", "source_file"]
    fieldnames = [f for f in fieldnames if any(f in e for e in events)]

    with open(output_path, "w", newline="", encoding="utf-8-sig") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()
        for event in events:
            row = {k: event.get(k, "") for k in fieldnames}
            writer.writerow(row)
    print(f"  CSV exported: {output_path} ({len(events)} rows)")


def export_json(events, output_path):
    """Export events to JSON."""
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(events, f, indent=2, default=str)
    print(f"  JSON exported: {output_path} ({len(events)} events)")


def main():
    print("=" * 60)
    print("  Event Log Timeline Creator")
    print("=" * 60)

    if len(sys.argv) < 2:
        print("Usage: python event_log_timeline.py <directory_or_file> [--filter options]")
        print("  --eventid <ids>     Filter by Event IDs (comma-separated)")
        print("  --severity <levels> Filter by severity (INFO,ERROR,WARNING,VERBOSE)")
        print("  --source <names>    Filter by provider/source name")
        print("  --output <prefix>   Output file prefix")
        print("\nExamples:")
        print("  python event_log_timeline.py C:\\Windows\\System32\\winevt\\Logs")
        print("  python event_log_timeline.py security.evtx --eventid 4624,4625 --severity INFO")
        sys.exit(1)

    target = sys.argv[1]
    filter_opts = {
        "event_ids": None,
        "severities": None,
        "sources": None,
        "output_prefix": "timeline",
    }

    # Parse optional filter arguments
    i = 2
    while i < len(sys.argv):
        if sys.argv[i] == "--eventid" and i + 1 < len(sys.argv):
            filter_opts["event_ids"] = sys.argv[i + 1].split(",")
            i += 2
        elif sys.argv[i] == "--severity" and i + 1 < len(sys.argv):
            filter_opts["severities"] = sys.argv[i + 1].upper().split(",")
            i += 2
        elif sys.argv[i] == "--source" and i + 1 < len(sys.argv):
            filter_opts["sources"] = sys.argv[i + 1].split(",")
            i += 2
        elif sys.argv[i] == "--output" and i + 1 < len(sys.argv):
            filter_opts["output_prefix"] = sys.argv[i + 1]
            i += 2
        else:
            i += 1

    from pathlib import Path

    evtx_files = collect_evtx_files(target)
    if not evtx_files:
        print(f"[!] No .evtx files found in/at: {target}")
        sys.exit(1)

    print(f"[*] Found {len(evtx_files)} EVTX file(s)")
    print(f"[*] Output prefix: {filter_opts['output_prefix']}")

    if filter_opts["event_ids"]:
        print(f"[*] Filter Event IDs: {filter_opts['event_ids']}")
    if filter_opts["severities"]:
        print(f"[*] Filter Severities: {filter_opts['severities']}")
    if filter_opts["sources"]:
        print(f"[*] Filter Sources: {filter_opts['sources']}")

    all_events = []
    file_stats = {}

    for evtx_file in evtx_files:
        print(f"\n[*] Parsing: {evtx_file}")
        size_mb = evtx_file.stat().st_size / (1024 * 1024)
        print(f"    Size: {size_mb:.1f} MB")

        events = []

        # Try python-evtx first, fall back to binary parser
        pyevtx = parse_evtx_python_evtx(str(evtx_file))
        if pyevtx:
            print(f"    Using python-evtx: {len(pyevtx)} events")
            events.extend(pyevtx)
        else:
            bin_events = parse_evtx_binary(str(evtx_file))
            events.extend(bin_events)

        file_stats[str(evtx_file)] = {
            "size_mb": round(size_mb, 1),
            "events_parsed": len(events),
        }
        all_events.extend(events)

    print(f"\n{'=' * 60}")
    print("  Parse Statistics")
    print(f"{'=' * 60}")
    for fpath, stats in sorted(file_stats.items()):
        print(f"  {Path(fpath).name:50s} {stats['events_parsed']:6d} events  ({stats['size_mb']:.1f} MB)")
    print(f"\n  Total events: {len(all_events)}")

    # Build severity statistics
    sev_counts = defaultdict(int)
    for e in all_events:
        sev = e.get("Severity", "UNKNOWN")
        sev_counts[sev] += 1
    print(f"\n  Severity breakdown:")
    for sev in ["INFO", "WARNING", "ERROR", "VERBOSE", "UNKNOWN"]:
        if sev_counts[sev]:
            print(f"    {sev:8s}: {sev_counts[sev]:5d}")

    # Filter
    if any([filter_opts["event_ids"], filter_opts["severities"], filter_opts["sources"]]):
        all_events = filter_events(
            all_events,
            event_ids=filter_opts["event_ids"],
            severities=filter_opts["severities"],
            sources=filter_opts["sources"],
        )
        print(f"\n  After filtering: {len(all_events)} events")

    # Build timeline
    timeline = build_timeline(all_events)
    print(f"\n  Timeline events (sorted): {len(timeline)}")

    # Preview timeline
    print(f"\n{'=' * 60}")
    print("  Timeline Preview (first 15 events)")
    print(f"{'=' * 60}")
    for event in timeline[:15]:
        ts = event.get("Timestamp", "?")[:26]
        eid = event.get("EventId", "?")
        sev = event.get("Severity", "?")
        msg = event.get("Message", event.get("raw_xml", ""))[:60]
        print(f"  {ts:26s} [{sev:7s}] ID:{eid:<6d} {msg}")
    if len(timeline) > 15:
        print(f"  ... and {len(timeline) - 15} more events")

    # Output
    prefix = filter_opts["output_prefix"]
    csv_path = f"{prefix}.csv"
    json_path = f"{prefix}.json"

    print(f"\n{'=' * 60}")
    print("  Exporting Results")
    print(f"{'=' * 60}")

    try:
        export_csv(timeline, csv_path)
    except Exception as e:
        print(f"  CSV export error: {e}")

    try:
        export_json(timeline, json_path)
    except Exception as e:
        print(f"  JSON export error: {e}")

    # Additional file-level JSON
    summary_path = f"{prefix}_summary.json"
    summary = {
        "parser": "event_log_timeline",
        "source": target,
        "total_files": len(evtx_files),
        "total_events": len(all_events),
        "total_timeline_events": len(timeline),
        "file_statistics": file_stats,
        "severity_breakdown": dict(sev_counts),
        "filters_applied": {
            "event_ids": filter_opts["event_ids"],
            "severities": filter_opts["severities"],
            "sources": filter_opts["sources"],
        },
        "timeline_range": {
            "first": timeline[0].get("Timestamp", "") if timeline else "",
            "last": timeline[-1].get("Timestamp", "") if timeline else "",
            "total_events": len(timeline),
        },
    }
    with open(summary_path, "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2, default=str)
    print(f"  Summary JSON: {summary_path}")
    print(f"\n[*] Done! Timeline: {len(timeline)} events across {len(evtx_files)} files")


if __name__ == "__main__":
    import struct
    main()
