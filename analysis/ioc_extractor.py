#!/usr/bin/env python3
"""
IOC Extractor - Extracts Indicators of Compromise from text, PDFs, emails, logs.

Extracts: IPs, domains, URLs, email addresses, file hashes, file paths,
registry keys, mutex names. Scores each IOC by confidence and outputs JSON.

Dependencies:
  - standard library only (re, json, hashlib, argparse, pathlib)
  - For PDF support: pip install PyPDF2 (optional, graceful fallback)
  - For email parsing: Python's built-in email module
"""

import re
import json
import argparse
import hashlib
import sys
from pathlib import Path
from urllib.parse import urlparse
from datetime import datetime, timezone

try:
    import PyPDF2
    HAS_PYPDF2 = True
except ImportError:
    HAS_PYPDF2 = False


IOC_PATTERNS = {
    "ipv4": re.compile(
        r'\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b'
    ),
    "ipv6": re.compile(
        r'\b(?:[A-Fa-f0-9]{1,4}:){7}[A-Fa-f0-9]{1,4}\b'
        r'|\b(?:[A-Fa-f0-9]{1,4}:){1,7}:'
        r'|\b(?:[A-Fa-f0-9]{1,4}:){1,6}:[A-Fa-f0-9]{1,4}\b'
        r'|\b(?:[A-Fa-f0-9]{1,4}:){1,5}(?::[A-Fa-f0-9]{1,4}){1,2}\b'
        r'|\b(?:[A-Fa-f0-9]{1,4}:){1,4}(?::[A-Fa-f0-9]{1,4}){1,3}\b'
        r'|\b(?:[A-Fa-f0-9]{1,4}:){1,3}(?::[A-Fa-f0-9]{1,4}){1,4}\b'
        r'|\b(?:[A-Fa-f0-9]{1,4}:){1,2}(?::[A-Fa-f0-9]{1,4}){1,5}\b'
        r'|\b[A-Fa-f0-9]{1,4}:(?:(?::[A-Fa-f0-9]{1,4}){1,6})\b'
        r'|\b:(?:(?::[A-Fa-f0-9]{1,4}){1,7}|:)\b'
        r'|\bf{e}80:(?::[A-Fa-f0-9]{0,4}){0,4}%\w+\b'
    ),
    "domain": re.compile(
        r'\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+'
        r'(?:com|org|net|edu|gov|mil|io|co|uk|de|jp|ru|cn|br|fr|au|ca|in|'
        r'xyz|top|club|online|site|info|biz|pro|name|mobi|tel|asia|eu|'
        r'int|edu|gov|mil|arpa|[a-z]{2})\b'
    ),
    "url": re.compile(
        r'\b(?:https?|ftp|sftp|ldap|file|ws|wss)://'
        r'(?:[^\s/$.?#]+\.)?[^\s/$.?#]+\.[a-zA-Z]{2,}'
        r'(?:/[^\s]*)?\b'
    ),
    "email": re.compile(
        r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b'
    ),
    "md5": re.compile(r'\b[0-9a-fA-F]{32}\b'),
    "sha1": re.compile(r'\b[0-9a-fA-F]{40}\b'),
    "sha256": re.compile(r'\b[0-9a-fA-F]{64}\b'),
    "sha512": re.compile(r'\b[0-9a-fA-F]{128}\b'),
    "file_path_windows": re.compile(
        r'\b(?:[A-Za-z]:\\[^\s;:"\'|<>]+(?:\.[a-zA-Z0-9]{1,4})?)\b'
    ),
    "file_path_unix": re.compile(
        r'\b(?:/[^\s;:"\'|<>]+(?:\.[a-zA-Z0-9]{1,4})?)\b'
    ),
    "registry_key": re.compile(
        r'\b(?:HK[A-Z_]+|HKEY_[A-Z]+)\\[A-Za-z0-9_\\]+'
        r'(?:\\[A-Za-z0-9_\\ ]+)*\b'
    ),
    "mutex": re.compile(
        r'\b(?:Global\\|Local\\|Session\\|BaseNamedObjects\\)?[A-Za-z0-9_\-]{4,64}\b'
    ),
}


IOC_CONFIDENCE = {
    "ipv4": 0.7,
    "ipv6": 0.8,
    "domain": 0.6,
    "url": 0.8,
    "email": 0.9,
    "md5": 0.9,
    "sha1": 0.9,
    "sha256": 0.95,
    "sha512": 0.95,
    "file_path_windows": 0.7,
    "file_path_unix": 0.7,
    "registry_key": 0.85,
    "mutex": 0.6,
}


PRIVATE_IP_RANGES = [
    re.compile(r'^10\.'),
    re.compile(r'^172\.(1[6-9]|2\d|3[01])\.'),
    re.compile(r'^192\.168\.'),
    re.compile(r'^127\.'),
    re.compile(r'^169\.254\.'),
    re.compile(r'^::1$'),
    re.compile(r'^fe80:'),
]


def is_private_ip(ip_str: str) -> bool:
    for pattern in PRIVATE_IP_RANGES:
        if pattern.search(ip_str):
            return True
    return False


def extract_iocs_from_text(text: str) -> dict:
    results = {}
    for ioc_type, pattern in IOC_PATTERNS.items():
        matches = pattern.findall(text)
        unique = set()
        for m in matches:
            m = m.strip().rstrip('.').rstrip(',')
            if len(m) < 2:
                continue
            if not m:
                continue
            if ioc_type in ("md5",) and not re.match(r'^[0-9a-fA-F]{32}$', m):
                continue
            if ioc_type in ("sha1",) and not re.match(r'^[0-9a-fA-F]{40}$', m):
                continue
            if ioc_type in ("sha256",) and not re.match(r'^[0-9a-fA-F]{64}$', m):
                continue
            if ioc_type in ("sha512",) and not re.match(r'^[0-9a-fA-F]{128}$', m):
                continue
            unique.add(m)
        if unique:
            results[ioc_type] = sorted(unique)
    return results


def score_iocs(extracted: dict, source_text: str = "") -> list:
    scored = []
    for ioc_type, values in extracted.items():
        base_conf = IOC_CONFIDENCE.get(ioc_type, 0.5)
        for ioc in values:
            confidence = base_conf
            if ioc_type in ("ipv4", "ipv6") and is_private_ip(ioc):
                confidence *= 0.5
            if ioc_type == "domain" and ioc.endswith(("google.com", "microsoft.com", "amazonaws.com")):
                confidence *= 0.3
            if ioc_type == "url":
                parsed = urlparse(ioc)
                if parsed.scheme in ("http",):
                    confidence *= 0.9
            scored.append({
                "ioc": ioc,
                "type": ioc_type,
                "confidence": round(confidence, 3),
            })
    scored.sort(key=lambda x: x["confidence"], reverse=True)
    return scored


def extract_from_pdf(path: Path) -> str:
    if not HAS_PYPDF2:
        return f"[!] PyPDF2 not installed, cannot parse PDF: {path.name}"
    text_parts = []
    try:
        with open(path, "rb") as f:
            reader = PyPDF2.PdfReader(f)
            for page in reader.pages:
                t = page.extract_text()
                if t:
                    text_parts.append(t)
    except Exception as e:
        return f"[!] PDF parse error {path.name}: {e}"
    return "\n".join(text_parts)


def extract_from_email(path: Path) -> str:
    import email
    text_parts = []
    try:
        with open(path, "rb") as f:
            msg = email.message_from_binary_file(f)
        if msg.is_multipart():
            for part in msg.walk():
                ctype = part.get_content_type()
                if ctype == "text/plain":
                    payload = part.get_payload(decode=True)
                    if payload:
                        text_parts.append(payload.decode("utf-8", errors="replace"))
        else:
            payload = msg.get_payload(decode=True)
            if payload:
                text_parts.append(payload.decode("utf-8", errors="replace"))
    except Exception as e:
        return f"[!] Email parse error {path.name}: {e}"
    return "\n".join(text_parts)


def read_input(path: Path) -> str:
    suffix = path.suffix.lower()
    if suffix == ".pdf":
        text = extract_from_pdf(path)
    elif suffix == ".eml":
        text = extract_from_email(path)
    else:
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except Exception:
            try:
                text = path.read_text(encoding="latin-1", errors="replace")
            except Exception as e:
                text = f"[!] Cannot read {path.name}: {e}"
    return text


def process_path(target: Path, output_json: bool = False) -> dict:
    if target.is_dir():
        all_iocs = {}
        for fpath in sorted(target.rglob("*")):
            if fpath.is_file() and fpath.suffix.lower() not in (".pyc",):
                text = read_input(fpath)
                if text.startswith("[!]"):
                    continue
                extracted = extract_iocs_from_text(text)
                for ioc_type, values in extracted.items():
                    all_iocs.setdefault(ioc_type, set()).update(values)
        combined = {k: sorted(v) for k, v in all_iocs.items()}
        scored = score_iocs(combined)
        return {"source": str(target), "type": "directory",
                "total_unique_iocs": len(scored), "iocs": scored}
    else:
        text = read_input(target)
        extracted = extract_iocs_from_text(text)
        scored = score_iocs(extracted, text)
        return {"source": str(target), "type": "file",
                "total_unique_iocs": len(scored), "iocs": scored,
                "ioc_counts": {k: len(v) for k, v in extracted.items()}}


def print_results(data: dict):
    print(f"\n{'='*60}")
    print(f"  IOC Extractor Results")
    print(f"{'='*60}")
    print(f"  Source: {data['source']}")
    print(f"  Type:   {data['type']}")
    print(f"  Total IOCs: {data['total_unique_iocs']}")
    print(f"{'='*60}")

    for entry in data["iocs"]:
        confidence_bar = "█" * int(entry["confidence"] * 10) + "░" * (10 - int(entry["confidence"] * 10))
        print(f"  [{entry['type']:18s}] {confidence_bar} {entry['confidence']:.1f}  {entry['ioc']}")
    print(f"{'='*60}\n")


def main():
    parser = argparse.ArgumentParser(
        description="IOC Extractor - Extract Indicators of Compromise"
    )
    parser.add_argument("path", nargs="?", default=".",
                        help="File, directory, or '-' for stdin")
    parser.add_argument("--json", action="store_true",
                        help="Output results as JSON")
    parser.add_argument("--output", "-o", type=str, default=None,
                        help="Write JSON output to file")
    args = parser.parse_args()

    if args.path == "-":
        text = sys.stdin.read()
        extracted = extract_iocs_from_text(text)
        scored = score_iocs(extracted, text)
        data = {"source": "stdin", "type": "stdin",
                "total_unique_iocs": len(scored), "iocs": scored,
                "ioc_counts": {k: len(v) for k, v in extracted.items()}}
    else:
        target = Path(args.path)
        if not target.exists():
            print(f"[!] Path does not exist: {target}")
            sys.exit(1)
        data = process_path(target, args.json)

    if args.json or args.output:
        output = json.dumps(data, indent=2, default=str)
        if args.output:
            Path(args.output).write_text(output, encoding="utf-8")
            print(f"[+] Results saved to {args.output}")
        else:
            print(output)
    else:
        print_results(data)


if __name__ == "__main__":
    main()
