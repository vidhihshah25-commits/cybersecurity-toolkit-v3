#!/usr/bin/env python3
"""
Web Directory/File Brute Forcer.

Attempts to discover hidden directories and files on web servers
using a built-in wordlist of common paths. Multi-threaded.

Dependencies:
  - standard library only (urllib.request, concurrent.futures, argparse, json)
"""

import argparse
import json
import sys
import ssl
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.request import Request, urlopen
from urllib.error import URLError, HTTPError
from urllib.parse import urljoin
from datetime import datetime, timezone


BUILTIN_WORDLIST = [
    "admin", "wp-admin", "backup", ".git", "config", "api", "uploads",
    "images", "css", "js", "includes", "temp", "test", "dev", "private",
    "login", "register", "administrator", "phpmyadmin", "mysql", "db",
    "database", "sql", "dump", "logs", "log", "error_log", "access_log",
    "robots.txt", "sitemap.xml", ".htaccess", ".env", "composer.json",
    "package.json", "web.config", "server-status", "server-info",
    "cgi-bin", "bin", "src", "app", "vendor", "node_modules", "dist",
    "build", "assets", "static", "public", "content", "wp-content",
    "wp-includes", "xmlrpc.php", "readme.html", "license.txt",
    "index.php", "index.html", "index.htm", "default.aspx",
    "shell", "cmd", "exec", "proxy", "upload", "download",
    "manager", "panel", "cpanel", "dashboard", "portal",
    "api/v1", "api/v2", "graphql", "swagger", "docs",
    "crossdomain.xml", "clientaccesspolicy.xml", ".well-known",
    "archive", "backups", "old", "new", "tmp", "cache",
    "setup", "install", "wizard", "status", "health", "healthcheck",
    "metrics", "prometheus", "debug", "info", "phpinfo.php",
    "test.php", "info.php", "shell.php", "cmd.php",
    "ajax", "rpc", "soap", "rest", "api/docs",
    "user", "users", "admin/api", "admin/config",
]


EXTENSIONS = ["", ".php", ".asp", ".aspx", ".jsp", ".do", ".json", ".xml", ".txt"]


def check_path(base_url: str, path: str, timeout: int, user_agent: str, no_ssl_verify: bool) -> dict:
    result = {
        "path": path,
        "url": "",
        "status": 0,
        "content_length": 0,
        "error": None,
    }
    for ext in EXTENSIONS:
        candidate = path + ext
        url = urljoin(base_url.rstrip("/") + "/", candidate.lstrip("/"))
        result["url"] = url
        try:
            req = Request(url, method="GET")
            req.add_header("User-Agent", user_agent)
            ctx = None
            if no_ssl_verify:
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
            resp = urlopen(req, timeout=timeout, context=ctx)
            result["status"] = resp.status
            content = resp.read()
            result["content_length"] = len(content)
            resp.close()
            if ext:
                result["path"] = path
                result["ext"] = ext.lstrip(".")
            return result
        except HTTPError as e:
            if e.code in (301, 302, 303, 307, 308):
                result["status"] = e.code
                result["content_length"] = 0
                if ext:
                    result["ext"] = ext.lstrip(".")
                return result
            if ext:
                continue
            result["status"] = e.code
            try:
                result["content_length"] = len(e.read())
            except Exception:
                pass
        except URLError as e:
            if ext:
                continue
            result["error"] = str(e.reason)
            break
        except Exception as e:
            if ext:
                continue
            result["error"] = str(e)
            break
    return result


def print_results(results: list, base_url: str, elapsed: float):
    print(f"\n{'='*60}")
    print(f"  Directory Brute Force Results")
    print(f"{'='*60}")
    print(f"  Target: {base_url}")
    print(f"  Tested: {len(results)} paths")
    print(f"  Time:   {elapsed:.2f}s")
    print(f"{'='*60}")

    found = [r for r in results if r["status"] and r["status"] < 400]
    redirects = [r for r in results if r["status"] in (301, 302, 303, 307, 308)]
    forbidden = [r for r in results if r["status"] == 403]
    not_found = [r for r in results if r["status"] == 404]
    errors = [r for r in results if r["error"]]

    if found:
        print(f"\n  [>>] Found ({len(found)}):")
        for r in sorted(found, key=lambda x: x["status"]):
            size = r.get("content_length", 0)
            ext = r.get("ext", "")
            label = f".{ext}" if ext else ""
            print(f"    {r['status']:3d}  {size:8,d}B  {r['path']}{label}")

    if redirects:
        print(f"\n  [>>] Redirects ({len(redirects)}):")
        for r in redirects[:10]:
            print(f"    {r['status']:3d}  {r['path']}")

    if forbidden:
        print(f"\n  [>>] Forbidden ({len(forbidden)}):")
        for r in forbidden[:10]:
            print(f"    {r['status']:3d}  {r['path']}")

    if errors:
        print(f"\n  [>>] Errors ({len(errors)}):")
        for r in errors[:10]:
            print(f"    [!] {r['path']}: {r['error']}")

    print(f"{'='*60}\n")


def main():
    parser = argparse.ArgumentParser(
        description="Web Directory/File Brute Forcer"
    )
    parser.add_argument("url", help="Base URL to scan (e.g. https://example.com)")
    parser.add_argument("--wordlist", "-w", type=str, default=None,
                        help="Custom wordlist file (one path per line)")
    parser.add_argument("--threads", "-t", type=int, default=10,
                        help="Number of threads (default: 10)")
    parser.add_argument("--timeout", type=int, default=10,
                        help="Request timeout in seconds (default: 10)")
    parser.add_argument("--user-agent", "-ua", type=str,
                        default="Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                                "AppleWebKit/537.36 (KHTML, like Gecko) "
                                "Chrome/120.0.0.0 Safari/537.36",
                        help="User-Agent header")
    parser.add_argument("--no-ssl-verify", "-k", action="store_true",
                        help="Disable SSL certificate verification")
    parser.add_argument("--json", "-j", action="store_true",
                        help="Output results as JSON")
    parser.add_argument("--output", "-o", type=str, default=None,
                        help="Save output to file")
    args = parser.parse_args()

    if args.wordlist:
        try:
            with open(args.wordlist, "r", encoding="utf-8") as f:
                paths = [line.strip() for line in f if line.strip() and not line.startswith("#")]
        except Exception as e:
            print(f"[!] Failed to read wordlist: {e}")
            sys.exit(1)
    else:
        paths = BUILTIN_WORDLIST

    print(f"[*] Starting brute force on {args.url}")
    print(f"[*] Testing {len(paths)} paths with {args.threads} threads")

    start = datetime.now(timezone.utc)
    results = []

    with ThreadPoolExecutor(max_workers=args.threads) as executor:
        fut_map = {
            executor.submit(
                check_path, args.url, p, args.timeout, args.user_agent, args.no_ssl_verify
            ): p for p in paths
        }
        done = 0
        for fut in as_completed(fut_map):
            done += 1
            if done % 20 == 0 or done == len(fut_map):
                print(f"\r[*] Progress: {done}/{len(fut_map)}", end="", flush=True)
            try:
                results.append(fut.result())
            except Exception as e:
                results.append({
                    "path": fut_map[fut],
                    "url": "",
                    "status": 0,
                    "content_length": 0,
                    "error": str(e),
                })
    print()

    elapsed = (datetime.now(timezone.utc) - start).total_seconds()

    if args.json or args.output:
        output = json.dumps({
            "target": args.url,
            "paths_tested": len(paths),
            "elapsed_seconds": round(elapsed, 2),
            "results": results,
        }, indent=2)
        if args.output:
            Path(args.output).write_text(output, encoding="utf-8")
            print(f"[+] Results saved to {args.output}")
        else:
            print(output)
    else:
        print_results(results, args.url, elapsed)


if __name__ == "__main__":
    main()
