#!/usr/bin/env python3
"""
PE Analyzer - Portable Executable File Analyzer.

Parses PE header structure (DOS header, NT headers, section table, import/export
tables). Extracts compilation timestamp, linked version, section metadata, 
imported/exported functions. Detects packed executables via entropy and unusual
section names. Outputs security analysis.

Dependencies:
  - standard library only (struct, hashlib, json, argparse)
  - For advanced unpacking/detection, install pefile: pip install pefile
    (graceful fallback to manual parsing if unavailable)
"""

import argparse
import json
import math
import struct
import sys
from pathlib import Path
from datetime import datetime, timezone


try:
    import pefile
    HAS_PEFILE = True
except ImportError:
    HAS_PEFILE = False


SUSPICIOUS_SECTION_NAMES = {
    ".packed", ".upack", ".nsp0", ".nsp1", ".nsp2", ".adata", ".mackt",
    ".petite", ".sforce", ".MPRESS1", ".MPRESS2", ".MPRESS3", ".RLPack",
    ".WWP32", ".svkp", ".kkrunchy", ".meow", ".aspack", ".shrink1",
    ".shrink2", ".shrink3", ".tsu", ".boot", ".rmnet", ".pebundle",
    ".enigma", ".vmp0", ".vmp1", ".vmp2", ".themida", ".xpress",
    ".lz01", ".lz02", ".neolite", ".sxe", ".nspx", ".bss",
}

PACKER_ENTROPY_THRESHOLD = 6.8

KNOWN_SECTION_NAMES = {
    ".text", ".data", ".rdata", ".rsrc", ".reloc", ".idata", ".edata",
    ".tls", ".pdata", ".debug", ".bss", ".crt", ".didat", ".sbss",
    ".sdata", ".srdata", ".stab", ".stabstr", ".tls$", ".xdata",
    ".gfids", ".RDATA", ".00cfg",
}

IMPORTANT_IMPORTS_FOR_MALWARE = [
    "kernel32.dll", "advapi32.dll", "wininet.dll", "ws2_32.dll",
    "ntdll.dll", "user32.dll", "crypt32.dll", "urlmon.dll",
    "shell32.dll", "shlwapi.dll", "oleaut32.dll", "ole32.dll",
    "winhttp.dll", "iphlpapi.dll", "psapi.dll", "mpr.dll",
    "netapi32.dll", "rasapi32.dll", "secur32.dll", "wintrust.dll",
    "version.dll", "setupapi.dll", "dnsapi.dll", "msvcrt.dll",
    "mscoree.dll", "comctl32.dll", "gdi32.dll",
]

MALICIOUS_FUNCTIONS = {
    "kernel32.dll": ["WriteProcessMemory", "CreateRemoteThread", "VirtualAllocEx",
                     "VirtualProtectEx", "OpenProcess", "CreateProcess",
                     "WinExec", "ShellExecuteW", "LoadLibraryA", "GetProcAddress",
                     "AllocConsole", "WriteConsole", "CreateFileMappingA",
                     "MapViewOfFile", "SetWindowsHookExA", "CreateServiceA",
                     "StartServiceA", "OpenSCManagerA"],
    "advapi32.dll": ["RegSetValueExA", "RegCreateKeyExA", "CryptEncrypt",
                     "CryptDecrypt", "CryptAcquireContextA", "CryptGenKey",
                     "CryptExportKey", "CryptImportKey"],
    "wininet.dll": ["InternetOpenA", "InternetConnectA", "HttpOpenRequestA",
                    "InternetReadFile", "FtpPutFileA", "URLDownloadToFileA"],
    "winhttp.dll": ["WinHttpOpen", "WinHttpConnect", "WinHttpOpenRequest",
                    "WinHttpSendRequest", "WinHttpReceiveResponse"],
    "ws2_32.dll": ["socket", "connect", "send", "recv", "WSASocketA",
                   "WSAConnect", "WSASend", "WSARecv", "bind", "listen", "accept"],
    "ntdll.dll": ["NtWriteVirtualMemory", "NtCreateRemoteThread",
                  "NtOpenProcess", "NtAllocateVirtualMemory",
                  "NtProtectVirtualMemory"],
    "shell32.dll": ["ShellExecuteA", "ShellExecuteExW", "SHFileOperationA"],
    "urlmon.dll": ["URLDownloadToFileA", "URLDownloadToCacheFileA"],
    "crypt32.dll": ["CryptDecryptMessage", "CryptEncryptMessage",
                    "CryptSignMessage", "CertOpenStore"],
}


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for byte in data:
        counts[byte] += 1
    ent = -sum(c / len(data) * math.log2(c / len(data))
               for c in counts if c > 0)
    return ent


def parse_pe_manual(path: Path) -> dict:
    """Manual PE parsing without pefile library."""
    data = path.read_bytes()
    info = {"source": str(path), "size": len(data)}

    # DOS Header
    if data[:2] != b"MZ":
        info["error"] = "Not a valid PE file (no MZ signature)"
        return info

    e_lfanew = struct.unpack("<I", data[0x3C:0x40])[0]
    info["dos_header"] = {
        "e_magic": "MZ",
        "e_lfanew": e_lfanew,
    }

    # NT Headers
    if data[e_lfanew:e_lfanew+4] != b"PE\x00\x00":
        info["error"] = "No PE signature found"
        return info

    pe_offset = e_lfanew + 4
    # File Header (20 bytes at pe_offset)
    fh = data[pe_offset:pe_offset+20]
    machine = struct.unpack("<H", fh[0:2])[0]
    num_sections = struct.unpack("<H", fh[2:4])[0]
    timestamp = struct.unpack("<I", fh[4:8])[0]
    size_opt_hdr = struct.unpack("<H", fh[16:18])[0]
    characteristics = struct.unpack("<H", fh[18:20])[0]

    machine_map = {
        0x14c: "I386 (x86)", 0x8664: "AMD64 (x64)", 0x1c0: "ARM",
        0x1c4: "ARM Thumb", 0xaa64: "ARM64", 0x2001: "MIPS",
        0x2004: "MIPS", 0x5032: "IA-64", 0x1c2: "ARMNT",
    }

    compiled_time = "N/A"
    if timestamp:
        try:
            compiled_time = datetime.fromtimestamp(timestamp, tz=timezone.utc).isoformat()
        except Exception:
            compiled_time = str(timestamp)

    info["nt_headers"] = {
        "signature": "PE",
        "machine": machine_map.get(machine, f"0x{machine:04X}"),
        "number_of_sections": num_sections,
        "timestamp": timestamp,
        "compiled_time": compiled_time,
        "characteristics": f"0x{characteristics:04X}",
    }

    # Optional Header
    opt_offset = pe_offset + 20
    info["optional_header"] = {}

    if size_opt_hdr >= 68:
        magic = struct.unpack("<H", data[opt_offset:opt_offset+2])[0]
        info["optional_header"]["magic"] = "PE32+" if magic == 0x20b else "PE32" if magic == 0x10b else f"0x{magic:04X}"
        subsystem = struct.unpack("<H", data[opt_offset+68:opt_offset+70])[0]
        subsystem_map = {
            1: "Native", 2: "Windows GUI", 3: "Windows CUI (Console)",
            5: "OS2 CUI", 7: "POSIX CUI", 9: "Windows CE GUI",
            10: "EFI Application", 11: "EFI Boot Service",
            12: "EFI Runtime Driver", 13: "EFI ROM",
            14: "XBOX", 16: "Windows Boot Application",
        }
        info["optional_header"]["subsystem"] = subsystem_map.get(subsystem, f"Unknown ({subsystem})")

        if magic == 0x10b:  # PE32
            image_base = struct.unpack("<I", data[opt_offset+28:opt_offset+32])[0]
            entry_point = struct.unpack("<I", data[opt_offset+16:opt_offset+20])[0]
            major_linker = struct.unpack("<B", data[opt_offset+8:opt_offset+9])[0]
            minor_linker = struct.unpack("<B", data[opt_offset+9:opt_offset+10])[0]
            size_code = struct.unpack("<I", data[opt_offset+20:opt_offset+24])[0]
            size_init = struct.unpack("<I", data[opt_offset+24:opt_offset+28])[0]
            size_uninit = struct.unpack("<I", data[opt_offset+32:opt_offset+36])[0]
            base_code = struct.unpack("<I", data[opt_offset+36:opt_offset+40])[0]
        elif magic == 0x20b:  # PE32+
            image_base = struct.unpack("<Q", data[opt_offset+24:opt_offset+32])[0]
            entry_point = struct.unpack("<I", data[opt_offset+16:opt_offset+20])[0]
            major_linker = struct.unpack("<B", data[opt_offset+8:opt_offset+9])[0]
            minor_linker = struct.unpack("<B", data[opt_offset+9:opt_offset+10])[0]
            size_code = struct.unpack("<I", data[opt_offset+20:opt_offset+24])[0]
            size_init = struct.unpack("<I", data[opt_offset+28:opt_offset+32])[0]
            size_uninit = struct.unpack("<I", data[opt_offset+32:opt_offset+36])[0]
            base_code = struct.unpack("<I", data[opt_offset+40:opt_offset+44])[0]
        else:
            image_base = 0
            entry_point = 0
            major_linker = 0
            minor_linker = 0
            size_code = 0
            size_init = 0
            size_uninit = 0
            base_code = 0

        info["optional_header"].update({
            "entry_point_rva": hex(entry_point),
            "image_base": hex(image_base),
            "linker_version": f"{major_linker}.{minor_linker}",
            "size_of_code": size_code,
            "size_of_initialized_data": size_init,
            "size_of_uninitialized_data": size_uninit,
            "base_of_code": hex(base_code) if base_code else "N/A",
        })

    # Sections
    section_offset = opt_offset + size_opt_hdr
    info["sections"] = []
    total_entropy = 0

    for i in range(num_sections):
        sec_start = section_offset + i * 40
        if sec_start + 40 > len(data):
            break
        name = data[sec_start:sec_start+8].rstrip(b"\x00").decode("ascii", errors="replace").strip()
        vsize = struct.unpack("<I", data[sec_start+8:sec_start+12])[0]
        vaddr = struct.unpack("<I", data[sec_start+12:sec_start+16])[0]
        raw_size = struct.unpack("<I", data[sec_start+16:sec_start+20])[0]
        raw_ptr = struct.unpack("<I", data[sec_start+20:sec_start+24])[0]
        characteristics_flags = struct.unpack("<I", data[sec_start+36:sec_start+40])[0]

        section_data = data[raw_ptr:raw_ptr+raw_size] if raw_ptr and raw_size else b""
        ent = entropy(section_data) if section_data else 0
        total_entropy += ent

        info["sections"].append({
            "name": name,
            "virtual_size": vsize,
            "virtual_address": hex(vaddr),
            "raw_size": raw_size,
            "raw_data_offset": hex(raw_ptr) if raw_ptr else "N/A",
            "entropy": round(ent, 3),
            "characteristics": f"0x{characteristics_flags:08X}",
            "suspicious": ent > PACKER_ENTROPY_THRESHOLD or name in SUSPICIOUS_SECTION_NAMES,
        })

    info["security_analysis"] = analyze_security(info, path)
    return info


def analyze_with_pefile(path: Path) -> dict:
    pe = pefile.PE(str(path))
    info = {"source": str(path), "size": path.stat().st_size}

    info["dos_header"] = {
        "e_magic": "MZ",
        "e_lfanew": pe.DOS_HEADER.e_lfanew,
    }

    info["nt_headers"] = {
        "signature": "PE",
        "machine": hex(pe.FILE_HEADER.Machine),
        "number_of_sections": pe.FILE_HEADER.NumberOfSections,
        "timestamp": pe.FILE_HEADER.TimeDateStamp,
        "compiled_time": datetime.fromtimestamp(
            pe.FILE_HEADER.TimeDateStamp, tz=timezone.utc
        ).isoformat() if pe.FILE_HEADER.TimeDateStamp else "N/A",
        "characteristics": hex(pe.FILE_HEADER.Characteristics),
    }

    opt = pe.OPTIONAL_HEADER
    info["optional_header"] = {
        "magic": "PE32+" if hasattr(opt, "ImageBase") and opt.ImageBase > 0xFFFFFFFF else "PE32",
        "entry_point_rva": hex(opt.AddressOfEntryPoint),
        "image_base": hex(getattr(opt, "ImageBase", 0)),
        "linker_version": f"{opt.MajorLinkerVersion}.{opt.MinorLinkerVersion}",
        "size_of_code": opt.SizeOfCode,
        "size_of_initialized_data": opt.SizeOfInitializedData,
        "size_of_uninitialized_data": opt.SizeOfUninitializedData,
        "subsystem": str(opt.Subsystem),
    }

    info["sections"] = []
    for sec in pe.sections:
        ent = sec.get_entropy()
        name = sec.Name.decode("utf-8", errors="replace").rstrip("\x00")
        info["sections"].append({
            "name": name,
            "virtual_size": sec.SizeOfRawData,
            "virtual_address": hex(sec.VirtualAddress),
            "raw_size": sec.SizeOfRawData,
            "raw_data_offset": hex(sec.PointerToRawData),
            "entropy": round(ent, 3),
            "characteristics": hex(sec.Characteristics),
            "suspicious": ent > PACKER_ENTROPY_THRESHOLD or name in SUSPICIOUS_SECTION_NAMES,
        })

    # Imports
    info["imports"] = []
    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            dll_name = entry.dll.decode("utf-8", errors="replace").lower()
            funcs = []
            for imp in entry.imports:
                if imp.name:
                    funcs.append(imp.name.decode("utf-8", errors="replace"))
            info["imports"].append({
                "dll": dll_name,
                "functions": funcs,
                "function_count": len(funcs),
            })

    # Exports
    info["exports"] = []
    if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
        for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
            name = exp.name.decode("utf-8", errors="replace") if exp.name else f"ordinal_{exp.ordinal}"
            info["exports"].append({
                "name": name,
                "address": hex(exp.address),
                "ordinal": exp.ordinal,
            })

    info["security_analysis"] = analyze_security(info, path)
    pe.close()
    return info


def analyze_security(info: dict, path: Path) -> dict:
    findings = []
    risk_score = 0
    max_score = 100

    sections = info.get("sections", [])
    imports = info.get("imports", [])

    # High entropy sections (packing)
    high_entropy_sections = [s for s in sections if s.get("entropy", 0) > PACKER_ENTROPY_THRESHOLD]
    if high_entropy_sections:
        names = ", ".join(s["name"] for s in high_entropy_sections)
        findings.append({
            "finding": "High entropy sections detected (possible packing)",
            "severity": "HIGH",
            "details": f"Sections: {names}",
        })
        risk_score += 25

    # Suspicious section names
    suspicious_sections = [s for s in sections if s.get("name", "").lower() in SUSPICIOUS_SECTION_NAMES]
    if suspicious_sections:
        names = ", ".join(s["name"] for s in suspicious_sections)
        findings.append({
            "finding": "Suspicious section names detected",
            "severity": "HIGH",
            "details": f"Sections: {names}",
        })
        risk_score += 20

    # Unusual section names
    unusual = [s for s in sections
               if s.get("name") and s["name"] not in KNOWN_SECTION_NAMES
               and s["name"] not in SUSPICIOUS_SECTION_NAMES]
    if unusual:
        names = ", ".join(s["name"] for s in unusual)
        findings.append({
            "finding": "Unusual section names",
            "severity": "MEDIUM",
            "details": f"Sections: {names}",
        })
        risk_score += 10

    # Suspicious imports
    suspicious_imports = {}
    for imp in imports:
        dll = imp.get("dll", "").lower()
        if dll in MALICIOUS_FUNCTIONS:
            for func in imp.get("functions", []):
                if func in MALICIOUS_FUNCTIONS[dll]:
                    suspicious_imports.setdefault(dll, []).append(func)

    if suspicious_imports:
        details = "; ".join(f"{dll}: {', '.join(funcs)}" for dll, funcs in suspicious_imports.items())
        findings.append({
            "finding": "Suspicious API imports detected",
            "severity": "HIGH",
            "details": details,
        })
        risk_score += 30

    # Binary has no sections
    if not sections:
        findings.append({
            "finding": "No sections found in PE",
            "severity": "HIGH",
            "details": "File may be corrupt or malformed",
        })
        risk_score += 15

    # Entry point in unusual section
    ep_rva = info.get("optional_header", {}).get("entry_point_rva", "0x0")
    if ep_rva != "0x0" and sections:
        ep_int = int(ep_rva, 16)
        ep_section = None
        for s in sections:
            va = int(s.get("virtual_address", "0x0"), 16)
            vs = s.get("virtual_size", 0)
            if va <= ep_int < va + vs:
                ep_section = s["name"]
                break
        if ep_section and ep_section not in (".text", "CODE", ".code"):
            findings.append({
                "finding": "Entry point in non-standard section",
                "severity": "MEDIUM",
                "details": f"Entry point at {ep_rva} in section '{ep_section}'",
            })
            risk_score += 10

    risk_score = min(risk_score, max_score)
    risk_level = "LOW"
    if risk_score >= 60:
        risk_level = "CRITICAL"
    elif risk_score >= 40:
        risk_level = "HIGH"
    elif risk_score >= 20:
        risk_level = "MEDIUM"

    return {
        "risk_score": risk_score,
        "risk_level": risk_level,
        "findings": findings,
        "total_findings": len(findings),
    }


def print_results(info: dict):
    print(f"\n{'='*60}")
    print(f"  PE Analyzer Report")
    print(f"{'='*60}")
    print(f"  File:     {info.get('source', 'N/A')}")
    print(f"  Size:     {info.get('size', 0):,d} bytes")
    print(f"{'='*60}")

    # PE Headers
    print(f"\n  [>>] PE Headers:")
    nh = info.get("nt_headers", {})
    oh = info.get("optional_header", {})
    print(f"    Machine:        {nh.get('machine', 'N/A')}")
    print(f"    Sections:       {nh.get('number_of_sections', 0)}")
    print(f"    Compiled:       {nh.get('compiled_time', 'N/A')}")
    print(f"    Linker:         {oh.get('linker_version', 'N/A')}")
    print(f"    Subsystem:      {oh.get('subsystem', oh.get('magic', 'N/A'))}")
    print(f"    Entry Point:    {oh.get('entry_point_rva', 'N/A')}")
    print(f"    Image Base:     {oh.get('image_base', 'N/A')}")

    # Sections
    print(f"\n  [>>] Sections:")
    for sec in info.get("sections", []):
        flag = " <<< SUSPICIOUS" if sec.get("suspicious") else ""
        print(f"    {sec.get('name', '?'):12s}  VA={sec.get('virtual_address', '?'):12s}  "
              f"RawSize={sec.get('raw_size', 0):8,d}  "
              f"Entropy={sec.get('entropy', 0):.2f}{flag}")

    # Imports
    imports = info.get("imports", [])
    if imports:
        print(f"\n  [>>] Imported DLLs ({len(imports)}):")
        for imp in imports:
            print(f"    {imp.get('dll', '?'):25s}  ({imp.get('function_count', 0)} functions)")

    # Exports
    exports = info.get("exports", [])
    if exports:
        print(f"\n  [>>] Exported Functions ({len(exports)}):")
        for exp in exports[:20]:
            print(f"    {exp.get('name', '?'):30s}  ord={exp.get('ordinal', '?')}  "
                  f"addr={exp.get('address', '?')}")
        if len(exports) > 20:
            print(f"    ... and {len(exports) - 20} more")

    # Security Analysis
    sec = info.get("security_analysis", {})
    print(f"\n  [>>] Security Analysis:")
    print(f"    Risk Score: {sec.get('risk_score', 0)}/100 ({sec.get('risk_level', 'UNKNOWN')})")
    for finding in sec.get("findings", []):
        print(f"    [{finding.get('severity', '?')}] {finding.get('finding', '?')}")

    print(f"\n{'='*60}\n")


def main():
    parser = argparse.ArgumentParser(
        description="PE (Portable Executable) File Analyzer"
    )
    parser.add_argument("file", help="Path to PE file (.exe, .dll, .scr, etc.)")
    parser.add_argument("--json", "-j", action="store_true",
                        help="Output results as JSON")
    parser.add_argument("--output", "-o", type=str, default=None,
                        help="Save output to JSON file")
    args = parser.parse_args()

    path = Path(args.file)
    if not path.is_file():
        print(f"[!] File not found: {path}")
        sys.exit(1)

    print(f"[*] Analyzing PE file: {path.name}")
    print(f"[*] Using pefile library: {'YES' if HAS_PEFILE else 'NO (using manual parser)'}")

    try:
        if HAS_PEFILE:
            info = analyze_with_pefile(path)
        else:
            info = parse_pe_manual(path)
    except Exception as e:
        print(f"[!] PE analysis failed: {e}")
        sys.exit(1)

    if "error" in info:
        print(f"[!] {info['error']}")
        sys.exit(1)

    if args.json or args.output:
        output = json.dumps(info, indent=2, default=str)
        if args.output:
            Path(args.output).write_text(output, encoding="utf-8")
            print(f"[+] Results saved to {args.output}")
        else:
            print(output)
    else:
        print_results(info)


if __name__ == "__main__":
    main()
