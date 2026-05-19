# Cybersecurity & Forensics Toolkit v3

40 additional security tools — covering forensics, web security, network analysis, cryptography, monitoring, and malware analysis.

## Structure

```
├── forensics/         (13 tools)
│   ├── shellbag_parser.py          # Parse BagMRU for folder navigation history
│   ├── srum_forensics.py           # Extract SRUM system resource usage data
│   ├── bitlocker_recovery.py       # Extract BitLocker recovery keys
│   ├── hibernation_analyzer.py     # Parse hiberfil.sys for memory artifacts
│   ├── windows_timeline_parser.py  # Parse ActivitiesCache.db (Win10/11 timeline)
│   ├── thumbnail_extractor.py      # Extract images from thumbcache_*.db
│   ├── windows_search_parser.py    # Parse Windows.edb search database
│   ├── chrome_cache_parser.py      # Recover cached files from Chrome cache
│   ├── chrome_password_decryptor.py# Decrypt Chrome saved passwords (DPAPI)
│   ├── sqlite_recovery.py          # Recover deleted SQLite records
│   ├── pst_analyzer.py             # Outlook PST/OST forensic analysis
│   ├── event_log_timeline.py       # Timeline from multiple EVTX files
│   └── ntfs_logfile_parser.py      # Parse $LogFile for file ops timeline
│
├── web/               (8 tools)
│   ├── xss_scanner.py              # Cross-site scripting detection
│   ├── csrf_tester.py              # CSRF vulnerability testing
│   ├── lfi_rfi_scanner.py          # Local/Remote File Inclusion scanner
│   ├── command_injection_detector.py# Command injection detection
│   ├── open_redirect_scanner.py     # Open redirect vulnerability scanner
│   ├── cors_checker.py             # CORS misconfiguration tester
│   ├── subdomain_enum.py           # Subdomain enumeration via DNS
│   └── cms_fingerprinter.py        # CMS detection (WP/Joomla/Drupal/etc)
│
├── network/           (4 tools)
│   ├── network_bandwidth_monitor.py# Real-time bandwidth monitoring
│   ├── dhcp_starvation_detector.py # DHCP exhaustion attack detection
│   ├── http_traffic_analyzer.py    # HTTP analysis from pcap files
│   └── snmp_enumeration.py         # SNMP device enumeration
│
├── crypto/            (4 tools)
│   ├── hash_identifier.py          # Identify 25+ hash types
│   ├── vigenere_cracker.py         # Vigenere cipher cryptanalysis
│   ├── rsa_key_analyzer.py         # RSA key strength & vulnerability check
│   └── ssl_cipher_checker.py       # SSL/TLS cipher suite testing
│
├── analysis/          (4 tools)
│   ├── ioc_extractor.py            # Extract IOCs from text/logs/emails
│   ├── directory_bruteforcer.py    # Web directory brute forcing
│   ├── waf_detector.py             # WAF detection (Cloudflare, ModSecurity, etc)
│   └── pe_analyzer.py              # PE file structure & entropy analysis
│
├── monitoring/        (4 tools)
│   ├── file_integrity_monitor.py   # SHA-256 file integrity monitoring
│   ├── port_monitor.py             # TCP/UDP port state tracking
│   ├── process_monitor.py          # Process enumeration & anomaly detection
│   └── log_aggregator.py           # Multi-source log aggregation
│
├── malware/           (4 tools)
│   ├── firefox_cache_parser.py     # Recover cached files from Firefox cache
│   ├── windows_error_reporting_parser.py # Parse WER crash dumps
│   ├── ntfs_boot_sector_parser.py  # NTFS boot sector analysis
│   └── ole_cfb_parser.py           # OLE Compound File Binary parser
│
└── requirements.txt
```

## Quick Start

```bash
pip install -r requirements.txt

# Forensics
python forensics/shellbag_parser.py
python forensics/bitlocker_recovery.py
python forensics/windows_timeline_parser.py
python forensics/thumbnail_extractor.py

# Web Security
python web/xss_scanner.py http://target.com/page?param=test
python web/cors_checker.py https://api.target.com
python web/subdomain_enum.py target.com

# Network
python network/snmp_enumeration.py 192.168.1.1 public
python network/http_traffic_analyzer.py capture.pcap

# Crypto
python crypto/hash_identifier.py d41d8cd98f00b204e9800998ecf8427e
python crypto/vigenere_cracker.py "ciphertext here"
python crypto/rsa_key_analyzer.py key.pem

# Analysis
python analysis/ioc_extractor.py report.txt
python analysis/pe_analyzer.py malicious.exe

# Monitoring
python monitoring/file_integrity_monitor.py /path/to/watch
python monitoring/port_monitor.py 192.168.1.1 --ports 22,80,443

# Malware
python malware/ole_cfb_parser.py document.doc
python malware/ntfs_boot_sector_parser.py \\.\C:
```

## Legal

All tools are for **educational purposes only**. Only use on systems you own or have explicit written permission to test.
