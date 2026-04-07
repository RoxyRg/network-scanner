# 🌐 NetScan — Local Network Scanner

A fast, concurrent network scanner for LAN administration and basic security auditing.  
Discovers active hosts, resolves hostnames, detects open ports, and performs a basic risk assessment.

![Python](https://img.shields.io/badge/Python-3.8+-blue?style=flat-square&logo=python)
![License](https://img.shields.io/badge/License-MIT-green?style=flat-square)
![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20Linux%20%7C%20macOS-lightgrey?style=flat-square)

> ⚠️ **For educational and authorized use only.** Only scan networks you own or have explicit permission to scan.

---

## ✨ Features

- 🔍 Scans full /24 network (254 hosts) concurrently
- 🏷 Hostname resolution for each discovered device
- 🔌 Port scanning with 16 common services (SSH, HTTP, RDP, SMB, MySQL...)
- 🚨 Automatic risk assessment (detects Telnet, open RDP, SMB exposure...)
- 📊 Export results to JSON and TXT report
- ⚡ Multi-threaded — scans in under 60 seconds
- 🎨 Color-coded terminal output

---

## 🚀 Installation

```bash
git clone https://github.com/RoxyRg/network-scanner.git
cd network-scanner

# No external dependencies required — uses Python standard library only
python netscan.py
```

---

## ▶️ Usage

```bash
# Auto-detect local network and scan
python netscan.py

# Scan a specific /24 range
python netscan.py --range 192.168.0

# Scan specific ports only
python netscan.py --ports 22,80,443,3306

# Save results to report files
python netscan.py --output scan_report

# All options combined
python netscan.py --range 10.0.0 --ports 22,80,443 --output audit --workers 80
```

---

## 🔍 Scanned Ports (default)

| Port | Service | Port | Service |
|------|---------|------|---------|
| 21 | FTP | 443 | HTTPS |
| 22 | SSH | 445 | SMB |
| 23 | Telnet | 3306 | MySQL |
| 25 | SMTP | 3389 | RDP |
| 53 | DNS | 5432 | PostgreSQL |
| 80 | HTTP | 8080 | HTTP-Alt |
| 110 | POP3 | 8443 | HTTPS-Alt |
| 143 | IMAP | 27017 | MongoDB |

---

## 🚨 Risk Assessment

NetScan flags hosts automatically:

| Level | Triggers |
|-------|---------|
| 🔴 HIGH | Telnet open, FTP open, RDP exposed, SMB accessible |
| 🟡 MEDIUM | More than 5 open ports |
| 🟢 LOW | Normal port profile |

---

## 📤 Output Example

```
IP: 192.168.1.1   | Host: router.local     | Risk: LOW
IP: 192.168.1.15  | Host: desktop-alan     | Risk: MEDIUM
  Port 22: SSH
  Port 80: HTTP
  Port 3306: MySQL

IP: 192.168.1.42  | Host: unknown          | Risk: HIGH
  Port 23: Telnet  ← insecure protocol detected
  Port 445: SMB    ← ransomware vector
```

---

## 👤 Author

**Alan Méndez** — [github.com/RoxyRg](https://github.com/RoxyRg)

---

## 📄 License

MIT — For authorized network administration and educational use only.
