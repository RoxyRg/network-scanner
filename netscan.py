#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════╗
║         NetScan - Local Network Scanner              ║
║         Author: Alan Méndez  |  github.com/RoxyRg   ║
╚══════════════════════════════════════════════════════╝

Scans the local network for active hosts.
Resolves hostnames, detects open ports, and exports results.
Useful for network administration and security auditing.

Usage:
    python netscan.py                    # Auto-detect network
    python netscan.py --range 192.168.1  # Scan specific /24
    python netscan.py --ports 22,80,443  # Check specific ports
    python netscan.py --output report    # Save JSON + TXT report
"""

import socket
import subprocess
import platform
import ipaddress
import concurrent.futures
import json
import datetime
import argparse
import sys
import os
from pathlib import Path


# ── COLORS ────────────────────────────────────────────────────────────────────
class C:
    GREEN  = "\033[92m"
    YELLOW = "\033[93m"
    RED    = "\033[91m"
    CYAN   = "\033[96m"
    BOLD   = "\033[1m"
    DIM    = "\033[2m"
    RESET  = "\033[0m"


# ── COMMON PORTS ──────────────────────────────────────────────────────────────
COMMON_PORTS = {
    21:   "FTP",
    22:   "SSH",
    23:   "Telnet",
    25:   "SMTP",
    53:   "DNS",
    80:   "HTTP",
    110:  "POP3",
    143:  "IMAP",
    443:  "HTTPS",
    445:  "SMB",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    8080: "HTTP-Alt",
    8443: "HTTPS-Alt",
    27017:"MongoDB",
}


# ── UTILITIES ─────────────────────────────────────────────────────────────────
def get_local_ip():
    """Get the local machine's primary IP address."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"


def get_network_range(local_ip):
    """Derive /24 network from local IP."""
    parts = local_ip.split(".")
    return f"{parts[0]}.{parts[1]}.{parts[2]}"


def resolve_hostname(ip):
    """Try to resolve a hostname from IP."""
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return None


def ping_host(ip):
    """Ping a single IP. Returns True if alive."""
    param = "-n" if platform.system() == "Windows" else "-c"
    wait  = "-w" if platform.system() == "Windows" else "-W"
    cmd   = ["ping", param, "1", wait, "1", ip]
    try:
        result = subprocess.run(cmd, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, timeout=2)
        return result.returncode == 0
    except Exception:
        return False


def check_port(ip, port, timeout=0.5):
    """Check if a specific port is open."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        result = sock.connect_ex((ip, port))
        sock.close()
        return result == 0
    except Exception:
        return False


def scan_ports(ip, ports):
    """Scan a list of ports on an IP. Returns dict of open ports."""
    open_ports = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=20) as executor:
        futures = {executor.submit(check_port, ip, p): p for p in ports}
        for future in concurrent.futures.as_completed(futures):
            port = futures[future]
            if future.result():
                service = COMMON_PORTS.get(port, "unknown")
                open_ports[port] = service
    return dict(sorted(open_ports.items()))


# ── HOST SCANNER ──────────────────────────────────────────────────────────────
def scan_host(ip_str, ports_to_scan):
    """Full scan of a single host: ping + hostname + ports."""
    if not ping_host(ip_str):
        return None

    hostname  = resolve_hostname(ip_str)
    open_ports = scan_ports(ip_str, ports_to_scan)
    risk       = assess_risk(open_ports)

    return {
        "ip":         ip_str,
        "hostname":   hostname or "unknown",
        "open_ports": open_ports,
        "risk":       risk,
        "scanned_at": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    }


def assess_risk(open_ports):
    """Simple risk assessment based on open ports."""
    risky = {23: "Telnet (insecure)", 21: "FTP (unencrypted)",
             3389: "RDP exposed", 445: "SMB (ransomware vector)"}
    found = [msg for port, msg in risky.items() if port in open_ports]
    if found:
        return {"level": "HIGH", "reasons": found}
    if len(open_ports) > 5:
        return {"level": "MEDIUM", "reasons": ["Many open ports"]}
    return {"level": "LOW", "reasons": []}


# ── NETWORK SCAN ──────────────────────────────────────────────────────────────
def scan_network(network_range, ports_to_scan, max_workers=50, callback=None):
    """Scan all 254 hosts in a /24 range concurrently."""
    targets = [f"{network_range}.{i}" for i in range(1, 255)]
    results = []

    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
        futures = {executor.submit(scan_host, ip, ports_to_scan): ip for ip in targets}
        done = 0
        for future in concurrent.futures.as_completed(futures):
            done += 1
            result = future.result()
            if result:
                results.append(result)
            if callback:
                callback(done, len(targets), result)

    return sorted(results, key=lambda x: int(x["ip"].split(".")[-1]))


# ── DISPLAY ───────────────────────────────────────────────────────────────────
def print_progress(done, total, found):
    pct = done / total * 100
    bar_len = 40
    filled  = int(bar_len * done / total)
    bar     = "█" * filled + "░" * (bar_len - filled)
    suffix  = f"  {C.GREEN}✔ {found['ip']}{C.RESET}" if found else ""
    print(f"\r  [{bar}] {pct:.0f}%  {done}/{total}{suffix}", end="", flush=True)


def print_results(results):
    """Pretty-print scan results."""
    print(f"\n\n{C.BOLD}{C.CYAN}{'═'*65}{C.RESET}")
    print(f"{C.BOLD}{C.CYAN}  🌐 SCAN RESULTS — {len(results)} hosts found{C.RESET}")
    print(f"{C.CYAN}{'═'*65}{C.RESET}\n")

    if not results:
        print(f"  {C.YELLOW}No active hosts found on this network.{C.RESET}\n")
        return

    for host in results:
        risk    = host["risk"]
        risk_color = C.RED if risk["level"] == "HIGH" else (C.YELLOW if risk["level"] == "MEDIUM" else C.GREEN)
        print(f"  {C.BOLD}{'─'*60}{C.RESET}")
        print(f"  {C.BOLD}IP      :{C.RESET} {C.CYAN}{host['ip']}{C.RESET}")
        print(f"  {C.BOLD}Hostname:{C.RESET} {host['hostname']}")
        print(f"  {C.BOLD}Risk    :{C.RESET} {risk_color}{risk['level']}{C.RESET}"
              + (f"  — {', '.join(risk['reasons'])}" if risk['reasons'] else ""))

        if host["open_ports"]:
            ports_str = "  ".join([f"{C.GREEN}{p}{C.RESET}({svc})" for p, svc in host["open_ports"].items()])
            print(f"  {C.BOLD}Ports   :{C.RESET} {ports_str}")
        else:
            print(f"  {C.BOLD}Ports   :{C.RESET} {C.DIM}none open{C.RESET}")
        print()

    # Summary
    high   = sum(1 for h in results if h["risk"]["level"] == "HIGH")
    medium = sum(1 for h in results if h["risk"]["level"] == "MEDIUM")
    low    = sum(1 for h in results if h["risk"]["level"] == "LOW")
    total_open = sum(len(h["open_ports"]) for h in results)

    print(f"{C.CYAN}{'═'*65}{C.RESET}")
    print(f"  {C.BOLD}SUMMARY:{C.RESET}  "
          f"{C.RED}HIGH: {high}{C.RESET}  "
          f"{C.YELLOW}MEDIUM: {medium}{C.RESET}  "
          f"{C.GREEN}LOW: {low}{C.RESET}  "
          f"│  Total open ports: {total_open}")
    print(f"{C.CYAN}{'═'*65}{C.RESET}\n")


# ── EXPORT ────────────────────────────────────────────────────────────────────
def export_results(results, name, network_range):
    """Save results as JSON and TXT report."""
    ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")

    # JSON
    json_file = f"{name}_{ts}.json"
    with open(json_file, "w") as f:
        json.dump({"network": network_range + ".0/24",
                   "scan_time": ts,
                   "hosts_found": len(results),
                   "results": results}, f, indent=2)

    # TXT
    txt_file = f"{name}_{ts}.txt"
    with open(txt_file, "w") as f:
        f.write(f"NetScan Report — {network_range}.0/24\n")
        f.write(f"Generated: {ts}\n")
        f.write(f"Hosts found: {len(results)}\n\n")
        for host in results:
            f.write(f"IP: {host['ip']}  |  Host: {host['hostname']}  |  Risk: {host['risk']['level']}\n")
            for port, svc in host["open_ports"].items():
                f.write(f"  Port {port}: {svc}\n")
            f.write("\n")

    return json_file, txt_file


# ── MAIN ──────────────────────────────────────────────────────────────────────
def main():
    parser = argparse.ArgumentParser(
        description="NetScan — Local network scanner for administration and security auditing"
    )
    parser.add_argument("--range",   help="Network prefix (e.g. 192.168.1)")
    parser.add_argument("--ports",   help="Comma-separated ports (e.g. 22,80,443). Default: common ports")
    parser.add_argument("--output",  help="Output filename prefix (saves .json and .txt)")
    parser.add_argument("--workers", type=int, default=50, help="Max concurrent threads (default: 50)")
    args = parser.parse_args()

    # Determine target range
    local_ip = get_local_ip()
    network  = args.range if args.range else get_network_range(local_ip)

    # Determine ports
    if args.ports:
        ports = [int(p.strip()) for p in args.ports.split(",")]
    else:
        ports = list(COMMON_PORTS.keys())

    print(f"\n{C.BOLD}{C.CYAN}{'═'*65}{C.RESET}")
    print(f"{C.BOLD}{C.CYAN}  🌐 NetScan — Network Scanner{C.RESET}")
    print(f"{C.CYAN}{'═'*65}{C.RESET}")
    print(f"  Local IP    : {C.CYAN}{local_ip}{C.RESET}")
    print(f"  Target range: {C.CYAN}{network}.0/24{C.RESET}  (254 hosts)")
    print(f"  Ports       : {C.CYAN}{len(ports)} ports{C.RESET}")
    print(f"  Threads     : {C.CYAN}{args.workers}{C.RESET}")
    print(f"{C.CYAN}{'─'*65}{C.RESET}\n")
    print(f"  Scanning... (this may take 30-60 seconds)\n")

    found_count = [0]
    def progress(done, total, result):
        if result:
            found_count[0] += 1
        print_progress(done, total, result)

    start    = datetime.datetime.now()
    results  = scan_network(network, ports, max_workers=args.workers, callback=progress)
    elapsed  = (datetime.datetime.now() - start).total_seconds()

    print(f"\n  Scan completed in {elapsed:.1f}s")
    print_results(results)

    if args.output and results:
        jf, tf = export_results(results, args.output, network)
        print(f"  {C.GREEN}✔ JSON saved: {jf}{C.RESET}")
        print(f"  {C.GREEN}✔ TXT  saved: {tf}{C.RESET}\n")


if __name__ == "__main__":
    main()
