#!/usr/bin/env python3
"""
Port Scanner - A multithreaded TCP port scanner for network security auditing.

IMPORTANT: Only scan hosts/networks you own or have explicit written
authorization to test. Unauthorized port scanning may be illegal
depending on your jurisdiction and network policy.

Usage:
    python port_scanner.py -t 192.168.1.1 -p 1-1024
    python port_scanner.py -t scanme.nmap.org -p 20,21,22,80,443
    python port_scanner.py -t 192.168.1.1 --top-ports
"""

import argparse
import socket
import sys
import threading
import time
from datetime import datetime
from queue import Queue

# A short list of common ports and their typical services, used for
# quick scans and for labeling results in the report.
COMMON_PORTS = {
    20: "FTP-DATA", 21: "FTP", 22: "SSH", 23: "TELNET", 25: "SMTP",
    53: "DNS", 67: "DHCP", 68: "DHCP", 80: "HTTP", 110: "POP3",
    111: "RPCBIND", 123: "NTP", 135: "MSRPC", 137: "NETBIOS-NS",
    138: "NETBIOS-DGM", 139: "NETBIOS-SSN", 143: "IMAP", 161: "SNMP",
    389: "LDAP", 443: "HTTPS", 445: "SMB", 465: "SMTPS", 587: "SMTP-SUB",
    993: "IMAPS", 995: "POP3S", 1433: "MSSQL", 1521: "ORACLE",
    3306: "MYSQL", 3389: "RDP", 5432: "POSTGRESQL", 5900: "VNC",
    6379: "REDIS", 8080: "HTTP-ALT", 8443: "HTTPS-ALT", 27017: "MONGODB",
}

print_lock = threading.Lock()


def parse_ports(port_string):
    """Parse a port specification like '22,80,443' or '1-1024' or a mix."""
    ports = set()
    for part in port_string.split(","):
        part = part.strip()
        if "-" in part:
            start, end = part.split("-")
            ports.update(range(int(start), int(end) + 1))
        else:
            ports.add(int(part))
    return sorted(p for p in ports if 0 < p <= 65535)


def grab_banner(sock):
    """Try to read a service banner from an open socket (best effort)."""
    try:
        sock.settimeout(1)
        banner = sock.recv(1024).decode(errors="ignore").strip()
        return banner[:100] if banner else ""
    except Exception:
        return ""


def scan_port(target_ip, port, timeout, results):
    """Attempt a TCP connect to a single port and record the result if open."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        result = sock.connect_ex((target_ip, port))
        if result == 0:
            service = COMMON_PORTS.get(port, "unknown")
            banner = grab_banner(sock)
            with print_lock:
                results.append((port, service, banner))
                banner_display = f" - {banner}" if banner else ""
                print(f"  [OPEN]  Port {port:<6} {service:<12}{banner_display}")
    except Exception:
        pass
    finally:
        sock.close()


def worker(target_ip, timeout, results, q):
    while True:
        port = q.get()
        if port is None:
            break
        scan_port(target_ip, port, timeout, results)
        q.task_done()


def run_scan(target, ports, threads=100, timeout=0.5):
    try:
        target_ip = socket.gethostbyname(target)
    except socket.gaierror:
        print(f"[!] Could not resolve host: {target}")
        sys.exit(1)

    print("=" * 60)
    print(f"Port Scanner - Target: {target} ({target_ip})")
    print(f"Started at: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"Scanning {len(ports)} port(s) with {threads} threads")
    print("=" * 60)

    results = []
    q = Queue()
    start = time.time()

    thread_list = []
    for _ in range(min(threads, len(ports)) or 1):
        t = threading.Thread(target=worker, args=(target_ip, timeout, results, q))
        t.daemon = True
        t.start()
        thread_list.append(t)

    for port in ports:
        q.put(port)

    q.join()

    for _ in thread_list:
        q.put(None)
    for t in thread_list:
        t.join()

    elapsed = time.time() - start
    print("=" * 60)
    print(f"Scan completed in {elapsed:.2f} seconds")
    print(f"Open ports found: {len(results)}")
    if results:
        print("\nSummary:")
        for port, service, banner in sorted(results):
            print(f"  {port}/tcp\t{service}")
    print("=" * 60)
    return results


def main():
    parser = argparse.ArgumentParser(
        description="Multithreaded TCP port scanner for authorized security testing."
    )
    parser.add_argument("-t", "--target", required=True, help="Target IP address or hostname")
    parser.add_argument(
        "-p", "--ports", default=None,
        help="Ports to scan, e.g. '22,80,443' or '1-1024'. Default: common ports."
    )
    parser.add_argument(
        "--top-ports", action="store_true",
        help="Scan only the well-known common service ports."
    )
    parser.add_argument("--threads", type=int, default=100, help="Number of worker threads (default: 100)")
    parser.add_argument("--timeout", type=float, default=0.5, help="Socket timeout in seconds (default: 0.5)")

    args = parser.parse_args()

    if args.top_ports or args.ports is None:
        ports = sorted(COMMON_PORTS.keys())
    else:
        ports = parse_ports(args.ports)

    print("\n[!] Only scan systems you own or are authorized to test.\n")
    run_scan(args.target, ports, threads=args.threads, timeout=args.timeout)


if __name__ == "__main__":
    main()
