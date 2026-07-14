# Port Scanner (Python)

**Intern ID:** CITS6657

A fast, multithreaded TCP port scanner built for network security auditing
and internship coursework. It performs TCP connect scans, identifies common
services by port number, and attempts lightweight banner grabbing on open
ports.

## ⚠️ Legal & Ethical Notice

Only scan hosts and networks that **you own** or that you have **explicit
written authorization** to test. Unauthorized port scanning may violate the
Computer Fraud and Abuse Act (US), the Computer Misuse Act (UK), or
equivalent laws elsewhere. This tool is provided strictly for educational
use and authorized security assessments.

## Features

- Multithreaded scanning (configurable thread count) for speed
- TCP connect scan (no raw sockets / root privileges required)
- Flexible port specification: single ports, ranges, or comma-separated lists
- Common service name lookup (SSH, HTTP, FTP, MySQL, RDP, etc.)
- Basic banner grabbing on open ports
- Clean, timestamped scan report

## Requirements

- Python 3.7+
- No external dependencies (uses only the standard library)

## Usage

```bash
# Scan a specific port range
python port_scanner.py -t 192.168.1.1 -p 1-1024

# Scan specific ports
python port_scanner.py -t 192.168.1.1 -p 22,80,443,3306

# Quick scan of common/well-known ports
python port_scanner.py -t 192.168.1.1 --top-ports

# Tune thread count and timeout for slower/faster networks
python port_scanner.py -t 192.168.1.1 -p 1-65535 --threads 200 --timeout 0.3
```

### Sample Output

```
[!] Only scan systems you own or are authorized to test.

============================================================
Port Scanner - Target: 192.168.1.1 (192.168.1.1)
Started at: 2026-07-13 21:14:00
Scanning 21 port(s) with 21 threads
============================================================
  [OPEN]  Port 22     SSH
  [OPEN]  Port 80     HTTP
  [OPEN]  Port 443    HTTPS
============================================================
Scan completed in 0.42 seconds
Open ports found: 3

Summary:
  22/tcp	SSH
  80/tcp	HTTP
  443/tcp	HTTPS
============================================================
```

## How It Works

1. Resolves the target hostname to an IP address.
2. Spins up a thread pool that pulls ports from a shared queue.
3. Each thread attempts a TCP `connect()` to the target/port pair.
4. A successful connection (`errno == 0`) means the port is open; the
   scanner then tries to read a short banner before closing the socket.
5. Results are collected thread-safely and printed in a summary report.

## Possible Extensions

- Add UDP scanning support
- Export results to JSON/CSV for reporting
- Integrate with the threat-intel scraper in this repo to flag known
  malicious IPs before scanning
- Add SYN (stealth) scanning via `scapy` (requires root/admin privileges)
