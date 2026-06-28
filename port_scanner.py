#!/usr/bin/env python3
"""
Port Scanner — Ashraf Isse
A multi-threaded TCP port scanner with service detection and export functionality.
Usage: python3 port_scanner.py <target> [options]
"""

import socket
import argparse
import threading
import sys
import json
import csv
from datetime import datetime
from queue import Queue

# ─── Colour output ────────────────────────────────────────────────────────────
GREEN  = "\033[92m"
RED    = "\033[91m"
YELLOW = "\033[93m"
CYAN   = "\033[96m"
RESET  = "\033[0m"
BOLD   = "\033[1m"

# ─── Common ports and their services ──────────────────────────────────────────
COMMON_SERVICES = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS", 445: "SMB",
    3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 5900: "VNC",
    6379: "Redis", 8080: "HTTP-Alt", 8443: "HTTPS-Alt", 27017: "MongoDB"
}

# ─── Banner grabbing ───────────────────────────────────────────────────────────
def grab_banner(ip, port, timeout=1.5):
    """Attempt to grab a service banner from an open port."""
    try:
        s = socket.socket()
        s.settimeout(timeout)
        s.connect((ip, port))
        # Send a generic HTTP request for web ports
        if port in (80, 8080, 8443, 443):
            s.send(b"HEAD / HTTP/1.0\r\n\r\n")
        banner = s.recv(1024).decode(errors="ignore").strip()
        s.close()
        return banner[:80] if banner else None
    except Exception:
        return None

# ─── Port scan worker ─────────────────────────────────────────────────────────
open_ports = []
lock = threading.Lock()

def scan_port(ip, port, timeout, grab):
    """Scan a single port and record results."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        result = s.connect_ex((ip, port))
        s.close()

        if result == 0:
            service = COMMON_SERVICES.get(port, "Unknown")
            banner  = grab_banner(ip, port) if grab else None
            with lock:
                open_ports.append({
                    "port":    port,
                    "service": service,
                    "banner":  banner
                })
            banner_str = f"  [{banner}]" if banner else ""
            print(f"  {GREEN}[OPEN]{RESET}  Port {BOLD}{port:>5}{RESET}  {CYAN}{service:<15}{RESET}{banner_str}")
    except Exception:
        pass

# ─── Thread pool ──────────────────────────────────────────────────────────────
def worker(ip, timeout, grab, queue):
    while not queue.empty():
        port = queue.get()
        scan_port(ip, port, timeout, grab)
        queue.task_done()

# ─── Resolve target ───────────────────────────────────────────────────────────
def resolve(target):
    try:
        ip = socket.gethostbyname(target)
        return ip
    except socket.gaierror:
        print(f"{RED}[ERROR]{RESET} Could not resolve host: {target}")
        sys.exit(1)

# ─── Export results ───────────────────────────────────────────────────────────
def export_json(results, filename):
    with open(filename, "w") as f:
        json.dump(results, f, indent=2)
    print(f"\n{YELLOW}[+] Results saved to {filename}{RESET}")

def export_csv(results, filename):
    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=["port", "service", "banner"])
        writer.writeheader()
        writer.writerows(results)
    print(f"\n{YELLOW}[+] Results saved to {filename}{RESET}")

# ─── Port range parser ────────────────────────────────────────────────────────
def parse_ports(port_arg):
    """Parse port argument: single, range, or comma-separated."""
    ports = []
    for part in port_arg.split(","):
        part = part.strip()
        if "-" in part:
            start, end = part.split("-")
            ports.extend(range(int(start), int(end) + 1))
        else:
            ports.append(int(part))
    return sorted(set(ports))

# ─── Main ─────────────────────────────────────────────────────────────────────
def main():
    parser = argparse.ArgumentParser(
        description="Multi-threaded TCP Port Scanner with banner grabbing",
        formatter_class=argparse.RawTextHelpFormatter
    )
    parser.add_argument("target",
        help="Target hostname or IP address")
    parser.add_argument("-p", "--ports", default="1-1024",
        help="Port range/list (default: 1-1024)\nExamples: 80, 22-443, 80,443,8080")
    parser.add_argument("-t", "--threads", type=int, default=100,
        help="Number of threads (default: 100)")
    parser.add_argument("--timeout", type=float, default=1.0,
        help="Connection timeout in seconds (default: 1.0)")
    parser.add_argument("--banner", action="store_true",
        help="Attempt to grab service banners")
    parser.add_argument("--top", action="store_true",
        help="Scan top 18 common ports only")
    parser.add_argument("--export", choices=["json", "csv"],
        help="Export results to file (json or csv)")
    args = parser.parse_args()

    # Resolve target
    ip = resolve(args.target)

    # Determine ports
    if args.top:
        ports = sorted(COMMON_SERVICES.keys())
    else:
        ports = parse_ports(args.ports)

    # Print header
    print(f"""
{BOLD}{'═' * 55}{RESET}
{BOLD}  Port Scanner — github.com/ashrafisse{RESET}
{'═' * 55}
  Target  : {CYAN}{args.target}{RESET} ({ip})
  Ports   : {len(ports)} port(s)
  Threads : {args.threads}
  Timeout : {args.timeout}s
  Banners : {'Yes' if args.banner else 'No'}
  Started : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
{'═' * 55}
""")

    start_time = datetime.now()

    # Build queue and run threads
    queue = Queue()
    for port in ports:
        queue.put(port)

    threads = []
    for _ in range(min(args.threads, len(ports))):
        t = threading.Thread(target=worker, args=(ip, args.timeout, args.banner, queue))
        t.daemon = True
        t.start()
        threads.append(t)

    queue.join()

    # Summary
    duration = (datetime.now() - start_time).total_seconds()
    print(f"""
{'═' * 55}
  Scan complete in {duration:.2f}s
  {GREEN}{len(open_ports)} open port(s){RESET} found out of {len(ports)} scanned
{'═' * 55}""")

    # Export
    if args.export and open_ports:
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"scan_{args.target}_{timestamp}.{args.export}"
        results = {
            "target": args.target,
            "ip": ip,
            "scan_time": str(datetime.now()),
            "open_ports": sorted(open_ports, key=lambda x: x["port"])
        }
        if args.export == "json":
            export_json(results, filename)
        else:
            export_csv(sorted(open_ports, key=lambda x: x["port"]), filename)

if __name__ == "__main__":
    main()
