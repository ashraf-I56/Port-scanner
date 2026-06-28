# 🔍 Python Port Scanner

A multi-threaded TCP port scanner built in Python with service detection, banner grabbing, and JSON/CSV export.

Built as part of my cybersecurity portfolio while studying BSc Cyber Security at the University of East London.

---

## Features

- **Multi-threaded scanning** — scans hundreds of ports simultaneously using Python's threading module
- **Service detection** — identifies common services (HTTP, SSH, FTP, RDP, MySQL etc.) by port number
- **Banner grabbing** — attempts to retrieve service banners from open ports
- **Flexible port ranges** — scan single ports, ranges, or comma-separated lists
- **Top ports mode** — quickly scan the 18 most common ports
- **Export results** — save findings as JSON or CSV for reporting
- **Clean CLI output** — colour-coded results with scan summary

---

## Usage

```bash
# Scan top 18 common ports
python3 port_scanner.py scanme.nmap.org --top

# Scan port range 1-1024
python3 port_scanner.py 192.168.1.1 -p 1-1024

# Scan specific ports with banner grabbing
python3 port_scanner.py example.com -p 22,80,443,8080 --banner

# Export results to JSON
python3 port_scanner.py 192.168.1.1 -p 1-1024 --export json

# Increase threads for faster scanning
python3 port_scanner.py 192.168.1.1 -p 1-65535 --threads 200
```

---

## Example Output

```
═══════════════════════════════════════════════════════
  Port Scanner — github.com/ashrafisse
═══════════════════════════════════════════════════════
  Target  : scanme.nmap.org (45.33.32.156)
  Ports   : 18 port(s)
  Threads : 100
  Timeout : 2.0s
  Banners : No
  Started : 2026-06-28 14:02:58
═══════════════════════════════════════════════════════

  [OPEN]  Port    22  SSH
  [OPEN]  Port    80  HTTP

═══════════════════════════════════════════════════════
  Scan complete in 2.01s
  2 open port(s) found out of 18 scanned
═══════════════════════════════════════════════════════
```

---

## Options

| Flag | Description | Default |
|------|-------------|---------|
| `-p, --ports` | Port range or list (e.g. `1-1024`, `80,443`) | `1-1024` |
| `-t, --threads` | Number of threads | `100` |
| `--timeout` | Connection timeout in seconds | `1.0` |
| `--banner` | Enable banner grabbing | Off |
| `--top` | Scan top 18 common ports | Off |
| `--export` | Export results (`json` or `csv`) | None |

---

## What I Learned

- How TCP connections work at a socket level (`connect_ex` vs `connect`)
- Threading in Python — using `Queue` and `Lock` for thread-safe port scanning
- Service identification by port number and banner grabbing techniques
- How to structure a CLI tool with `argparse`
- Responsible scanning — only scan systems you own or have permission to test

---

## Legal Notice

> Only use this tool on systems you own or have explicit permission to scan. Unauthorised port scanning may be illegal in your jurisdiction.

---

## About Me

BSc Cyber Security student at the University of East London (First Class average).
Currently completing the TryHackMe SOC Level 1 pathway and building towards CompTIA Security+.

- 🔗 [TryHackMe Profile](https://tryhackme.com/p/ashrafisse)
- 📧 ashrafisse22@gmail.com
