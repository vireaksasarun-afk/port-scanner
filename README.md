# Python Port Scanner

A simple, multithreaded TCP port scanner written in pure Python (no external dependencies). Built as a learning project to understand how TCP connections, sockets and tools like Nmap work.

## Features

- Scan single ports, lists and ranges (`22,80,443` or `1-1024`)
- Multithreaded for speed (configurable thread count)
- Service name detection for common ports
- Optional banner grabbing to identify what's running
- Clean output with a scan summary

## Usage

Requires Python 3.9+.

```bash
# Scan the first 1024 ports on your own machine
python3 port_scanner.py 127.0.0.1

# Scan specific ports with banner grabbing
python3 port_scanner.py 127.0.0.1 -p 22,80,443,8000-8100 -b

# Tune speed
python3 port_scanner.py 127.0.0.1 -p 1-65535 -t 300 --timeout 0.3
```

Example output:

```
[*] Scanning 127.0.0.1 (127.0.0.1) - 1024 ports, 100 threads

PORT    SERVICE       BANNER
22      ssh           SSH-2.0-OpenSSH_9.6
80      http

[*] Done: 2 open port(s) found in 0.41s
```

## How it works

1. The target hostname is resolved to an IP address.
2. For each port, the scanner attempts a full **TCP connect** (the three-way handshake: SYN → SYN-ACK → ACK).
3. If the connection succeeds, the port is **open**. If it's refused or times out, it's treated as **closed/filtered**.
4. A thread pool runs many connection attempts at once, so scanning 1000 ports takes seconds instead of minutes.
5. With `-b`, the scanner waits briefly for the service to send a greeting (a "banner"), which often reveals the software and version.

## What I learned

- How TCP sockets and the three-way handshake work
- The difference between open, closed and filtered ports
- Using `concurrent.futures` for I/O-bound concurrency in Python
- Why banner grabbing is useful for reconnaissance and asset inventory

## Roadmap

- [ ] Save results to JSON/CSV
- [ ] UDP scanning
- [ ] Scan multiple hosts / CIDR ranges
- [ ] Unit tests

## ⚠️ Legal disclaimer

This tool is for **educational purposes only!**. Only scan systems you own or have explicit written permission to test. Unauthorized port scanning may be illegal in your country. For safe practice, use `127.0.0.1` or [scanme.nmap.org](http://scanme.nmap.org/), which Nmap's authors provide for testing.

## License

MIT
