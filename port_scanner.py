#!/usr/bin/env python3
"""
A simple multithreaded TCP port scanner.

For educational use only. Scan only hosts you own or have explicit
permission to test (e.g. localhost or scanme.nmap.org).
"""

import argparse
import socket
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

# A few well-known ports so results are easier to read.
COMMON_SERVICES = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns",
    80: "http", 110: "pop3", 143: "imap", 443: "https", 445: "smb",
    3306: "mysql", 3389: "rdp", 5432: "postgresql", 6379: "redis",
    8000: "http-alt", 8080: "http-proxy", 27017: "mongodb",
}


def parse_ports(spec: str) -> list[int]:
    """Turn a spec like '22,80,8000-8100' into a sorted list of ports."""
    ports = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            start, end = (int(x) for x in part.split("-", 1))
            if start > end:
                start, end = end, start
            ports.update(range(start, end + 1))
        else:
            ports.add(int(part))
    bad = [p for p in ports if not 1 <= p <= 65535]
    if bad:
        raise ValueError(f"Ports must be between 1 and 65535 (got {bad[0]})")
    return sorted(ports)


def service_name(port: int) -> str:
    """Best-effort service name for a port."""
    if port in COMMON_SERVICES:
        return COMMON_SERVICES[port]
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return "unknown"


def grab_banner(sock: socket.socket) -> str:
    """Try to read a short banner some services send on connect."""
    try:
        sock.settimeout(0.5)
        data = sock.recv(1024)
        return data.decode(errors="replace").strip().splitlines()[0][:80] if data else ""
    except (OSError, IndexError):
        return ""


def scan_port(host: str, port: int, timeout: float, banner: bool) -> tuple[int, bool, str]:
    """Attempt a TCP connect. Returns (port, is_open, banner)."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        if sock.connect_ex((host, port)) == 0:
            return port, True, grab_banner(sock) if banner else ""
    return port, False, ""


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Simple multithreaded TCP port scanner (educational use only)."
    )
    parser.add_argument("host", help="Target hostname or IP, e.g. 127.0.0.1")
    parser.add_argument("-p", "--ports", default="1-1024",
                        help="Ports to scan, e.g. '22,80,443' or '1-1024' (default: 1-1024)")
    parser.add_argument("-t", "--threads", type=int, default=100,
                        help="Number of worker threads (default: 100)")
    parser.add_argument("--timeout", type=float, default=0.5,
                        help="Connection timeout in seconds (default: 0.5)")
    parser.add_argument("-b", "--banner", action="store_true",
                        help="Try to grab service banners from open ports")
    args = parser.parse_args()

    try:
        ports = parse_ports(args.ports)
    except ValueError as e:
        print(f"[!] Invalid port spec: {e}", file=sys.stderr)
        return 2

    try:
        ip = socket.gethostbyname(args.host)
    except socket.gaierror:
        print(f"[!] Could not resolve host: {args.host}", file=sys.stderr)
        return 2

    print(f"[*] Scanning {args.host} ({ip}) - {len(ports)} ports, {args.threads} threads")
    start = time.perf_counter()
    open_ports = []

    try:
        with ThreadPoolExecutor(max_workers=args.threads) as pool:
            futures = [pool.submit(scan_port, ip, p, args.timeout, args.banner) for p in ports]
            for future in as_completed(futures):
                port, is_open, banner = future.result()
                if is_open:
                    open_ports.append((port, banner))
    except KeyboardInterrupt:
        print("\n[!] Scan interrupted by user")
        return 130

    elapsed = time.perf_counter() - start

    if open_ports:
        print(f"\n{'PORT':<8}{'SERVICE':<14}BANNER")
        for port, banner in sorted(open_ports):
            print(f"{port:<8}{service_name(port):<14}{banner}")
    else:
        print("\n[-] No open ports found.")

    print(f"\n[*] Done: {len(open_ports)} open port(s) found in {elapsed:.2f}s")
    return 0


if __name__ == "__main__":
    sys.exit(main())
