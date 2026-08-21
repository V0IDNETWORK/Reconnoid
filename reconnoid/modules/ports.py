"""Conservative TCP connect port scanning with optional banner grabbing.

No exploitation, no protocol-specific attacks - just a connect() and,
for a couple of very common text protocols, a read of whatever banner
the service offers unprompted.
"""
from __future__ import annotations

import concurrent.futures
import logging
import socket
from typing import Dict, List, Optional

from ..core.config import DEFAULT_PORTS

PORT_SERVICE_MAP = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 111: "RPCBind", 135: "MSRPC",
    139: "NetBIOS", 143: "IMAP", 443: "HTTPS", 445: "SMB",
    465: "SMTPS", 587: "SMTP-Submission", 993: "IMAPS", 995: "POP3S",
    1433: "MSSQL", 1723: "PPTP", 3000: "Dev-Server", 3306: "MySQL",
    3389: "RDP", 5432: "PostgreSQL", 5900: "VNC", 6379: "Redis",
    8000: "HTTP-Alt", 8080: "HTTP-Proxy", 8443: "HTTPS-Alt",
    8888: "HTTP-Alt", 9200: "Elasticsearch", 9300: "Elasticsearch-Transport",
    27017: "MongoDB",
}

# Ports where reading a passive banner (no data sent) is safe and useful.
BANNER_PORTS = {21, 22, 25, 110, 143}


def parse_port_spec(spec: str) -> List[int]:
    """Parse '80,443,8080' or '1-1000' or a mix into a sorted port list."""
    ports: set = set()
    for chunk in spec.split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        if "-" in chunk:
            start, end = chunk.split("-", 1)
            ports.update(range(int(start), int(end) + 1))
        else:
            ports.add(int(chunk))
    return sorted(p for p in ports if 0 < p < 65536)


def _grab_banner(sock: socket.socket) -> Optional[str]:
    try:
        sock.settimeout(1.5)
        data = sock.recv(256)
        return data.decode(errors="ignore").strip() or None
    except (socket.timeout, OSError):
        return None


def _scan_port(ip: str, port: int, timeout: int, grab_banners: bool) -> Optional[Dict]:
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    try:
        with socket.socket(family, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            addr = (ip, port, 0, 0) if family == socket.AF_INET6 else (ip, port)
            if s.connect_ex(addr) != 0:
                return None
            banner = _grab_banner(s) if (grab_banners and port in BANNER_PORTS) else None
            return {
                "ip": ip, "port": port,
                "service": PORT_SERVICE_MAP.get(port, "unknown"),
                "banner": banner,
            }
    except socket.error:
        return None


def run(ips: List[str], ports: Optional[List[int]], threads: int, timeout: int,
        grab_banners: bool, logger: logging.Logger) -> List[Dict]:
    ports = ports or DEFAULT_PORTS
    if not ips:
        logger.warning("No IP addresses available for port scan")
        return []

    logger.info(f"Scanning {len(ports)} port(s) across {len(ips)} address(es)")
    results: List[Dict] = []
    tasks = [(ip, port) for ip in ips for port in ports]

    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as ex:
        futures = [ex.submit(_scan_port, ip, port, timeout, grab_banners) for ip, port in tasks]
        for fut in concurrent.futures.as_completed(futures):
            res = fut.result()
            if res:
                results.append(res)

    results.sort(key=lambda r: (r["ip"], r["port"]))
    logger.info(f"{len(results)} open port(s) found")
    return results
