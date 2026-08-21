"""Low-level networking helpers shared by multiple modules.

Kept dependency-light (stdlib `socket` for resolution) so modules
that only need an IP don't have to pull in dnspython.
"""
from __future__ import annotations

import re
import socket
import uuid
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlparse

_DOMAIN_RE = re.compile(
    r"^(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))+$"
)


def normalize_domain(raw: str) -> str:
    """Turn user input ('https://Example.com/path', 'example.com:443')
    into a bare, lowercase, dot-stripped hostname."""
    raw = raw.strip()
    if "://" not in raw:
        raw = "http://" + raw
    parsed = urlparse(raw)
    host = parsed.netloc or parsed.path
    host = host.split("@")[-1]  # drop any userinfo
    host = host.split(":")[0].split("/")[0]
    return host.lower().strip(".")


def is_valid_domain(domain: str) -> bool:
    """Conservative syntactic check - not a guarantee the domain resolves."""
    if not domain or len(domain) > 253:
        return False
    return bool(_DOMAIN_RE.match(domain))


def resolve_all(host: str) -> Tuple[List[str], List[str]]:
    """Resolve a host to (ipv4_addresses, ipv6_addresses), best-effort."""
    ipv4, ipv6 = set(), set()
    try:
        for family, _, _, _, sockaddr in socket.getaddrinfo(host, None):
            if family == socket.AF_INET:
                ipv4.add(sockaddr[0])
            elif family == socket.AF_INET6:
                ipv6.add(sockaddr[0])
    except socket.gaierror:
        pass
    return sorted(ipv4), sorted(ipv6)


def reverse_dns(ip: str) -> Optional[str]:
    try:
        return socket.gethostbyname_ex(ip)[0] if ":" not in ip else socket.getnameinfo((ip, 0), 0)[0]
    except (socket.herror, socket.gaierror, OSError):
        return None


def detect_wildcard_dns(domain: str, samples: int = 3) -> Optional[List[str]]:
    """Query a handful of near-certainly-nonexistent subdomains.

    If they all resolve to the same address set, the zone has
    wildcard DNS and that address set should be used to filter out
    false-positive subdomain discoveries. Returns the wildcard IPs,
    or None if no wildcard behavior was detected.
    """
    seen: List[frozenset] = []
    for _ in range(samples):
        probe = f"{uuid.uuid4().hex[:16]}.{domain}"
        ipv4, ipv6 = resolve_all(probe)
        addrs = frozenset(ipv4 + ipv6)
        if not addrs:
            return None  # at least one probe correctly failed to resolve
        seen.append(addrs)
    if seen and all(s == seen[0] for s in seen):
        return sorted(seen[0])
    return None


class DNSCache:
    """Tiny in-memory cache to avoid repeat lookups within one run."""

    def __init__(self):
        self._cache: Dict[str, Tuple[List[str], List[str]]] = {}

    def resolve(self, host: str) -> Tuple[List[str], List[str]]:
        if host not in self._cache:
            self._cache[host] = resolve_all(host)
        return self._cache[host]
