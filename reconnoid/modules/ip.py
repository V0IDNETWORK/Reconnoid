"""IP resolution: forward (A/AAAA via getaddrinfo) and reverse DNS."""
from __future__ import annotations

import logging
from typing import Any, Dict

from ..utils.networking import resolve_all, reverse_dns


def run(domain: str, logger: logging.Logger) -> Dict[str, Any]:
    logger.info(f"Resolving IP addresses for {domain}")
    ipv4, ipv6 = resolve_all(domain)
    reverse = {}
    for ip in ipv4 + ipv6:
        rev = reverse_dns(ip)
        if rev:
            reverse[ip] = rev
    logger.info(f"Found {len(ipv4)} IPv4 and {len(ipv6)} IPv6 address(es)")
    return {
        "ipv4": ipv4,
        "ipv6": ipv6,
        "addresses": ipv4 + ipv6,  # kept for CLI-compat with the old single list
        "reverse_dns": reverse,
    }
