"""Subdomain enumeration: certificate-transparency hostnames + DNS brute
force, merged and resolved with wildcard-DNS filtering so random
nonexistent subdomains under a wildcard zone aren't reported as real.
"""
from __future__ import annotations

import concurrent.futures
import logging
from pathlib import Path
from typing import Dict, List, Optional, Set

from ..core.models import SubdomainRecord
from ..utils.networking import DNSCache, detect_wildcard_dns, resolve_all

DEFAULT_WORDLIST_PATH = Path(__file__).resolve().parent.parent.parent / "wordlists" / "subdomains.txt"

try:
    import dns.resolver
    HAS_DNSPYTHON = True
except ImportError:
    HAS_DNSPYTHON = False


def _load_wordlist(path: Optional[str]) -> List[str]:
    if path:
        words = [w.strip() for w in Path(path).read_text(encoding="utf-8").splitlines() if w.strip()]
        if words:
            return words
    if DEFAULT_WORDLIST_PATH.exists():
        return [w.strip() for w in DEFAULT_WORDLIST_PATH.read_text(encoding="utf-8").splitlines() if w.strip()]
    return ["www", "mail", "api", "dev", "staging", "admin", "test", "vpn", "ftp"]


def _cname_for(name: str, timeout: int) -> Optional[str]:
    if not HAS_DNSPYTHON:
        return None
    try:
        resolver = dns.resolver.Resolver()
        resolver.timeout = timeout
        resolver.lifetime = timeout
        answers = resolver.resolve(name, "CNAME", lifetime=timeout)
        return str(answers[0].target).rstrip(".")
    except Exception:
        return None


def run(domain: str, threads: int, timeout: int, wordlist_path: Optional[str],
        use_bruteforce: bool, cert_hostnames: Optional[List[str]],
        recursive: bool, logger: logging.Logger) -> List[Dict]:

    logger.info("Enumerating subdomains")
    candidates: Set[str] = set(cert_hostnames or [])

    if use_bruteforce:
        wordlist = _load_wordlist(wordlist_path)
        logger.info(f"Brute-forcing with {len(wordlist)} word(s)")
        candidates |= {f"{word}.{domain}" for word in wordlist}

    wildcard_ips = detect_wildcard_dns(domain)
    if wildcard_ips:
        logger.warning(f"Wildcard DNS active for *.{domain}; filtering matches against {wildcard_ips}")

    cache = DNSCache()
    records: Dict[str, SubdomainRecord] = {}

    def resolve_one(sub: str):
        ipv4, ipv6 = cache.resolve(sub)
        return sub, ipv4, ipv6

    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as ex:
        futures = [ex.submit(resolve_one, c) for c in sorted(candidates)]
        for fut in concurrent.futures.as_completed(futures):
            sub, ipv4, ipv6 = fut.result()
            all_ips = ipv4 + ipv6
            if not all_ips:
                continue
            wildcard_match = bool(wildcard_ips) and sorted(all_ips) == wildcard_ips
            source = "certificates" if sub in (cert_hostnames or []) else "bruteforce"
            rec = records.get(sub)
            if rec:
                rec.sources.append(source)
            else:
                records[sub] = SubdomainRecord(
                    subdomain=sub, ip_addresses=all_ips,
                    sources=[source], wildcard_match=wildcard_match,
                )

    # CNAME enrichment (kept separate/second pass to bound concurrency cost)
    if HAS_DNSPYTHON and records:
        with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as ex:
            futs = {ex.submit(_cname_for, sub, timeout): sub for sub in records}
            for fut in concurrent.futures.as_completed(futs):
                sub = futs[fut]
                cname = fut.result()
                if cname:
                    records[sub].cname = cname

    result = sorted((r.to_dict() for r in records.values()), key=lambda r: r["subdomain"])
    real = [r for r in result if not r["wildcard_match"]]
    logger.info(f"Found {len(real)} subdomain(s)"
                + (f" ({len(result) - len(real)} filtered as wildcard matches)" if wildcard_ips else ""))
    return result
