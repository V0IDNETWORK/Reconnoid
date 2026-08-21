"""DNS record enumeration and basic mail/CAA hygiene checks.

Deliberately does not flag missing records (e.g. no DMARC) as a
vulnerability - it reports what's present/absent and lets the
consumer of the report make that judgment.
"""
from __future__ import annotations

import logging
from typing import Any, Dict, List

from ..utils.networking import detect_wildcard_dns

try:
    import dns.resolver
    HAS_DNSPYTHON = True
except ImportError:
    HAS_DNSPYTHON = False

RECORD_TYPES = ["A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "CAA", "SRV"]


def _resolve_type(resolver, name: str, rtype: str, timeout: int) -> List[str]:
    try:
        answers = resolver.resolve(name, rtype, lifetime=timeout)
        return [str(r).strip() for r in answers]
    except Exception:
        return []


def run(domain: str, timeout: int, logger: logging.Logger) -> Dict[str, Any]:
    result: Dict[str, Any] = {
        "records": {},
        "spf": None,
        "dmarc": None,
        "dkim_selectors_checked": [],
        "wildcard_dns": None,
        "available": HAS_DNSPYTHON,
    }

    if not HAS_DNSPYTHON:
        logger.warning("dnspython not installed - skipping DNS record enumeration")
        return result

    logger.info(f"Enumerating DNS records for {domain}")
    resolver = dns.resolver.Resolver()
    resolver.timeout = timeout
    resolver.lifetime = timeout

    records: Dict[str, List[str]] = {}
    for rtype in RECORD_TYPES:
        records[rtype] = _resolve_type(resolver, domain, rtype, timeout)
    result["records"] = records

    for txt in records.get("TXT", []):
        if "v=spf1" in txt.replace('"', ""):
            result["spf"] = txt

    dmarc_records = _resolve_type(resolver, f"_dmarc.{domain}", "TXT", timeout)
    if dmarc_records:
        result["dmarc"] = dmarc_records[0]

    common_dkim_selectors = ["default", "google", "selector1", "selector2", "k1", "mail"]
    for selector in common_dkim_selectors:
        recs = _resolve_type(resolver, f"{selector}._domainkey.{domain}", "TXT", timeout)
        result["dkim_selectors_checked"].append(selector)
        if recs:
            result.setdefault("dkim_found", []).append({"selector": selector, "record": recs[0]})

    wildcard = detect_wildcard_dns(domain)
    result["wildcard_dns"] = wildcard
    if wildcard:
        logger.warning(f"Wildcard DNS detected for *.{domain} -> {wildcard}")

    return result
