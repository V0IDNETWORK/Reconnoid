"""Certificate Transparency intelligence via crt.sh.

Used both as a standalone module (issuers, validity windows, wildcard
certs) and as a hostname source for subdomain enumeration.
"""
from __future__ import annotations

import logging
from typing import Any, Dict, List, Set

import requests

from ..utils.http import safe_get


def _fetch_crtsh(session: requests.Session, domain: str, timeout: int) -> List[dict]:
    url = f"https://crt.sh/?q=%25.{domain}&output=json"
    resp = safe_get(session, url, timeout=max(timeout, 15))
    if resp is None or resp.status_code != 200 or not resp.text.strip():
        return []
    try:
        return resp.json()
    except ValueError:
        return []


def run(domain: str, session: requests.Session, timeout: int, logger: logging.Logger) -> Dict[str, Any]:
    logger.info(f"Querying certificate transparency logs for {domain}")
    entries = _fetch_crtsh(session, domain, timeout)
    if not entries:
        logger.warning("crt.sh returned no data (service may be unavailable or rate-limiting)")
        return {"available": bool(entries), "hostnames": [], "issuers": [], "certificates": []}

    hostnames: Set[str] = set()
    issuers: Set[str] = set()
    wildcard_hosts: Set[str] = set()
    certs = []

    for entry in entries:
        name_value = entry.get("name_value", "") or ""
        issuer = entry.get("issuer_name", "") or ""
        if issuer:
            issuers.add(issuer)
        names_in_entry = []
        for line in name_value.split("\n"):
            name = line.strip().lower()
            if not name:
                continue
            is_wildcard = name.startswith("*.")
            bare = name.lstrip("*.")
            if bare.endswith(domain):
                hostnames.add(bare)
                names_in_entry.append(bare)
                if is_wildcard:
                    wildcard_hosts.add(bare)
        certs.append({
            "id": entry.get("id"),
            "issuer": issuer,
            "not_before": entry.get("not_before"),
            "not_after": entry.get("not_after"),
            "names": names_in_entry,
        })

    logger.info(f"crt.sh returned {len(hostnames)} unique hostname(s) across {len(certs)} certificate(s)")
    return {
        "available": True,
        "hostnames": sorted(hostnames),
        "wildcard_hostnames": sorted(wildcard_hosts),
        "issuers": sorted(issuers),
        "certificates": certs[:500],  # cap raw cert list to keep JSON sane
    }
