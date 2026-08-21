"""Passive WAF/CDN fingerprinting from response headers and cookies only.

No bypass or evasion testing is performed - this purely observes the
normal response to a single benign request.
"""
from __future__ import annotations

import logging
from typing import Any, Dict, List

import requests

from ..utils.http import safe_get

# provider -> list of (header_name, substring) or ("cookie", substring)
WAF_SIGNATURES: Dict[str, List[tuple]] = {
    "Cloudflare": [("Server", "cloudflare"), ("cookie", "__cfduid"), ("header_name", "CF-RAY")],
    "Akamai": [("Server", "akamaighost"), ("header_name", "X-Akamai-Transformed")],
    "Fastly": [("header_name", "X-Served-By"), ("header_name", "X-Fastly-Request-ID")],
    "AWS CloudFront": [("Via", "cloudfront"), ("header_name", "X-Amz-Cf-Id")],
    "Imperva Incapsula": [("cookie", "incap_ses"), ("cookie", "visid_incap")],
    "Sucuri": [("Server", "sucuri"), ("header_name", "X-Sucuri-ID")],
    "F5 BIG-IP ASM": [("cookie", "ts="), ("header_name", "X-WA-Info")],
}


def run(domain: str, session: requests.Session, timeout: int, logger: logging.Logger) -> Dict[str, Any]:
    logger.info("Checking for WAF/CDN indicators")
    resp = safe_get(session, f"https://{domain}", timeout=timeout)
    if resp is None:
        resp = safe_get(session, f"http://{domain}", timeout=timeout)
    if resp is None:
        return {"detected": [], "note": "target did not respond"}

    headers = resp.headers
    cookie_str = "; ".join(f"{k}={v}" for k, v in resp.cookies.items()).lower()
    detected = []

    for provider, sigs in WAF_SIGNATURES.items():
        evidence = []
        for kind, needle in sigs:
            if kind == "header_name" and needle in headers:
                evidence.append(f"header present: {needle}")
            elif kind == "cookie" and needle.lower() in cookie_str:
                evidence.append(f"cookie indicator: {needle}")
            else:
                if needle.lower() in headers.get(kind, "").lower():
                    evidence.append(f"{kind} contains '{needle}'")
        if evidence:
            detected.append({"provider": provider, "evidence": evidence})

    if detected:
        logger.info(f"WAF/CDN indicators found: {', '.join(d['provider'] for d in detected)}")
    return {"detected": detected}
