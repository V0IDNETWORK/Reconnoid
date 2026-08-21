"""Multi-signal technology fingerprinting.

Each signature can match on headers, cookies, HTML body, or meta
tags. Confidence scales with how many independent signals agree,
so a single loose string match never gets reported as "high".
"""
from __future__ import annotations

import logging
import re
from typing import Any, Dict, List

import requests

from ..core.models import TechFingerprint

# name -> category, list of (signal_type, needle) where signal_type in
# {header_name, header_contains, cookie, body, meta_generator}
SIGNATURES: Dict[str, Dict[str, Any]] = {
    "WordPress": {"category": "cms", "signals": [
        ("body", "wp-content"), ("body", "wp-includes"), ("body", "/wp-json/"),
        ("meta_generator", "wordpress"),
    ]},
    "Joomla": {"category": "cms", "signals": [
        ("body", "joomla"), ("body", "/administrator/"), ("meta_generator", "joomla"),
    ]},
    "Drupal": {"category": "cms", "signals": [
        ("body", "drupal"), ("body", "sites/default"), ("meta_generator", "drupal"),
    ]},
    "Magento": {"category": "cms", "signals": [
        ("body", "magento"), ("body", "mage/cookies"), ("cookie", "frontend"),
    ]},
    "Shopify": {"category": "cms", "signals": [
        ("body", "cdn.shopify.com"), ("body", "shopify"), ("header_contains", ("Server", "cloudflare")),
    ]},
    "Django": {"category": "framework", "signals": [
        ("cookie", "csrftoken"), ("body", "__django"),
    ]},
    "Laravel": {"category": "framework", "signals": [
        ("cookie", "laravel_session"), ("header_contains", ("X-Powered-By", "php")),
    ]},
    "Ruby on Rails": {"category": "framework", "signals": [
        ("cookie", "_session_id"), ("header_name", "X-Runtime"),
    ]},
    "ASP.NET": {"category": "framework", "signals": [
        ("body", "__viewstate"), ("header_contains", ("X-Powered-By", "asp.net")),
        ("header_name", "X-AspNet-Version"),
    ]},
    "Next.js": {"category": "js_framework", "signals": [
        ("body", "_next/static"), ("body", "__next"),
    ]},
    "React": {"category": "js_framework", "signals": [
        ("body", 'id="root"'), ("body", "data-reactroot"),
    ]},
    "Vue.js": {"category": "js_framework", "signals": [
        ("body", "data-v-"), ("body", "__vue__"),
    ]},
    "Angular": {"category": "js_framework", "signals": [
        ("body", "ng-version"), ("body", "ng-app"),
    ]},
    "Nginx": {"category": "web_server", "signals": [("header_contains", ("Server", "nginx"))]},
    "Apache": {"category": "web_server", "signals": [("header_contains", ("Server", "apache"))]},
    "Microsoft IIS": {"category": "web_server", "signals": [("header_contains", ("Server", "iis"))]},
    "PHP": {"category": "language", "signals": [
        ("header_name", "X-Powered-By"), ("header_contains", ("X-Powered-By", "php")),
        ("cookie", "phpsessid"),
    ]},
}


def _get_body_and_headers(session: requests.Session, domain: str, timeout: int):
    for scheme in ("https", "http"):
        try:
            resp = session.get(f"{scheme}://{domain}", timeout=timeout, allow_redirects=True)
            return resp
        except requests.RequestException:
            continue
    return None


def _confidence_from_hits(hit_count: int) -> str:
    if hit_count >= 2:
        return "high"
    return "medium" if hit_count == 1 else "low"


def run(domain: str, session: requests.Session, timeout: int, logger: logging.Logger) -> List[Dict[str, Any]]:
    logger.info("Fingerprinting technologies")
    resp = _get_body_and_headers(session, domain, timeout)
    if resp is None:
        logger.warning("Technology detection skipped - target did not respond")
        return []

    headers = resp.headers
    cookies = {c.lower() for c in resp.cookies.keys()}
    body = resp.text.lower() if resp.text else ""
    meta_match = re.search(r'<meta[^>]*name=["\']generator["\'][^>]*content=["\']([^"\']+)', body)
    meta_generator = meta_match.group(1).lower() if meta_match else ""

    fingerprints: List[TechFingerprint] = []
    for name, spec in SIGNATURES.items():
        evidence: List[str] = []
        for signal_type, needle in spec["signals"]:
            if signal_type == "header_name" and needle in headers:
                evidence.append(f"header present: {needle}")
            elif signal_type == "header_contains":
                hname, hneedle = needle
                if hneedle.lower() in headers.get(hname, "").lower():
                    evidence.append(f"header {hname} contains '{hneedle}'")
            elif signal_type == "cookie" and needle.lower() in cookies:
                evidence.append(f"cookie set: {needle}")
            elif signal_type == "body" and needle.lower() in body:
                evidence.append(f"body contains '{needle}'")
            elif signal_type == "meta_generator" and needle.lower() in meta_generator:
                evidence.append(f"meta generator mentions '{needle}'")
        if evidence:
            fingerprints.append(TechFingerprint(
                name=name, category=spec["category"],
                confidence=_confidence_from_hits(len(evidence)), evidence=evidence,
            ))

    logger.info(f"Identified {len(fingerprints)} technology signal(s)")
    return [f.to_dict() for f in fingerprints]
