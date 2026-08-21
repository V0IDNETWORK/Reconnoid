"""Subdomain takeover fingerprinting.

For subdomains that don't resolve, or whose CNAME points at a
third-party service, checks the HTTP response body against known
"this resource doesn't exist" fingerprints. Everything is reported
as a *potential* takeover with an evidence trail and a confidence
level - never as a confirmed vulnerability.
"""
from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional

import requests

from ..core.models import TakeoverCandidate
from ..utils.http import safe_get

# provider -> (cname substring that indicates the service, HTTP body fingerprint)
TAKEOVER_FINGERPRINTS: Dict[str, Dict[str, str]] = {
    "GitHub Pages": {"cname": "github.io", "body": "there isn't a github pages site here"},
    "Heroku": {"cname": "herokuapp.com", "body": "no such app"},
    "AWS S3": {"cname": "s3.amazonaws.com", "body": "nosuchbucket"},
    "Shopify": {"cname": "myshopify.com", "body": "sorry, this shop is currently unavailable"},
    "Fastly": {"cname": "fastly.net", "body": "fastly error: unknown domain"},
    "Azure": {"cname": "azurewebsites.net", "body": "404 web site not found"},
    "Bitbucket": {"cname": "bitbucket.io", "body": "repository not found"},
    "Surge.sh": {"cname": "surge.sh", "body": "project not found"},
    "Tumblr": {"cname": "tumblr.com", "body": "there's nothing here"},
    "WordPress.com": {"cname": "wordpress.com", "body": "do you want to register"},
    "Cargo Collective": {"cname": "cargocollective.com", "body": "404 not found"},
    "Ghost(Pro)": {"cname": "ghost.io", "body": "the thing you were looking for is no longer here"},
    "Zendesk": {"cname": "zendesk.com", "body": "help center closed"},
    "UserVoice": {"cname": "uservoice.com", "body": "this uservoice subdomain is currently available"},
    "Cloudfront": {"cname": "cloudfront.net", "body": "the request could not be satisfied"},
}


def _check_one(session: requests.Session, sub: Dict, timeout: int) -> Optional[TakeoverCandidate]:
    subdomain = sub["subdomain"]
    cname = (sub.get("cname") or "").lower()
    has_ip = bool(sub.get("ip_addresses"))

    # Only worth checking when there's a dangling CNAME, or no A/AAAA at all.
    if has_ip and not cname:
        return None

    likely_provider = None
    for provider, fp in TAKEOVER_FINGERPRINTS.items():
        if fp["cname"] in cname:
            likely_provider = provider
            break

    evidence = []
    if cname:
        evidence.append(f"CNAME points to {cname}")
    if not has_ip:
        evidence.append("subdomain does not resolve to any A/AAAA record")

    body = ""
    for scheme in ("https", "http"):
        resp = safe_get(session, f"{scheme}://{subdomain}", timeout=timeout)
        if resp is not None:
            body = resp.text.lower()
            break

    matched_provider = None
    for provider, fp in TAKEOVER_FINGERPRINTS.items():
        if fp["body"] in body:
            matched_provider = provider
            evidence.append(f"HTTP response matches {provider} 'not found' fingerprint")
            break

    if not matched_provider and not likely_provider:
        return None  # nothing suspicious found

    provider = matched_provider or likely_provider
    if matched_provider and cname and likely_provider == matched_provider:
        confidence = "high"
    elif matched_provider:
        confidence = "medium"
    else:
        confidence = "low"

    return TakeoverCandidate(subdomain=subdomain, provider=provider, confidence=confidence, evidence=evidence)


def run(subdomains: List[Dict], session: requests.Session, timeout: int, threads: int,
        logger: logging.Logger) -> List[Dict]:
    logger.info("Checking subdomain takeover candidates")
    candidates_input = [s for s in subdomains if not s.get("ip_addresses") or s.get("cname")]
    if not candidates_input:
        logger.info("No unresolved or CNAME'd subdomains to check")
        return []

    import concurrent.futures
    results: List[Dict] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(threads, 20)) as ex:
        futures = [ex.submit(_check_one, session, s, timeout) for s in candidates_input]
        for fut in concurrent.futures.as_completed(futures):
            res = fut.result()
            if res:
                results.append(res.to_dict())

    if results:
        logger.warning(f"{len(results)} potential subdomain takeover candidate(s) found")
    return results
