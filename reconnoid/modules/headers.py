"""HTTP security header analysis.

Reports Present / Missing / Potentially weak for each header. Does
not claim a vulnerability from a missing header alone.
"""
from __future__ import annotations

import logging
from typing import Any, Dict

import requests

from ..utils.http import safe_get

SECURITY_HEADERS = [
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Referrer-Policy",
    "Permissions-Policy",
    "Cross-Origin-Opener-Policy",
    "Cross-Origin-Resource-Policy",
    "Cross-Origin-Embedder-Policy",
]


def _assess(header: str, value: str) -> str:
    """Return 'present', or 'potentially weak' for a small set of
    well-known weak configurations. Conservative by design."""
    v = value.lower()
    if header == "X-Frame-Options" and v not in ("deny", "sameorigin"):
        return "potentially weak"
    if header == "Strict-Transport-Security" and "max-age=0" in v:
        return "potentially weak"
    if header == "Content-Security-Policy" and ("unsafe-inline" in v or "unsafe-eval" in v):
        return "potentially weak"
    return "present"


def run(domain: str, session: requests.Session, timeout: int, logger: logging.Logger) -> Dict[str, Any]:
    logger.info("Checking security headers")
    report: Dict[str, Any] = {"present": {}, "missing": [], "assessment": {}}

    resp = safe_get(session, f"https://{domain}", timeout=timeout)
    if resp is None:
        resp = safe_get(session, f"http://{domain}", timeout=timeout)
    if resp is None:
        report["error"] = "target did not respond over HTTP or HTTPS"
        return report

    for h in SECURITY_HEADERS:
        if h in resp.headers:
            report["present"][h] = resp.headers[h]
            report["assessment"][h] = _assess(h, resp.headers[h])
        else:
            report["missing"].append(h)
            report["assessment"][h] = "missing"

    logger.info(f"{len(report['present'])} security header(s) present, {len(report['missing'])} missing")
    return report
