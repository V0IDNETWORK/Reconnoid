"""HTTP/HTTPS reconnaissance: status, redirect chains, headers, cookies,
and basic TLS certificate info for the primary target host.
"""
from __future__ import annotations

import logging
import socket
import ssl
from typing import Any, Dict, Optional

import requests

from ..utils.http import safe_get


def _tls_info(host: str, timeout: int) -> Optional[Dict[str, Any]]:
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, 443), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                return {
                    "subject": dict(x[0] for x in cert.get("subject", [])),
                    "issuer": dict(x[0] for x in cert.get("issuer", [])),
                    "not_before": cert.get("notBefore"),
                    "not_after": cert.get("notAfter"),
                    "san": [v for k, v in cert.get("subjectAltName", []) if k == "DNS"],
                    "version": ssock.version(),
                }
    except (ssl.SSLError, socket.error, socket.timeout, OSError):
        return None


def _probe(session: requests.Session, scheme: str, host: str, timeout: int) -> Optional[Dict[str, Any]]:
    resp = safe_get(session, f"{scheme}://{host}", timeout=timeout, allow_redirects=True)
    if resp is None:
        return None
    chain = [{"url": r.url, "status": r.status_code} for r in resp.history]
    chain.append({"url": resp.url, "status": resp.status_code})
    return {
        "status_code": resp.status_code,
        "final_url": resp.url,
        "redirect_chain": chain,
        "redirected": len(resp.history) > 0,
        "headers": dict(resp.headers),
        "cookies": [c.name for c in resp.cookies],
        "content_type": resp.headers.get("Content-Type"),
        "content_length": resp.headers.get("Content-Length"),
        "server": resp.headers.get("Server"),
    }


def run(domain: str, session: requests.Session, timeout: int, logger: logging.Logger) -> Dict[str, Any]:
    logger.info(f"Probing HTTP/HTTPS for {domain}")
    result: Dict[str, Any] = {"http": None, "https": None, "tls": None, "observations": []}

    result["http"] = _probe(session, "http", domain, timeout)
    result["https"] = _probe(session, "https", domain, timeout)
    result["tls"] = _tls_info(domain, timeout)

    http_r, https_r = result["http"], result["https"]
    if http_r and http_r.get("final_url", "").startswith("https://"):
        result["observations"].append("HTTP redirects to HTTPS")
    elif http_r and not https_r:
        result["observations"].append("Site is only reachable over HTTP; HTTPS did not respond")
    if https_r and https_r.get("final_url", "").startswith("http://"):
        result["observations"].append("HTTPS downgrades to HTTP - worth reviewing")
    if http_r and https_r and http_r.get("headers") != https_r.get("headers"):
        result["observations"].append("HTTP and HTTPS responses return different headers")

    return result
