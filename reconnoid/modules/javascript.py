"""JavaScript discovery and passive static analysis.

Downloads discovered .js files (first-party scope only) and looks
for endpoint references and secret-*shaped* strings. Nothing found
here is validated or used - matches are reported as "potential" only.
"""
from __future__ import annotations

import logging
import re
from typing import Any, Dict, List
from urllib.parse import urljoin, urlsplit

import requests

from ..utils.http import safe_get
from ..utils.parsing import extract_js_endpoints, find_potential_secrets

SCRIPT_SRC_RE = re.compile(r'''<script[^>]+src=["']([^"']+)["']''', re.IGNORECASE)

MAX_JS_FILES = 40
MAX_JS_BYTES = 2_000_000


def discover_js_files(session: requests.Session, page_url: str, timeout: int) -> List[str]:
    resp = safe_get(session, page_url, timeout=timeout)
    if resp is None:
        return []
    found = []
    for match in SCRIPT_SRC_RE.finditer(resp.text):
        src = urljoin(page_url, match.group(1))
        if urlsplit(src).path.endswith(".js"):
            found.append(src)
    return found


def analyze_js_file(session: requests.Session, js_url: str, timeout: int) -> Dict[str, Any]:
    resp = safe_get(session, js_url, timeout=timeout, stream=True)
    if resp is None or resp.status_code != 200:
        return {"url": js_url, "fetched": False}

    content = resp.text[:MAX_JS_BYTES] if resp.text else ""
    parsed = extract_js_endpoints(content)
    secrets = find_potential_secrets(content)

    return {
        "url": js_url,
        "fetched": True,
        "size": len(content),
        "endpoints": parsed["endpoints"],
        "cloud_storage_references": parsed["cloud_storage"],
        "potential_secrets": secrets,
    }


def run(domain: str, session: requests.Session, timeout: int, logger: logging.Logger) -> List[Dict[str, Any]]:
    logger.info("Discovering JavaScript files")
    js_files: List[str] = []
    for scheme in ("https", "http"):
        js_files.extend(discover_js_files(session, f"{scheme}://{domain}", timeout))
        if js_files:
            break

    unique_js = sorted(set(js_files))[:MAX_JS_FILES]
    logger.info(f"Found {len(unique_js)} JavaScript file(s) to analyze")

    results = []
    for js_url in unique_js:
        analysis = analyze_js_file(session, js_url, timeout)
        results.append(analysis)
        if analysis.get("potential_secrets"):
            logger.warning(f"{len(analysis['potential_secrets'])} potential secret-like string(s) in {js_url}")

    return results
