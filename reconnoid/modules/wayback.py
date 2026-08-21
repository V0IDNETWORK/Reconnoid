"""Historical URL discovery via the Internet Archive Wayback CDX API.

Only enumerates and categorizes URLs - never fetches or downloads
the archived content itself.
"""
from __future__ import annotations

import logging
from typing import Any, Dict, List

import requests

from ..utils.http import safe_get
from ..utils.parsing import classify_url, dedupe_urls, extract_parameters

CDX_ENDPOINT = "https://web.archive.org/cdx/search/cdx"


def _query_cdx(session: requests.Session, url_pattern: str, timeout: int) -> List[str]:
    params = {
        "url": url_pattern,
        "output": "json",
        "fl": "original",
        "collapse": "urlkey",
        "limit": "20000",
    }
    resp = safe_get(session, CDX_ENDPOINT, timeout=max(timeout, 20), params=params)
    if resp is None or resp.status_code != 200 or not resp.text.strip():
        return []
    try:
        data = resp.json()
    except ValueError:
        return []
    if not data or len(data) < 2:
        return []
    return [row[0] for row in data[1:]]  # first row is the header


def run(domain: str, session: requests.Session, timeout: int,
        include_subdomains: bool, logger: logging.Logger) -> Dict[str, Any]:
    logger.info(f"Querying Wayback Machine CDX for {domain}")
    pattern = f"*.{domain}/*" if include_subdomains else f"{domain}/*"
    raw_urls = _query_cdx(session, pattern, timeout)

    if not raw_urls:
        logger.warning("Wayback Machine returned no historical URLs (or the service is unavailable)")
        return {"available": False, "urls": [], "unique_paths": [], "unique_parameters": [],
                 "interesting": []}

    unique_urls = dedupe_urls(raw_urls)

    paths = set()
    params = set()
    interesting = []
    for u in unique_urls:
        try:
            from urllib.parse import urlsplit
            paths.add(urlsplit(u).path)
        except ValueError:
            continue
        params.update(extract_parameters(u))
        cats = classify_url(u)
        if cats:
            interesting.append({"url": u, "categories": cats})

    logger.info(f"Wayback returned {len(unique_urls)} unique URL(s), "
                f"{len(interesting)} flagged as interesting")
    return {
        "available": True,
        "urls": unique_urls,
        "unique_paths": sorted(paths)[:5000],
        "unique_parameters": sorted(params),
        "interesting": interesting,
    }
