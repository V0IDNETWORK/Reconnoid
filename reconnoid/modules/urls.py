"""General URL discovery: robots.txt, sitemap.xml, HTML page scraping,
and a merge step that combines every source (wayback, certificates,
subdomains, robots, sitemap, HTML) into one deduplicated URL database.
"""
from __future__ import annotations

import logging
import re
import xml.etree.ElementTree as ET
from typing import Any, Dict, List, Optional
from urllib.parse import urljoin, urlsplit

import requests

from ..core.models import URLRecord
from ..utils.http import safe_get
from ..utils.parsing import classify_url, extract_extension, extract_parameters, normalize_url

HTML_LINK_RE = re.compile(r'''(?:href|src)=["']([^"'#][^"']*)["']''', re.IGNORECASE)


def fetch_robots(session: requests.Session, domain: str, timeout: int) -> Dict[str, Any]:
    result = {"found": False, "disallow": [], "allow": [], "sitemaps": []}
    resp = safe_get(session, f"https://{domain}/robots.txt", timeout=timeout)
    if resp is None or resp.status_code != 200:
        resp = safe_get(session, f"http://{domain}/robots.txt", timeout=timeout)
    if resp is None or resp.status_code != 200:
        return result

    result["found"] = True
    for line in resp.text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if ":" not in line:
            continue
        key, _, value = line.partition(":")
        key = key.strip().lower()
        value = value.strip()
        if key == "disallow" and value:
            result["disallow"].append(value)
        elif key == "allow" and value:
            result["allow"].append(value)
        elif key == "sitemap" and value:
            result["sitemaps"].append(value)
    return result


def _parse_sitemap_xml(text: str) -> List[str]:
    urls: List[str] = []
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return urls
    for elem in root.iter():
        tag = elem.tag.rsplit("}", 1)[-1]
        if tag == "loc" and elem.text:
            urls.append(elem.text.strip())
    return urls


def fetch_sitemap(session: requests.Session, sitemap_url: str, timeout: int,
                   _depth: int = 0, _seen: Optional[set] = None) -> List[str]:
    """Fetch a sitemap, following nested sitemap-index files up to depth 2."""
    if _seen is None:
        _seen = set()
    if sitemap_url in _seen or _depth > 2:
        return []
    _seen.add(sitemap_url)

    resp = safe_get(session, sitemap_url, timeout=timeout)
    if resp is None or resp.status_code != 200:
        return []

    entries = _parse_sitemap_xml(resp.text)
    urls: List[str] = []
    for entry in entries:
        if entry.endswith((".xml", ".xml.gz")) and "sitemap" in entry.lower():
            urls.extend(fetch_sitemap(session, entry, timeout, _depth + 1, _seen))
        else:
            urls.append(entry)
    return urls


def discover_sitemaps(session: requests.Session, domain: str, robots: Dict[str, Any], timeout: int) -> List[str]:
    candidates = list(robots.get("sitemaps", []))
    for path in ("/sitemap.xml", "/sitemap_index.xml"):
        candidates.append(f"https://{domain}{path}")
    seen: set = set()
    all_urls: List[str] = []
    for sm in candidates:
        if sm in seen:
            continue
        seen.add(sm)
        all_urls.extend(fetch_sitemap(session, sm, timeout))
    return all_urls


def scrape_html_links(session: requests.Session, page_url: str, timeout: int) -> List[str]:
    resp = safe_get(session, page_url, timeout=timeout)
    if resp is None or "text/html" not in resp.headers.get("Content-Type", ""):
        return []
    links = []
    for match in HTML_LINK_RE.finditer(resp.text):
        links.append(urljoin(page_url, match.group(1)))
    return links


def aggregate(domain: str, sources: Dict[str, List[str]], logger: logging.Logger) -> List[Dict[str, Any]]:
    """Merge {source_name: [urls]} into a deduplicated list of URLRecord dicts."""
    merged: Dict[str, URLRecord] = {}
    for source_name, urls in sources.items():
        for raw in urls:
            norm = normalize_url(raw)
            if not norm:
                continue
            if urlsplit(norm).hostname and not urlsplit(norm).hostname.endswith(domain):
                continue  # stay in-scope
            if norm in merged:
                if source_name not in merged[norm].source:
                    merged[norm].source.append(source_name)
            else:
                merged[norm] = URLRecord(
                    url=norm,
                    source=[source_name],
                    parameters=extract_parameters(norm),
                    extension=extract_extension(norm),
                    categories=classify_url(norm),
                )
    logger.info(f"Merged {sum(len(v) for v in sources.values())} raw URL(s) from "
                f"{len(sources)} source(s) into {len(merged)} unique in-scope URL(s)")
    return [r.to_dict() for r in sorted(merged.values(), key=lambda r: r.url)]
