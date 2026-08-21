"""JSON persistence and scan-to-scan diffing."""
from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any, Dict, List


def save_json(result: Dict[str, Any], output_dir: Path, domain: str) -> Path:
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    fname = output_dir / f"{domain}_{int(time.time())}.json"
    with open(fname, "w", encoding="utf-8") as f:
        json.dump(result, f, ensure_ascii=False, indent=2)
    return fname


def load_json(path: str) -> Dict[str, Any]:
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def _names(items: List[Dict[str, Any]], key: str) -> set:
    return {item.get(key) for item in items if item.get(key) is not None}


def diff_scans(previous: Dict[str, Any], current: Dict[str, Any]) -> Dict[str, Any]:
    """Compare two scan result dicts and summarize what changed."""
    prev_subs = _names(previous.get("subdomains", []), "subdomain")
    cur_subs = _names(current.get("subdomains", []), "subdomain")

    prev_ports = {(p.get("ip"), p.get("port")) for p in previous.get("ports", [])}
    cur_ports = {(p.get("ip"), p.get("port")) for p in current.get("ports", [])}

    prev_urls = _names(previous.get("urls", []), "url")
    cur_urls = _names(current.get("urls", []), "url")

    prev_tech = {t.get("name") for t in previous.get("technologies", [])}
    cur_tech = {t.get("name") for t in current.get("technologies", [])}

    prev_headers = previous.get("headers", {}).get("present", {})
    cur_headers = current.get("headers", {}).get("present", {})
    header_changes = {
        h: {"previous": prev_headers.get(h), "current": cur_headers.get(h)}
        for h in set(prev_headers) | set(cur_headers)
        if prev_headers.get(h) != cur_headers.get(h)
    }

    return {
        "subdomains": {
            "new": sorted(cur_subs - prev_subs),
            "removed": sorted(prev_subs - cur_subs),
        },
        "ports": {
            "new": sorted(f"{ip}:{port}" for ip, port in (cur_ports - prev_ports)),
            "removed": sorted(f"{ip}:{port}" for ip, port in (prev_ports - cur_ports)),
        },
        "urls": {
            "new": sorted(cur_urls - prev_urls)[:1000],
            "removed": sorted(prev_urls - cur_urls)[:1000],
        },
        "technologies": {
            "new": sorted(cur_tech - prev_tech),
            "removed": sorted(prev_tech - cur_tech),
        },
        "header_changes": header_changes,
    }
