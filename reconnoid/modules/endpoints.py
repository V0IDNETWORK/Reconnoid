"""Passive classification of discovered URLs into human-relevant categories
(Admin, Auth, API, Debug, Backup, ...). Purely pattern-based - no
authentication bypass or access attempts of any kind.
"""
from __future__ import annotations

import logging
from typing import Any, Dict, List

from ..utils.parsing import categorize_endpoint


def run(urls: List[Dict[str, Any]], logger: logging.Logger) -> List[Dict[str, Any]]:
    logger.info("Classifying interesting endpoints")
    interesting = []
    for record in urls:
        url = record.get("url", "")
        categories = categorize_endpoint(url)
        if categories:
            interesting.append({"url": url, "categories": categories, "source": record.get("source", [])})
    logger.info(f"{len(interesting)} URL(s) matched an interesting-endpoint category")
    return interesting
