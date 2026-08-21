"""API surface discovery: checks common documentation/spec paths and
cross-references URLs already discovered by other modules for
Swagger/OpenAPI/GraphQL indicators. Discovery only - no fuzzing.
"""
from __future__ import annotations

import logging
from typing import Any, Dict, List

import requests

from ..utils.http import safe_get

COMMON_API_PATHS = [
    "/swagger", "/swagger.json", "/swagger-ui.html", "/swagger-ui/",
    "/openapi.json", "/openapi.yaml", "/api-docs", "/v2/api-docs",
    "/v3/api-docs", "/graphql", "/graphiql", "/.well-known/openapi.json",
]


def probe_common_paths(session: requests.Session, domain: str, timeout: int,
                        logger: logging.Logger) -> List[Dict[str, Any]]:
    found = []
    for path in COMMON_API_PATHS:
        for scheme in ("https", "http"):
            resp = safe_get(session, f"{scheme}://{domain}{path}", timeout=timeout)
            if resp is not None and resp.status_code < 400:
                found.append({
                    "url": f"{scheme}://{domain}{path}",
                    "status": resp.status_code,
                    "content_type": resp.headers.get("Content-Type"),
                })
                break
    return found


def classify_from_urls(urls: List[Dict[str, Any]]) -> Dict[str, List[str]]:
    swagger, openapi, graphql, rest_versioned = [], [], [], []
    for record in urls:
        url = record.get("url", "").lower()
        if "swagger" in url:
            swagger.append(record["url"])
        if "openapi" in url or "api-docs" in url:
            openapi.append(record["url"])
        if "graphql" in url:
            graphql.append(record["url"])
        if "/v1/" in url or "/v2/" in url or "/v3/" in url:
            rest_versioned.append(record["url"])
    return {
        "swagger_references": sorted(set(swagger)),
        "openapi_references": sorted(set(openapi)),
        "graphql_references": sorted(set(graphql)),
        "versioned_rest_references": sorted(set(rest_versioned))[:200],
    }


def run(domain: str, urls: List[Dict[str, Any]], session: requests.Session, timeout: int,
        logger: logging.Logger) -> Dict[str, Any]:
    logger.info("Probing for API documentation and GraphQL endpoints")
    probed = probe_common_paths(session, domain, timeout, logger)
    from_urls = classify_from_urls(urls)
    if probed:
        logger.info(f"Found {len(probed)} reachable API-related path(s)")
    return {"probed_paths": probed, **from_urls}
