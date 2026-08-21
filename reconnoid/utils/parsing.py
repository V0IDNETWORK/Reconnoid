"""URL / text parsing helpers used by wayback, urls, javascript, endpoints modules."""
from __future__ import annotations

import re
from typing import Dict, List, Optional, Set
from urllib.parse import urlsplit, urlunsplit, parse_qsl

from ..core.config import INTERESTING_EXTENSIONS, INTERESTING_PATTERNS


def normalize_url(url: str) -> Optional[str]:
    """Lowercase scheme/host, strip default ports and fragments,
    collapse duplicate slashes in the path. Returns None for junk input."""
    url = url.strip()
    if not url or " " in url:
        return None
    try:
        parts = urlsplit(url)
    except ValueError:
        return None
    if parts.scheme not in ("http", "https") or not parts.netloc:
        return None
    netloc = parts.netloc.lower()
    if netloc.endswith(":80") and parts.scheme == "http":
        netloc = netloc[:-3]
    if netloc.endswith(":443") and parts.scheme == "https":
        netloc = netloc[:-4]
    path = re.sub(r"/{2,}", "/", parts.path) or "/"
    return urlunsplit((parts.scheme, netloc, path, parts.query, ""))


def extract_domain_from_url(url: str) -> Optional[str]:
    try:
        return urlsplit(url).hostname
    except ValueError:
        return None


def extract_extension(url: str) -> Optional[str]:
    path = urlsplit(url).path
    if "." not in path.rsplit("/", 1)[-1]:
        return None
    ext = path.rsplit(".", 1)[-1].lower()
    if 1 <= len(ext) <= 6 and ext.isalnum():
        return ext
    return None


def extract_parameters(url: str) -> List[str]:
    query = urlsplit(url).query
    return sorted({k for k, _ in parse_qsl(query, keep_blank_values=True)})


def classify_url(url: str) -> List[str]:
    """Tag a URL with interesting-extension / interesting-pattern categories."""
    categories: Set[str] = set()
    ext = extract_extension(url)
    if ext and ext in INTERESTING_EXTENSIONS:
        categories.add(f"extension:{ext}")
    lowered = url.lower()
    for pattern in INTERESTING_PATTERNS:
        if pattern in lowered:
            categories.add(f"pattern:{pattern.strip('/')}")
    return sorted(categories)


def dedupe_urls(urls: List[str]) -> List[str]:
    seen: Set[str] = set()
    out: List[str] = []
    for u in urls:
        norm = normalize_url(u)
        if norm and norm not in seen:
            seen.add(norm)
            out.append(norm)
    return out


# --- endpoint categorization -------------------------------------------------

ENDPOINT_CATEGORY_PATTERNS: Dict[str, List[str]] = {
    "Admin": [r"/admin", r"/wp-admin", r"/administrator", r"/manage"],
    "Authentication": [r"/login", r"/signin", r"/auth", r"/sso", r"/oauth"],
    "API": [r"/api/", r"/rest/", r"/v[0-9]+/"],
    "Debug": [r"/debug", r"/trace", r"/actuator", r"/__debug__"],
    "Backup": [r"\.bak$", r"\.old$", r"/backup"],
    "Configuration": [r"/\.env", r"/config", r"\.ini$", r"\.ya?ml$", r"/\.git/"],
    "Upload": [r"/upload"],
    "Download": [r"/download"],
    "Development": [r"/dev/", r"/staging/", r"/test/"],
    "Monitoring": [r"/status", r"/health", r"/metrics", r"/monitor"],
    "Documentation": [r"/docs?/", r"/readme"],
    "GraphQL": [r"/graphql"],
    "WebSocket": [r"/socket\.io", r"^wss?://", r"/ws/"],
}

_COMPILED_ENDPOINT_PATTERNS = {
    cat: [re.compile(p, re.IGNORECASE) for p in pats]
    for cat, pats in ENDPOINT_CATEGORY_PATTERNS.items()
}


def categorize_endpoint(url: str) -> List[str]:
    matches = []
    for category, patterns in _COMPILED_ENDPOINT_PATTERNS.items():
        if any(p.search(url) for p in patterns):
            matches.append(category)
    return matches


# --- secret-like string detection (conservative, label-only) ----------------

# These are heuristic patterns only. Matches are reported as "potential"
# findings and are never validated, used, or exploited by the toolkit.
SECRET_PATTERNS = [
    ("Potential AWS Access Key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Potential Google API Key", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")),
    ("Potential Slack Token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,48}\b")),
    ("Potential generic API key", re.compile(r"(?i)api[_-]?key['\"]?\s*[:=]\s*['\"][0-9A-Za-z\-_]{16,}['\"]")),
    ("Potential bearer token", re.compile(r"(?i)bearer\s+[A-Za-z0-9\-_\.=]{20,}")),
    ("Potential private key block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("Potential JWT", re.compile(r"\beyJ[0-9A-Za-z_\-]+\.[0-9A-Za-z_\-]+\.[0-9A-Za-z_\-]+\b")),
]


def find_potential_secrets(text: str, max_matches: int = 25) -> List[Dict[str, str]]:
    findings = []
    for label, pattern in SECRET_PATTERNS:
        for m in pattern.finditer(text):
            snippet = m.group(0)
            if len(snippet) > 12:
                snippet = snippet[:6] + "..." + snippet[-4:]
            findings.append({"label": label, "snippet": snippet})
            if len(findings) >= max_matches:
                return findings
    return findings


# --- JS endpoint extraction --------------------------------------------------

JS_ENDPOINT_PATTERNS = [
    re.compile(r"""["'](/api/[a-zA-Z0-9_\-/{}.]*)["']"""),
    re.compile(r"""["'](/graphql[a-zA-Z0-9_\-/]*)["']"""),
    re.compile(r"""["'](wss?://[^"']+)["']"""),
    re.compile(r"""["'](https?://[^"']+)["']"""),
    re.compile(r"""["'](/[a-zA-Z0-9_\-/{}.]*(?:socket\.io|ws)[a-zA-Z0-9_\-/{}.]*)["']"""),
]

CLOUD_STORAGE_PATTERNS = [
    re.compile(r"[a-z0-9.\-]+\.s3\.amazonaws\.com"),
    re.compile(r"s3\.amazonaws\.com/[a-z0-9.\-]+"),
    re.compile(r"[a-z0-9\-]+\.blob\.core\.windows\.net"),
    re.compile(r"storage\.googleapis\.com/[a-z0-9.\-_]+"),
    re.compile(r"[a-z0-9\-]+\.firebaseio\.com"),
]


def extract_js_endpoints(js_text: str, max_matches: int = 200) -> Dict[str, List[str]]:
    endpoints: Set[str] = set()
    for pattern in JS_ENDPOINT_PATTERNS:
        for m in pattern.finditer(js_text):
            endpoints.add(m.group(1))
            if len(endpoints) >= max_matches:
                break

    cloud_refs: Set[str] = set()
    for pattern in CLOUD_STORAGE_PATTERNS:
        for m in pattern.finditer(js_text):
            cloud_refs.add(m.group(0))

    return {
        "endpoints": sorted(endpoints),
        "cloud_storage": sorted(cloud_refs),
    }
