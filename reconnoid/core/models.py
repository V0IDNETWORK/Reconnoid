"""Typed result structures shared by every module.

Modules append to these instead of writing directly into a giant
untyped dict, so the final JSON schema stays consistent and
`asdict()` gives us serialization for free.
"""
from __future__ import annotations

from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class Finding:
    """A single, evidence-backed observation.

    `severity` is only ever set for things that are genuinely
    actionable; purely informational observations use "info" and
    modules must not invent severity to make a finding look scarier
    than the evidence supports.
    """
    type: str
    severity: str  # info | low | medium | high
    confidence: str  # low | medium | high
    description: str
    evidence: List[str] = field(default_factory=list)
    source: str = ""
    target: str = ""
    timestamp: str = field(default_factory=now_iso)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class SubdomainRecord:
    subdomain: str
    ip_addresses: List[str] = field(default_factory=list)
    cname: Optional[str] = None
    sources: List[str] = field(default_factory=list)
    dns_records: Dict[str, List[str]] = field(default_factory=dict)
    wildcard_match: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class URLRecord:
    url: str
    source: List[str] = field(default_factory=list)
    status: Optional[int] = None
    content_type: Optional[str] = None
    parameters: List[str] = field(default_factory=list)
    extension: Optional[str] = None
    categories: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class PortResult:
    ip: str
    port: int
    service: str = "unknown"
    banner: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class TakeoverCandidate:
    subdomain: str
    provider: Optional[str]
    confidence: str  # low | medium | high
    evidence: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class TechFingerprint:
    name: str
    category: str  # web_server | framework | cms | js_framework | cdn | waf | language | hosting
    confidence: str  # low | medium | high
    evidence: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class ScanResult:
    """The top-level, JSON-serializable container for a whole scan."""
    target: Dict[str, Any] = field(default_factory=dict)
    scan_metadata: Dict[str, Any] = field(default_factory=dict)
    ip: Dict[str, Any] = field(default_factory=dict)
    dns: Dict[str, Any] = field(default_factory=dict)
    whois: Dict[str, Any] = field(default_factory=dict)
    certificates: Dict[str, Any] = field(default_factory=dict)
    subdomains: List[Dict[str, Any]] = field(default_factory=list)
    robots: Dict[str, Any] = field(default_factory=dict)
    sitemap: List[str] = field(default_factory=list)
    wayback: Dict[str, Any] = field(default_factory=dict)
    urls: List[Dict[str, Any]] = field(default_factory=list)
    javascript: List[Dict[str, Any]] = field(default_factory=list)
    technologies: List[Dict[str, Any]] = field(default_factory=list)
    waf: Dict[str, Any] = field(default_factory=dict)
    http: Dict[str, Any] = field(default_factory=dict)
    headers: Dict[str, Any] = field(default_factory=dict)
    ports: List[Dict[str, Any]] = field(default_factory=list)
    takeover: List[Dict[str, Any]] = field(default_factory=list)
    interesting_endpoints: List[Dict[str, Any]] = field(default_factory=list)
    api_discovery: Dict[str, Any] = field(default_factory=dict)
    errors: List[Dict[str, str]] = field(default_factory=list)
    findings: List[Dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    def add_finding(self, finding: Finding) -> None:
        self.findings.append(finding.to_dict())

    def add_error(self, module: str, message: str) -> None:
        self.errors.append({"module": module, "message": message, "timestamp": now_iso()})
