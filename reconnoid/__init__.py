"""Reconnoid - a modular reconnaissance and OSINT toolkit.

For authorized penetration testing, bug bounty programs, CTFs, and
security research only. See README.md for the legal/ethical notice.

Library usage:

    >>> from reconnoid import Scanner
    >>> result = Scanner("example.com", authorized=True).run(["subdomains", "wayback"])
    >>> [s["subdomain"] for s in result.subdomains]

or the one-shot functional form:

    >>> from reconnoid import scan
    >>> result = scan("example.com", authorized=True)

See README.md's "Using as a Library" section for the full API.
"""

from ._version import __version__
from .core.config import Config
from .core.models import (
    Finding,
    PortResult,
    ScanResult,
    SubdomainRecord,
    TakeoverCandidate,
    TechFingerprint,
    URLRecord,
)
from .exceptions import AuthorizationRequiredError, InvalidDomainError, ReconnoidError
from .scanner import Scanner, scan

__all__ = [
    "__version__",
    "Scanner",
    "scan",
    "Config",
    "ScanResult",
    "Finding",
    "SubdomainRecord",
    "URLRecord",
    "PortResult",
    "TakeoverCandidate",
    "TechFingerprint",
    "ReconnoidError",
    "InvalidDomainError",
    "AuthorizationRequiredError",
]
