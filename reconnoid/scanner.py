"""High-level, Pythonic entry point for using Reconnoid as a library.

    >>> from reconnoid import Scanner
    >>> scan = Scanner("example.com", authorized=True)
    >>> result = scan.run(["subdomains", "wayback"])
    >>> [s["subdomain"] for s in result.subdomains]

See README.md's "Using as a Library" section for more examples.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Union

from .core.config import Config
from .core.engine import ALL_MODULES, Engine
from .core.logger import get_logger
from .core.models import ScanResult
from .exceptions import AuthorizationRequiredError, InvalidDomainError
from .modules.ports import parse_port_spec
from .reporting.html_report import save_html as _save_html
from .storage.json_store import diff_scans, load_json, save_json as _save_json
from .storage.sqlite_store import save_to_db as _save_to_db
from .utils.networking import is_valid_domain, normalize_domain


class Scanner:
    """Programmatic entry point for a Reconnoid scan.

    Wraps `Config` + `Engine` in a small, ergonomic API: run the whole
    pipeline or individual modules, get typed results back, and save
    JSON/SQLite/HTML output - all without touching the CLI.

    Reconnoid is for authorized security testing only (see the
    project README's Legal / Ethical Notice). Because there's no
    interactive prompt in library usage, `authorized=True` must be
    passed explicitly to confirm, in code, that you have permission
    to scan the target:

        >>> scan = Scanner("example.com", authorized=True)

    Any keyword accepted by `Config` (timeout, threads, rate_limit,
    user_agent, wordlist_path, ports, recursive_subdomains, ...) can
    also be passed here and is forwarded straight through.
    """

    def __init__(self, domain: str, authorized: bool = False,
                 output_dir: Union[str, Path] = "output", **config_kwargs: Any):
        if not authorized:
            raise AuthorizationRequiredError(
                "Scanner requires authorized=True. Reconnoid is for systems you "
                "own or are explicitly authorized to test - pass authorized=True "
                "to confirm you have that authorization for this target."
            )

        normalized = normalize_domain(domain)
        if not is_valid_domain(normalized):
            raise InvalidDomainError(f"{domain!r} does not look like a valid domain")

        self.logger = config_kwargs.pop("logger", None) or get_logger()
        self.config = Config(domain=normalized, output_dir=Path(output_dir), **config_kwargs)
        self.engine = Engine(self.config, self.logger)

    # -- properties ----------------------------------------------------------

    @property
    def domain(self) -> str:
        return self.config.domain

    @property
    def result(self) -> ScanResult:
        """The accumulated ScanResult so far - updated in place by every
        call to `run()` or any per-module convenience method."""
        return self.engine.result

    # -- running ---------------------------------------------------------

    def run(self, modules: Optional[List[str]] = None) -> ScanResult:
        """Run the given modules (default: everything). Dependencies are
        resolved automatically - e.g. `run(["urls"])` also runs
        `wayback`, `robots`, `sitemap`, `js`, `subdomains`, and
        `certificates` first, since `urls` aggregates their output.

        Results accumulate across calls: `run(["ip"])` followed by
        `run(["dns"])` leaves both in `self.result` - handy for
        building up a scan incrementally instead of one big `--all`.
        """
        return self.engine.run(modules or list(ALL_MODULES))

    def stop(self) -> None:
        """Request a graceful stop: the module currently running finishes,
        then the pipeline halts before starting the next one, instead of
        leaving partial in-flight state. Wire this up to your own SIGINT
        handler, a cancel button, a timeout, etc."""
        self.engine.request_shutdown()

    def close(self) -> None:
        """Release the underlying HTTP connection pool."""
        self.engine.session.close()

    def __enter__(self) -> "Scanner":
        return self

    def __exit__(self, *exc_info: Any) -> None:
        self.close()

    def __repr__(self) -> str:
        return f"Scanner(domain={self.domain!r})"

    # -- per-module convenience methods -----------------------------------
    # Each runs exactly the module(s) needed (plus dependencies), merges
    # into self.result, and returns that module's slice directly - handy
    # for a quick one-liner. Use run([...]) to fetch several at once.

    def ip(self) -> Dict[str, Any]:
        return self.run(["ip"]).ip

    def dns(self) -> Dict[str, Any]:
        return self.run(["dns"]).dns

    def whois(self) -> Dict[str, Any]:
        return self.run(["whois"]).whois

    def certificates(self) -> Dict[str, Any]:
        return self.run(["certificates"]).certificates

    def subdomains(self) -> List[Dict[str, Any]]:
        return self.run(["subdomains"]).subdomains

    def http(self) -> Dict[str, Any]:
        return self.run(["http"]).http

    def technologies(self) -> List[Dict[str, Any]]:
        return self.run(["technologies"]).technologies

    def headers(self) -> Dict[str, Any]:
        return self.run(["headers"]).headers

    def waf(self) -> Dict[str, Any]:
        return self.run(["waf"]).waf

    def ports(self, spec: Optional[Union[str, List[int]]] = None) -> List[Dict[str, Any]]:
        """Optionally pass a port spec ('80,443' / '1-1000') or a list of
        ints to scan instead of the configured default ports."""
        if spec is not None:
            self.config.ports = parse_port_spec(spec) if isinstance(spec, str) else list(spec)
        return self.run(["ports"]).ports

    def takeover(self) -> List[Dict[str, Any]]:
        return self.run(["takeover"]).takeover

    def wayback(self) -> Dict[str, Any]:
        return self.run(["wayback"]).wayback

    def robots(self) -> Dict[str, Any]:
        return self.run(["robots"]).robots

    def sitemap(self) -> List[str]:
        return self.run(["sitemap"]).sitemap

    def javascript(self) -> List[Dict[str, Any]]:
        return self.run(["js"]).javascript

    def urls(self) -> List[Dict[str, Any]]:
        return self.run(["urls"]).urls

    def endpoints(self) -> List[Dict[str, Any]]:
        return self.run(["endpoints"]).interesting_endpoints

    def api(self) -> Dict[str, Any]:
        return self.run(["api"]).api_discovery

    # -- output ------------------------------------------------------------

    def save_json(self, output_dir: Optional[Union[str, Path]] = None) -> Path:
        return _save_json(self.result.to_dict(),
                           Path(output_dir) if output_dir else self.config.output_dir, self.domain)

    def save_html(self, output_dir: Optional[Union[str, Path]] = None) -> Path:
        return _save_html(self.result.to_dict(),
                           Path(output_dir) if output_dir else self.config.output_dir, self.domain)

    def save_db(self, db_path: Optional[Union[str, Path]] = None) -> Path:
        path = Path(db_path) if db_path else self.config.output_dir / "recon_history.db"
        return _save_to_db(self.result.to_dict(), path)

    def diff(self, previous: Union[str, Path, Dict[str, Any]]) -> Dict[str, Any]:
        """Compare the current result against a previous scan - either a
        path to a saved JSON report or an already-loaded result dict."""
        previous_dict = load_json(str(previous)) if isinstance(previous, (str, Path)) else previous
        return diff_scans(previous_dict, self.result.to_dict())


def scan(domain: str, modules: Optional[List[str]] = None, authorized: bool = False,
         **config_kwargs: Any) -> ScanResult:
    """One-shot functional convenience wrapper around `Scanner`.

        >>> from reconnoid import scan
        >>> result = scan("example.com", ["subdomains", "wayback"], authorized=True)
    """
    with Scanner(domain, authorized=authorized, **config_kwargs) as scanner:
        return scanner.run(modules)
