"""Orchestrates module execution.

Design goals:
  * one failing module must never abort the whole scan
  * dependencies between modules (e.g. "urls" needs "wayback" and
    "subdomains") are resolved automatically so `--urls` alone still
    produces a sensible result
  * every module call is wrapped so an unexpected exception becomes
    a logged, recorded error instead of a crash
"""
from __future__ import annotations

import logging
import traceback
from typing import Iterable, List, Set

from .config import Config
from .models import ScanResult, now_iso
from .._version import __version__ as _reconnoid_version
from ..modules import (
    api_discovery, certificates, dns as dns_module, endpoints, headers,
    http as http_module, ip as ip_module, javascript, ports, subdomains,
    takeover, technologies, urls as urls_module, waf, wayback, whois,
)
from ..utils.http import RateLimiter, build_session

# module name -> hard dependencies that must run first even if not requested
DEPENDENCIES = {
    "subdomains": {"certificates"},
    "takeover": {"subdomains"},
    "ports": {"ip"},
    "sitemap": {"robots"},
    "urls": {"wayback", "robots", "sitemap", "js", "subdomains", "certificates"},
    "endpoints": {"urls"},
    "api": {"urls"},
}

ALL_MODULES = [
    "ip", "dns", "whois", "certificates", "subdomains", "http",
    "technologies", "headers", "waf", "ports", "takeover",
    "wayback", "robots", "sitemap", "js", "urls", "endpoints", "api",
]


def resolve_execution_order(requested: Iterable[str]) -> List[str]:
    """Expand `requested` with dependencies, then return modules in the
    fixed pipeline order so dependents always run after their deps."""
    needed: Set[str] = set()

    def add(name: str):
        if name in needed:
            return
        needed.add(name)
        for dep in DEPENDENCIES.get(name, ()):
            add(dep)

    for name in requested:
        add(name)

    return [m for m in ALL_MODULES if m in needed]


class Engine:
    def __init__(self, config: Config, logger: logging.Logger):
        self.config = config
        self.logger = logger
        self.session = build_session(config.user_agent, retries=config.retries)
        self.limiter = RateLimiter(config.rate_limit)
        self.result = ScanResult()
        self._shutdown_requested = False

    def request_shutdown(self) -> None:
        """Called from a SIGINT handler so in-flight module loops can
        stop between modules instead of leaving partial/corrupt state."""
        self._shutdown_requested = True
        self.logger.warning("Shutdown requested - finishing current module then stopping")

    def _safe_run(self, module_name: str, fn, *args, **kwargs):
        try:
            return fn(*args, **kwargs)
        except Exception as e:  # noqa: BLE001 - intentional: one module must not kill the scan
            self.logger.error(f"Module '{module_name}' failed: {e}")
            self.logger.debug(traceback.format_exc())
            self.result.add_error(module_name, str(e))
            return None

    def run(self, requested_modules: Iterable[str]) -> ScanResult:
        domain = self.config.domain
        cfg = self.config
        order = resolve_execution_order(requested_modules)
        self.logger.info(f"Running modules: {', '.join(order)}")

        self.result.target = {"domain": domain}
        self.result.scan_metadata = {"scan_time": now_iso(), "version": _reconnoid_version,
                                       "modules_run": order}

        cert_hostnames: List[str] = []
        js_results: List[dict] = []
        robots_data: dict = {}
        sitemap_urls: List[str] = []
        wayback_data: dict = {}

        for module_name in order:
            if self._shutdown_requested:
                self.logger.warning(f"Stopping before '{module_name}' due to shutdown request")
                break

            self.logger.debug(f"Starting module: {module_name}")

            if module_name == "ip":
                res = self._safe_run("ip", ip_module.run, domain, self.logger)
                if res:
                    self.result.ip = res

            elif module_name == "dns":
                res = self._safe_run("dns", dns_module.run, domain, cfg.timeout, self.logger)
                if res:
                    self.result.dns = res

            elif module_name == "whois":
                res = self._safe_run("whois", whois.run, domain, self.logger)
                if res:
                    self.result.whois = res

            elif module_name == "certificates":
                res = self._safe_run("certificates", certificates.run, domain, self.session,
                                      cfg.timeout, self.logger)
                if res:
                    self.result.certificates = res
                    cert_hostnames = res.get("hostnames", [])

            elif module_name == "subdomains":
                res = self._safe_run(
                    "subdomains", subdomains.run, domain, cfg.threads, cfg.timeout,
                    cfg.wordlist_path, cfg.bruteforce_subdomains, cert_hostnames,
                    cfg.recursive_subdomains, self.logger,
                )
                if res is not None:
                    self.result.subdomains = res

            elif module_name == "http":
                res = self._safe_run("http", http_module.run, domain, self.session, cfg.timeout, self.logger)
                if res:
                    self.result.http = res

            elif module_name == "technologies":
                res = self._safe_run("technologies", technologies.run, domain, self.session,
                                      cfg.timeout, self.logger)
                if res is not None:
                    self.result.technologies = res

            elif module_name == "headers":
                res = self._safe_run("headers", headers.run, domain, self.session, cfg.timeout, self.logger)
                if res:
                    self.result.headers = res

            elif module_name == "waf":
                res = self._safe_run("waf", waf.run, domain, self.session, cfg.timeout, self.logger)
                if res:
                    self.result.waf = res

            elif module_name == "ports":
                ips = self.result.ip.get("addresses", [])
                res = self._safe_run("ports", ports.run, ips, cfg.ports, cfg.threads, cfg.timeout,
                                      True, self.logger)
                if res is not None:
                    self.result.ports = res

            elif module_name == "takeover":
                res = self._safe_run("takeover", takeover.run, self.result.subdomains, self.session,
                                      cfg.timeout, cfg.threads, self.logger)
                if res is not None:
                    self.result.takeover = res

            elif module_name == "wayback":
                res = self._safe_run("wayback", wayback.run, domain, self.session, cfg.timeout,
                                      cfg.include_subdomains_in_wayback, self.logger)
                if res:
                    wayback_data = res
                    self.result.wayback = res

            elif module_name == "robots":
                res = self._safe_run("robots", urls_module.fetch_robots, self.session, domain, cfg.timeout)
                if res is not None:
                    robots_data = res
                    self.result.robots = res

            elif module_name == "sitemap":
                res = self._safe_run("sitemap", urls_module.discover_sitemaps, self.session, domain,
                                      robots_data, cfg.timeout)
                if res is not None:
                    sitemap_urls = res
                    self.result.sitemap = res[:5000]

            elif module_name == "js":
                if not cfg.fetch_js:
                    continue
                res = self._safe_run("js", javascript.run, domain, self.session, cfg.timeout, self.logger)
                if res is not None:
                    js_results = res
                    self.result.javascript = res

            elif module_name == "urls":
                js_endpoints = [e for r in js_results for e in r.get("endpoints", [])]
                js_urls = [f"https://{domain}{e}" if e.startswith("/") else e for e in js_endpoints]
                sub_hosts = [f"https://{s['subdomain']}" for s in self.result.subdomains]
                robots_paths = [f"https://{domain}{p}" for p in
                                 robots_data.get("disallow", []) + robots_data.get("allow", [])
                                 if p.startswith("/")]
                sources = {
                    "wayback": wayback_data.get("urls", []),
                    "robots": robots_paths,
                    "sitemap": sitemap_urls,
                    "javascript": js_urls,
                    "subdomains": sub_hosts,
                    "certificates": [f"https://{h}" for h in cert_hostnames],
                }
                res = self._safe_run("urls", urls_module.aggregate, domain, sources, self.logger)
                if res is not None:
                    self.result.urls = res

            elif module_name == "endpoints":
                res = self._safe_run("endpoints", endpoints.run, self.result.urls, self.logger)
                if res is not None:
                    self.result.interesting_endpoints = res

            elif module_name == "api":
                res = self._safe_run("api", api_discovery.run, domain, self.result.urls, self.session,
                                      cfg.timeout, self.logger)
                if res is not None:
                    self.result.api_discovery = res

        self._derive_findings()
        return self.result

    def _derive_findings(self) -> None:
        """Turn a few cross-module observations into structured Findings.
        Conservative: only things with real evidence, informational severity
        unless clearly actionable."""
        from .models import Finding

        for candidate in self.result.takeover:
            self.result.add_finding(Finding(
                type="potential_subdomain_takeover",
                severity="medium" if candidate.get("confidence") == "high" else "info",
                confidence=candidate.get("confidence", "low"),
                description=f"{candidate['subdomain']} may be vulnerable to takeover "
                            f"(provider: {candidate.get('provider')})",
                evidence=candidate.get("evidence", []),
                source="takeover",
                target=candidate["subdomain"],
            ))

        missing = self.result.headers.get("missing", [])
        if missing:
            self.result.add_finding(Finding(
                type="missing_security_headers",
                severity="info",
                confidence="high",
                description=f"{len(missing)} recommended security header(s) not present: {', '.join(missing)}",
                evidence=missing,
                source="headers",
                target=self.result.target.get("domain", ""),
            ))

        for js_entry in self.result.javascript:
            secrets = js_entry.get("potential_secrets", [])
            if secrets:
                self.result.add_finding(Finding(
                    type="potential_secret_in_javascript",
                    severity="low",
                    confidence="low",
                    description=f"{len(secrets)} secret-shaped string(s) found in {js_entry['url']} "
                                f"(unverified pattern match, not validated)",
                    evidence=[s["label"] for s in secrets],
                    source="javascript",
                    target=js_entry["url"],
                ))

        wildcard = self.result.dns.get("wildcard_dns")
        if wildcard:
            self.result.add_finding(Finding(
                type="wildcard_dns",
                severity="info",
                confidence="high",
                description=f"*.{self.result.target.get('domain')} resolves via wildcard DNS to {wildcard}",
                evidence=[f"resolved to {wildcard}"],
                source="dns",
                target=self.result.target.get("domain", ""),
            ))
