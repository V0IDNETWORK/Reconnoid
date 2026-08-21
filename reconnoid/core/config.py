"""Central configuration for a Reconnoid run.

Keeping every tunable in one dataclass means modules never hardcode
timeouts, thread counts, or the User-Agent string - everything flows
from a single Config instance that the CLI builds from arguments.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional

DEFAULT_TIMEOUT = 8
DEFAULT_THREADS = 40
DEFAULT_USER_AGENT = "Reconnoid/2.0 (+authorized-security-testing)"

DEFAULT_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445,
    465, 587, 993, 995, 1433, 1723, 3000, 3306, 3389, 5432, 5900,
    6379, 8000, 8080, 8443, 8888, 9200, 9300, 27017,
]

INTERESTING_EXTENSIONS = [
    "json", "xml", "txt", "csv", "sql", "zip", "tar", "gz", "tgz",
    "bak", "old", "conf", "config", "env", "log", "ini", "yaml",
    "yml", "pem", "key", "pfx", "asc",
]

INTERESTING_PATTERNS = [
    "/api/", "/admin/", "/login/", "/auth/", "/oauth/", "/graphql/",
    "/debug/", "/backup/", "/config/", "/internal/", "/private/",
    "/upload/", "/download/", "/test/", "/dev/", "/staging/",
    "/.git/", "/.env", "/actuator/", "/swagger", "/openapi",
]

DEFAULT_MODULES = [
    "ip", "dns", "whois", "certificates", "subdomains", "http",
    "technologies", "headers", "waf", "ports", "takeover",
]


@dataclass
class Config:
    domain: str
    output_dir: Path = Path("output")
    timeout: int = DEFAULT_TIMEOUT
    threads: int = DEFAULT_THREADS
    user_agent: str = DEFAULT_USER_AGENT
    rate_limit: Optional[float] = None  # max requests/sec, None = unlimited
    retries: int = 2
    verbose: bool = True
    quiet: bool = False
    debug: bool = False

    # module toggles
    modules: List[str] = field(default_factory=lambda: list(DEFAULT_MODULES))
    wordlist_path: Optional[str] = None
    bruteforce_subdomains: bool = True
    ports: List[int] = field(default_factory=lambda: list(DEFAULT_PORTS))
    include_subdomains_in_wayback: bool = True
    recursive_subdomains: bool = False
    fetch_js: bool = True

    def __post_init__(self):
        self.output_dir = Path(self.output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)

    def wants(self, module_name: str) -> bool:
        return module_name in self.modules
