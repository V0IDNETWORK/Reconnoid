# Reconnoid

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue.svg)](https://www.python.org/downloads/)
[![Made by V0IDNETWORK](https://img.shields.io/badge/made%20by-V0IDNETWORK-black.svg)](https://github.com/V0IDNETWORK)

A modular reconnaissance and OSINT toolkit for **authorized** penetration
testing, bug bounty programs, CTFs, and security research.

Reconnoid enumerates and reports on a target's public attack surface -
DNS, certificates, subdomains, HTTP behavior, technologies, historical
and current URLs, JavaScript references, open ports, and common
misconfiguration signals. It does not exploit, bypass, or attack
anything it finds; see [Legal / Ethical Notice](#legal--ethical-notice).

## Feature Overview

| Area | What it does |
|---|---|
| IP & DNS | Multi-address IPv4/IPv6 resolution, reverse DNS, full record-type enumeration (A/AAAA/CNAME/MX/NS/TXT/SOA/CAA/SRV), SPF/DMARC/DKIM-selector checks, wildcard DNS detection |
| WHOIS | Registrar, dates, nameservers (best-effort, non-fatal if unavailable) |
| Certificates | Certificate Transparency (crt.sh) hostnames, issuers, wildcard certs, validity windows |
| Subdomains | crt.sh + configurable-wordlist brute force, CNAME discovery, wildcard-DNS-aware filtering so randomly-generated names aren't reported as real |
| HTTP recon | Status, redirect chains, headers, cookies, TLS certificate info, HTTP→HTTPS / HTTPS→HTTP behavior |
| Technologies | Multi-signal fingerprinting (headers, cookies, HTML, meta tags) with high/medium/low confidence - never reports a guess as confirmed |
| Security headers | Presence/absence/weak-configuration check for the 9 common security headers |
| WAF/CDN | Passive detection (Cloudflare, Akamai, Fastly, CloudFront, Imperva, Sucuri, F5 ASM) from ordinary response headers/cookies only |
| Ports | TCP connect scan, IPv4 + IPv6, custom port lists/ranges, safe passive banner reads on a handful of text protocols |
| Subdomain takeover | Structured, evidence-based fingerprinting against 15 known dangling-CNAME providers, always labeled "potential" with a confidence level |
| Wayback / historical URLs | Internet Archive CDX API, deduplicated, categorized by interesting extension/path pattern - enumeration only, nothing is downloaded |
| robots.txt / sitemap.xml | Parsed for disallow/allow paths and nested sitemap URLs |
| URL aggregation | Merges wayback + certificates + subdomains + robots + sitemap + JavaScript references into one deduplicated, in-scope URL database |
| JavaScript recon | Discovers `<script src>` files, extracts endpoint/websocket/cloud-storage references, flags secret-*shaped* strings as "potential" only |
| Interesting endpoints | Passively classifies discovered URLs (Admin, Auth, API, Debug, Backup, Config, Upload, Download, Dev, Monitoring, Docs, GraphQL, WebSocket) |
| API discovery | Probes common Swagger/OpenAPI/GraphQL paths and cross-references discovered URLs |
| Output | Structured JSON, normalized SQLite (with scan history), self-contained HTML report, scan-to-scan `--diff` |

## Installation

```bash
git clone https://github.com/V0IDNETWORK/reconnoid.git
cd reconnoid
pip install -r requirements.txt
pip install -e .          # installs the `reconnoid` console command
```

Requires Python 3.9+. `dnspython` and `python-whois` are used by the
`dns` and `whois` modules respectively - if either isn't installed,
that module logs a warning and the scan continues without it (every
other module is unaffected).

## Usage

```bash
# Full pipeline
reconnoid -d example.com --all

# A specific combination of modules
reconnoid -d example.com --subdomains --wayback --js --tech

# Equivalent, still supported for compatibility with the original CLI
python recon_toolkit.py -d example.com --subdomains --wayback --js --tech

# Port scan with a custom range, JSON + HTML + SQLite output
reconnoid -d example.com --ports 1-1000 --html --db

# Compare against a previous scan
reconnoid -d example.com --all -o output
reconnoid -d example.com --all --diff output/example.com_1234567890.json
```

Every run starts with an authorization confirmation prompt (`-y`/`--yes`
to skip it non-interactively, e.g. in CI against a target you've
already confirmed is in scope).

### CLI Reference

```
-d, --domain DOMAIN        Target domain (required)
-o, --output DIR           Output directory (default: output)

--all                      Run every module
--ip / --dns / --whois     Individual info-gathering modules
--certificates             Certificate transparency intelligence
--subdomains                Subdomain enumeration
  --no-bruteforce            crt.sh only, skip wordlist brute force
  --wordlist PATH            Custom subdomain wordlist
  --recursive                Attempt recursive subdomain discovery
--http                     HTTP/HTTPS reconnaissance
--tech                     Technology fingerprinting
--headers                  Security header analysis
--waf                      Passive WAF/CDN detection
--ports [SPEC]              TCP connect scan; SPEC like "80,443" or "1-1000"
--takeover                 Subdomain takeover fingerprinting
--wayback                   Wayback Machine historical URLs
  --no-wayback-subdomains    Restrict to the apex domain only
--robots / --sitemap       robots.txt / sitemap.xml discovery
--js                       JavaScript discovery + passive analysis
--urls                     Aggregate URLs from every available source
--endpoints                 Classify interesting endpoints
--api                      Swagger/OpenAPI/GraphQL discovery

--threads N                 Concurrent worker threads (default 40)
--timeout N                  Per-request timeout in seconds (default 8)
--rate-limit N               Max outbound requests/sec (default: unlimited)
--user-agent STRING          Custom User-Agent

--html                     Also write an HTML report
--db                       Also write to SQLite (output/recon_history.db)
--diff FILE                 Compare this scan to a previous JSON result

--verbose / --quiet / --debug   Logging verbosity
-y, --yes                   Auto-confirm the authorization prompt
```

Running with no module flags at all (and without `--all`) runs the
full pipeline, matching the original tool's default behavior.

### Output Example

```json
{
  "target": { "domain": "example.com" },
  "scan_metadata": { "scan_time": "...", "version": "2.0.0", "modules_run": ["ip", "dns", "..."] },
  "ip": { "ipv4": ["93.184.216.34"], "ipv6": [], "addresses": ["93.184.216.34"] },
  "subdomains": [
    { "subdomain": "www.example.com", "ip_addresses": ["93.184.216.34"],
      "cname": null, "sources": ["certificates"], "wildcard_match": false }
  ],
  "findings": [
    { "type": "missing_security_headers", "severity": "info", "confidence": "high",
      "description": "7 recommended security header(s) not present: ...",
      "source": "headers", "timestamp": "..." }
  ]
}
```

## Using as a Library

Reconnoid is a package first, a CLI second - `reconnoid/cli.py` is
itself built on the same `Scanner` class described here.

```python
from reconnoid import Scanner

# authorized=True is required (no interactive prompt in library code) -
# it's your explicit, in-code confirmation that you have permission
# to scan this target.
scan = Scanner("example.com", authorized=True)

result = scan.run(["subdomains", "wayback", "tech"])
print([s["subdomain"] for s in result.subdomains])
print([t["name"] for t in result.technologies])

scan.save_json()
scan.save_html()
scan.close()
```

`Scanner` also works as a context manager, which closes the
underlying HTTP connection pool automatically:

```python
with Scanner("example.com", authorized=True) as scan:
    result = scan.run(["headers", "waf"])
```

Per-module convenience methods run just what's needed (plus
dependencies) and return that module's slice directly - handy for
one-liners, and results accumulate in `scan.result` across calls:

```python
scan = Scanner("example.com", authorized=True)
subs = scan.subdomains()          # -> List[dict]
tech = scan.technologies()        # -> List[dict]
headers = scan.headers()          # -> dict
ports = scan.ports("1-1000")      # -> List[dict], accepts a spec string or a list of ints
scan.result.to_dict()             # everything gathered so far, as one dict
```

For a one-shot call without holding onto a `Scanner` instance, use
the module-level `scan()` function:

```python
from reconnoid import scan

result = scan("example.com", ["ip", "dns"], authorized=True)
```

Every keyword `Config` accepts (`timeout`, `threads`, `rate_limit`,
`user_agent`, `wordlist_path`, `ports`, `recursive_subdomains`, ...)
can be passed to `Scanner(...)` or `scan(...)` directly. Typed result
dataclasses (`ScanResult`, `Finding`, `SubdomainRecord`, `URLRecord`,
`PortResult`, `TakeoverCandidate`, `TechFingerprint`) and the
library's exceptions (`ReconnoidError`, `InvalidDomainError`,
`AuthorizationRequiredError`) are all importable from `reconnoid`
directly. The package ships a `py.typed` marker, so type checkers
(mypy, pyright) pick up its inline type hints.

Individual modules under `reconnoid/modules/` remain independently
importable too, for cases where even `Scanner` is more than you need:

```python
from reconnoid.modules import wayback
from reconnoid.utils.http import build_session

session = build_session(user_agent="my-tool/1.0")
result = wayback.run("example.com", session, timeout=10,
                      include_subdomains=True, logger=my_logger)
```

## Module Descriptions

Each module in `reconnoid/modules/` is independently importable and
callable - `from reconnoid.modules import wayback; wayback.run(...)`
works without needing the CLI or the rest of the pipeline. The
`core/engine.py` orchestrator (which `Scanner` wraps) only adds
dependency resolution (e.g. requesting `--urls` alone still pulls in
`wayback`, `robots`, `sitemap`, `js`, `subdomains`, and `certificates`
as inputs) and per-module failure isolation.

## Architecture

```
reconnoid/
├── reconnoid/
│   ├── __init__.py          # public API: Scanner, scan(), models, exceptions
│   ├── scanner.py            # Scanner - the library's high-level entry point
│   ├── exceptions.py         # ReconnoidError, InvalidDomainError, AuthorizationRequiredError
│   ├── _version.py           # single source of truth for __version__
│   ├── py.typed              # PEP 561 marker (this package ships inline type hints)
│   ├── cli.py                # argument parsing; thin wrapper around Scanner
│   ├── core/
│   │   ├── engine.py         # module orchestration, dependency resolution, failure isolation
│   │   ├── config.py         # all tunables in one place (timeouts, threads, ports, ...)
│   │   ├── models.py         # typed result dataclasses (Finding, ScanResult, ...)
│   │   └── logger.py         # structured logging setup
│   ├── modules/              # one file per capability, each independently usable
│   ├── storage/
│   │   ├── json_store.py     # JSON save/load + scan diffing
│   │   └── sqlite_store.py   # normalized SQLite schema + scan history
│   ├── reporting/
│   │   └── html_report.py    # self-contained HTML report generator
│   └── utils/
│       ├── networking.py     # domain normalization, resolution, wildcard DNS
│       ├── http.py           # pooled session, retries, rate limiting
│       └── parsing.py        # URL normalization/dedup, classification, secret patterns
├── wordlists/subdomains.txt
├── tests/
├── recon_toolkit.py          # backward-compatible CLI entry point
├── requirements.txt
├── pyproject.toml
└── LICENSE
```

**Reliability design:** every module call in `engine.py` goes through
`Engine._safe_run()`, which catches exceptions, logs them, and records
them in `result["errors"]` instead of aborting the scan - one module
failing (a dead crt.sh endpoint, a DNS timeout, an unreachable host)
never stops the rest of the pipeline. `Ctrl+C` triggers a graceful
shutdown that finishes the current module and stops before starting
the next one, rather than leaving partial in-flight state.

## Legal / Ethical Notice

Reconnoid is a reconnaissance and information-gathering tool only. It
is intended solely for:

- systems you own,
- explicitly authorized penetration tests,
- bug bounty targets within their defined scope,
- CTF/lab environments,
- security research where scanning is permitted.

It does **not** include, and will not be extended with, exploit
modules, credential/password attacks, authentication bypass, WAF
bypass, destructive testing, persistence mechanisms, malware, or
stealth/evasion techniques. Anything it flags as a "potential" secret,
takeover, or vulnerability is exactly that - a pattern match requiring
human verification, never a confirmed finding or exploited credential.
Running this tool against systems you do not have explicit permission
to test may be illegal in your jurisdiction.

## Development

```bash
pip install -e ".[dev]"
```

Modules take explicit parameters (a `requests.Session`, timeout,
logger, etc.) rather than reaching into global state, so they're easy
to call directly or swap in tests.

## Testing

```bash
pytest
```

All external services (crt.sh, the Wayback Machine, target HTTP
servers, DNS resolution) are mocked in the test suite - no real
network requests are made during `pytest`. Coverage includes domain
normalization, URL normalization/dedup, technology-fingerprint
confidence scoring, security-header assessment, Wayback CDX parsing,
takeover fingerprint matching (including negative/no-false-positive
cases), JSON serialization, scan diffing, and SQLite storage.

If `pytest` isn't available in your environment, `python run_tests.py`
runs the same test files with a small stdlib-only runner.

## Known Limitations

- `Scanner`'s `authorized=True` gate is a code-level assertion, not an
  enforcement mechanism - it exists so a library caller has to
  consciously opt in, matching the CLI's interactive prompt, but
  Reconnoid has no way to verify actual authorization for a target.
- `whois` and `dns` (record enumeration) require the optional
  `python-whois` / `dnspython` packages; without them those two
  modules report `"available": false` and every other module is
  unaffected.
- Recursive subdomain discovery (`--recursive`) is a config flag but
  the current implementation does one enumeration pass per run rather
  than automatically re-enumerating under newly-discovered
  subdomains - re-run Reconnoid against a discovered subdomain
  directly for deeper coverage.
- Common Crawl is not yet wired in as a URL source (Wayback Machine,
  crt.sh, robots.txt, sitemap.xml, subdomains, and JavaScript
  references are).
- Banner grabbing during port scans is limited to a small set of
  protocols that offer a banner unprompted (FTP, SSH, SMTP, POP3,
  IMAP) - it never sends protocol-specific probes.
- The tool queries live third-party services (crt.sh, web.archive.org,
  the target itself); results depend on those services' availability
  and rate limits, which is why every network-touching module treats
  a failure as non-fatal rather than aborting the scan.

## Author

Built and maintained by **V0IDNETWORK**.

| | |
|---|---|
| 🌐 Website | [voidnetwork.ir](https://voidnetwork.ir) |
| 💻 GitHub | [github.com/V0IDNETWORK](https://github.com/V0IDNETWORK) |
| 💼 LinkedIn | [linkedin.com/in/ilianothing](https://linkedin.com/in/ilianothing) |
| 📦 PyPI | [pypi.org/user/ilianothing](https://pypi.org/user/ilianothing/) |
| 🔐 TryHackMe | [tryhackme.com/p/ilianothingg](https://tryhackme.com/p/ilianothingg) |
| ✍️ Medium | [medium.com/@ilianothingg](https://medium.com/@ilianothingg) |
| ▶️ YouTube | [youtube.com/@locailife](https://youtube.com/@locailife) |
| 📸 Instagram | [instagram.com/ilianothing](https://instagram.com/ilianothing) |
| 💬 Telegram | [t.me/voidxMaster](https://t.me/voidxMaster) |
| 🖼 Gravatar | [gravatar.com/profound851a01b866](https://gravatar.com/profound851a01b866) |
| 📱 Myket | [myket.ir/developer/dev-97436](https://myket.ir/developer/dev-97436) |
| 📧 Email | [ilianothingg@gmail.com](mailto:ilianothingg@gmail.com) |

If you find Reconnoid useful, a ⭐ on the repo is always appreciated.

## License

MIT - see [LICENSE](LICENSE).
