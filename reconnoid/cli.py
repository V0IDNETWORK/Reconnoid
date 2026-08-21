"""Command-line interface for Reconnoid."""
from __future__ import annotations

import argparse
import signal
import sys
from pathlib import Path

from .core.config import Config, DEFAULT_PORTS, DEFAULT_THREADS, DEFAULT_TIMEOUT, DEFAULT_USER_AGENT
from .core.engine import ALL_MODULES, Engine
from .core.logger import setup_logging
from .storage.json_store import diff_scans, load_json, save_json
from .storage.sqlite_store import save_to_db
from .reporting.html_report import save_html
from .utils.networking import is_valid_domain, normalize_domain
from .modules.ports import parse_port_spec


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="reconnoid",
        description="Modular reconnaissance and OSINT toolkit for authorized security testing.",
    )
    p.add_argument("-d", "--domain", required=True, help="Target domain, e.g. example.com")
    p.add_argument("-o", "--output", default="output", help="Output directory")

    p.add_argument("--all", action="store_true", help="Run the complete reconnaissance pipeline")
    p.add_argument("--ip", action="store_true", help="Resolve IP addresses and reverse DNS")
    p.add_argument("--dns", action="store_true", help="DNS record enumeration")
    p.add_argument("--whois", action="store_true", help="WHOIS lookup")
    p.add_argument("--certificates", action="store_true", help="Certificate transparency intelligence")
    p.add_argument("--subdomains", action="store_true", help="Subdomain enumeration")
    p.add_argument("--no-bruteforce", action="store_true", help="Disable subdomain brute force (crt.sh only)")
    p.add_argument("--wordlist", type=str, help="Path to a custom subdomain wordlist")
    p.add_argument("--recursive", action="store_true", help="Attempt recursive subdomain discovery")
    p.add_argument("--http", action="store_true", help="HTTP/HTTPS reconnaissance")
    p.add_argument("--tech", action="store_true", help="Technology fingerprinting")
    p.add_argument("--headers", action="store_true", help="Security header analysis")
    p.add_argument("--waf", action="store_true", help="Passive WAF/CDN detection")
    p.add_argument("--ports", nargs="?", const="__default__", default=None,
                    help="Port scan. Optionally pass a spec like '80,443' or '1-1000'")
    p.add_argument("--takeover", action="store_true", help="Subdomain takeover fingerprinting")
    p.add_argument("--wayback", action="store_true", help="Wayback Machine historical URL discovery")
    p.add_argument("--no-wayback-subdomains", action="store_true",
                    help="Restrict Wayback queries to the apex domain only")
    p.add_argument("--robots", action="store_true", help="Fetch and parse robots.txt")
    p.add_argument("--sitemap", action="store_true", help="Fetch and parse sitemap.xml")
    p.add_argument("--js", action="store_true", help="JavaScript discovery and passive analysis")
    p.add_argument("--urls", action="store_true", help="Aggregate URLs from all available sources")
    p.add_argument("--endpoints", action="store_true", help="Classify interesting endpoints")
    p.add_argument("--api", action="store_true", help="API/Swagger/GraphQL discovery")

    p.add_argument("--threads", type=int, default=DEFAULT_THREADS, help="Concurrent worker threads")
    p.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT, help="Per-request timeout (seconds)")
    p.add_argument("--rate-limit", type=float, default=None, help="Max requests/sec for outbound HTTP calls")
    p.add_argument("--user-agent", type=str, default=DEFAULT_USER_AGENT, help="Custom User-Agent string")

    p.add_argument("--html", action="store_true", help="Also generate an HTML report")
    p.add_argument("--db", action="store_true", help="Also save results to SQLite")
    p.add_argument("--diff", type=str, metavar="PREVIOUS_SCAN.json",
                    help="Compare this scan against a previous JSON result file")

    p.add_argument("--verbose", action="store_true", default=True, help="Verbose output (default)")
    p.add_argument("--quiet", action="store_true", help="Only warnings/errors")
    p.add_argument("--debug", action="store_true", help="Debug-level logging")

    p.add_argument("-y", "--yes", action="store_true", help="Auto-confirm the legal authorization prompt")
    return p


def confirm_authorization(auto_yes: bool = False) -> bool:
    print("=" * 70)
    print("LEGAL / AUTHORIZATION NOTICE")
    print("Only run this tool against targets you own or are explicitly")
    print("authorized to test (e.g. an in-scope bug bounty target, your own")
    print("infrastructure, or an authorized penetration test / CTF / lab).")
    print("=" * 70)
    if auto_yes:
        return True
    try:
        ans = input("Do you have authorization to test this target? (yes/no): ").strip().lower()
    except EOFError:
        return False
    return ans in ("yes", "y")


def selected_modules(args: argparse.Namespace) -> list:
    if args.all:
        return list(ALL_MODULES)

    flag_to_module = {
        "ip": "ip", "dns": "dns", "whois": "whois", "certificates": "certificates",
        "subdomains": "subdomains", "http": "http", "tech": "technologies",
        "headers": "headers", "waf": "waf", "takeover": "takeover",
        "wayback": "wayback", "robots": "robots", "sitemap": "sitemap",
        "js": "js", "urls": "urls", "endpoints": "endpoints", "api": "api",
    }
    selected = [mod for flag, mod in flag_to_module.items() if getattr(args, flag, False)]
    if args.ports is not None:
        selected.append("ports")

    if not selected:
        # No specific module requested -> behave like --all (legacy CLI compat)
        return list(ALL_MODULES)
    return selected


def main(argv=None) -> int:
    args = build_arg_parser().parse_args(argv)

    logger = setup_logging(verbose=args.verbose, quiet=args.quiet, debug=args.debug)

    domain = normalize_domain(args.domain)
    if not is_valid_domain(domain):
        logger.error(f"'{args.domain}' does not look like a valid domain")
        return 1

    if not confirm_authorization(args.yes):
        logger.error("Authorization not confirmed. Only run this tool against authorized targets.")
        return 1

    ports = None
    if args.ports and args.ports != "__default__":
        try:
            ports = parse_port_spec(args.ports)
        except ValueError:
            logger.error(f"Invalid --ports spec: {args.ports}")
            return 1
    else:
        ports = DEFAULT_PORTS

    config = Config(
        domain=domain,
        output_dir=Path(args.output),
        timeout=args.timeout,
        threads=args.threads,
        user_agent=args.user_agent,
        rate_limit=args.rate_limit,
        verbose=args.verbose,
        quiet=args.quiet,
        debug=args.debug,
        wordlist_path=args.wordlist,
        bruteforce_subdomains=not args.no_bruteforce,
        ports=ports,
        include_subdomains_in_wayback=not args.no_wayback_subdomains,
        recursive_subdomains=args.recursive,
    )

    engine = Engine(config, logger)

    def handle_sigint(signum, frame):
        engine.request_shutdown()

    signal.signal(signal.SIGINT, handle_sigint)

    modules = selected_modules(args)
    result = engine.run(modules)

    result_dict = result.to_dict()

    json_path = save_json(result_dict, config.output_dir, domain)
    logger.info(f"JSON report saved to {json_path}")

    if args.db:
        db_path = config.output_dir / "recon_history.db"
        save_to_db(result_dict, db_path)
        logger.info(f"Results saved to SQLite database: {db_path}")

    if args.html:
        html_path = save_html(result_dict, config.output_dir, domain)
        logger.info(f"HTML report saved to {html_path}")

    if args.diff:
        try:
            previous = load_json(args.diff)
        except (OSError, ValueError) as e:
            logger.error(f"Could not load previous scan for --diff: {e}")
        else:
            diff = diff_scans(previous, result_dict)
            print("\n--- Diff vs previous scan ---")
            print(f"New subdomains: {diff['subdomains']['new']}")
            print(f"Removed subdomains: {diff['subdomains']['removed']}")
            print(f"New open ports: {diff['ports']['new']}")
            print(f"Removed open ports: {diff['ports']['removed']}")
            print(f"New URLs: {len(diff['urls']['new'])}")
            print(f"Technology changes: +{diff['technologies']['new']} -{diff['technologies']['removed']}")
            if diff["header_changes"]:
                print(f"Header changes: {diff['header_changes']}")

    print_summary(result_dict, logger)
    return 0


def print_summary(result: dict, logger) -> None:
    print("\n" + "=" * 70)
    print(f"Reconnoid report for: {result.get('target', {}).get('domain')}")
    print("=" * 70)
    print(f"IP addresses: {result.get('ip', {}).get('addresses', [])}")
    if result.get("whois", {}).get("registrar"):
        print(f"Registrar: {result['whois'].get('registrar')}")
    subs = result.get("subdomains", [])
    print(f"Subdomains found: {len(subs)}")
    for s in subs[:15]:
        print(f"   - {s['subdomain']}  ({', '.join(s.get('ip_addresses', [])) or 'no-resolve'})")
    if len(subs) > 15:
        print(f"   ... and {len(subs) - 15} more (see JSON output)")
    techs = result.get("technologies", [])
    if techs:
        print(f"Technologies: {', '.join(t['name'] for t in techs)}")
    missing = result.get("headers", {}).get("missing", [])
    print(f"Missing security headers: {missing}")
    ports = result.get("ports", [])
    print(f"Open ports: {[p['port'] for p in ports]}")
    urls = result.get("urls", [])
    if urls:
        print(f"URLs discovered: {len(urls)}")
    takeover = result.get("takeover", [])
    if takeover:
        print(f"Potential takeover candidates: {[t['subdomain'] for t in takeover]}")
    if result.get("errors"):
        print(f"Module errors (non-fatal): {len(result['errors'])}")
    print("=" * 70 + "\n")


if __name__ == "__main__":
    sys.exit(main())
