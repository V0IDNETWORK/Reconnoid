import argparse
import concurrent.futures
import json
import re
import socket
import sqlite3
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

import requests

try:
    import dns.resolver
    HAS_DNSPYTHON = True
except ImportError:
    HAS_DNSPYTHON = False

try:
    import whois as pywhois
    HAS_WHOIS = True
except ImportError:
    HAS_WHOIS = False


DEFAULT_TIMEOUT = 5
DEFAULT_THREADS = 40
USER_AGENT = "ReconToolkit/1.0 (Authorized-Security-Testing)"

COMMON_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445,
    465, 587, 993, 995, 1433, 1723, 3000, 3306, 3389, 5432, 5900,
    6379, 8000, 8080, 8443, 8888, 9200, 27017,
]

PORT_SERVICE_MAP = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 111: "RPCBind", 135: "MSRPC",
    139: "NetBIOS", 143: "IMAP", 443: "HTTPS", 445: "SMB",
    465: "SMTPS", 587: "SMTP-Submission", 993: "IMAPS", 995: "POP3S",
    1433: "MSSQL", 1723: "PPTP", 3000: "Dev-Server", 3306: "MySQL",
    3389: "RDP", 5432: "PostgreSQL", 5900: "VNC", 6379: "Redis",
    8000: "HTTP-Alt", 8080: "HTTP-Proxy", 8443: "HTTPS-Alt",
    8888: "HTTP-Alt", 9200: "Elasticsearch", 27017: "MongoDB",
}

SECURITY_HEADERS = [
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Referrer-Policy",
    "Permissions-Policy",
]

TAKEOVER_FINGERPRINTS = {
    "GitHub Pages": "There isn't a GitHub Pages site here",
    "Heroku": "No such app",
    "AWS S3": "NoSuchBucket",
    "Shopify": "Sorry, this shop is currently unavailable",
    "Fastly": "Fastly error: unknown domain",
    "Azure": "404 Web Site not found",
    "Bitbucket": "Repository not found",
    "Surge.sh": "project not found",
    "Tumblr": "There's nothing here",
    "Wordpress.com": "Do you want to register",
    "Cargo Collective": "404 Not Found",
    "Ghost": "The thing you were looking for is no longer here",
}

DEFAULT_SUBDOMAIN_WORDLIST = [
    "www", "mail", "ftp", "webmail", "smtp", "pop", "ns1", "ns2",
    "admin", "administrator", "test", "dev", "staging", "api",
    "app", "beta", "portal", "blog", "shop", "store", "vpn",
    "remote", "cpanel", "whm", "autodiscover", "cdn", "static",
    "img", "images", "video", "media", "docs", "support", "help",
    "status", "monitor", "dashboard", "panel", "secure", "login",
    "sso", "auth", "m", "mobile", "old", "new", "backup", "db",
    "database", "sql", "git", "gitlab", "jenkins", "jira",
    "confluence", "grafana", "kibana", "elastic", "prometheus",
    "internal", "intranet", "extranet", "partner", "partners",
    "demo", "sandbox", "uat", "qa", "preprod", "prod", "release",
    "webdisk", "ns3", "ns4", "mx", "mx1", "mx2", "email", "exchange",
    "owa", "vpn2", "gateway", "proxy", "lb", "cache", "assets",
    "download", "downloads", "upload", "uploads", "files", "cloud",
    "ws", "wss", "socket", "graphql", "rest", "v1", "v2", "gw",
]


def now_iso():
    return datetime.now(timezone.utc).isoformat()


def normalize_domain(raw):
    raw = raw.strip()
    if "://" not in raw:
        raw = "http://" + raw
    parsed = urlparse(raw)
    host = parsed.netloc or parsed.path
    host = host.split(":")[0].split("/")[0]
    return host.lower().strip(".")


class ReconToolkit:
    def __init__(self, domain, output_dir="output", timeout=DEFAULT_TIMEOUT,
                 threads=DEFAULT_THREADS, verbose=True):
        self.domain = normalize_domain(domain)
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.timeout = timeout
        self.threads = threads
        self.verbose = verbose
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": USER_AGENT})
        self.results = {
            "domain": self.domain,
            "scan_time": now_iso(),
            "ip_info": {},
            "dns_records": {},
            "whois": {},
            "subdomains": [],
            "technologies": {},
            "security_headers": {},
            "open_ports": [],
            "takeover_candidates": [],
        }

    def log(self, msg):
        if self.verbose:
            timestamp = datetime.now().strftime("%H:%M:%S")
            print("[{}] {}".format(timestamp, msg))

    def resolve_ip(self):
        self.log("Resolving IP for {} ...".format(self.domain))
        try:
            ips = list({addr[4][0] for addr in socket.getaddrinfo(self.domain, None)})
        except socket.gaierror as e:
            self.log("Resolve error: {}".format(e))
            ips = []
        self.results["ip_info"]["addresses"] = ips
        for ip in ips:
            try:
                rev = socket.gethostbyaddr(ip)[0]
            except (socket.herror, socket.gaierror):
                rev = None
            self.results["ip_info"].setdefault("reverse_dns", {})[ip] = rev
        self.log("Resolved IPs: {}".format(ips))
        return ips

    def get_dns_records(self):
        if not HAS_DNSPYTHON:
            self.log("dnspython is not installed; skipping DNS records.")
            return {}
        self.log("Reading DNS records ...")
        record_types = ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA"]
        records = {}
        resolver = dns.resolver.Resolver()
        resolver.timeout = self.timeout
        resolver.lifetime = self.timeout
        for rtype in record_types:
            try:
                answers = resolver.resolve(self.domain, rtype)
                records[rtype] = [str(r).strip() for r in answers]
            except Exception:
                records[rtype] = []
        self.results["dns_records"] = records
        return records

    def whois_lookup(self):
        self.log("Fetching WHOIS information ...")
        if not HAS_WHOIS:
            self.log("python-whois is not installed; skipping WHOIS.")
            return {}
        try:
            w = pywhois.whois(self.domain)
            data = {}
            for key, val in dict(w).items():
                if isinstance(val, (datetime,)):
                    data[key] = val.isoformat()
                elif isinstance(val, list):
                    data[key] = [str(v) for v in val]
                else:
                    data[key] = str(val) if val is not None else None
            self.results["whois"] = data
            return data
        except Exception as e:
            self.log("WHOIS error: {}".format(e))
            return {}

    def find_subdomains_crtsh(self):
        self.log("Searching for subdomains via crt.sh ...")
        found = set()
        try:
            url = "https://crt.sh/?q=%25.{}&output=json".format(self.domain)
            resp = self.session.get(url, timeout=15)
            if resp.status_code == 200 and resp.text.strip():
                entries = resp.json()
                for entry in entries:
                    name_value = entry.get("name_value", "")
                    for line in name_value.split("\n"):
                        sub = line.strip().lower().lstrip("*.")
                        if sub.endswith(self.domain) and sub != self.domain:
                            found.add(sub)
        except Exception as e:
            self.log("crt.sh error: {}".format(e))
        self.log("{} subdomains found via crt.sh.".format(len(found)))
        return found

    def _resolve_one(self, sub):
        try:
            ip = socket.gethostbyname(sub)
            return sub, ip
        except socket.gaierror:
            return None

    def bruteforce_subdomains(self, wordlist=None):
        wordlist = wordlist or DEFAULT_SUBDOMAIN_WORDLIST
        self.log("Brute-forcing with {} words ...".format(len(wordlist)))
        candidates = ["{}.{}".format(word, self.domain) for word in wordlist]
        found = {}
        with concurrent.futures.ThreadPoolExecutor(max_workers=self.threads) as ex:
            futures = [ex.submit(self._resolve_one, c) for c in candidates]
            for fut in concurrent.futures.as_completed(futures):
                res = fut.result()
                if res:
                    found[res[0]] = res[1]
        self.log("{} subdomains found via brute-force.".format(len(found)))
        return found

    def find_subdomains(self, use_bruteforce=True, wordlist=None):
        all_subs = self.find_subdomains_crtsh()
        bf_results = {}
        if use_bruteforce:
            bf_results = self.bruteforce_subdomains(wordlist)
            all_subs |= set(bf_results.keys())

        subdomain_list = []
        for sub in sorted(all_subs):
            ip = bf_results.get(sub)
            if ip is None:
                try:
                    ip = socket.gethostbyname(sub)
                except socket.gaierror:
                    ip = None
            subdomain_list.append({"subdomain": sub, "ip": ip})

        self.results["subdomains"] = subdomain_list
        return subdomain_list

    def detect_technologies(self):
        self.log("Detecting technologies in use ...")
        tech = {"server_header": None, "powered_by": None, "cms_guess": [],
                "cookies": [], "meta_generator": None}
        for scheme in ("https", "http"):
            try:
                resp = self.session.get("{}://{}".format(scheme, self.domain),
                                         timeout=self.timeout, allow_redirects=True)
                tech["server_header"] = resp.headers.get("Server")
                tech["powered_by"] = resp.headers.get("X-Powered-By")
                tech["cookies"] = list(resp.cookies.keys())
                tech["status_code"] = resp.status_code
                tech["final_url"] = resp.url

                body = resp.text.lower()
                gen_match = re.search(r'<meta[^>]*name=["\']generator["\'][^>]*content=["\']([^"\']+)', body)
                if gen_match:
                    tech["meta_generator"] = gen_match.group(1)

                cms_signatures = {
                    "WordPress": ["wp-content", "wp-includes", "/wp-json/"],
                    "Joomla": ["joomla", "/administrator/"],
                    "Drupal": ["drupal", "sites/default"],
                    "Magento": ["magento", "mage/cookies"],
                    "Shopify": ["cdn.shopify.com", "shopify"],
                    "Django": ["csrftoken", "__django"],
                    "Laravel": ["laravel_session"],
                    "Next.js": ["_next/static", "__next"],
                    "React": ["react-root", "id=\"root\""],
                    "ASP.NET": ["__viewstate", "asp.net"],
                }
                for cms, sigs in cms_signatures.items():
                    if any(sig in body for sig in sigs) or \
                       (tech["powered_by"] and cms.lower() in tech["powered_by"].lower()):
                        tech["cms_guess"].append(cms)
                break
            except requests.RequestException:
                continue

        tech["cms_guess"] = sorted(set(tech["cms_guess"]))
        self.results["technologies"] = tech
        return tech

    def check_security_headers(self):
        self.log("Checking security headers ...")
        report = {"present": {}, "missing": []}
        try:
            resp = self.session.get("https://{}".format(self.domain), timeout=self.timeout)
            for h in SECURITY_HEADERS:
                if h in resp.headers:
                    report["present"][h] = resp.headers[h]
                else:
                    report["missing"].append(h)
        except requests.RequestException as e:
            report["error"] = str(e)
        self.results["security_headers"] = report
        return report

    def _scan_port(self, ip, port):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(self.timeout)
                if s.connect_ex((ip, port)) == 0:
                    return port
        except socket.error:
            pass
        return None

    def port_scan(self, ports=None, target_ip=None):
        ports = ports or COMMON_PORTS
        ip = target_ip
        if not ip:
            addrs = self.results["ip_info"].get("addresses") or self.resolve_ip()
            ip = addrs[0] if addrs else None
        if not ip:
            self.log("No IP available to scan.")
            return []

        self.log("Scanning {} ports on {} ...".format(len(ports), ip))
        open_ports = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=self.threads) as ex:
            futures = {ex.submit(self._scan_port, ip, p): p for p in ports}
            for fut in concurrent.futures.as_completed(futures):
                res = fut.result()
                if res:
                    open_ports.append({"port": res, "service": PORT_SERVICE_MAP.get(res, "unknown")})
        open_ports.sort(key=lambda x: x["port"])
        self.results["open_ports"] = open_ports
        self.log("{} open ports found.".format(len(open_ports)))
        return open_ports

    def check_takeover_candidates(self):
        self.log("Checking subdomain takeover potential ...")
        candidates = []
        subs = self.results.get("subdomains") or []
        for entry in subs:
            sub = entry["subdomain"]
            if entry.get("ip"):
                continue
            for scheme in ("https", "http"):
                try:
                    resp = self.session.get("{}://{}".format(scheme, sub), timeout=self.timeout)
                    body = resp.text
                    for service, fingerprint in TAKEOVER_FINGERPRINTS.items():
                        if fingerprint.lower() in body.lower():
                            candidates.append({"subdomain": sub, "service": service})
                    break
                except requests.RequestException:
                    continue
        self.results["takeover_candidates"] = candidates
        if candidates:
            self.log("Warning: {} subdomain(s) may be vulnerable to takeover!".format(len(candidates)))
        return candidates

    def run_all(self, brute_subdomains=True, wordlist=None, scan_ports=True,
                check_takeover=True):
        self.resolve_ip()
        self.get_dns_records()
        self.whois_lookup()
        self.find_subdomains(use_bruteforce=brute_subdomains, wordlist=wordlist)
        self.detect_technologies()
        self.check_security_headers()
        if scan_ports:
            self.port_scan()
        if check_takeover:
            self.check_takeover_candidates()
        return self.results

    def save_json(self):
        fname = self.output_dir / "{}_{}.json".format(self.domain, int(time.time()))
        with open(fname, "w", encoding="utf-8") as f:
            json.dump(self.results, f, ensure_ascii=False, indent=2)
        self.log("JSON report saved: {}".format(fname))
        return fname

    def save_to_db(self, db_path=None):
        db_path = db_path or (self.output_dir / "recon_history.db")
        conn = sqlite3.connect(db_path)
        cur = conn.cursor()
        cur.execute("""
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                domain TEXT NOT NULL,
                scan_time TEXT NOT NULL,
                result_json TEXT NOT NULL
            )
        """)
        cur.execute(
            "INSERT INTO scans (domain, scan_time, result_json) VALUES (?, ?, ?)",
            (self.domain, self.results["scan_time"], json.dumps(self.results, ensure_ascii=False)),
        )
        conn.commit()
        conn.close()
        self.log("Result saved to database: {}".format(db_path))
        return db_path

    def print_summary(self):
        r = self.results
        print("\n" + "=" * 70)
        print("Recon report for: {}".format(r["domain"]))
        print("=" * 70)
        print("IP addresses: {}".format(r["ip_info"].get("addresses")))
        if r.get("whois", {}).get("registrar"):
            print("Registrar: {}".format(r["whois"].get("registrar")))
        print("Subdomains found: {}".format(len(r["subdomains"])))
        for s in r["subdomains"][:15]:
            print("   - {}  ({})".format(s["subdomain"], s["ip"] or "no-resolve"))
        if len(r["subdomains"]) > 15:
            print("   ... and {} more (see JSON file)".format(len(r["subdomains"]) - 15))
        print("Technologies: Server={}, CMS={}".format(
            r["technologies"].get("server_header"), r["technologies"].get("cms_guess")))
        print("Missing security headers: {}".format(r["security_headers"].get("missing")))
        print("Open ports: {}".format([p["port"] for p in r["open_ports"]]))
        if r["takeover_candidates"]:
            print("Warning - subdomain takeover candidates: {}".format(r["takeover_candidates"]))
        print("=" * 70 + "\n")


def build_arg_parser():
    p = argparse.ArgumentParser(
        prog="recon_toolkit.py",
        description="Reconnaissance and information-gathering tool for authorized penetration testing and bug bounty hunting",
    )
    p.add_argument("-d", "--domain", required=True, help="Target domain, e.g. example.com")
    p.add_argument("-o", "--output", default="output", help="Output directory")
    p.add_argument("--all", action="store_true", help="Run all modules")
    p.add_argument("--ip", action="store_true", help="IP resolution and reverse DNS only")
    p.add_argument("--dns", action="store_true", help="DNS records only")
    p.add_argument("--whois", action="store_true", help="WHOIS only")
    p.add_argument("--subdomains", action="store_true", help="Subdomain enumeration only")
    p.add_argument("--no-bruteforce", action="store_true", help="Disable subdomain brute-force (crt.sh only)")
    p.add_argument("--wordlist", type=str, help="Path to a custom wordlist for brute-force")
    p.add_argument("--tech", action="store_true", help="Technology detection only")
    p.add_argument("--headers", action="store_true", help="Security header check only")
    p.add_argument("--ports", action="store_true", help="Port scan only")
    p.add_argument("--takeover", action="store_true", help="Subdomain takeover check only")
    p.add_argument("--threads", type=int, default=DEFAULT_THREADS, help="Number of threads")
    p.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT, help="Timeout in seconds")
    p.add_argument("--db", action="store_true", help="Also save results to a SQLite database")
    p.add_argument("-y", "--yes", action="store_true", help="Auto-confirm authorization prompt")
    return p


def confirm_authorization(auto_yes=False):
    print("=" * 70)
    print("Legal Warning")
    print("Only run this tool against targets you are authorized to test")
    print("(e.g. a target within the Scope of a Bug Bounty program, or your own infrastructure).")
    print("=" * 70)
    if auto_yes:
        return True
    ans = input("Do you have legal authorization to test this target? (yes/no): ").strip().lower()
    return ans in ("yes", "y")


def main():
    args = build_arg_parser().parse_args()

    if not confirm_authorization(args.yes):
        print("Operation cancelled. Only run this tool against authorized targets.")
        sys.exit(1)

    rt = ReconToolkit(args.domain, output_dir=args.output,
                       timeout=args.timeout, threads=args.threads)

    wordlist = None
    if args.wordlist:
        wordlist = Path(args.wordlist).read_text(encoding="utf-8").splitlines()
        wordlist = [w.strip() for w in wordlist if w.strip()]

    ran_specific = any([args.ip, args.dns, args.whois, args.subdomains,
                         args.tech, args.headers, args.ports, args.takeover])

    if args.all or not ran_specific:
        rt.run_all(brute_subdomains=not args.no_bruteforce, wordlist=wordlist)
    else:
        if args.ip:
            rt.resolve_ip()
        if args.dns:
            rt.get_dns_records()
        if args.whois:
            rt.whois_lookup()
        if args.subdomains:
            rt.find_subdomains(use_bruteforce=not args.no_bruteforce, wordlist=wordlist)
        if args.tech:
            rt.detect_technologies()
        if args.headers:
            rt.check_security_headers()
        if args.ports:
            rt.port_scan()
        if args.takeover:
            if not rt.results["subdomains"]:
                rt.find_subdomains(use_bruteforce=not args.no_bruteforce, wordlist=wordlist)
            rt.check_takeover_candidates()

    rt.print_summary()
    rt.save_json()
    if args.db:
        rt.save_to_db()


if __name__ == "__main__":
    main()
