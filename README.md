# ReconToolkit

An all-in-one reconnaissance / OSINT tool for authorized penetration testing and bug bounty hunting — subdomain enumeration, IP & DNS lookup, WHOIS, technology detection, security header checks, port scanning, and subdomain takeover detection, all in one place.

[![Website](https://img.shields.io/badge/Website-voidnetwork.ir-1a73e8?style=flat-square)](https://voidnetwork.ir)
[![GitHub](https://img.shields.io/badge/GitHub-V0IDNETWORK-181717?style=flat-square&logo=github)](https://github.com/V0IDNETWORK)
[![LinkedIn](https://img.shields.io/badge/LinkedIn-ilianothing-0A66C2?style=flat-square&logo=linkedin)](https://linkedin.com/in/ilianothing)
[![PyPI](https://img.shields.io/badge/PyPI-ilianothing-3775A9?style=flat-square&logo=pypi)](https://pypi.org/user/ilianothing/)
[![TryHackMe](https://img.shields.io/badge/TryHackMe-ilianothingg-212C42?style=flat-square)](https://tryhackme.com/p/ilianothingg)
[![Medium](https://img.shields.io/badge/Medium-%40ilianothingg-000000?style=flat-square&logo=medium)](https://medium.com/@ilianothingg)
[![YouTube](https://img.shields.io/badge/YouTube-locailife-FF0000?style=flat-square&logo=youtube)](https://youtube.com/@locailife)
[![Instagram](https://img.shields.io/badge/Instagram-ilianothing-E4405F?style=flat-square&logo=instagram)](https://instagram.com/ilianothing)
[![Telegram](https://img.shields.io/badge/Telegram-voidxMaster-26A5E4?style=flat-square&logo=telegram)](https://t.me/voidxMaster)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg?style=flat-square)](LICENSE)

## ⚠️ Legal & Ethical Notice — Please Read

- Only run this tool against domains/systems you have **explicit, written authorization** to test — e.g. a target within the Scope of a Bug Bounty program, or your own infrastructure.
- Port scanning, subdomain brute-forcing, and takeover checks — even though "passive-looking" — may violate local laws or the hosting provider's policy (e.g. AWS, Cloudflare) depending on context. Always read the Scope and Rules of Engagement of the bounty program carefully before running anything.
- This tool **contains no exploit modules, password brute-forcing, or active attack code**. It only gathers publicly available information (similar in spirit to Sublist3r, theHarvester, Amass, or basic Nmap usage).
- By default, the tool asks for authorization confirmation before running (you can skip the prompt with `-y` for automated scripts — but the responsibility stays with you).

## Features

| Module | Description |
|---|---|
| `--ip` | Resolve IP address(es) + reverse DNS |
| `--dns` | A, AAAA, MX, NS, TXT, CNAME, SOA records |
| `--whois` | WHOIS data (registrar, registration/expiry dates, name servers) |
| `--subdomains` | Certificate Transparency (crt.sh) + parallel DNS brute-force |
| `--tech` | Server, framework, and CMS detection (WordPress, Joomla, Drupal, ...) |
| `--headers` | Missing security headers check (HSTS, CSP, X-Frame-Options, ...) |
| `--ports` | TCP connect scan across ~30 common ports |
| `--takeover` | Fingerprint-based subdomain takeover detection |

## Installation

```bash
git clone https://github.com/V0IDNETWORK/recon-toolkit.git
cd recon-toolkit
pip install -r requirements.txt
```

## Usage

Run everything:
```bash
python3 recon_toolkit.py -d example.com --all
```

Subdomains only (crt.sh + brute-force):
```bash
python3 recon_toolkit.py -d example.com --subdomains
```

crt.sh only (no brute-force, faster and fully passive):
```bash
python3 recon_toolkit.py -d example.com --subdomains --no-bruteforce
```

Use a custom wordlist (e.g. SecLists):
```bash
python3 recon_toolkit.py -d example.com --subdomains --wordlist my_wordlist.txt
```

WHOIS and DNS records only:
```bash
python3 recon_toolkit.py -d example.com --whois --dns
```

Port scan only:
```bash
python3 recon_toolkit.py -d example.com --ports
```

Technology and security header detection only:
```bash
python3 recon_toolkit.py -d example.com --tech --headers
```

Check subdomain takeover potential:
```bash
python3 recon_toolkit.py -d example.com --takeover
```

Save results to SQLite (in addition to JSON) for scan history:
```bash
python3 recon_toolkit.py -d example.com --all --db
```

## Full Argument Reference

```
-d, --domain          Target domain, e.g. example.com  (required)
-o, --output          Output directory (default: output)
--all                 Run every module
--ip                  IP resolution + reverse DNS only
--dns                 DNS records only
--whois               WHOIS only
--subdomains          Subdomain enumeration only
--no-bruteforce       Disable subdomain brute-force (crt.sh only)
--wordlist            Path to a custom wordlist for brute-force
--tech                Technology detection only
--headers             Security header check only
--ports               Port scan only
--takeover            Subdomain takeover check only
--threads             Number of threads (default: 40)
--timeout             Timeout in seconds (default: 5)
--db                  Also save results to a SQLite database
-y, --yes             Auto-confirm authorization prompt (for automation)
```

## Output

- **JSON**: saved under `output/` as `{domain}_{timestamp}.json`, containing every piece of gathered data.
- **SQLite** (optional, `--db`): saved to `output/recon_history.db`, keeping a history of all past scans across all domains.

## Extending With a Bigger Wordlist

For better subdomain coverage, download a larger wordlist such as [SecLists](https://github.com/danielmiessler/SecLists)
(`Discovery/DNS/subdomains-top1million-5000.txt`) and pass it with `--wordlist`.

## Contributing

Pull requests and issues are welcome. For larger changes, please open an issue first to discuss what you'd like to change.

## License

This project is licensed under the [MIT License](LICENSE).

---

## 🔗 Connect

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
| 💼 Myket | [myket.ir/developer/dev-97436](https://myket.ir/developer/dev-97436) |
| 📧 Email | [ilianothingg@gmail.com](mailto:ilianothingg@gmail.com) |
