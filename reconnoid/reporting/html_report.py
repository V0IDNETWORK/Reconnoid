"""Generates a single self-contained HTML report from a scan result dict."""
from __future__ import annotations

import html
from pathlib import Path
from typing import Any, Dict, Union

CSS = """
body { font-family: -apple-system, Segoe UI, Roboto, sans-serif; margin: 0; padding: 0;
       background: #0f1117; color: #e6e6e6; }
header { background: #161925; padding: 24px 32px; border-bottom: 1px solid #2a2f42; }
header h1 { margin: 0; font-size: 22px; }
header p { margin: 4px 0 0; color: #9aa3b2; font-size: 13px; }
main { padding: 24px 32px; max-width: 1100px; margin: 0 auto; }
section { background: #161925; border: 1px solid #2a2f42; border-radius: 8px;
          padding: 18px 22px; margin-bottom: 20px; }
section h2 { margin-top: 0; font-size: 16px; color: #7dd3fc; border-bottom: 1px solid #2a2f42;
             padding-bottom: 8px; }
table { width: 100%; border-collapse: collapse; font-size: 13px; }
th, td { text-align: left; padding: 6px 8px; border-bottom: 1px solid #21263a; vertical-align: top; }
th { color: #9aa3b2; font-weight: 600; }
.badge { display: inline-block; padding: 1px 8px; border-radius: 10px; font-size: 11px; margin-right: 4px; }
.badge.high { background: #7f1d1d; color: #fecaca; }
.badge.medium { background: #78350f; color: #fde68a; }
.badge.low { background: #1e3a5f; color: #bae6fd; }
.badge.info { background: #1f2937; color: #cbd5e1; }
.empty { color: #6b7280; font-style: italic; font-size: 13px; }
code { background: #1f2430; padding: 1px 5px; border-radius: 4px; font-size: 12px; }
"""


def _esc(v: Any) -> str:
    return html.escape(str(v)) if v is not None else ""


def _badge(level: str) -> str:
    level = (level or "info").lower()
    return f'<span class="badge {_esc(level)}">{_esc(level)}</span>'


def _table(headers, rows) -> str:
    if not rows:
        return '<p class="empty">No data.</p>'
    head = "".join(f"<th>{_esc(h)}</th>" for h in headers)
    body = ""
    for row in rows:
        body += "<tr>" + "".join(f"<td>{cell}</td>" for cell in row) + "</tr>"
    return f"<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>"


def generate_html(result: Dict[str, Any]) -> str:
    target = result.get("target", {})
    meta = result.get("scan_metadata", {})
    domain = target.get("domain", "unknown")

    ip_rows = [(ip, "IPv4") for ip in result.get("ip", {}).get("ipv4", [])] + \
              [(ip, "IPv6") for ip in result.get("ip", {}).get("ipv6", [])]

    sub_rows = [
        (_esc(s.get("subdomain")), _esc(", ".join(s.get("ip_addresses", []) or ["-"])),
         _esc(s.get("cname") or "-"), _esc(", ".join(s.get("sources", []))))
        for s in result.get("subdomains", [])
    ]

    url_rows = [
        (f'<code>{_esc(u.get("url"))}</code>', _esc(", ".join(u.get("source", []))),
         _esc(", ".join(u.get("categories", [])) or "-"))
        for u in result.get("urls", [])[:500]
    ]

    tech_rows = [
        (_esc(t.get("name")), _esc(t.get("category")), _badge(t.get("confidence")))
        for t in result.get("technologies", [])
    ]

    port_rows = [
        (_esc(p.get("ip")), _esc(p.get("port")), _esc(p.get("service")))
        for p in result.get("ports", [])
    ]

    header_report = result.get("headers", {})
    header_rows = [(h, "present", _esc(v)) for h, v in header_report.get("present", {}).items()]
    header_rows += [(h, "missing", "-") for h in header_report.get("missing", [])]
    header_rows = [(_esc(h), _badge(s if s == "present" else "medium"), v) for h, s, v in header_rows]

    takeover_rows = [
        (_esc(t.get("subdomain")), _esc(t.get("provider")), _badge(t.get("confidence")),
         _esc("; ".join(t.get("evidence", []))))
        for t in result.get("takeover", [])
    ]

    endpoint_rows = [
        (f'<code>{_esc(e.get("url"))}</code>', _esc(", ".join(e.get("categories", []))))
        for e in result.get("interesting_endpoints", [])[:300]
    ]

    finding_rows = [
        (_badge(f.get("severity")), _badge(f.get("confidence")), _esc(f.get("type")),
         _esc(f.get("description")), _esc(f.get("source")))
        for f in result.get("findings", [])
    ]

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Reconnoid Report - {_esc(domain)}</title>
<style>{CSS}</style>
</head>
<body>
<header>
  <h1>Reconnoid Reconnaissance Report</h1>
  <p>Target: {_esc(domain)} &middot; Scan time: {_esc(meta.get('scan_time'))} &middot;
     Reconnoid v{_esc(meta.get('version'))}</p>
</header>
<main>
  <section><h2>Target &amp; IP Addresses</h2>{_table(["Address", "Version"], ip_rows)}</section>
  <section><h2>Subdomains ({len(sub_rows)})</h2>{_table(["Subdomain", "IP(s)", "CNAME", "Source"], sub_rows)}</section>
  <section><h2>Technologies</h2>{_table(["Name", "Category", "Confidence"], tech_rows)}</section>
  <section><h2>Open Ports</h2>{_table(["IP", "Port", "Service"], port_rows)}</section>
  <section><h2>Security Headers</h2>{_table(["Header", "Status", "Value"], header_rows)}</section>
  <section><h2>Subdomain Takeover Candidates</h2>{_table(["Subdomain", "Provider", "Confidence", "Evidence"], takeover_rows)}</section>
  <section><h2>Interesting Endpoints</h2>{_table(["URL", "Categories"], endpoint_rows)}</section>
  <section><h2>URLs ({len(result.get('urls', []))} total, showing up to 500)</h2>{_table(["URL", "Source", "Categories"], url_rows)}</section>
  <section><h2>Findings</h2>{_table(["Severity", "Confidence", "Type", "Description", "Source"], finding_rows)}</section>
</main>
</body>
</html>"""


def save_html(result: Dict[str, Any], output_dir: Union[str, Path], domain: str) -> Path:
    import time
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    fname = output_dir / f"{domain}_{int(time.time())}_report.html"
    fname.write_text(generate_html(result), encoding="utf-8")
    return fname
