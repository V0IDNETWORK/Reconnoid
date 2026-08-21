"""Normalized SQLite storage for scan history.

Raw JSON is kept alongside the normalized tables (in `scans.result_json`)
as a convenient full snapshot, but subdomains/ports/urls/etc. get their
own tables so history can be queried without re-parsing JSON blobs.
"""
from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any, Dict, Optional, Union

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    domain TEXT NOT NULL,
    scan_time TEXT NOT NULL,
    result_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS domains (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL REFERENCES scans(id),
    domain TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ips (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL REFERENCES scans(id),
    ip TEXT NOT NULL,
    version TEXT NOT NULL,
    reverse_dns TEXT
);

CREATE TABLE IF NOT EXISTS subdomains (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL REFERENCES scans(id),
    subdomain TEXT NOT NULL,
    ip_addresses TEXT,
    cname TEXT,
    sources TEXT,
    wildcard_match INTEGER
);

CREATE TABLE IF NOT EXISTS dns_records (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL REFERENCES scans(id),
    record_type TEXT NOT NULL,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS urls (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL REFERENCES scans(id),
    url TEXT NOT NULL,
    source TEXT,
    status INTEGER,
    content_type TEXT,
    categories TEXT
);

CREATE TABLE IF NOT EXISTS technologies (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL REFERENCES scans(id),
    name TEXT NOT NULL,
    category TEXT,
    confidence TEXT
);

CREATE TABLE IF NOT EXISTS ports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL REFERENCES scans(id),
    ip TEXT NOT NULL,
    port INTEGER NOT NULL,
    service TEXT
);

CREATE TABLE IF NOT EXISTS certificates (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL REFERENCES scans(id),
    cert_id TEXT,
    issuer TEXT,
    not_before TEXT,
    not_after TEXT
);

CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL REFERENCES scans(id),
    type TEXT,
    severity TEXT,
    confidence TEXT,
    description TEXT,
    source TEXT
);
"""


def _connect(db_path: Union[str, Path]) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path)
    conn.executescript(SCHEMA)
    return conn


def save_to_db(result: Dict[str, Any], db_path: Union[str, Path]) -> Path:
    db_path = Path(db_path)
    conn = _connect(db_path)
    try:
        cur = conn.cursor()
        domain = result.get("target", {}).get("domain", "")
        scan_time = result.get("scan_metadata", {}).get("scan_time", "")

        cur.execute(
            "INSERT INTO scans (domain, scan_time, result_json) VALUES (?, ?, ?)",
            (domain, scan_time, json.dumps(result, ensure_ascii=False)),
        )
        scan_id = cur.lastrowid

        cur.execute("INSERT INTO domains (scan_id, domain) VALUES (?, ?)", (scan_id, domain))

        ip_info = result.get("ip", {})
        for ip in ip_info.get("ipv4", []):
            cur.execute("INSERT INTO ips (scan_id, ip, version, reverse_dns) VALUES (?, ?, ?, ?)",
                        (scan_id, ip, "4", ip_info.get("reverse_dns", {}).get(ip)))
        for ip in ip_info.get("ipv6", []):
            cur.execute("INSERT INTO ips (scan_id, ip, version, reverse_dns) VALUES (?, ?, ?, ?)",
                        (scan_id, ip, "6", ip_info.get("reverse_dns", {}).get(ip)))

        for sub in result.get("subdomains", []):
            cur.execute(
                "INSERT INTO subdomains (scan_id, subdomain, ip_addresses, cname, sources, wildcard_match) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (scan_id, sub.get("subdomain"), json.dumps(sub.get("ip_addresses", [])),
                 sub.get("cname"), json.dumps(sub.get("sources", [])), int(bool(sub.get("wildcard_match")))),
            )

        for rtype, values in result.get("dns", {}).get("records", {}).items():
            for v in values:
                cur.execute("INSERT INTO dns_records (scan_id, record_type, value) VALUES (?, ?, ?)",
                            (scan_id, rtype, v))

        for u in result.get("urls", []):
            cur.execute(
                "INSERT INTO urls (scan_id, url, source, status, content_type, categories) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (scan_id, u.get("url"), json.dumps(u.get("source", [])), u.get("status"),
                 u.get("content_type"), json.dumps(u.get("categories", []))),
            )

        for t in result.get("technologies", []):
            cur.execute("INSERT INTO technologies (scan_id, name, category, confidence) VALUES (?, ?, ?, ?)",
                        (scan_id, t.get("name"), t.get("category"), t.get("confidence")))

        for p in result.get("ports", []):
            cur.execute("INSERT INTO ports (scan_id, ip, port, service) VALUES (?, ?, ?, ?)",
                        (scan_id, p.get("ip"), p.get("port"), p.get("service")))

        for c in result.get("certificates", {}).get("certificates", []):
            cur.execute(
                "INSERT INTO certificates (scan_id, cert_id, issuer, not_before, not_after) "
                "VALUES (?, ?, ?, ?, ?)",
                (scan_id, str(c.get("id")), c.get("issuer"), c.get("not_before"), c.get("not_after")),
            )

        for f in result.get("findings", []):
            cur.execute(
                "INSERT INTO findings (scan_id, type, severity, confidence, description, source) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (scan_id, f.get("type"), f.get("severity"), f.get("confidence"),
                 f.get("description"), f.get("source")),
            )

        conn.commit()
    finally:
        conn.close()
    return db_path


def get_latest_scan(db_path: Union[str, Path], domain: str) -> Optional[Dict[str, Any]]:
    conn = _connect(db_path)
    try:
        cur = conn.cursor()
        cur.execute(
            "SELECT result_json FROM scans WHERE domain = ? ORDER BY id DESC LIMIT 1", (domain,)
        )
        row = cur.fetchone()
        return json.loads(row[0]) if row else None
    finally:
        conn.close()
