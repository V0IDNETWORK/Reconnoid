import sqlite3
import tempfile
from pathlib import Path

from reconnoid.storage.sqlite_store import get_latest_scan, save_to_db


def _sample_result():
    return {
        "target": {"domain": "example.com"},
        "scan_metadata": {"scan_time": "2026-08-20T00:00:00Z"},
        "ip": {"ipv4": ["1.2.3.4"], "ipv6": [], "reverse_dns": {}},
        "subdomains": [{"subdomain": "www.example.com", "ip_addresses": ["1.2.3.4"],
                         "cname": None, "sources": ["certificates"], "wildcard_match": False}],
        "dns": {"records": {"A": ["1.2.3.4"]}},
        "urls": [{"url": "https://example.com/api", "source": ["wayback"], "status": 200,
                   "content_type": "application/json", "categories": ["pattern:api"]}],
        "technologies": [{"name": "Nginx", "category": "web_server", "confidence": "high"}],
        "ports": [{"ip": "1.2.3.4", "port": 443, "service": "HTTPS"}],
        "certificates": {"certificates": [{"id": 1, "issuer": "Let's Encrypt",
                                            "not_before": "2026-01-01", "not_after": "2026-04-01"}]},
        "findings": [{"type": "missing_security_headers", "severity": "info", "confidence": "high",
                      "description": "desc", "source": "headers"}],
    }


def test_save_and_read_back_scan():
    with tempfile.TemporaryDirectory() as tmp:
        db_path = Path(tmp) / "recon.db"
        save_to_db(_sample_result(), db_path)

        conn = sqlite3.connect(db_path)
        cur = conn.cursor()
        cur.execute("SELECT COUNT(*) FROM scans")
        assert cur.fetchone()[0] == 1
        cur.execute("SELECT subdomain FROM subdomains")
        assert cur.fetchone()[0] == "www.example.com"
        cur.execute("SELECT port FROM ports")
        assert cur.fetchone()[0] == 443
        conn.close()

        latest = get_latest_scan(db_path, "example.com")
        assert latest["target"]["domain"] == "example.com"


def test_save_to_db_twice_appends_scans():
    with tempfile.TemporaryDirectory() as tmp:
        db_path = Path(tmp) / "recon.db"
        save_to_db(_sample_result(), db_path)
        save_to_db(_sample_result(), db_path)

        conn = sqlite3.connect(db_path)
        cur = conn.cursor()
        cur.execute("SELECT COUNT(*) FROM scans")
        assert cur.fetchone()[0] == 2
        conn.close()
