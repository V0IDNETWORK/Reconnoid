import json

from reconnoid.core.models import Finding, ScanResult
from reconnoid.storage.json_store import diff_scans


def test_scan_result_serializes_to_json():
    result = ScanResult()
    result.target = {"domain": "example.com"}
    result.subdomains = [{"subdomain": "www.example.com", "ip_addresses": ["1.2.3.4"]}]
    result.add_finding(Finding(
        type="test_finding", severity="info", confidence="high",
        description="example", evidence=["e1"], source="test", target="example.com",
    ))

    as_dict = result.to_dict()
    serialized = json.dumps(as_dict)  # must not raise
    reloaded = json.loads(serialized)

    assert reloaded["target"]["domain"] == "example.com"
    assert reloaded["findings"][0]["type"] == "test_finding"


def test_diff_scans_detects_new_and_removed_subdomains():
    previous = {"subdomains": [{"subdomain": "a.example.com"}, {"subdomain": "b.example.com"}],
                "ports": [], "urls": [], "technologies": [], "headers": {}}
    current = {"subdomains": [{"subdomain": "a.example.com"}, {"subdomain": "c.example.com"}],
               "ports": [], "urls": [], "technologies": [], "headers": {}}

    diff = diff_scans(previous, current)
    assert diff["subdomains"]["new"] == ["c.example.com"]
    assert diff["subdomains"]["removed"] == ["b.example.com"]


def test_diff_scans_detects_new_ports_and_header_changes():
    previous = {"subdomains": [], "ports": [{"ip": "1.2.3.4", "port": 80}], "urls": [],
                "technologies": [{"name": "Nginx"}],
                "headers": {"present": {"X-Frame-Options": "DENY"}}}
    current = {"subdomains": [], "ports": [{"ip": "1.2.3.4", "port": 80}, {"ip": "1.2.3.4", "port": 8080}],
               "urls": [], "technologies": [{"name": "Nginx"}, {"name": "WordPress"}],
               "headers": {"present": {"X-Frame-Options": "SAMEORIGIN"}}}

    diff = diff_scans(previous, current)
    assert diff["ports"]["new"] == ["1.2.3.4:8080"]
    assert diff["technologies"]["new"] == ["WordPress"]
    assert "X-Frame-Options" in diff["header_changes"]
