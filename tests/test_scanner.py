import tempfile
from pathlib import Path
from unittest.mock import MagicMock, patch

from reconnoid import AuthorizationRequiredError, InvalidDomainError, Scanner, scan


def test_scanner_requires_authorization():
    try:
        Scanner("example.com")
        assert False, "expected AuthorizationRequiredError"
    except AuthorizationRequiredError:
        pass


def test_scanner_rejects_invalid_domain():
    try:
        Scanner("not a domain", authorized=True)
        assert False, "expected InvalidDomainError"
    except InvalidDomainError:
        pass


def test_scanner_normalizes_domain():
    with tempfile.TemporaryDirectory() as tmp:
        s = Scanner("HTTPS://Example.COM/path", authorized=True, output_dir=tmp)
        assert s.domain == "example.com"
        s.close()


def test_scanner_forwards_config_kwargs():
    with tempfile.TemporaryDirectory() as tmp:
        s = Scanner("example.com", authorized=True, output_dir=tmp, threads=7, timeout=3)
        assert s.config.threads == 7
        assert s.config.timeout == 3
        s.close()


def test_scanner_context_manager_closes_session():
    with tempfile.TemporaryDirectory() as tmp:
        with Scanner("example.com", authorized=True, output_dir=tmp) as s:
            assert s.engine.session is not None
        # exiting the `with` block calls close(); just confirm no exception


def test_scanner_run_accumulates_across_calls():
    with tempfile.TemporaryDirectory() as tmp:
        s = Scanner("example.com", authorized=True, output_dir=tmp)
        with patch("reconnoid.modules.ip.resolve_all", return_value=(["1.2.3.4"], [])), \
             patch("reconnoid.modules.ip.reverse_dns", return_value=None):
            first = s.ip()
        assert first["addresses"] == ["1.2.3.4"]

        with patch("reconnoid.modules.headers.safe_get") as mock_get:
            resp = MagicMock()
            resp.status_code = 200
            resp.headers = {"X-Frame-Options": "DENY"}
            mock_get.return_value = resp
            s.headers()

        # both results should be present in the accumulated ScanResult
        assert s.result.ip["addresses"] == ["1.2.3.4"]
        assert s.result.headers["present"]["X-Frame-Options"] == "DENY"
        s.close()


def test_scanner_save_json_and_html():
    with tempfile.TemporaryDirectory() as tmp:
        s = Scanner("example.com", authorized=True, output_dir=tmp)
        with patch("reconnoid.modules.ip.resolve_all", return_value=(["1.2.3.4"], [])), \
             patch("reconnoid.modules.ip.reverse_dns", return_value=None):
            s.ip()

        json_path = s.save_json()
        assert json_path.exists()
        html_path = s.save_html()
        assert html_path.exists()
        assert "example.com" in html_path.read_text()
        s.close()


def test_scanner_diff_against_previous_dict():
    with tempfile.TemporaryDirectory() as tmp:
        s = Scanner("example.com", authorized=True, output_dir=tmp)
        with patch("reconnoid.modules.ip.resolve_all", return_value=(["1.2.3.4"], [])), \
             patch("reconnoid.modules.ip.reverse_dns", return_value=None):
            s.ip()

        previous = {
            "subdomains": [{"subdomain": "old.example.com"}], "ports": [], "urls": [],
            "technologies": [], "headers": {"present": {}},
        }
        diff = s.diff(previous)
        assert diff["subdomains"]["removed"] == ["old.example.com"]
        s.close()


def test_module_level_scan_function():
    with tempfile.TemporaryDirectory() as tmp:
        with patch("reconnoid.modules.ip.resolve_all", return_value=(["1.2.3.4"], [])), \
             patch("reconnoid.modules.ip.reverse_dns", return_value=None):
            result = scan("example.com", ["ip"], authorized=True, output_dir=tmp)
        assert result.ip["addresses"] == ["1.2.3.4"]


def test_scan_requires_authorization():
    try:
        scan("example.com", ["ip"])
        assert False, "expected AuthorizationRequiredError"
    except AuthorizationRequiredError:
        pass
