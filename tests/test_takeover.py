from unittest.mock import MagicMock, patch

from reconnoid.modules import takeover


def _mock_response(text, status_code=404):
    resp = MagicMock()
    resp.text = text
    resp.status_code = status_code
    return resp


def test_takeover_detects_github_pages_fingerprint():
    subs = [{
        "subdomain": "docs.example.com",
        "ip_addresses": [],
        "cname": "exampleuser.github.io",
        "sources": ["bruteforce"],
    }]
    session = MagicMock()

    with patch("reconnoid.modules.takeover.safe_get") as mock_get:
        mock_get.return_value = _mock_response("There isn't a GitHub Pages site here.")
        results = takeover.run(subs, session, timeout=5, threads=5, logger=MagicMock())

    assert len(results) == 1
    assert results[0]["provider"] == "GitHub Pages"
    assert results[0]["confidence"] == "high"


def test_takeover_no_match_when_resolved_and_no_cname():
    subs = [{
        "subdomain": "www.example.com",
        "ip_addresses": ["93.184.216.34"],
        "cname": None,
        "sources": ["certificates"],
    }]
    session = MagicMock()
    results = takeover.run(subs, session, timeout=5, threads=5, logger=MagicMock())
    assert results == []


def test_takeover_no_false_positive_on_normal_body():
    subs = [{
        "subdomain": "dev.example.com",
        "ip_addresses": [],
        "cname": "dev-lb.example-internal.net",
        "sources": ["bruteforce"],
    }]
    session = MagicMock()
    with patch("reconnoid.modules.takeover.safe_get") as mock_get:
        mock_get.return_value = _mock_response("<html>Welcome to our internal dev site</html>", 200)
        results = takeover.run(subs, session, timeout=5, threads=5, logger=MagicMock())
    assert results == []
