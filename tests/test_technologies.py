from unittest.mock import MagicMock, patch

from reconnoid.modules import technologies


def _mock_response(body="", headers=None, cookies=None):
    resp = MagicMock()
    resp.text = body
    resp.headers = headers or {}
    resp.cookies.keys.return_value = list((cookies or {}).keys())
    return resp


def test_technologies_detects_wordpress_high_confidence():
    body = '<html>wp-content wp-includes <meta name="generator" content="WordPress 6.0"></html>'
    session = MagicMock()
    session.get.return_value = _mock_response(body=body)

    with patch("reconnoid.modules.technologies._get_body_and_headers", return_value=_mock_response(body=body)):
        results = technologies.run("example.com", session, timeout=5, logger=MagicMock())

    wp = next((r for r in results if r["name"] == "WordPress"), None)
    assert wp is not None
    assert wp["confidence"] == "high"
    assert len(wp["evidence"]) >= 2


def test_technologies_low_confidence_single_signal():
    body = "<html>nothing special, just mentions drupal once</html>"
    with patch("reconnoid.modules.technologies._get_body_and_headers", return_value=_mock_response(body=body)):
        results = technologies.run("example.com", MagicMock(), timeout=5, logger=MagicMock())

    drupal = next((r for r in results if r["name"] == "Drupal"), None)
    assert drupal is not None
    assert drupal["confidence"] == "medium"


def test_technologies_returns_empty_when_target_unreachable():
    with patch("reconnoid.modules.technologies._get_body_and_headers", return_value=None):
        results = technologies.run("example.com", MagicMock(), timeout=5, logger=MagicMock())
    assert results == []
