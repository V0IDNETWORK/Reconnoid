from unittest.mock import MagicMock, patch

from reconnoid.modules import wayback


def _mock_cdx_response(rows):
    resp = MagicMock()
    resp.status_code = 200
    resp.text = "non-empty"
    resp.json.return_value = [["original"]] + [[r] for r in rows]
    return resp


def test_wayback_run_dedupes_and_categorizes():
    rows = [
        "https://example.com/api/users?id=1",
        "https://example.com/api/users?id=2",  # same path, different query -> kept distinct by param set
        "https://example.com/backup.sql",
        "https://example.com/backup.sql",  # exact duplicate
    ]
    session = MagicMock()
    with patch("reconnoid.modules.wayback.safe_get") as mock_get:
        mock_get.return_value = _mock_cdx_response(rows)
        result = wayback.run("example.com", session, timeout=5, include_subdomains=True, logger=MagicMock())

    assert result["available"] is True
    assert "https://example.com/backup.sql" in result["urls"]
    # exact duplicate collapsed
    assert result["urls"].count("https://example.com/backup.sql") == 1
    assert "id" in result["unique_parameters"]
    interesting_urls = [i["url"] for i in result["interesting"]]
    assert "https://example.com/backup.sql" in interesting_urls


def test_wayback_run_handles_empty_response():
    session = MagicMock()
    with patch("reconnoid.modules.wayback.safe_get") as mock_get:
        mock_get.return_value = None
        result = wayback.run("example.com", session, timeout=5, include_subdomains=True, logger=MagicMock())

    assert result["available"] is False
    assert result["urls"] == []
