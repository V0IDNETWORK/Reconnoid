from unittest.mock import MagicMock, patch

from reconnoid.modules import headers


def _mock_response(hdrs, status_code=200):
    resp = MagicMock()
    resp.status_code = status_code
    resp.headers = hdrs
    return resp


def test_headers_reports_present_and_missing():
    hdrs = {
        "Strict-Transport-Security": "max-age=63072000",
        "X-Frame-Options": "SAMEORIGIN",
    }
    session = MagicMock()
    with patch("reconnoid.modules.headers.safe_get") as mock_get:
        mock_get.return_value = _mock_response(hdrs)
        report = headers.run("example.com", session, timeout=5, logger=MagicMock())

    assert report["present"]["Strict-Transport-Security"] == "max-age=63072000"
    assert "Content-Security-Policy" in report["missing"]
    assert report["assessment"]["X-Frame-Options"] == "present"


def test_headers_flags_weak_x_frame_options():
    hdrs = {"X-Frame-Options": "ALLOWALL"}
    session = MagicMock()
    with patch("reconnoid.modules.headers.safe_get") as mock_get:
        mock_get.return_value = _mock_response(hdrs)
        report = headers.run("example.com", session, timeout=5, logger=MagicMock())

    assert report["assessment"]["X-Frame-Options"] == "potentially weak"


def test_headers_handles_total_failure():
    session = MagicMock()
    with patch("reconnoid.modules.headers.safe_get") as mock_get:
        mock_get.return_value = None
        report = headers.run("example.com", session, timeout=5, logger=MagicMock())

    assert "error" in report
