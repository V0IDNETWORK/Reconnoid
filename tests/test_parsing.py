from reconnoid.utils.parsing import (
    categorize_endpoint,
    classify_url,
    dedupe_urls,
    extract_extension,
    extract_js_endpoints,
    extract_parameters,
    find_potential_secrets,
    normalize_url,
)


def test_normalize_url_lowercases_host_and_strips_default_port():
    assert normalize_url("HTTPS://Example.com:443/Path") == "https://example.com/Path"


def test_normalize_url_collapses_slashes():
    assert normalize_url("https://example.com//a//b") == "https://example.com/a/b"


def test_normalize_url_rejects_non_http():
    assert normalize_url("ftp://example.com/file") is None
    assert normalize_url("not a url") is None


def test_dedupe_urls_removes_duplicates_after_normalization():
    urls = [
        "https://example.com/a",
        "https://EXAMPLE.com:443/a",
        "https://example.com/b",
    ]
    result = dedupe_urls(urls)
    assert len(result) == 2


def test_extract_extension():
    assert extract_extension("https://example.com/backup.sql") == "sql"
    assert extract_extension("https://example.com/no-extension/") is None


def test_extract_parameters():
    params = extract_parameters("https://example.com/search?q=1&id=2&q=3")
    assert params == ["id", "q"]


def test_classify_url_flags_interesting_extension():
    cats = classify_url("https://example.com/dump.sql")
    assert any("extension:sql" in c for c in cats)


def test_classify_url_flags_interesting_pattern():
    cats = classify_url("https://example.com/admin/login")
    assert any("admin" in c for c in cats)


def test_categorize_endpoint_admin():
    assert "Admin" in categorize_endpoint("https://example.com/admin/dashboard")


def test_categorize_endpoint_graphql():
    assert "GraphQL" in categorize_endpoint("https://example.com/graphql")


def test_find_potential_secrets_matches_aws_key_shape():
    text = "config = { key: 'AKIAABCDEFGHIJKLMNOP' }"
    findings = find_potential_secrets(text)
    assert any("AWS" in f["label"] for f in findings)


def test_find_potential_secrets_no_false_positive_on_plain_text():
    assert find_potential_secrets("just a normal sentence with no secrets") == []


def test_extract_js_endpoints():
    js = '''fetch("/api/v1/users"); const ws = new WebSocket("wss://example.com/socket");'''
    result = extract_js_endpoints(js)
    assert "/api/v1/users" in result["endpoints"]
    assert any("wss://" in e for e in result["endpoints"])
