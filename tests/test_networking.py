from reconnoid.utils.networking import is_valid_domain, normalize_domain


def test_normalize_plain_domain():
    assert normalize_domain("example.com") == "example.com"


def test_normalize_with_scheme_and_path():
    assert normalize_domain("https://Example.com/some/path") == "example.com"


def test_normalize_with_port():
    assert normalize_domain("example.com:8443") == "example.com"


def test_normalize_strips_trailing_dot():
    assert normalize_domain("example.com.") == "example.com"


def test_normalize_with_userinfo():
    assert normalize_domain("http://user:pass@example.com/") == "example.com"


def test_valid_domain_true():
    assert is_valid_domain("example.com") is True
    assert is_valid_domain("sub.example.co.uk") is True


def test_valid_domain_false():
    assert is_valid_domain("") is False
    assert is_valid_domain("not a domain") is False
    assert is_valid_domain("-bad.example.com") is False
