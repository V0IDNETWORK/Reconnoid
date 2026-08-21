from unittest.mock import MagicMock, patch

from reconnoid.modules import dns as dns_module


def test_dns_run_without_dnspython_returns_unavailable():
    with patch.object(dns_module, "HAS_DNSPYTHON", False):
        result = dns_module.run("example.com", timeout=5, logger=MagicMock())
    assert result["available"] is False
    assert result["records"] == {}


def test_dns_run_collects_spf_and_dmarc():
    if not dns_module.HAS_DNSPYTHON:
        # dnspython is an optional dependency (see requirements.txt); when it
        # isn't installed the module already degrades gracefully, which is
        # covered by test_dns_run_without_dnspython_returns_unavailable above.
        return

    fake_resolver_cls = MagicMock()
    fake_resolver = MagicMock()
    fake_resolver_cls.return_value = fake_resolver

    def fake_resolve(name, rtype, lifetime=None):
        if rtype == "TXT" and name == "example.com":
            m = MagicMock()
            m.__str__ = lambda self: '"v=spf1 include:_spf.example.com ~all"'
            return [m]
        if rtype == "TXT" and name == "_dmarc.example.com":
            m = MagicMock()
            m.__str__ = lambda self: '"v=DMARC1; p=reject;"'
            return [m]
        raise Exception("no records")

    fake_resolver.resolve.side_effect = fake_resolve

    with patch.object(dns_module, "HAS_DNSPYTHON", True), \
         patch.object(dns_module.dns, "resolver", MagicMock(Resolver=fake_resolver_cls)), \
         patch("reconnoid.modules.dns.detect_wildcard_dns", return_value=None):
        result = dns_module.run("example.com", timeout=5, logger=MagicMock())

    assert result["spf"] is not None
    assert "spf1" in result["spf"]
    assert result["dmarc"] is not None
    assert result["wildcard_dns"] is None
