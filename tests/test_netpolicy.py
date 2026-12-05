import pytest

from cantata_vulnlab.config import Config
from cantata_vulnlab.netpolicy import NetworkPolicy, PolicyError


@pytest.mark.parametrize("h", ["localhost", "127.0.0.1", "127.9.9.9", "::1", "[::1]", "::ffff:127.0.0.1"])
def test_default_allows_loopback(h):
    assert NetworkPolicy().allows(h)


@pytest.mark.parametrize("h", ["8.8.8.8", "1.1.1.1", "10.0.0.5", "192.168.1.1", "172.30.0.2",
                               "example.com", "0.0.0.0", "169.254.169.254", "2001:4860:4860::8888",
                               "localhost.evil.com", "::ffff:8.8.8.8", ""])
def test_default_blocks_non_localhost(h):
    assert not NetworkPolicy().allows(h)


def test_explicit_private_lab_range_allowed():
    p = NetworkPolicy.from_entries(["172.30.0.0/24"])
    assert p.allows("172.30.0.7") and not p.allows("172.30.1.7") and not p.allows("8.8.8.8")


@pytest.mark.parametrize("bad", ["0.0.0.0/0", "8.8.8.0/24", "10.0.0.0/7", "::/0", "example.com", "172.0.0.0/8"])
def test_public_or_broad_entries_rejected(bad):
    with pytest.raises(PolicyError):
        NetworkPolicy.from_entries([bad])


def test_no_dns_lookup_for_hostnames():
    # conftest makes any getaddrinfo raise AssertionError; policy must not resolve
    assert not NetworkPolicy().allows("some-host.lab")


def test_config_default_is_localhost_only():
    c = Config()
    assert c.policy.allows("127.0.0.1") and not c.policy.allows("192.168.0.10")
    assert c.gate_pubkey_path is None and c.nvd_live is False and c.lab_url is None


def test_env_allowlist_rejects_public():
    with pytest.raises(PolicyError):
        Config.from_env({"VULNLAB_ALLOWLIST": "8.8.8.0/24"})
    assert Config.from_env({"VULNLAB_ALLOWLIST": "10.9.0.0/24"}).policy.allows("10.9.0.4")


@pytest.mark.parametrize("url,ok", [("http://127.0.0.1:55553", True), ("https://localhost:55553", True),
                                    ("http://[::1]:1", True), ("http://10.0.0.5:55553", False),
                                    ("http://evil.com", False), ("ftp://localhost", False),
                                    ("http://localhost.evil.com", False), (None, False), ("garbage", False)])
def test_lab_url_localhost_check(url, ok):
    assert Config(lab_url=url).lab_url_is_localhost() is ok
