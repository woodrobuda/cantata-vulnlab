import json
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import pytest

from cantata_vulnlab.config import Config
from cantata_vulnlab.cve.correlate import correlate, finding_id
from cantata_vulnlab.cve.cpe import CpeError, compare_versions, parse_cpe
from cantata_vulnlab.cve.match import eval_configurations
from cantata_vulnlab.cve.nvdsvc import NvdCache, NvdService
from cantata_vulnlab.nvd import NvdClient
from cantata_vulnlab.recon.parsers import parse_nmap_xml

FX = Path(__file__).parent / "fixtures"


class FakeNvd:
    """Synthetic NVD transport: routes virtualMatchString/startIndex to fixture files. No network."""

    def __init__(self):
        self.urls = []

    def __call__(self, url, headers):
        self.urls.append(url)
        q = parse_qs(urlparse(url).query)
        vms = q["virtualMatchString"][0]
        start = int(q["startIndex"][0])
        if ":apache:http_server" in vms:
            f = "apache_http_server.json"
        elif ":openbsd:openssh" in vms:
            f = "openssh.json"
        elif ":examplecorp:widget" in vms:
            f = f"widget_p{0 if start == 0 else 1}.json"
        else:
            return 200, json.dumps({"totalResults": 0, "vulnerabilities": []}).encode()
        return 200, (FX / "nvd" / f).read_bytes()


def svc(tmp_path, fake=None, **kw):
    fake = fake or FakeNvd()
    client = NvdClient(Config(nvd_key_path=tmp_path / "nokey"), transport=fake)
    return NvdService(client, **kw), fake


@pytest.fixture
def hosts():
    return parse_nmap_xml((FX / "nmap_services.xml").read_text())


# ---- cpe / versions ----------------------------------------------------------------------------------
def test_cpe_parsing_22_23_and_openssh_banner_split():
    assert parse_cpe("cpe:/a:Apache:http_server:2.4.49").to_23() == "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"
    c = parse_cpe("cpe:/a:openbsd:openssh:8.9p1")
    assert (c.version, c.update) == ("8.9", "p1")
    assert parse_cpe("cpe:2.3:a:v:p:1.0:*:*:*:*:*:*:*").version == "1.0"
    for bad in ("", "cpe:/", "cpe:2.3:a:b", "http://x"):
        with pytest.raises(CpeError):
            parse_cpe(bad)


@pytest.mark.parametrize("a,b,r", [("2.4.49", "2.4.51", -1), ("2.4.51", "2.4.51", 0), ("1.10", "1.9", 1),
                                   ("1.0rc1", "1.0", -1), ("1.0", "1.0.0", 0), ("2.4.0", "2.4", 0),
                                   ("1.0beta2", "1.0rc1", -1), ("3", "2.99.9", 1)])
def test_compare_versions(a, b, r):
    assert compare_versions(a, b) == r and compare_versions(b, a) == -r


# ---- config evaluation -------------------------------------------------------------------------------
def cfg_range(**kw):
    return [{"nodes": [{"operator": "OR", "cpeMatch": [{"vulnerable": True,
             "criteria": "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*", **kw}]}]}]


def test_range_boundaries():
    c = parse_cpe("cpe:/a:apache:http_server:2.4.50")
    assert eval_configurations(cfg_range(versionEndExcluding="2.4.51"), [c], c).matched
    assert not eval_configurations(cfg_range(versionEndExcluding="2.4.50"), [c], c).matched
    assert eval_configurations(cfg_range(versionEndIncluding="2.4.50"), [c], c).matched
    assert not eval_configurations(cfg_range(versionStartExcluding="2.4.50"), [c], c).matched
    assert eval_configurations(cfg_range(versionStartIncluding="2.4.50", versionEndExcluding="2.4.51"), [c], c).matched


def test_unknown_version_cannot_match_ranges_only_allversions():
    c = parse_cpe("cpe:/a:apache:http_server")
    assert not eval_configurations(cfg_range(versionEndExcluding="2.4.51"), [c], c).matched
    r = eval_configurations(cfg_range(), [c], c)
    assert r.matched and r.version_unknown


def test_negate_and_product_mismatch():
    c = parse_cpe("cpe:/a:apache:http_server:1.0")
    cfg = [{"nodes": [{"operator": "OR", "negate": True, "cpeMatch": [{"vulnerable": True,
            "criteria": "cpe:2.3:a:apache:http_server:1.0:*:*:*:*:*:*:*"}]}]}]
    assert not eval_configurations(cfg, [c], c).matched
    other = parse_cpe("cpe:/a:nginx:nginx:1.0")
    assert not eval_configurations(cfg_range(), [other], other).matched


# ---- correlation -------------------------------------------------------------------------------------
def by_cve(fs):
    return {f.cve[0]: f for f in fs.findings}


def test_correlate_expected_findings(tmp_path, hosts):
    s, fake = svc(tmp_path)
    fs = correlate(hosts, s)
    b = by_cve(fs)
    assert set(b) == {"CVE-2099-0001", "CVE-2099-0002", "CVE-2099-0006", "CVE-2099-0007"}
    # not: 0003 (Windows platform), 0004 (rejected), 0005 (fixed before 2.4.49)
    f1 = b["CVE-2099-0001"]
    assert (f1.host, f1.port, f1.severity, f1.cvss.base, f1.cwe) == ("127.0.0.1", 80, "critical", 9.8, ["CWE-22"])
    assert f1.cvss.vector.startswith("CVSS:3.1") and f1.id == finding_id("CVE-2099-0001", "127.0.0.1", 80)
    assert b["CVE-2099-0002"].port == 22 and b["CVE-2099-0002"].confidence == pytest.approx(0.81)
    assert b["CVE-2099-0002"].cwe == []                      # NVD-CWE-Other is not a real CWE id
    assert f1.confidence == pytest.approx(0.765)
    assert [f.severity for f in fs.findings] == sorted([f.severity for f in fs.findings],
                                                       key=["critical", "high", "medium", "low"].index)
    assert all("SYNTHETIC" in f.description for f in fs.findings)


def test_platform_and_in_and_confidence_when_os_unknown(tmp_path, hosts):
    for h in hosts.hosts:
        h.os_guess = []
    s, _ = svc(tmp_path)
    b = by_cve(correlate(hosts, s))
    assert "CVE-2099-0003" in b                                      # AND platform can't be refuted: flagged, not hidden
    assert b["CVE-2099-0003"].confidence == pytest.approx(0.85 * 0.9 * 0.7, abs=1e-3)
    assert b["CVE-2099-0001"].confidence > b["CVE-2099-0003"].confidence


def test_kev_and_epss_joined(tmp_path, hosts):
    s, _ = svc(tmp_path)
    b = by_cve(correlate(hosts, s, kev={"CVE-2099-0001"}, epss={"CVE-2099-0001": 0.97}))
    assert b["CVE-2099-0001"].kev and b["CVE-2099-0001"].epss == 0.97
    assert not b["CVE-2099-0002"].kev and b["CVE-2099-0002"].epss is None


def test_closed_ports_and_services_without_cpe_skipped(tmp_path, hosts):
    s, fake = svc(tmp_path)
    correlate(hosts, s)
    assert all(("apache" in u or "openssh" in u) for u in fake.urls)   # 8080 (no cpe) and closed 23 never queried


def test_cache_prevents_repeat_requests(tmp_path, hosts):
    s, fake = svc(tmp_path)
    correlate(hosts, s)
    n = len(fake.urls)
    correlate(hosts, s)
    assert len(fake.urls) == n and s.requests_made == n


def test_cache_expiry_and_persistence(tmp_path, hosts):
    t = [1000.0]
    cache = NvdCache(tmp_path / "c.db", ttl_s=10, clock=lambda: t[0])
    s, fake = svc(tmp_path, cache=cache)
    correlate(hosts, s)
    n = len(fake.urls)
    t[0] += 11
    correlate(hosts, s)
    assert len(fake.urls) == 2 * n
    s2, fake2 = svc(tmp_path, cache=NvdCache(tmp_path / "c.db", ttl_s=10, clock=lambda: t[0]))
    correlate(hosts, s2)
    assert fake2.urls == []                                         # persisted cache survives restart


def test_nvd_rate_limiter_sleeps_instead_of_bursting(tmp_path):
    t = [0.0]
    slept = []

    def sleep(d):
        slept.append(d)
        t[0] += d
    s, fake = svc(tmp_path, clock=lambda: t[0], sleep=sleep, has_key=False)
    for i in range(7):
        s.cves_for_virtual_match(f"cpe:2.3:a:v:p{i}:1:*:*:*:*:*:*:*")
    assert len(fake.urls) == 7 and slept and sum(slept) >= 6.0       # 5 per 30 s: 2 extra requests wait ~6 s each
    s2, _ = svc(tmp_path, clock=lambda: 0.0, sleep=lambda d: pytest.fail("key tier should not wait for 7 requests"), has_key=True)
    for i in range(7):
        s2.cves_for_virtual_match(f"cpe:2.3:a:v:q{i}:1:*:*:*:*:*:*:*")


def test_pagination_followed(tmp_path):
    s, fake = svc(tmp_path)
    cves = s.cves_for_virtual_match("cpe:2.3:a:examplecorp:widget:1.0:*:*:*:*:*:*:*")
    assert len(cves) == 5 and len(fake.urls) == 2
    assert "startIndex=3" in fake.urls[1]


def test_http_error_propagates_without_leaking_key(tmp_path):
    from cantata_vulnlab.nvd import NvdError
    from cantata_vulnlab.redact import Secret
    k = Secret("22222222-3333-4444-5555-666666666666")
    client = NvdClient(Config(nvd_key_path=tmp_path / "x"), transport=lambda u, h: (503, b""), key=k)
    with pytest.raises(NvdError) as e:
        NvdService(client).cves_for_virtual_match("cpe:2.3:a:v:p:1:*:*:*:*:*:*:*")
    assert k.reveal() not in str(e.value)
    assert not (tmp_path / "x").exists()
