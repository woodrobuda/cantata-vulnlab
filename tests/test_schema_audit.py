import json
import threading

import pytest

from cantata_vulnlab.audit import AuditEntry, AuditError, AuditLog, verify_file
from cantata_vulnlab.schema import Finding, FindingSet, Host, HostSet, PortRec, Service, severity_from_cvss


def test_chain_appends_and_verifies(tmp_path):
    a = AuditLog(tmp_path / "a.jsonl")
    e0 = a.append("start", {"x": 1})
    e1 = a.append("next")
    assert (e0.seq, e1.seq) == (0, 1) and a.verify() == 2 and a.head() == e1
    assert a.entries()[1]["prev"] == e0.hash


def test_file_mode_0600(tmp_path):
    a = AuditLog(tmp_path / "a.jsonl")
    assert (a.path.stat().st_mode & 0o777) == 0o600


@pytest.mark.parametrize("mutate", ["edit", "delete_mid", "reorder", "garbage"])
def test_tamper_detected(tmp_path, mutate):
    a = AuditLog(tmp_path / "a.jsonl")
    for i in range(4):
        a.append("e", {"i": i})
    lines = a.path.read_text().splitlines()
    if mutate == "edit":
        d = json.loads(lines[1]); d["data"]["i"] = 99; lines[1] = json.dumps(d)
    elif mutate == "delete_mid":
        del lines[1]
    elif mutate == "reorder":
        lines[1], lines[2] = lines[2], lines[1]
    else:
        lines[2] = "not json"
    a.path.write_text("\n".join(lines) + "\n")
    with pytest.raises(AuditError):
        verify_file(a.path)


def test_truncation_detected_by_anchor(tmp_path):
    a = AuditLog(tmp_path / "a.jsonl")
    for i in range(3):
        a.append("e", {"i": i})
    anchor = a.head()
    a.path.write_text("\n".join(a.path.read_text().splitlines()[:2]) + "\n")
    assert verify_file(a.path) == 2  # internally consistent...
    with pytest.raises(AuditError, match="truncated"):
        verify_file(a.path, anchor)  # ...but anchor exposes it
    with pytest.raises(AuditError):
        verify_file(a.path, AuditEntry(1, "f" * 64))


def test_secrets_redacted_in_audit(tmp_path):
    from cantata_vulnlab.redact import Secret
    s = Secret("super-secret-value-xyz")
    a = AuditLog(tmp_path / "a.jsonl")
    a.append("x", {"argv": ["tool", "super-secret-value-xyz"], "password": "hunter2", "nested": {"apiKey": "k", "n": [str(s)]}})
    raw = a.path.read_text()
    assert "super-secret-value-xyz" not in raw and "hunter2" not in raw
    assert a.verify() == 1


def test_concurrent_appends_keep_chain(tmp_path):
    a = AuditLog(tmp_path / "a.jsonl")
    ts = [threading.Thread(target=lambda: [a.append("e") for _ in range(10)]) for _ in range(4)]
    [t.start() for t in ts]; [t.join() for t in ts]
    assert a.verify() == 40


def test_hostset_merge_dedupes_and_unions_sources():
    h1 = Host(addrs=["127.0.0.1"], sources=["nmap"], ports=[PortRec(number=80)])
    h2 = Host(addrs=["127.0.0.1"], sources=["ping"], ports=[PortRec(number=80, service=Service(name="http")), PortRec(number=22)])
    m = HostSet(hosts=[h1]).merge(HostSet(hosts=[h2]))
    assert len(m.hosts) == 1 and m.hosts[0].sources == ["nmap", "ping"]
    assert [p.number for p in m.hosts[0].ports] == [22, 80] and m.hosts[0].ports[1].service.name == "http"


def test_findingset_merge_dedupes():
    f = Finding(id="1", host="127.0.0.1", port=80, title="t", cve=["CVE-1"])
    g = Finding(id="2", host="127.0.0.1", port=80, title="t2", cve=["CVE-1"])
    assert len(FindingSet(findings=[f]).merge(FindingSet(findings=[g])).findings) == 1


def test_schema_forbids_extra_fields():
    with pytest.raises(Exception):
        Host(addrs=["1.1.1.1"], bogus=1)


@pytest.mark.parametrize("s,sev", [(9.8, "critical"), (7.0, "high"), (5.0, "medium"), (0.1, "low"), (0, "none")])
def test_severity_bands(s, sev):
    assert severity_from_cvss(s) == sev
