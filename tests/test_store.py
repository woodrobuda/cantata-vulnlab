import os
import stat

import pytest
from khoros_cantata.kernel import DataObject
from pydantic import BaseModel

from cantata_vulnlab.schema import Finding, FindingSet, Host, HostSet, ScanRun
from cantata_vulnlab.store import EvidenceStore, SQLiteTransport, Store, StoreError, encode


def test_transport_roundtrip_models_and_metadata(tmp_path):
    t = SQLiteTransport(tmp_path / "t.db")
    tok = t.put(DataObject(HostSet(hosts=[Host(addrs=["127.0.0.1"])]), metadata={"k": [1, "a"]}))
    back = t.get(tok)
    assert back.value.hosts[0].addrs == ["127.0.0.1"] and back.metadata == {"k": [1, "a"]}
    t.delete(tok)
    with pytest.raises(KeyError):
        t.get(tok)
    assert t.permanent and (tmp_path / "t.db").stat().st_mode & 0o777 == 0o600


def test_transport_survives_reopen(tmp_path):
    tok = SQLiteTransport(tmp_path / "t.db").put(DataObject(FindingSet()))
    assert isinstance(SQLiteTransport(tmp_path / "t.db").get(tok).value, FindingSet)


def test_no_pickle_unregistered_and_arbitrary_objects_refused():
    class Rogue(BaseModel):
        x: int = 1
    with pytest.raises(StoreError):
        encode(Rogue())
    with pytest.raises(StoreError):
        encode(object())
    with pytest.raises(StoreError):
        encode({"f": lambda: 1})


def test_evidence_content_addressed_and_integrity(tmp_path):
    ev = EvidenceStore(tmp_path / "ev")
    a = ev.put(b"<xml/>", "application/xml", "r1")
    b = ev.put(b"<xml/>", "application/xml", "r2")
    assert a.sha256 == b.sha256 and a.path == b.path and ev.get(a.sha256) == b"<xml/>"
    assert os.stat(a.path).st_mode & 0o777 == 0o600
    with open(a.path, "wb") as f:
        f.write(b"tampered")
    with pytest.raises(StoreError, match="integrity"):
        ev.get(a.sha256)
    with pytest.raises(StoreError):
        ev.get("../../etc/passwd")


def test_store_runs_and_findings(tmp_path):
    s = Store(tmp_path / "s.db")
    r = ScanRun(id="r1", tool="nmap", scope_id="lab")
    s.save_run(r)
    assert s.get_run("r1").tool == "nmap"
    s.save_findings(FindingSet(findings=[Finding(id="f1", host="127.0.0.1", title="t", severity="high"),
                                         Finding(id="f2", host="127.0.0.1", title="u", severity="low")]))
    assert [f.id for f in s.findings("high").findings] == ["f1"] and len(s.findings().findings) == 2
    with pytest.raises(KeyError):
        s.get_run("nope")
