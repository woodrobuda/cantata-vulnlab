from pathlib import Path

import pytest

from cantata_vulnlab.guarded import GuardDenied
from cantata_vulnlab.recon import glyphs
from cantata_vulnlab.registry import audit_registry
from cantata_vulnlab.runtime import RunEnv
from cantata_vulnlab.store import EvidenceStore, Store
from cantata_vulnlab.validate import run_workflow

FX = Path(__file__).parent / "fixtures"


class Router:
    """Fake runner returning fixture output by tool name."""

    def __init__(self, mapping):
        self.map, self.calls = mapping, []

    def __call__(self, argv, timeout, env):
        import subprocess
        self.calls.append(list(argv))
        tool = Path(argv[0]).name
        return subprocess.CompletedProcess(argv, 0, self.map[tool], "")


@pytest.fixture
def renv(env, reg, tmp_path):
    glyphs.register(reg)
    env.store, env.evidence = Store(tmp_path / "s.db"), EvidenceStore(tmp_path / "ev")
    return env, reg


def wf(glyph, params=None, targets=("127.0.0.1",)):
    return {"nodes": [{"id": "s", "glyph": "VULN:kscope", "params": {"targets": list(targets)}},
                      {"id": "n", "glyph": glyph, "params": params or {}}],
            "connections": [["s.targets", "n.targets"]]}


def run(env, reg, spec, mapping):
    env.guard.runner = Router(mapping)
    ws = run_workflow(spec, reg, env)
    return ws, env.guard.runner


def test_registry_clean(renv):
    assert audit_registry(renv[1]) == []


def test_kping_up_and_down(renv):
    env, reg = renv
    ws, rr = run(env, reg, wf("NET:kping", {"count": 2}, targets=("127.0.0.1", "127.0.0.2")),
                 {"ping": (FX / "ping_ok.txt").read_text()})
    assert ws.error is None
    hs = ws.nodes["n"].outputs["hosts"].data.value
    assert [h.addrs[0] for h in hs.hosts] == ["127.0.0.1", "127.0.0.2"] and hs.hosts[0].status == "up"
    assert all("ping" == Path(c[0]).name and c[1:3] == ["-c", "2"] for c in rr.calls)
    ws, _ = run(env, reg, wf("NET:kping"), {"ping": (FX / "ping_down.txt").read_text()})
    assert ws.nodes["n"].outputs["hosts"].data.value.hosts[0].status == "down"


def test_kping_refuses_cidr(renv):
    env, reg = renv
    ws, rr = run(env, reg, wf("NET:kping", targets=("127.0.0.0/30",)), {"ping": ""})
    assert isinstance(ws.error, GuardDenied) and rr.calls == []


def test_knmap_services_filters_out_of_scope_and_records_evidence(renv):
    env, reg = renv
    ws, rr = run(env, reg, wf("NET:knmap", {"profile": "services"}), {"nmap": (FX / "nmap_services.xml").read_text()})
    assert ws.error is None
    hs = ws.nodes["n"].outputs["hosts"].data.value
    assert [h.addrs for h in hs.hosts] == [["127.0.0.1"]]         # 8.8.8.8 reported by the "tool" is dropped
    argv = rr.calls[0]
    assert "-sV" in argv and argv[-1] == "127.0.0.1" and argv[argv.index("-oX") + 1] == "-"
    run_id = hs.run_ids[0]
    assert env.store.get_run(run_id).tool == "nmap"
    sha = env.evidence.put((FX / "nmap_services.xml").read_bytes(), "application/xml").sha256
    assert env.evidence.get(sha)


def test_knmap_unknown_profile_and_roe_profile(renv):
    env, reg = renv
    ws, rr = run(env, reg, wf("NET:knmap", {"profile": "full-aggressive"}), {"nmap": ""})
    assert ws.error is not None and rr.calls == []  # validator doesn't know profiles; glyph refuses at run time


def test_knmap_xxe_output_is_rejected(renv):
    env, reg = renv
    from cantata_vulnlab.recon.parsers import ParseError
    ws, _ = run(env, reg, wf("NET:knmap"), {"nmap": (FX / "nmap_xxe.xml").read_text()})
    assert isinstance(ws.error, ParseError)


def test_ktraceroute_both_methods_and_out_of_scope_hops_recorded_not_probed(renv):
    env, reg = renv
    ws, rr = run(env, reg, wf("NET:ktraceroute"), {"traceroute": (FX / "traceroute.txt").read_text()})
    hs = ws.nodes["n"].outputs["hosts"].data.value
    assert [h.ip for h in hs.hops] == ["127.0.0.1", None, "10.9.0.1"] and hs.hosts == []
    assert len(rr.calls) == 1 and "10.9.0.1" not in rr.calls[0]    # the 10.9.0.1 hop never becomes a target
    ws, rr = run(env, reg, wf("NET:ktraceroute", {"method": "mtr"}), {"mtr": (FX / "mtr.json").read_text()})
    assert [h.ttl for h in ws.nodes["n"].outputs["hosts"].data.value.hops] == [1, 2] and "--json" in rr.calls[0]


def test_kcapture_bpf_scoped_and_decodes(renv):
    env, reg = renv
    ws, rr = run(env, reg, wf("NET:kcapture", {"seconds": 5}), {"dumpcap": "", "tshark": (FX / "capture.pdml").read_text()})
    assert ws.error is None
    cap, dec = rr.calls
    assert cap[cap.index("-f") + 1] == "host 127.0.0.1" and "duration:5" in cap and cap[cap.index("-i") + 1] == "lo"
    assert Path(cap[cap.index("-w") + 1]).parent == Path(env.guard.evidence_dir)
    assert "-T" in dec and dec[dec.index("-T") + 1] == "pdml"
    hs = ws.nodes["n"].outputs["hosts"].data.value
    assert [h.addrs[0] for h in hs.hosts] == ["127.0.0.1"]


def test_kcapture_rejects_bad_interface_and_duration(renv):
    env, reg = renv
    for p in ({"interface": "eth0"}, {"seconds": 9999}):
        ws, rr = run(env, reg, wf("NET:kcapture", p), {"dumpcap": "", "tshark": ""})
        assert isinstance(ws.error, GuardDenied) and rr.calls == []


def test_net_glyph_out_of_scope_target_stops_at_validator(renv):
    env, reg = renv
    from cantata_vulnlab.validate import PolicyViolation
    with pytest.raises(PolicyViolation):
        run(env, reg, wf("NET:knmap", targets=("8.8.8.8",)), {"nmap": ""})


def test_kmerge_combines_ping_and_nmap(renv):
    env, reg = renv
    spec = {"nodes": [{"id": "s", "glyph": "VULN:kscope", "params": {"targets": ["127.0.0.1"]}},
                      {"id": "p", "glyph": "NET:kping"}, {"id": "n", "glyph": "NET:knmap", "params": {"profile": "services"}},
                      {"id": "m", "glyph": "VULN:kmerge"}],
            "connections": [["s.targets", "p.targets"], ["s.targets", "n.targets"], ["p.hosts", "m.a"], ["n.hosts", "m.b"]]}
    ws, _ = run(env, reg, spec, {"ping": (FX / "ping_ok.txt").read_text(), "nmap": (FX / "nmap_services.xml").read_text()})
    assert ws.error is None
    h = ws.nodes["m"].outputs["hosts"].data.value.hosts
    assert len(h) == 1 and h[0].sources == ["nmap", "ping"] and len(h[0].ports) == 4
