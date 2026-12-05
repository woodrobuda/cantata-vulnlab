import json
import os
import subprocess
from datetime import datetime, timezone
from pathlib import Path

import pytest

from cantata_vulnlab.audit import AuditLog
from cantata_vulnlab.cli import main as cli_main
from cantata_vulnlab.config import Config
from cantata_vulnlab.cve.nvdsvc import NvdService
from cantata_vulnlab.lab import LabNotIsolated, assert_lab_isolated, default_routes
from cantata_vulnlab.nvd import NvdClient
from cantata_vulnlab.registry import audit_registry
from cantata_vulnlab.report import build_model, render_html
from cantata_vulnlab.schema import Finding, FindingSet, Host, HostSet
from cantata_vulnlab.scope import builtin_lab_roe
from cantata_vulnlab.store import EvidenceStore, Store
from cantata_vulnlab.toolbox import build_registry
from cantata_vulnlab.validate import run_workflow

from test_cve import FakeNvd
from test_recon_glyphs import Router

FX = Path(__file__).parent / "fixtures"
NOW = datetime(2026, 12, 5, 4, 30, tzinfo=timezone.utc)   # = Dec 4 10:30 PM CST

PIPELINE = {
    "nodes": [{"id": "scope", "glyph": "VULN:kscope", "params": {"targets": ["127.0.0.1"]}},
              {"id": "nmap", "glyph": "NET:knmap", "params": {"profile": "services"}},
              {"id": "cve", "glyph": "VULN:kcve"},
              {"id": "rep", "glyph": "VULN:kreport", "params": {"title": "Loopback fixture assessment", "stem": "m3"}}],
    "connections": [["scope.targets", "nmap.targets"], ["nmap.hosts", "cve.hosts"],
                    ["nmap.hosts", "rep.hosts"], ["cve.findings", "rep.findings"]],
}


@pytest.fixture
def full(env, tmp_path):
    env.store, env.evidence = Store(tmp_path / "s.db"), EvidenceStore(tmp_path / "ev")
    client = NvdClient(Config(nvd_key_path=tmp_path / "nokey"), transport=FakeNvd())
    env.nvd = NvdService(client)
    env.kev = frozenset({"CVE-2099-0001"})
    env.now = lambda: NOW
    env.guard.runner = Router({"nmap": (FX / "nmap_services.xml").read_text()})
    return env


def test_m3_scope_to_report_end_to_end_offline(full):
    reg = build_registry()
    assert audit_registry(reg) == []
    ws = run_workflow(PIPELINE, reg, full)
    assert ws.error is None, ws.error
    bundle = ws.nodes["rep"].outputs["report"].data.value
    j = json.loads(Path(bundle.json_path).read_text())
    assert j["schema_version"] == 1 and j["summary"]["hosts"] == 1 and j["summary"]["findings"] == 4
    assert j["summary"]["by_severity"] == {"critical": 1, "medium": 2, "low": 1} and j["summary"]["kev"] == 1
    assert j["scope"]["roe_signed"] is False and len(j["methodology"]["runs"]) == 1
    assert j["methodology"]["runs"][0]["tool"] == "nmap" and j["evidence"][0]["media_type"] == "application/xml"
    html = Path(bundle.html_path).read_text()
    for needle in ("AUTHORIZED USE ONLY", "Copyright 2026 Roy Woods", "CVE-2099-0001", "Executive summary", "Evidence appendix",
                   "Fri Dec 04, 2026 10:30 PM CST", "SYNTHETIC"):
        assert needle in html
    assert (os.stat(bundle.json_path).st_mode & 0o777) == 0o600
    # full audit trail present, verifiable, and anchored to the report
    ev = [e["event"] for e in full.guard.audit.entries()]
    assert ev[0] == "workspace.run" and "guarded_run.start" in ev and ev.count("glyph.start") == 4 and "report.written" in ev
    assert full.guard.audit.verify() == len(ev)
    assert j["environment"]["audit_head_hash"]


def test_pipeline_makes_exactly_one_tool_call_and_only_against_loopback(full):
    run_workflow(PIPELINE, build_registry(), full)
    calls = full.guard.runner.calls
    assert len(calls) == 1 and calls[0][-1] == "127.0.0.1" and Path(calls[0][0]).name == "nmap"


def test_pipeline_refused_when_target_out_of_scope(full):
    from cantata_vulnlab.validate import PolicyViolation
    bad = json.loads(json.dumps(PIPELINE))
    bad["nodes"][0]["params"]["targets"] = ["192.0.2.10"]
    with pytest.raises(PolicyViolation):
        run_workflow(bad, build_registry(), full)
    assert full.guard.runner.calls == []


def test_report_html_escapes_untrusted_banner_text():
    f = Finding(id="F-1", host="127.0.0.1", port=80, title="<script>alert(1)</script>", severity="high",
                description="<img src=x onerror=alert(1)>", cve=["CVE-2099-9"], confidence=0.5)
    m = build_model(HostSet(hosts=[Host(addrs=["127.0.0.1"], hostnames=["<b>evil</b>"])]), FindingSet(findings=[f]),
                    builtin_lab_roe(), [], [], None, NOW)
    html = render_html(m)
    assert "<script>alert(1)" not in html and "&lt;script&gt;" in html
    assert "<img src=x" not in html and "<b>evil</b>" not in html


def test_report_has_no_secret_material(full, tmp_path):
    from cantata_vulnlab.redact import Secret
    Secret("zz-secret-report-leak-check-1")
    ws = run_workflow(PIPELINE, build_registry(), full)
    b = ws.nodes["rep"].outputs["report"].data.value
    assert "zz-secret-report-leak-check-1" not in Path(b.json_path).read_text() + Path(b.html_path).read_text()


def test_report_empty_findings():
    m = build_model(HostSet(), FindingSet(), builtin_lab_roe(), [], [], None, NOW)
    assert m["summary"]["findings"] == 0 and "No findings." in render_html(m)


# ---- audit CLI + lab check --------------------------------------------------------------------------
def test_cli_audit_verify_ok_and_tamper(tmp_path, capsys):
    a = AuditLog(tmp_path / "a.jsonl")
    a.append("x"); head = a.append("y")
    assert cli_main(["audit", "verify", str(a.path)]) == 0
    assert cli_main(["audit", "verify", str(a.path), "--anchor", f"{head.seq}:{head.hash}"]) == 0
    assert cli_main(["audit", "verify", str(a.path), "--anchor", f"1:{'0' * 64}"]) == 2
    a.path.write_text(a.path.read_text().replace('"event":"x"', '"event":"z"'))
    assert cli_main(["audit", "verify", str(a.path)]) == 2


def test_lab_check_refuses_with_default_route_and_accepts_without():
    route = ("Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n"
             "eth0\t00000000\t0100A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n"
             "eth0\t0000A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n")
    assert default_routes(route) == ["eth0"]
    with pytest.raises(LabNotIsolated):
        assert_lab_isolated(lambda: route, lambda: "")
    internal_only = route.splitlines()[0] + "\n" + route.splitlines()[2] + "\n"
    assert_lab_isolated(lambda: internal_only, lambda: "")
    v6default = "0" * 32 + " 00 " + "0" * 32 + " 00 " + "0" * 32 + " 00000400 00000001 00000000 00000003 eth0\n"
    with pytest.raises(LabNotIsolated):
        assert_lab_isolated(lambda: internal_only, lambda: v6default)


def test_lab_check_fails_closed_if_routes_unreadable():
    def boom():
        raise OSError("nope")
    with pytest.raises(LabNotIsolated):
        assert_lab_isolated(boom, lambda: "")


def test_compose_skeleton_is_internal_only():
    txt = (Path(__file__).parents[1] / "lab" / "docker-compose.yml").read_text()
    assert "internal: true" in txt and "network_mode: host" not in txt and "ports:" not in txt
    try:
        import yaml
    except ImportError:
        return
    d = yaml.safe_load(txt)
    assert d["networks"]["labnet"]["internal"] is True
    assert all(set(s["networks"]) == {"labnet"} for s in d["services"].values())


def test_readme_and_cli_carry_authorized_use(capsys):
    from pathlib import Path
    from cantata_vulnlab.use import AUTHORIZED_USE
    readme = (Path(__file__).parents[1] / "README.md").read_text()
    assert readme.lstrip().startswith("# cantata-vulnlab")
    assert "AUTHORIZED AND RESPONSIBLE USE ONLY." in readme
    assert "This is offensive security tooling." in readme
    assert "not affiliated with, endorsed by, or sponsored by Khoros" in readme
    assert cli_main(["key-status"]) in (0,)
    err = capsys.readouterr().err
    assert AUTHORIZED_USE in err
    assert "Not affiliated with, endorsed by, or sponsored by Khoros" in err
