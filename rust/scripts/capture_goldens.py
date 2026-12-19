#!/usr/bin/env python3
# Copyright 2026 Roy Woods
# Licensed under the Apache License, Version 2.0
"""Capture deterministic offline goldens from the frozen Python Step 1 and Step 2 modules."""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / ".deps"))

from cantata_vulnlab.config import Config  # noqa: E402
from cantata_vulnlab.gate import ExploitGate, canonical  # noqa: E402
from cantata_vulnlab.netpolicy import NetworkPolicy  # noqa: E402
from cantata_vulnlab.redact import scrub  # noqa: E402
from cantata_vulnlab.schema import severity_from_cvss  # noqa: E402
from cantata_vulnlab.scope import ScopeError, builtin_lab_roe, check_target  # noqa: E402
from cantata_vulnlab.store import EvidenceStore  # noqa: E402
from cantata_vulnlab.audit import AuditLog  # noqa: E402

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
from cryptography.hazmat.primitives import serialization  # noqa: E402
import base64  # noqa: E402
import time  # noqa: E402


def source_commit() -> str:
    """Frozen Python reference commit (main), not the Rust port branch tip."""
    for ref in ("origin/main", "main"):
        try:
            return subprocess.check_output(["git", "rev-parse", ref], cwd=ROOT, text=True).strip()
        except subprocess.CalledProcessError:
            continue
    return subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()


def main() -> None:
    out_dir = Path(__file__).resolve().parents[1] / "goldens"
    out_dir.mkdir(parents=True, exist_ok=True)
    commit = source_commit()
    (out_dir / "SOURCE_COMMIT").write_text(commit + "\n")

    policy = NetworkPolicy()
    roe = builtin_lab_roe()
    cfg = Config()

    def refused(target: str) -> bool:
        try:
            check_target(roe, policy, target, 0.0)
            return False
        except ScopeError:
            return True

    tmp = Path(tempfile.mkdtemp(prefix="cvl-goldens-"))
    ev = EvidenceStore(tmp / "ev")
    sha = ev.put(b"<xml/>", "application/xml", "r1").sha256

    audit = AuditLog(tmp / "a.jsonl")
    audit.append("start", {"x": 1})
    audit.append("next")
    chain_n = audit.verify()

    audit2 = AuditLog(tmp / "b.jsonl")
    audit2.append("x", {"password": "hunter2"})
    raw = Path(audit2.path).read_text()
    redacts = "hunter2" not in raw and audit2.verify() == 1

    # Gate fail-closed without a key.
    g = ExploitGate(Config(state_dir=tmp / "nokey"))
    no_key = False
    try:
        g.authorize({"payload": {}, "signature": "x"}, module="exploit/x", args={}, rhosts=["127.0.0.1"], scope_id="lab-1")
    except Exception:
        no_key = True

    # Fixed-seed token verifies (offline fixture key, never a real operator key).
    seed = bytes([0x11] * 32)
    priv = Ed25519PrivateKey.from_private_bytes(seed)
    pub_path = tmp / "k.pub.pem"
    pub_path.write_bytes(
        priv.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    )
    now = 1_700_000_000.0
    payload = {
        "v": 1,
        "module": "exploit/unix/test/x",
        "args": {"RHOSTS": "127.0.0.1"},
        "rhosts": ["127.0.0.1"],
        "scope_id": "lab-1",
        "nonce": "n" * 24,
        "issued_at": now,
        "expires_at": now + 600.0,
    }
    token = {"payload": payload, "signature": base64.b64encode(priv.sign(canonical(payload))).decode()}
    gate = ExploitGate(Config(gate_pubkey_path=pub_path, state_dir=tmp / "gstate"), now=lambda: now)
    verifies = False
    try:
        gate.authorize(token, module="exploit/unix/test/x", args={"RHOSTS": "127.0.0.1"}, rhosts=["127.0.0.1"], scope_id="lab-1")
        verifies = True
    except Exception as exc:
        verifies = False
        print("gate verify failed:", exc, file=sys.stderr)

    cases = [
        {"id": "schema.severity.9.8", "expected": severity_from_cvss(9.8)},
        {"id": "schema.severity.7.0", "expected": severity_from_cvss(7.0)},
        {"id": "schema.severity.5.0", "expected": severity_from_cvss(5.0)},
        {"id": "schema.severity.0.1", "expected": severity_from_cvss(0.1)},
        {"id": "schema.severity.0", "expected": severity_from_cvss(0)},
        {"id": "netpolicy.localhost", "expected": policy.allows("localhost")},
        {"id": "netpolicy.loopback", "expected": policy.allows("127.0.0.1")},
        {"id": "netpolicy.public", "expected": policy.allows("8.8.8.8")},
        {"id": "netpolicy.hostname", "expected": policy.allows("example.com")},
        {"id": "netpolicy.mapped_loopback", "expected": policy.allows("::ffff:127.0.0.1")},
        {"id": "netpolicy.private_default", "expected": policy.allows("10.0.0.5")},
        {"id": "scope.builtin.sha256", "expected": roe.sha256},
        {"id": "scope.builtin.loopback", "expected": check_target(roe, policy, "127.0.0.1", 0.0)},
        {"id": "scope.builtin.localhost", "expected": check_target(roe, policy, "localhost", 0.0)},
        {"id": "scope.builtin.public_refused", "expected": refused("8.8.8.8")},
        {"id": "scope.builtin.dns_refused", "expected": refused("example.com")},
        {"id": "redact.uuid", "expected": scrub("id 11111111-2222-3333-4444-555555555555")},
        {"id": "redact.kv", "expected": scrub("password: hunter2")},
        {"id": "config.default.nvd_live", "expected": cfg.nvd_live},
        {"id": "config.lab_url.loopback", "expected": Config(lab_url="http://127.0.0.1:55553").lab_url_is_localhost()},
        {"id": "config.lab_url.public", "expected": Config(lab_url="http://evil.com").lab_url_is_localhost()},
        {"id": "gate.canonical.sample", "expected": canonical({"b": 2, "a": True, "scope_id": "lab-1"}).decode()},
        {"id": "gate.no_key_fail_closed", "expected": no_key},
        {"id": "gate.fixed_seed_verifies", "expected": verifies},
        {"id": "store.evidence.sha256", "expected": sha},
        {"id": "audit.chain_verifies", "expected": chain_n},
        {"id": "audit.redacts_password", "expected": redacts},
    ]
    doc = {
        "source_commit": commit,
        "modules": [
            "schema",
            "config",
            "scope",
            "netpolicy",
            "redact",
            "ratelimit",
            "audit",
            "store",
            "gate",
            "guarded",
            "validate",
            "registry",
            "runtime",
        ],
        "cases": cases,
    }
    (out_dir / "step1.json").write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n")
    print(f"wrote {out_dir / 'step1.json'} from {commit}")
    capture_step2(out_dir, commit)


def capture_step2(out_dir: Path, commit: str) -> None:
    from cantata_vulnlab.config import Config
    from cantata_vulnlab.cve.correlate import correlate, finding_id
    from cantata_vulnlab.cve.cpe import compare_versions, parse_cpe
    from cantata_vulnlab.cve.nvdsvc import NvdService
    from cantata_vulnlab.lab import default_routes
    from cantata_vulnlab.msf import MsfDisabled, MsfRpcClient
    from cantata_vulnlab.nvd import NvdClient
    from cantata_vulnlab.recon.parsers import (
        ParseError,
        parse_mtr_json,
        parse_nmap_xml,
        parse_pdml,
        parse_ping,
        parse_traceroute,
    )
    from cantata_vulnlab.report import build_model, render_html
    from cantata_vulnlab.schema import FindingSet, HostSet
    from cantata_vulnlab.scope import builtin_lab_roe
    from datetime import datetime, timezone
    from urllib.parse import parse_qs, urlparse

    fx = ROOT / "tests" / "fixtures"

    ping_ok = parse_ping((fx / "ping_ok.txt").read_text())
    ping_down = parse_ping((fx / "ping_down.txt").read_text())
    hops = parse_traceroute((fx / "traceroute.txt").read_text())
    mtr = parse_mtr_json((fx / "mtr.json").read_text())
    hs = parse_nmap_xml((fx / "nmap_services.xml").read_text())
    summary, cap_hosts = parse_pdml((fx / "capture.pdml").read_text(), in_scope=lambda ip: ip.startswith("127."))
    xxe = False
    try:
        parse_nmap_xml((fx / "nmap_xxe.xml").read_text())
    except ParseError as exc:
        xxe = "unsafe" in str(exc)
    bomb = '<?xml version="1.0"?><!DOCTYPE l [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;&a;&a;">]><nmaprun>&b;</nmaprun>'
    laughs = False
    try:
        parse_nmap_xml(bomb)
    except ParseError:
        laughs = True

    class FakeNvd:
        def __call__(self, url, headers):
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
            return 200, (fx / "nvd" / f).read_bytes()

    tmp = Path(tempfile.mkdtemp(prefix="cvl-goldens2-"))
    client = NvdClient(Config(nvd_key_path=tmp / "nokey"), transport=FakeNvd())
    svc = NvdService(client)
    findings = correlate(hs, svc)
    by = {f.cve[0]: f for f in findings.findings}
    widget = svc.cves_for_virtual_match("cpe:2.3:a:examplecorp:widget:1.0:*:*:*:*:*:*:*")

    msf_disabled = False
    try:
        MsfRpcClient(Config()).login()
    except MsfDisabled:
        msf_disabled = True

    route = (
        "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n"
        "eth0\t00000000\t0100A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n"
        "eth0\t0000A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n"
    )
    now = datetime(2026, 12, 5, 4, 30, tzinfo=timezone.utc)
    empty = build_model(HostSet(), FindingSet(), builtin_lab_roe(), [], [], None, now)
    html_empty = render_html(empty)

    cases = [
        {"id": "parsers.ping.ok.alive", "expected": ping_ok["alive"]},
        {"id": "parsers.ping.ok.received", "expected": ping_ok["received"]},
        {"id": "parsers.ping.ok.rtt_avg_ms", "expected": ping_ok["rtt_avg_ms"]},
        {"id": "parsers.ping.down.alive", "expected": ping_down["alive"]},
        {"id": "parsers.ping.down.loss_pct", "expected": ping_down["loss_pct"]},
        {"id": "parsers.traceroute.hops", "expected": [[h.ttl, h.ip] for h in hops]},
        {"id": "parsers.mtr.hops", "expected": [[h.ttl, h.ip] for h in mtr]},
        {"id": "parsers.nmap.services.host_count", "expected": len(hs.hosts)},
        {"id": "parsers.nmap.services.first.addrs", "expected": hs.hosts[0].addrs},
        {"id": "parsers.nmap.services.first.hostnames", "expected": hs.hosts[0].hostnames},
        {"id": "parsers.nmap.services.port80.product", "expected": next(p.service.product for p in hs.hosts[0].ports if p.number == 80)},
        {"id": "parsers.nmap.services.port80.cpe", "expected": next(p.service.cpe for p in hs.hosts[0].ports if p.number == 80)},
        {"id": "parsers.nmap.xxe.refused", "expected": xxe},
        {"id": "parsers.nmap.billion_laughs.refused", "expected": laughs},
        {"id": "parsers.pdml.packets", "expected": summary.packets},
        {"id": "parsers.pdml.http", "expected": summary.protocols.get("http")},
        {"id": "parsers.pdml.hosts", "expected": summary.hosts},
        {"id": "parsers.pdml.dropped", "expected": summary.out_of_scope_hosts_dropped},
        {"id": "parsers.pdml.capture_hosts", "expected": [h.addrs for h in cap_hosts.hosts]},
        {"id": "cpe.apache.to_23", "expected": parse_cpe("cpe:/a:Apache:http_server:2.4.49").to_23()},
        {"id": "cpe.openssh.banner", "expected": [parse_cpe("cpe:/a:openbsd:openssh:8.9p1").version, parse_cpe("cpe:/a:openbsd:openssh:8.9p1").update]},
        {"id": "cpe.compare.1.10_1.9", "expected": compare_versions("1.10", "1.9")},
        {"id": "cpe.compare.1.0rc1_1.0", "expected": compare_versions("1.0rc1", "1.0")},
        {"id": "cve.finding_id.0001", "expected": finding_id("CVE-2099-0001", "127.0.0.1", 80)},
        {"id": "cve.correlate.ids", "expected": sorted(by)},
        {"id": "cve.correlate.0001.severity", "expected": by["CVE-2099-0001"].severity},
        {"id": "cve.correlate.0001.confidence", "expected": by["CVE-2099-0001"].confidence},
        {"id": "cve.correlate.0002.confidence", "expected": by["CVE-2099-0002"].confidence},
        {"id": "cve.correlate.0001.id", "expected": by["CVE-2099-0001"].id},
        {"id": "nvd.widget.pagination.count", "expected": len(widget)},
        {"id": "msf.default_disabled", "expected": msf_disabled},
        {"id": "lab.default_routes", "expected": default_routes(route)},
        {"id": "report.empty.findings", "expected": empty["summary"]["findings"]},
        {"id": "report.empty.html_no_findings", "expected": "No findings." in html_empty},
        {"id": "report.empty.chicago", "expected": "Fri Dec 04, 2026 10:30 PM CST" in html_empty},
    ]
    doc = {
        "source_commit": commit,
        "modules": [
            "recon.parsers",
            "recon.glyphs",
            "cve.cpe",
            "cve.match",
            "cve.correlate",
            "cve.nvdsvc",
            "cve.glyphs",
            "nvd",
            "engine",
            "report",
            "report_glyph",
            "lab",
            "toolbox",
            "use",
            "cli",
            "msf",
        ],
        "cases": cases,
    }
    (out_dir / "step2.json").write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n")
    print(f"wrote {out_dir / 'step2.json'} from {commit}")


if __name__ == "__main__":
    main()
