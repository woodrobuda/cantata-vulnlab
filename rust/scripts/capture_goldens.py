#!/usr/bin/env python3
# Copyright 2026 Roy Woods
# Licensed under the Apache License, Version 2.0
"""Capture deterministic offline goldens from the frozen Python Step 1 modules."""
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


if __name__ == "__main__":
    main()
