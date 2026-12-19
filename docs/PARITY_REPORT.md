# Parity report (Rust Steps 1–3)

Copyright 2026 Roy Woods. Licensed under the Apache License, Version 2.0.

> **AUTHORIZED AND RESPONSIBLE USE ONLY.** Lab-only. Offline fixtures.

## Result

**0 gap / 0 fail**

Command:

```bash
cd rust
cargo run --bin cantata-vulnlab-parity -- --check
```

Observed output includes `0 gap / 0 fail`. The checker recomputes
deterministic cases from the Rust port and compares them to goldens captured
from the frozen Python reference.

## Reference freeze

| Item | Status |
|---|---|
| `src/` | Unchanged vs `main` (CI job `python-reference-frozen`) |
| `tests/` | Unchanged vs `main` |
| `LICENSE` | Unchanged vs `main` |
| `NOTICE` | Unchanged vs `main` |
| Golden `SOURCE_COMMIT` | `d5da4aee17209a495fce657361dc8b7c8d059e69` |

## Step 1 — governance foundation

Ported and covered by `rust/goldens/step1.json` plus
`rust/tests/step1_governance.rs`:

- record schema and severity bands
- deny-all network policy (loopback only; public and DNS names refused)
- built-in loopback ROE and signed ROE verification
- secret redaction
- hash-chained audit log (append, verify, tamper, truncation anchor)
- SQLite store / evidence content addressing
- Ed25519 exploit gate fail-closed and replay refusal
- `guarded_run` allowlists (parity cases; tests inject a fake runner)
- registry / validator fail-closed behavior

Step 1 parity: **0 gap / 0 fail**.

## Step 2 — parsers, NVD/CPE, reports, CLI, stubbed msf

Ported and covered by `rust/goldens/step2.json` plus
`rust/tests/step2_core.rs`:

- XXE-safe nmap XML, ping, traceroute, mtr JSON, PDML
- CPE parse/compare and NVD configuration evaluation
- offline correlation against synthetic `CVE-2099-*` fixtures
- JSON/HTML report rendering
- CLI: `audit verify`, `lab-check`, `key-status`
- msfrpcd stub: no transport; grant required
- M3 offline pipeline (scope → parse → correlate → report)

Step 2 parity: **0 gap / 0 fail**.

## Step 3 — optional AI, manuals, supply-chain checks

Step 3 does **not** change Python goldens. The frozen reference has no AI
layer. Combined Step 1 + Step 2 parity remains **0 gap / 0 fail**.

Additive Step 3 coverage (`rust/tests/step3_ai.rs`, `--features ai`):

| Check | Result |
|---|---|
| AI disabled by default | pass |
| `REPO_AI_DISABLED=1` wins over `REPO_AI_ENABLED=1` | pass |
| Mock/offline findings summary | pass |
| Mock/offline refusal explainer (policy, ROE, gate) | pass |
| Mock/offline audit-log narration | pass |
| Mock/offline draft report narrative | pass |
| MCP read tools over store/reports/correlations/policy/audit | pass |
| Forbidden MCP actions refused (`start_scan`, `msf`, `gate_bypass`) | pass |
| Static scan of AI sources (no subprocess/gate/msf/guarded_run) | pass |
| Non-loopback AI endpoint and web bind refused | pass |
| Zero outbound AI connects in tests | pass |
| Web UI shows authorized-use / lab-only notice | pass |

## Combined status

| Surface | Gap | Fail |
|---|---|---|
| Step 1 goldens | 0 | 0 |
| Step 2 goldens | 0 | 0 |
| Step 3 AI (additive, not a Python golden surface) | 0 | 0 |
| **Full Step 1–3** | **0** | **0** |
