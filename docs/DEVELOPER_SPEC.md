# cantata-vulnlab developer specification

Copyright 2026 Roy Woods. Licensed under the Apache License, Version 2.0.

> **AUTHORIZED AND RESPONSIBLE USE ONLY.** Lab-only by default. Fail closed.

## Purpose

This repository contains:

- a frozen Python reference under `src/` and `tests/`
- a Rust port under `rust/`
- governance docs under `docs/`

Python `src/`, `tests/`, `LICENSE`, and `NOTICE` stay unchanged. New Rust and
doc files carry `Copyright 2026 Roy Woods`.

## Crate layout

| Path | Role |
|---|---|
| `rust/src/schema.rs` … `runtime.rs` | Step 1 governance |
| `rust/src/recon/`, `cve/`, `nvd.rs`, `report.rs`, `cli.rs`, `msf.rs` | Step 2 core |
| `rust/src/ai/` | Step 3 optional advisory AI (`--features ai`) |
| `rust/src/bin/cantata-vulnlab.rs` | CLI |
| `rust/src/bin/cantata-vulnlab-parity.rs` | Golden parity checker |
| `rust/goldens/` | Deterministic Python captures |
| `rust/deny.toml` | `cargo deny` policy |

## Fail-closed invariants

- Default `NetworkPolicy` allows only loopback.
- Built-in ROE is loopback-only; signed ROE is capped by box policy.
- Exploit gate refuses everything without a configured public key.
- `msf` has no real transport.
- NVD live transport is not implemented; tests mock HTTP.
- Audit log is append-only and hash-chained.
- Secrets are redacted and never committed.

## Optional AI layer

Compile flag: `--features ai` (off in the default feature set).

Runtime flags:

| Variable | Effect |
|---|---|
| `REPO_AI_ENABLED=1` | Opt in at runtime |
| `REPO_AI_DISABLED=1` | Always wins; AI stays off |
| `REPO_AI_MOCK=1` | Deterministic mock client; no network |
| `REPO_AI_BASE_URL` | Loopback OpenAI-compatible HTTP endpoint |
| `REPO_AI_API_KEY` | Optional bearer token for the loopback endpoint |
| `REPO_AI_MODEL` | Model name sent to the endpoint |
| `REPO_AI_STORE` / `REPO_AI_REPORTS` / `REPO_AI_AUDIT` | Read-only data paths |
| `REPO_AI_WEB_BIND` | Loopback `host:port` for the chat UI |

Enablement:

```
runtime_on = compiled(ai) AND REPO_AI_ENABLED=1 AND REPO_AI_DISABLED!=1
```

### Hard safety boundary

AI modules must not:

- start a scan
- spawn a subprocess (`std::process`, `Command`)
- invoke `MsfRpcClient` or Metasploit
- call `guarded_run`, `ExploitGate`, `mint_token`, or `require_grant`
- open non-loopback sockets
- bind the chat UI on a non-loopback address

`rust/src/ai/client.rs` may open a loopback `TcpStream` only after the URL
host is proven loopback (literal IP or `localhost`; no DNS for other names).
`rust/src/ai/web.rs` may bind a loopback `TcpListener` only.

Static tests scan `rust/src/ai/*.rs` for forbidden primitives. Runtime tests
assert MCP tool names, refuse `start_scan` / `msf` / `gate_bypass`, and
confirm `outbound_attempts() == 0`.

### MCP

Stdio JSON-RPC (`cantata-vulnlab mcp`). Methods: `initialize`, `tools/list`,
`tools/call`, `ping`. Tools are read-only over the store, reports,
correlations, policy decisions, and audit log, plus the four advisory
features.

### Four features

Implemented in `rust/src/ai/features.rs`:

1. `summarize_findings`
2. `explain_refusal`
3. `narrate_audit`
4. `draft_report_narrative` (draft; reviewer approves text)

Each feature requires runtime enablement, builds a local summary from stored
data, then asks the advisory client (mock, local echo, or loopback
OpenAI-compatible) for narrative text. System prompt forbids recommending
scans, exploits, or rail bypass.

### Tests

`rust/tests/step3_ai.rs` is compiled only with `--features ai` and covers:

- disabled by default
- `REPO_AI_DISABLED=1` precedence
- offline/mock responses for all four features
- MCP read tools
- static and runtime assertions for no scan/subprocess/gate/network access
- web UI authorized-use notice

CI runs `cargo test --all-features`, so these tests execute with mock/offline
fixtures and zero outbound network calls.

## Parity

`cantata-vulnlab-parity --check` recomputes Step 1 and Step 2 goldens and
prints `0 gap / 0 fail` on success. Step 3 AI is additive and is not a Python
parity surface; the frozen Python reference has no AI layer.

## CI (`rust` job)

1. `cargo fmt --check`
2. `cargo clippy --all-targets --all-features -- -D warnings`
3. `cargo test --all-features`
4. `cantata-vulnlab-parity --check`
5. `cargo audit`
6. `cargo deny check`

The `python-reference-frozen` job fails if `src/`, `tests/`, `LICENSE`, or
`NOTICE` change.

## Local commands

```bash
cd rust
cargo fmt --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-features
cargo run --bin cantata-vulnlab-parity -- --check
cargo audit
cargo deny check
```
