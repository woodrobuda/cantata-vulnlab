# Security scan and supply-chain posture

Copyright 2026 Roy Woods. Licensed under the Apache License, Version 2.0.

> **AUTHORIZED AND RESPONSIBLE USE ONLY.** Lab-only by default. Fail closed.

## Offline-only posture

- Python tests open no sockets (conftest guard fails any non-loopback connect
  or DNS lookup).
- Rust tests use fixtures, fake runners, and mock NVD transports.
- Live NVD access is off (`VULNLAB_NVD_LIVE` is not implemented as a real
  transport in this build).
- Metasploit client is a stub with no real transport.
- Optional AI is off by default. Tests set `REPO_AI_MOCK=1` and never call a
  public model endpoint. Live AI, if an operator opts in, is loopback HTTP
  only.
- CI (`cargo test --all-features`) makes zero outbound AI network calls.

## Fail-closed rails

| Rail | Default | Failure mode |
|---|---|---|
| Network policy | loopback only | public CIDR rejected at config; hostnames other than localhost refused |
| ROE | built-in loopback | unsigned/invalid ROE refused; signed ROE still capped by box policy |
| Exploit gate | no public key | every exploit path refused |
| msfrpcd | stub, no transport | disabled unless localhost lab URL **and** valid grant |
| NVD key | missing is allowed | live query refused; key never printed |
| Audit log | hash chain | verify fails on tamper, gap, or truncation |
| AI | compiled off / runtime off | `REPO_AI_DISABLED=1` wins; non-loopback endpoint refused |

AI cannot start a scan, spawn a subprocess, invoke `msf`, perform a network
action, or touch/bypass the signed gate. MCP tools are read-only.

## Secret hygiene

Never commit:

- `NVD_API_KEY` or `NVD_API_KEY_FILE` contents
- gate private keys (`*.key`, `*.pem`; fixtures allow only `tests/fixtures/*.pub.pem`)
- lab credentials
- `REPO_AI_API_KEY`

`.gitignore` already ignores `*.key`, `*.pem`, `secrets/`, `.env`, and
`state/`. The CLI `key-status` prints only a status word. Audit and logs
redact registered secrets and sensitive keys (`password`, `token`, `api_key`,
`signature`, `private_key`, …).

## `cargo audit`

CI installs `cargo-audit` and runs `cargo audit` in the `rust` job against
`rust/Cargo.lock`. The lockfile is the supply-chain pin. A yanked or
vulnerable crate fails the job.

This Step 3 branch upgraded `ed25519-dalek` to 3.0 (pulling patched
`curve25519-dalek` 5.1) and `rusqlite` to 0.41 (patched bundled SQLite) so
RUSTSEC-2026-0620 and RUSTSEC-2026-0459 no longer apply. `cargo audit` still
reports unmaintained warnings for `chrono` / `chrono-tz` (RUSTSEC-2026-0543,
RUSTSEC-2026-0555); those crates stay because report timestamps must match
the frozen Python reference. `cargo deny` ignores those unmaintained IDs
with the same reason.

Local:

```bash
cd rust
cargo audit
```

## `cargo deny check`

Policy lives in `rust/deny.toml`:

- advisories: yanked crates denied
- licenses: allow-list of Apache-2.0, MIT, BSD, ISC, Zlib, Unicode, Unlicense,
  LLVM-exception, and the target-specific `r-efi` LGPL-2.1-or-later option
- sources: unknown registries and git sources denied
- bans: duplicate versions warned

CI runs `cargo deny check` in the `rust` job.

Local:

```bash
cd rust
cargo deny check
```

## Static and runtime AI assertions

- `static_scan_ai_sources` rejects `std::process`, `Command::new`,
  `guarded_run`, `MsfRpcClient`, `ExploitGate`, `mint_token`,
  `require_grant`, and `UdpSocket` in AI modules.
- TCP connect is allowed only in the loopback AI client; listen is allowed
  only in the loopback chat UI.
- Runtime tests refuse scan/msf/gate tool names and assert no outbound AI
  connects.

## Python reference freeze

CI job `python-reference-frozen` runs
`git diff --exit-code <base> -- src tests LICENSE NOTICE`.

## What this scan does not claim

This document records the repository's offline test posture and the
`cargo audit` / `cargo deny` gates. It is not a penetration test of a live
lab, and it does not authorize scanning any system.
