# cantata-vulnlab Rust

Copyright 2026 Roy Woods. Licensed under the Apache License, Version 2.0.
See the repository [LICENSE](../LICENSE) and [NOTICE](../NOTICE).

This crate is the Rust port of the frozen Python reference under `src/` and
`tests/`. It implements:

- Step 1 fail-closed governance: schema, config, scope, netpolicy, redact,
  ratelimit, audit, store, gate, guarded, validate, registry, runtime
- Step 2 recon parsers and glyphs, NVD/CPE correlation on offline fixtures,
  engine wiring, JSON/HTML reports, lab isolation check, stubbed `msf`, and
  the `cantata-vulnlab` CLI
- Step 3 optional advisory AI (`--features ai`), off by default

The NVD API key is never printed, logged, or committed. Live NVD access stays
disabled. AUTHORIZED AND RESPONSIBLE USE ONLY. Lab-only by default (localhost).

## Optional AI (disabled by default)

The AI layer is compiled only with `--features ai` and stays off unless
`REPO_AI_ENABLED=1`. `REPO_AI_DISABLED=1` always wins. It is advisory and
read-only: it cannot start a scan, spawn a subprocess, invoke Metasploit,
perform a network action, or touch the signed exploit gate.

```bash
# still off unless both the feature and the env flag are set
cargo build --features ai
REPO_AI_ENABLED=1 REPO_AI_MOCK=1 cargo run --features ai --bin cantata-vulnlab -- ai status
```

See [docs/USER_MANUAL.md](../docs/USER_MANUAL.md) and
[docs/DEVELOPER_SPEC.md](../docs/DEVELOPER_SPEC.md).

## Test

```bash
cargo fmt --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-features
cargo run --bin cantata-vulnlab-parity -- --check
cargo audit
cargo deny check
```

Goldens under `goldens/` were captured from the frozen Python modules.
`SOURCE_COMMIT` records that reference commit.
