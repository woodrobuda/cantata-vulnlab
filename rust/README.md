# cantata-vulnlab Rust (Step 1)

Copyright 2026 Roy Woods. Licensed under the Apache License, Version 2.0.
See the repository [LICENSE](../LICENSE) and [NOTICE](../NOTICE).

This crate is the Step 1 port of the frozen Python reference under `src/` and
`tests/`. It implements the fail-closed governance foundation only:

`schema`, `config`, `scope`, `netpolicy`, `redact`, `ratelimit`, `audit`,
`store`, `gate`, `guarded`, `validate`, `registry`, `runtime`.

Parsers, NVD/CPE correlation, CLI, reports, and AI are out of scope for this
step. The exploit gate verifies Ed25519 approval tokens offline; there is no
Metasploit transport and no live network client.

AUTHORIZED AND RESPONSIBLE USE ONLY. Lab-only by default (localhost).

## Test

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo run --bin cantata-vulnlab-parity -- --check
```

Goldens under `goldens/` were captured from the frozen Python modules.
`SOURCE_COMMIT` records that reference commit.
