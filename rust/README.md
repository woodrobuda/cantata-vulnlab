# cantata-vulnlab Rust (Step 2)

Copyright 2026 Roy Woods. Licensed under the Apache License, Version 2.0.
See the repository [LICENSE](../LICENSE) and [NOTICE](../NOTICE).

This crate is the Step 2 port of the frozen Python reference under `src/` and
`tests/`. It implements the fail-closed governance foundation from Step 1 plus:

- recon parsers and glyphs (`recon/parsers`, `recon/glyphs`), including XXE-safe XML
- NVD/CPE correlation (`cve/*`, `nvd`) on offline fixtures only
- engine wiring, JSON/HTML reports, lab isolation check, toolbox registry
- stubbed `msf` client (no real Metasploit transport)
- `cantata-vulnlab` CLI (`audit verify`, `lab-check`, `key-status`)

The optional AI layer and full manuals are out of scope for this step.
The NVD API key is never printed, logged, or committed. Live NVD access stays
disabled. AUTHORIZED AND RESPONSIBLE USE ONLY. Lab-only by default (localhost).

## Test

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo run --bin cantata-vulnlab-parity -- --check
```

Goldens under `goldens/` were captured from the frozen Python modules.
`SOURCE_COMMIT` records that reference commit.
