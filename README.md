# cantata-vulnlab

Copyright 2026 Roy Woods. Licensed under the Apache License, Version 2.0.
See [LICENSE](LICENSE) and [NOTICE](NOTICE).

> **AUTHORIZED AND RESPONSIBLE USE ONLY.** This is offensive security tooling.
> Use it only in a lab you control, or on networks you own or are explicitly
> authorized to assess. Never scan or exploit systems you do not own and are
> not authorized to test. Unauthorized access to computer systems is illegal.
>
> **Lab-only by default.** The built-in rules of engagement allow only
> localhost. A signed rules-of-engagement (ROE) document is required to
> widen scope, and is still capped by a deny-all network policy (no public
> address space from a default config).
>
> **Exploitation is gated.** Metasploit Framework (open source) may be used
> only behind a signed, single-use, time-limited exploit gate. With no
> configured public signing key, every exploit path fails closed.
>
> **Do not commit secrets.** An NVD API key, gate private keys, and lab
> credentials belong in the environment or a mode-600 local file
> (`NVD_API_KEY` / `NVD_API_KEY_FILE`). They must never be added to this
> repository.

This product is not affiliated with, endorsed by, or sponsored by Khoros,
Khoral Research, Inc., the University of New Mexico, or any security-tool
vendor. "Khoros" and "Cantata" are used only to identify the historical
tools this work interoperates with; they may be trademarks of their
respective owners. Metasploit is a trademark of its owner and is used here
only to refer to the open-source Metasploit Framework.

A vulnerability-analysis toolbox for Cantata dataflow workspaces, written for
a CEH/CISSP-style assessment workflow. Analysis and isolated-lab use only.

Status: **phases 0–3 built and tested offline** (see "Layout"). Tests use
mocks, loopback fixtures and synthetic NVD JSON (fake IDs `CVE-2099-*`).
Phases 4+ (OpenVAS, Scapy, topology, UI, PDF) are not built. The Metasploit
client is a stub until you point `VULNLAB_LAB_URL` at localhost (for example
an SSH tunnel to your own isolated lab VM) *and* a signed gate token verifies.

## Safety model (fail closed)

1. **Deny-all network by default.** `NetworkPolicy` allows only `localhost`,
   `127.0.0.0/8`, `::1`. Extra entries must be loopback/private (RFC 1918 / ULA)
   lab ranges; anything that covers public address space is rejected at config
   time. Hostnames other than `localhost` are refused (no DNS lookups are made).
2. **Signed exploit gate.** Any exploit-class action needs an `ApprovalToken`
   signed with the operator's Ed25519 key. The token binds module + args +
   RHOSTS + scope id, expires within 60 minutes, and is single use (nonce
   store). With no configured public key the gate refuses everything. See
   [docs/GATE.md](docs/GATE.md). Generate the keypair **off the machine that
   runs this tool**; configure only the public key, via `VULNLAB_GATE_PUBKEY`.
   The private key must never be stored in this repository or on a shared box.
3. **Signed ROE.** The built-in ROE is loopback-only. A custom ROE must be
   Ed25519-signed (same key as the exploit gate) and is still capped by the
   box-level network policy, so a signed ROE cannot put a public address in
   scope from a default install.
4. **msfrpcd client is a stub in this release.** It is disabled unless
   `VULNLAB_LAB_URL` points at localhost **and** a gate token verifies. It has
   no real transport yet. Do not install or run Metasploit on a shared or
   internet-facing host; use an isolated lab VM.
5. **NVD client.** The API key is read from `NVD_API_KEY` or the file
   `NVD_API_KEY_FILE` (default `~/.config/cantata-vulnlab/nvd-api-key.txt`,
   mode 600) and is held in a redacting wrapper. Live NVD access is off by
   default (`VULNLAB_NVD_LIVE=1` would be required; the live transport is not
   implemented in this build). Tests mock HTTP. **Never commit the key.**
6. **No secrets in logs.** A redaction filter scrubs registered secret values
   and common key patterns. The append-only audit log is hash-chained
   (`vulnlab audit verify`).

The same authorized-use notice is printed by the `vulnlab` CLI and included in
generated JSON/HTML reports.

## Layout

| Module | Purpose |
|---|---|
| `config`, `netpolicy`, `scope` | deny-all policy; signed ROE (capped by box policy); execution-time target checks |
| `gate`, `msf` | Ed25519 exploit gate; msfrpcd client stub |
| `guarded` | `guarded_run`: the only way a tool executes (argv allowlists, no shell, rate limits, audit) |
| `ratelimit`, `audit` | token buckets + concurrency cap; hash-chained append-only audit log |
| `engine`, `registry`, `validate`, `store` | typed ports, async/cancellable glyphs, guarded registry + plugin discovery, pre-run validator, SQLite transport + evidence store |
| `recon/` | parsers (XXE-safe) and glyphs: kscope, kping, ktraceroute (mtr), knmap, kcapture (+PDML), kmerge |
| `cve/` | CPE parsing, NVD config evaluation, cache + rate limiter, correlation, kcve |
| `report`, `report_glyph` | JSON (schema v1) + HTML report, kreport |
| `lab`, `lab/` | lab isolation check; Docker Compose skeleton (run only on *your* isolated machine, never here by default) |

[`khoros-cantata-python`](https://github.com/woodrobuda/khoros-cantata-python)
(Apache-2.0, public, pinned at commit `a9ba65c`) is used as a library. It is
not on PyPI under that name; install it from the public GitHub repository (do
not `pip install khoros-cantata-python` from PyPI). The optional
`scripts/vendor_khoros.sh` can take a read-only snapshot into gitignored
`.deps/` for offline work. That source repo is never written to from here.

CLI: `vulnlab audit verify <log> [--anchor seq:hash]`, `vulnlab lab-check`,
`vulnlab key-status` (prints only `ok` / `missing` / `empty` / `insecure-mode`;
never the key).

The Rust port lives under [`rust/`](rust/). Optional advisory AI is compiled
only with `--features ai` and stays off unless `REPO_AI_ENABLED=1`;
`REPO_AI_DISABLED=1` always wins. See [docs/USER_MANUAL.md](docs/USER_MANUAL.md).

## Setup and tests (offline)

```bash
python3 -m venv .venv
.venv/bin/pip install -e '.[dev]' numpy
./scripts/vendor_khoros.sh   # read-only snapshot of public commit a9ba65c into .deps/
.venv/bin/python -m pytest
```

`pip install "khoros-cantata-python @ git+https://github.com/woodrobuda/khoros-cantata-python.git@a9ba65c"`
is not used: that commit's repo root has extra top-level directories, and
setuptools refuses to build it. The vendor script archives only the
`khoros_cantata` package from the public repository. `.deps/` is gitignored
and is never written back to the upstream repo.

Tests open no sockets (a conftest guard fails any non-loopback connect or DNS
lookup).

## Lab VM and signing key

To go beyond the offline test suite you will need:

- An isolated lab VM you control, reachable via a localhost tunnel, and
  `VULNLAB_LAB_URL` pointing at that localhost URL. Review `lab/docker-compose.yml`
  before first use; `vulnlab lab-check` refuses lab mode if a default route exists.
- Your public signing key path in `VULNLAB_GATE_PUBKEY` (keypair generated
  off-box; private key never stored here).
- A decision to enable live NVD access (not implemented in this build; the
  key, if you request one from NIST, stays in env or a local 600 file).
