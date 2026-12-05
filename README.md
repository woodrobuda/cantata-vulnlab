# cantata-vulnlab (PRIVATE)

Copyright 2026 Roy Woods. Private lab tool; no public release, no remote, no marketing.

A vulnerability-analysis toolbox for Cantata dataflow workspaces, written for a
CEH/CISSP-style assessment workflow. **Analysis and isolated-lab use only.**
Scope and plan: `/workspace/plans/vuln-analysis/SCOPE.md`.

Status: **phases 0-3 built and tested offline** (see "Layout"). Nothing here has ever scanned a network:
tests use mocks, loopback fixtures and synthetic NVD JSON (fake IDs `CVE-2099-*`).
Phases 4+ (OpenVAS, Scapy, topology, UI, PDF) are not built. Metasploit is stubbed only.

## Safety model (fail closed)

1. **Deny-all network by default.** `NetworkPolicy` allows only `localhost`,
   `127.0.0.0/8`, `::1`. Extra entries must be loopback/private (RFC 1918 / ULA) lab
   ranges; anything that covers public address space is rejected at config time.
   Hostnames other than `localhost` are refused (no DNS lookups are made).
2. **Signed exploit gate.** Any exploit-class action needs an `ApprovalToken`
   signed with Roy's Ed25519 key. The token binds module + args + RHOSTS + scope id,
   expires within 60 minutes, and is single use (nonce store). With no configured
   public key the gate refuses everything.
3. **Key custody.** Roy generates the keypair **off this box** (see
   `docs/GATE.md`). Only the *public* key file is configured here, via
   `VULNLAB_GATE_PUBKEY`. The private key is never on this box.
4. **msfrpcd client is a stub.** It is disabled unless `VULNLAB_LAB_URL` points at
   localhost (e.g. an SSH tunnel to Roy's disposable lab VM) **and** a gate token
   verifies. It has no real transport yet. Metasploit is not installed on this box.
5. **NVD client is a stub.** The API key is read from `NVD_API_KEY` or
   `/workspace/secrets/nvd-api-key.txt` and held in a redacting wrapper. Live NVD
   access is off by default (`VULNLAB_NVD_LIVE=1` required); tests mock HTTP.
6. **No secrets in logs.** A redaction filter scrubs registered secret values and
   common key patterns.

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
| `lab`, `lab/` | lab isolation check; Docker Compose skeleton (not run here) |

`khoros-cantata-python` is used read-only: `scripts/vendor_khoros.sh` snapshots commit a9ba65c into `.deps/` via
`git archive`; the source repo is never written to.

CLI: `vulnlab audit verify <log> [--anchor seq:hash]`, `vulnlab lab-check`, `vulnlab key-status`.

## Running tests (offline)

    uv venv .venv && uv pip install -e '.[dev]' --python .venv/bin/python
    .venv/bin/python -m pytest

Tests open no sockets (a conftest guard fails any non-loopback connect).

## Waiting on Roy

- Disposable lab VM reachable (e.g. via localhost tunnel) and `VULNLAB_LAB_URL`.
- Roy's public signing key file path (`VULNLAB_GATE_PUBKEY`).
