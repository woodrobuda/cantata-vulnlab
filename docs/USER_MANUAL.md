# cantata-vulnlab user manual

Copyright 2026 Roy Woods. Licensed under the Apache License, Version 2.0.
See [LICENSE](../LICENSE) and [NOTICE](../NOTICE).

> **AUTHORIZED AND RESPONSIBLE USE ONLY.** This is offensive security tooling.
> Use it only in a lab you control, or on networks you own or are explicitly
> authorized to assess. Never scan or exploit systems you do not own and are
> not authorized to test. Unauthorized access to computer systems is illegal.
>
> **Lab-only by default.** The built-in rules of engagement allow only
> localhost. A signed rules-of-engagement (ROE) document is required to
> widen scope, and is still capped by a deny-all network policy.
>
> **Exploitation is gated.** Metasploit Framework (open source) may be used
> only behind a signed, single-use, time-limited exploit gate. With no
> configured public signing key, every exploit path fails closed.
>
> **Optional AI is advisory, read-only, and off by default.**

This product is not affiliated with, endorsed by, or sponsored by Khoros,
Khoral Research, Inc., the University of New Mexico, or any security-tool
vendor.

The Python tree under `src/` and `tests/` is the frozen reference
implementation. The Rust crate under `rust/` is the port. Both print the
same authorized-use notice.

## Roles

| Role | What you do | What you must not do |
|---|---|---|
| Lab operator | Run offline helpers, review stored findings, keep the machine isolated | Scan public address space, commit secrets, enable live NVD or Metasploit on a shared host |
| Reviewer | Approve or reject draft report narratives and finding summaries | Treat AI text as an approved report |
| Auditor | Verify the hash-chained audit log and read refusal records | Rewrite audit history or weaken a fail-closed rail |
| Lab admin | Configure the public gate key, ROE, and optional loopback AI endpoint | Store the gate private key on the tool host or in this repository |

## Safety rails (always on)

1. **Deny-all network by default.** Only `localhost`, `127.0.0.0/8`, and `::1`
   are allowed. Extra entries must be loopback or private lab ranges. Public
   address space is rejected at config time. Hostnames other than `localhost`
   are refused; no DNS lookups are made.
2. **Signed ROE.** The built-in ROE is loopback-only. A custom ROE must be
   Ed25519-signed and is still capped by the box-level network policy.
3. **Signed exploit gate.** Exploit-class actions need a single-use,
   time-limited `ApprovalToken`. With no public key, every exploit path fails
   closed. See [GATE.md](GATE.md).
4. **msfrpcd is a stub.** It stays disabled unless `VULNLAB_LAB_URL` points at
   localhost **and** a gate token verifies. There is no real transport in this
   build.
5. **NVD key hygiene.** Read the key from `NVD_API_KEY` or a mode-600 file.
   Live NVD access is off. Never commit the key.
6. **Hash-chained audit log.** `cantata-vulnlab audit verify <log>` (Rust) or
   `vulnlab audit verify <log>` (Python) detects tampering.

## Workflows

### Offline verification (no lab VM)

Python reference:

```bash
python3 -m venv .venv
.venv/bin/pip install -e '.[dev]' numpy
./scripts/vendor_khoros.sh
.venv/bin/python -m pytest
```

Rust port:

```bash
cd rust
cargo test --all-features
cargo run --bin cantata-vulnlab -- audit verify /path/to/audit.jsonl
cargo run --bin cantata-vulnlab -- lab-check
cargo run --bin cantata-vulnlab -- key-status
```

`lab-check` refuses if the machine has a default route. `key-status` prints
only `ok` / `missing` / `empty` / `insecure-mode`.

### Review stored lab findings

After an authorized lab run has written findings into the local store:

1. Confirm `lab-check` still reports isolation if you are about to do any
   further lab work.
2. Open the JSON/HTML report. Every finding carries a confidence score and
   must be validated before action.
3. Optionally enable the advisory AI layer (below) to group findings. A
   reviewer still decides what goes into the final report.

### Explain a refusal

If network policy, ROE, or the signed gate refuses an action:

1. Read the CLI or audit-log reason. The rail stays in force.
2. Do **not** retry by widening policy to public space, forging a token, or
   skipping the gate.
3. Optionally ask the refusal explainer (AI, if enabled) to describe which
   rail fired. The explainer cannot authorize the refused action.

### Audit review

1. Copy the audit JSONL off the tool host if you need a long-term record.
2. Run `audit verify`, optionally with `--anchor seq:hash` from a previously
   recorded head.
3. Optionally ask the audit-log narrator (AI, if enabled) for a read-only
   summary. Narration never appends to or rewrites the log.

## Optional AI layer (disabled by default)

The AI layer exists only in the Rust crate, and only when **both** of these
are true:

1. The binary was built with `--features ai`.
2. The process environment has `REPO_AI_ENABLED=1`.

`REPO_AI_DISABLED=1` **always wins**, even if `REPO_AI_ENABLED=1` is also set.
A default build, a default environment, and CI all leave AI off.

```bash
cd rust
# Off: default build
cargo run --bin cantata-vulnlab -- key-status

# Still off: feature compiled, runtime flag missing
cargo run --features ai --bin cantata-vulnlab -- ai status

# On, advisory and read-only, mock/offline (no outbound network)
REPO_AI_ENABLED=1 REPO_AI_MOCK=1 \
  cargo run --features ai --bin cantata-vulnlab -- ai summarize-findings

# Force off again
REPO_AI_ENABLED=1 REPO_AI_DISABLED=1 \
  cargo run --features ai --bin cantata-vulnlab -- ai summarize-findings
```

### What AI may do

All four product features read stored lab data only:

1. **Findings summary** — group and prioritize stored findings with CVE/CPE
   context.
2. **Refusal explainer** — explain why network policy, ROE, or the signed
   gate refused an action, without weakening any rail.
3. **Audit-log narration** — summarize a hash-chained transcript for review.
4. **Draft report narrative** — produce draft text that a reviewer must
   approve before use.

MCP tools are read-only over stored findings, JSON/HTML reports, NVD/CPE
correlation results already in the store, policy/ROE decisions, and audit-log
entries.

### What AI must never do

No AI tool or endpoint may start a scan, spawn a subprocess, invoke
Metasploit, perform a network action, or touch or bypass the signed gate.
Live model calls, when you opt in, are limited to a loopback
OpenAI-compatible endpoint (`REPO_AI_BASE_URL=http://127.0.0.1:...`). Public
hosts are refused. Tests and CI use mock responses and make zero outbound
network calls.

### Local web chat UI

```bash
REPO_AI_ENABLED=1 REPO_AI_MOCK=1 \
  cargo run --features ai --bin cantata-vulnlab -- ai web
```

The UI binds to loopback only (default `127.0.0.1:8787`) and shows the
authorized-use / lab-only notice. It cannot start a scan.

### MCP stdio server

```bash
REPO_AI_ENABLED=1 REPO_AI_MOCK=1 \
  cargo run --features ai --bin cantata-vulnlab -- mcp
```

Send JSON-RPC `initialize`, `tools/list`, and `tools/call` on stdin. Tools
that would scan, spawn, or touch the gate are refused.

## Secrets

Do not commit:

- NVD API keys
- gate private keys or `.pem` / `.key` files
- lab credentials
- `REPO_AI_API_KEY`

Keep secrets in the environment or a mode-600 local file.

## Lab VM

To go beyond the offline test suite you need an isolated lab VM you control,
reachable via a localhost tunnel, `VULNLAB_LAB_URL` pointing at that localhost
URL, and your public signing key in `VULNLAB_GATE_PUBKEY`. Generate the
keypair off the machine that runs this tool. See the repository README and
[GATE.md](GATE.md).
