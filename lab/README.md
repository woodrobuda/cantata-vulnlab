# Lab skeleton (operator's isolated machine only)

**AUTHORIZED AND RESPONSIBLE USE ONLY.** Run this compose file only on a
machine you control, on an isolated network (`internal: true`, no egress).
Never scan or exploit systems you do not own and are not authorized to test.
Do not start these services on a shared or internet-facing host.

This skeleton is not executed from a default checkout. You will need: a
disposable VM or host with Docker, your public signing key, and a per-run
random `MSF_RPC_PASS` (do not commit it). msfrpcd must be reached through a
localhost tunnel (`VULNLAB_LAB_URL=https://127.0.0.1:55553`); the client
refuses any non-localhost URL. `vulnlab lab-check` refuses lab mode if a
default route exists.

Review the image provenance in `docker-compose.yml` before first use.
Metasploit is a trademark of its owner; this skeleton refers only to the
open-source Metasploit Framework.
