# Lab skeleton (Roy's machine only)

Not executed here. Needs from Roy: a disposable VM/host with Docker, the public signing key, a per-run random
`MSF_RPC_PASS`. msfrpcd must be reached through a localhost tunnel (`VULNLAB_LAB_URL=https://127.0.0.1:55553`);
the client refuses any non-localhost URL. `vulnlab lab-check` refuses lab mode if a default route exists.
