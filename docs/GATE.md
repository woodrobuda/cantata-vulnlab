# Signed exploit gate

Roy generates the keypair on a machine he controls; only the public key reaches this box.

    openssl genpkey -algorithm ed25519 -out vulnlab-gate.key     # keep OFF this box
    openssl pkey -in vulnlab-gate.key -pubout -out vulnlab-gate.pub.pem
    # copy only vulnlab-gate.pub.pem here; set VULNLAB_GATE_PUBKEY=/path/vulnlab-gate.pub.pem

## Token format (JSON)

    {"payload": {"v":1,"module":"exploit/...","args":{...},"rhosts":["127.0.0.1"],
                 "scope_id":"lab-1","nonce":"<random>","issued_at":<unix>,"expires_at":<unix>},
     "signature":"<base64 Ed25519 over canonical JSON of payload>"}

Canonical JSON = `json.dumps(payload, sort_keys=True, separators=(",", ":"))` UTF-8.
Rules: lifetime <= 3600 s, not expired, module/args/rhosts exactly equal to the request,
rhosts inside the network policy, nonce unused (recorded after success).
