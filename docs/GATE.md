# Signed exploit gate

**AUTHORIZED AND RESPONSIBLE USE ONLY.** Exploitation is allowed only against
a lab you control, or systems you own or are explicitly authorized to test,
and only after a signed, single-use, time-limited approval token verifies.
With no configured public key, every exploit path fails closed.

The operator generates the keypair on a machine they control; only the
public key is configured on the machine that runs this tool.

    openssl genpkey -algorithm ed25519 -out vulnlab-gate.key     # keep OFF the tool host
    openssl pkey -in vulnlab-gate.key -pubout -out vulnlab-gate.pub.pem
    # copy only vulnlab-gate.pub.pem to the tool host
    # set VULNLAB_GATE_PUBKEY=/path/vulnlab-gate.pub.pem

Never commit the private key, a `.key` / `.pem` private file, or a signing
token. `.gitignore` already ignores `*.key` and `*.pem`.

## Token format (JSON)

    {"payload": {"v":1,"module":"exploit/...","args":{...},"rhosts":["127.0.0.1"],
                 "scope_id":"lab-1","nonce":"<random>","issued_at":<unix>,"expires_at":<unix>},
     "signature":"<base64 Ed25519 over canonical JSON of payload>"}

Canonical JSON = `json.dumps(payload, sort_keys=True, separators=(",", ":"))` UTF-8.
Rules: lifetime <= 3600 s, not expired, module/args/rhosts exactly equal to the request,
rhosts inside the network policy, nonce unused (recorded after success).
