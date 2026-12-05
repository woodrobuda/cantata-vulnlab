import json
import time

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from cantata_vulnlab.config import Config
from cantata_vulnlab.gate import ExploitGate, GateError, Grant, require_grant

REQ = dict(module="exploit/unix/test/x", args={"RHOSTS": "127.0.0.1"}, rhosts=["127.0.0.1"], scope_id="lab-1")


def test_fails_closed_without_configured_key(tmp_path, mint):
    g = ExploitGate(Config(state_dir=tmp_path))
    with pytest.raises(GateError, match="no signing public key"):
        g.authorize(mint(), **REQ)


def test_fails_closed_with_missing_or_garbage_key(tmp_path, mint):
    for p in (tmp_path / "absent.pem",):
        with pytest.raises(GateError):
            ExploitGate(Config(gate_pubkey_path=p, state_dir=tmp_path)).authorize(mint(), **REQ)
    bad = tmp_path / "bad.pem"
    bad.write_text("not a key")
    with pytest.raises(GateError):
        ExploitGate(Config(gate_pubkey_path=bad, state_dir=tmp_path)).authorize(mint(), **REQ)


def test_valid_token_yields_grant(cfg, mint):
    grant = ExploitGate(cfg).authorize(mint(), **REQ)
    assert isinstance(grant, Grant) and grant.matches(REQ["module"], REQ["args"], REQ["rhosts"])
    require_grant(grant, REQ["module"], REQ["args"], REQ["rhosts"])


def test_missing_token(cfg):
    with pytest.raises(GateError):
        ExploitGate(cfg).authorize(None, **REQ)


def test_json_string_token_ok(cfg, mint):
    assert ExploitGate(cfg).authorize(json.dumps(mint()), **REQ)


def test_wrong_signing_key_rejected(cfg, mint):
    with pytest.raises(GateError, match="bad signature"):
        ExploitGate(cfg).authorize(mint(sign_with=Ed25519PrivateKey.generate()), **REQ)


def test_tampered_payload_rejected(cfg, mint):
    t = mint()
    t["payload"]["module"] = "exploit/unix/other/y"
    with pytest.raises(GateError, match="bad signature"):
        ExploitGate(cfg).authorize(t, **{**REQ, "module": "exploit/unix/other/y"})


@pytest.mark.parametrize("over", [
    dict(module="exploit/unix/other/y"),
    dict(args={"RHOSTS": "127.0.0.1", "EXTRA": 1}),
    dict(scope_id="other-scope"),
    dict(rhosts=["127.0.0.2"]),
])
def test_token_must_match_exact_request(cfg, mint, over):
    with pytest.raises(GateError):
        ExploitGate(cfg).authorize(mint(**over), **REQ)


def test_expired_rejected(cfg, mint):
    t = mint(iat=time.time() - 1000, exp=time.time() - 10)
    with pytest.raises(GateError, match="expired"):
        ExploitGate(cfg).authorize(t, **REQ)


def test_lifetime_over_60_min_rejected(cfg, mint):
    with pytest.raises(GateError, match="lifetime"):
        ExploitGate(cfg).authorize(mint(life=3601), **REQ)


def test_future_issued_rejected(cfg, mint):
    with pytest.raises(GateError, match="future"):
        ExploitGate(cfg).authorize(mint(iat=time.time() + 600), **REQ)


def test_replay_rejected(cfg, mint):
    g = ExploitGate(cfg)
    t = mint()
    g.authorize(t, **REQ)
    with pytest.raises(GateError, match="replay"):
        g.authorize(t, **REQ)


def test_failed_attempt_does_not_burn_nonce(cfg, mint):
    g = ExploitGate(cfg)
    with pytest.raises(GateError):
        g.authorize(mint(), **{**REQ, "module": "exploit/other"})
    assert g.authorize(mint(), **REQ)


def test_non_localhost_target_refused_even_if_signed(cfg, mint):
    req = dict(module="exploit/x", args={"RHOSTS": "8.8.8.8"}, rhosts=["8.8.8.8"], scope_id="lab-1")
    with pytest.raises(GateError, match="network policy"):
        ExploitGate(cfg).authorize(mint(module="exploit/x", args=req["args"], rhosts=("8.8.8.8",)), **req)


def test_short_nonce_and_bad_fields_rejected(cfg, mint):
    with pytest.raises(GateError):
        ExploitGate(cfg).authorize(mint(nonce="short"), **REQ)
    t = mint()
    t["payload"]["extra"] = 1
    with pytest.raises(GateError):
        ExploitGate(cfg).authorize(t, **REQ)
    with pytest.raises(GateError):
        ExploitGate(cfg).authorize({"payload": {}, "signature": "x"}, **REQ)
    with pytest.raises(GateError):
        ExploitGate(cfg).authorize("not json", **REQ)


def test_grant_not_forgeable():
    with pytest.raises(GateError):
        Grant("m", "h", ("127.0.0.1",), "s", "n")
    with pytest.raises(GateError):
        Grant("m", "h", ("127.0.0.1",), "s", "n", _key=object())


def test_require_grant_rejects_none_and_mismatch(cfg, mint):
    with pytest.raises(GateError):
        require_grant(None, REQ["module"], REQ["args"], REQ["rhosts"])
    grant = ExploitGate(cfg).authorize(mint(), **REQ)
    with pytest.raises(GateError):
        require_grant(grant, "exploit/other", REQ["args"], REQ["rhosts"])
