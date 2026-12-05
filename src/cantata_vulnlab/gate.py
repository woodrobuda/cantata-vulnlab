"""Signed exploit gate (fail closed).

Roy generates an Ed25519 keypair OFF this box and signs approval tokens there. Only the
public key file is configured here (VULNLAB_GATE_PUBKEY). Every exploit-class helper must
call ``require_grant`` / take a ``Grant``; a Grant can only be minted by ``ExploitGate.authorize``.
"""
from __future__ import annotations

import base64
import hashlib
import json
import logging
import os
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .config import Config
from .netpolicy import PolicyError

from .redact import install_log_redaction

install_log_redaction()
log = logging.getLogger("cantata_vulnlab.gate")

MAX_LIFETIME_S = 3600
CLOCK_SKEW_S = 30
TOKEN_VERSION = 1
_MINT = object()


class GateError(Exception):
    """Any refusal. The gate never returns a falsey 'maybe'; it raises."""


def canonical(payload: Mapping[str, Any]) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def request_binding(module: str, args: Mapping[str, Any], rhosts: list[str], scope_id: str) -> dict:
    return {"module": module, "args": dict(args), "rhosts": sorted(rhosts), "scope_id": scope_id}


@dataclass(frozen=True)
class Grant:
    """Proof that the gate passed for exactly this module/args/rhosts. Not constructible directly."""
    module: str
    args_sha256: str
    rhosts: tuple
    scope_id: str
    nonce_sha256: str
    _key: object = None

    def __post_init__(self):
        if self._key is not _MINT:
            raise GateError("Grant can only be issued by ExploitGate.authorize")

    def matches(self, module: str, args: Mapping[str, Any], rhosts: list[str]) -> bool:
        return (module == self.module
                and hashlib.sha256(canonical(dict(args))).hexdigest() == self.args_sha256
                and tuple(sorted(rhosts)) == self.rhosts)


def load_public_key(path: Path | None) -> Ed25519PublicKey:
    if path is None:
        raise GateError("no signing public key configured (VULNLAB_GATE_PUBKEY): exploit paths are closed")
    try:
        data = Path(path).read_bytes()
        key = serialization.load_pem_public_key(data)
    except Exception as exc:  # unreadable, malformed, wrong type: all refuse
        raise GateError(f"public key unusable: {type(exc).__name__}") from None
    if not isinstance(key, Ed25519PublicKey):
        raise GateError("public key is not Ed25519")
    return key


class ExploitGate:
    def __init__(self, config: Config, now=time.time):
        self._config = config
        self._now = now

    def _nonce_dir(self) -> Path:
        d = Path(self._config.state_dir) / "gate-nonces"
        d.mkdir(parents=True, exist_ok=True, mode=0o700)
        return d

    def authorize(self, token: str | bytes | Mapping[str, Any] | None, *, module: str,
                  args: Mapping[str, Any], rhosts: list[str], scope_id: str) -> Grant:
        """Verify the token for this exact request or raise GateError. Consumes the nonce."""
        try:
            return self._authorize(token, module, args, rhosts, scope_id)
        except GateError as exc:
            log.warning("exploit gate refused: %s (module=%s)", exc, module)
            raise
        except Exception as exc:  # any unexpected error also fails closed
            log.warning("exploit gate error: %s", type(exc).__name__)
            raise GateError(f"gate error: {type(exc).__name__}") from None

    def _authorize(self, token, module, args, rhosts, scope_id) -> Grant:
        pub = load_public_key(self._config.gate_pubkey_path)  # fails closed with no key
        if token is None:
            raise GateError("no approval token supplied")
        if isinstance(token, (str, bytes)):
            token = json.loads(token)
        if not isinstance(token, Mapping) or set(token) != {"payload", "signature"}:
            raise GateError("malformed token")
        payload = token["payload"]
        if not isinstance(payload, Mapping):
            raise GateError("malformed payload")
        try:
            sig = base64.b64decode(token["signature"], validate=True)
            pub.verify(sig, canonical(payload))
        except (InvalidSignature, ValueError, TypeError):
            raise GateError("bad signature") from None

        required = {"v", "module", "args", "rhosts", "scope_id", "nonce", "issued_at", "expires_at"}
        if set(payload) != required or payload["v"] != TOKEN_VERSION:
            raise GateError("unexpected payload fields or version")
        iat, exp = payload["issued_at"], payload["expires_at"]
        if not all(isinstance(x, (int, float)) and not isinstance(x, bool) for x in (iat, exp)):
            raise GateError("bad timestamps")
        now = self._now()
        if exp - iat > MAX_LIFETIME_S or exp <= iat:
            raise GateError("token lifetime invalid or longer than 60 minutes")
        if now > exp:
            raise GateError("token expired")
        if iat > now + CLOCK_SKEW_S:
            raise GateError("token issued in the future")
        if not isinstance(payload["nonce"], str) or len(payload["nonce"]) < 16:
            raise GateError("nonce missing or too short")

        want = request_binding(module, args, list(rhosts), scope_id)
        got = request_binding(payload["module"], payload["args"], list(payload["rhosts"]), payload["scope_id"])
        if canonical(want) != canonical(got):
            raise GateError("token does not match requested module/args/rhosts/scope")
        if not rhosts:
            raise GateError("no targets")
        for h in rhosts:
            try:
                self._config.policy.check_host(h)
            except PolicyError as exc:
                raise GateError(f"target refused by network policy: {exc}") from None

        nonce_hash = hashlib.sha256(payload["nonce"].encode()).hexdigest()
        try:  # atomic single-use consumption
            fd = os.open(self._nonce_dir() / nonce_hash, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            os.close(fd)
        except FileExistsError:
            raise GateError("token already used (replay)") from None
        return Grant(module=module, args_sha256=hashlib.sha256(canonical(dict(args))).hexdigest(),
                     rhosts=tuple(sorted(rhosts)), scope_id=scope_id, nonce_sha256=nonce_hash, _key=_MINT)


def require_grant(grant: Grant | None, module: str, args: Mapping[str, Any], rhosts: list[str]) -> None:
    """Called by every exploit helper before acting."""
    if not isinstance(grant, Grant) or not grant.matches(module, args, rhosts):
        raise GateError("exploit helper requires a valid gate grant for this exact request")
