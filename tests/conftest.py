import base64
import json
import socket
import time

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from cantata_vulnlab.config import Config
from cantata_vulnlab.gate import canonical

_real_connect = socket.socket.connect


def _guard(self, address):
    host = address[0] if isinstance(address, tuple) else address
    if str(host) not in ("127.0.0.1", "::1", "localhost") and not str(address).startswith("/"):
        raise AssertionError(f"test attempted non-loopback network connect to {host!r}")
    return _real_connect(self, address)


@pytest.fixture(autouse=True)
def clean_secret_registry():
    from cantata_vulnlab import redact
    redact._registered.clear()
    yield
    redact._registered.clear()


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    monkeypatch.setattr(socket.socket, "connect", _guard)
    monkeypatch.setattr(socket, "getaddrinfo",
                        lambda *a, **k: (_ for _ in ()).throw(AssertionError("DNS lookup attempted in test")))


@pytest.fixture
def keypair(tmp_path):
    priv = Ed25519PrivateKey.generate()  # test-only throwaway key, lives in memory
    pub_path = tmp_path / "test.pub.pem"
    pub_path.write_bytes(priv.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    return priv, pub_path


@pytest.fixture
def cfg(tmp_path, keypair):
    return Config(gate_pubkey_path=keypair[1], state_dir=tmp_path / "state",
                  lab_url="http://127.0.0.1:55553", nvd_key_path=tmp_path / "nokey.txt")


@pytest.fixture
def mint(keypair):
    priv = keypair[0]

    def _mint(module="exploit/unix/test/x", args=None, rhosts=("127.0.0.1",), scope_id="lab-1",
              nonce="n" * 24, iat=None, exp=None, life=600, sign_with=None, **over):
        now = time.time()
        iat = now if iat is None else iat
        exp = iat + life if exp is None else exp
        payload = {"v": 1, "module": module, "args": args if args is not None else {"RHOSTS": "127.0.0.1"},
                   "rhosts": sorted(rhosts), "scope_id": scope_id, "nonce": nonce,
                   "issued_at": iat, "expires_at": exp}
        payload.update(over)
        sig = (sign_with or priv).sign(canonical(payload))
        return {"payload": payload, "signature": base64.b64encode(sig).decode()}
    return _mint


# ---- phase 1+ helpers --------------------------------------------------------------------------------
import subprocess  # noqa: E402

from cantata_vulnlab.audit import AuditLog  # noqa: E402
from cantata_vulnlab.guarded import GuardContext  # noqa: E402
from cantata_vulnlab.ratelimit import Limiter  # noqa: E402


class FakeRunner:
    """Records argv; returns canned output. Never starts a process."""

    def __init__(self, stdout="", returncode=0, stderr=""):
        self.calls, self.stdout, self.returncode, self.stderr = [], stdout, returncode, stderr

    def __call__(self, argv, timeout, env):
        self.calls.append((list(argv), timeout, dict(env)))
        return subprocess.CompletedProcess(argv, self.returncode, self.stdout, self.stderr)


@pytest.fixture
def runner():
    return FakeRunner()


@pytest.fixture
def audit(tmp_path):
    return AuditLog(tmp_path / "audit.jsonl")


@pytest.fixture
def gctx(cfg, audit, runner, tmp_path):
    return GuardContext(config=cfg, audit=audit, runner=runner, which=lambda b: f"/usr/bin/{b}",
                        euid=lambda: 1000, evidence_dir=tmp_path / "evidence",
                        limiter=Limiter(global_rate=1000, global_burst=1000, tool_rate=1000, tool_burst=1000,
                                        target_rate=1000, target_burst=1000, max_concurrent=4))


from cantata_vulnlab.registry import GuardedRegistry  # noqa: E402
from cantata_vulnlab.runtime import RunEnv  # noqa: E402


@pytest.fixture
def env(gctx, tmp_path):
    return RunEnv(guard=gctx, out_dir=tmp_path / "reports")


@pytest.fixture
def reg():
    return GuardedRegistry()
