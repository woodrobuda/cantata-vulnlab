"""Append-only JSONL audit log with a SHA-256 hash chain.

Each entry: seq, prev (hex hash of previous entry line digest), ts (UTC), actor, event, data
(redacted, never secrets), and its own hash over the canonical body. fsync on every append.
`verify_file` detects edits, deletions, reordering, and truncation-with-mismatched-anchor.
"""
from __future__ import annotations

import fcntl
import hashlib
import json
import os
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .redact import scrub

GENESIS = "0" * 64


class AuditError(Exception):
    pass


def _canon(o: Any) -> bytes:
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def _redact_obj(o: Any) -> Any:
    if isinstance(o, str):
        return scrub(o)
    if isinstance(o, dict):
        return {str(k): ("[REDACTED]" if str(k).lower() in _SENSITIVE_KEYS else _redact_obj(v)) for k, v in o.items()}
    if isinstance(o, (list, tuple)):
        return [_redact_obj(x) for x in o]
    if isinstance(o, (int, float, bool)) or o is None:
        return o
    return scrub(str(o))


_SENSITIVE_KEYS = {"password", "passwd", "secret", "token", "apikey", "api_key", "signature", "private_key"}


def entry_hash(body: dict) -> str:
    return hashlib.sha256(_canon(body)).hexdigest()


@dataclass(frozen=True)
class AuditEntry:
    seq: int
    hash: str


class AuditLog:
    def __init__(self, path: Path | str, actor: str = "vulnlab"):
        self.path = Path(path)
        self.actor = actor
        self._lock = threading.Lock()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if not self.path.exists():
            fd = os.open(self.path, os.O_CREAT | os.O_WRONLY, 0o600)
            os.close(fd)

    def _tail(self, f) -> tuple[int, str]:
        f.seek(0)
        seq, h = -1, GENESIS
        for line in f:
            if line.strip():
                e = json.loads(line)
                seq, h = e["seq"], e["hash"]
        return seq, h

    def append(self, event: str, data: dict | None = None, actor: str | None = None) -> AuditEntry:
        with self._lock:
            with open(self.path, "r+", encoding="utf-8") as f:
                fcntl.flock(f, fcntl.LOCK_EX)
                try:
                    seq, prev = self._tail(f)
                    body = {"seq": seq + 1, "prev": prev,
                            "ts": datetime.now(timezone.utc).isoformat(),
                            "actor": actor or self.actor, "event": event,
                            "data": _redact_obj(data or {})}
                    entry = {**body, "hash": entry_hash(body)}
                    f.seek(0, os.SEEK_END)
                    f.write(json.dumps(entry, sort_keys=True, separators=(",", ":")) + "\n")
                    f.flush()
                    os.fsync(f.fileno())
                finally:
                    fcntl.flock(f, fcntl.LOCK_UN)
        return AuditEntry(entry["seq"], entry["hash"])

    def head(self) -> AuditEntry | None:
        with open(self.path, "r", encoding="utf-8") as f:
            seq, h = self._tail(f)
        return None if seq < 0 else AuditEntry(seq, h)

    def entries(self) -> list[dict]:
        with open(self.path, "r", encoding="utf-8") as f:
            return [json.loads(l) for l in f if l.strip()]

    def verify(self, anchor: AuditEntry | None = None) -> int:
        return verify_file(self.path, anchor)


def verify_file(path: Path | str, anchor: AuditEntry | None = None) -> int:
    """Return number of valid entries or raise AuditError. If `anchor` (an earlier head) is given,
    the chain must still contain that exact (seq, hash) - detects truncation/rewrites."""
    prev, n, anchored = GENESIS, 0, anchor is None
    with open(path, "r", encoding="utf-8") as f:
        for i, line in enumerate(f):
            if not line.strip():
                continue
            try:
                e = json.loads(line)
                h = e.pop("hash")
            except Exception:
                raise AuditError(f"line {i + 1}: unparseable entry") from None
            if e.get("seq") != n:
                raise AuditError(f"line {i + 1}: sequence break (expected {n}, got {e.get('seq')})")
            if e.get("prev") != prev:
                raise AuditError(f"line {i + 1}: prev-hash mismatch")
            if entry_hash(e) != h:
                raise AuditError(f"line {i + 1}: entry hash mismatch (tampered)")
            prev, n = h, n + 1
            if anchor and anchor.seq == e["seq"]:
                if anchor.hash != h:
                    raise AuditError("anchor hash mismatch (history rewritten)")
                anchored = True
    if not anchored:
        raise AuditError("anchor not found (log truncated)")
    return n
