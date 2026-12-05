"""Persistence: SQLiteTransport (kernel Transport), content-addressed evidence files, run/finding store.

No pickle anywhere: values are JSON, with pydantic records tagged by registered model name.
"""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import threading
from pathlib import Path
from typing import Any

from khoros_cantata.kernel import DataObject
from pydantic import BaseModel

from . import schema
from .schema import Evidence, FindingSet, ScanRun

_MODELS: dict[str, type[BaseModel]] = {}


def register_model(cls: type[BaseModel]) -> type[BaseModel]:
    _MODELS[cls.__name__] = cls
    return cls


for _n in ("ScanRun", "OsGuess", "Service", "PortRec", "Host", "Hop", "HostSet", "Cvss", "Finding", "FindingSet",
           "Evidence", "TargetSet", "ReportBundle", "Flow", "CaptureSummary"):
    register_model(getattr(schema, _n))


class StoreError(Exception):
    pass


def encode(v: Any) -> Any:
    if isinstance(v, BaseModel):
        name = type(v).__name__
        if _MODELS.get(name) is not type(v):
            raise StoreError(f"model {name} is not registered for persistence")
        return {"__model__": name, "data": json.loads(v.model_dump_json())}
    if isinstance(v, (str, int, float, bool)) or v is None:
        return v
    if isinstance(v, (list, tuple)):
        return [encode(x) for x in v]
    if isinstance(v, dict):
        return {str(k): encode(x) for k, x in v.items()}
    raise StoreError(f"cannot persist value of type {type(v).__name__}")


def decode(v: Any) -> Any:
    if isinstance(v, dict):
        if set(v) == {"__model__", "data"}:
            cls = _MODELS.get(v["__model__"])
            if cls is None:
                raise StoreError(f"unknown model {v['__model__']!r}")
            return cls.model_validate(v["data"])
        return {k: decode(x) for k, x in v.items()}
    if isinstance(v, list):
        return [decode(x) for x in v]
    return v


def _connect(path: Path) -> sqlite3.Connection:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    new = not path.exists()
    con = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
    if new:
        os.chmod(path, 0o600)
    con.execute("PRAGMA journal_mode=WAL")
    return con


class SQLiteTransport:
    """kernel.Transport backed by SQLite (permanent)."""
    permanent = True

    def __init__(self, path: Path | str):
        self._con = _connect(Path(path))
        self._lock = threading.Lock()
        self._con.execute("CREATE TABLE IF NOT EXISTS wires (id INTEGER PRIMARY KEY AUTOINCREMENT, body TEXT NOT NULL)")

    def put(self, data: DataObject) -> str:
        body = json.dumps({"value": encode(data.value), "temporary": data.temporary, "protected": data.protected,
                           "modified": data.modified, "metadata": encode(
                               {k: v for k, v in data.metadata.items() if k != "token"})})
        with self._lock:
            cur = self._con.execute("INSERT INTO wires(body) VALUES (?)", (body,))
        return f"sql:{cur.lastrowid}"

    def get(self, token: str) -> DataObject:
        with self._lock:
            row = self._con.execute("SELECT body FROM wires WHERE id=?", (int(token.split(":", 1)[1]),)).fetchone()
        if row is None:
            raise KeyError(token)
        d = json.loads(row[0])
        return DataObject(value=decode(d["value"]), temporary=d["temporary"], protected=d["protected"],
                          modified=d["modified"], metadata=decode(d["metadata"]))

    def delete(self, token: str) -> None:
        with self._lock:
            self._con.execute("DELETE FROM wires WHERE id=?", (int(token.split(":", 1)[1]),))


class EvidenceStore:
    """Content-addressed files: <dir>/<sha[:2]>/<sha256>. Mode 0600; integrity re-checked on read."""

    def __init__(self, root: Path | str):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)

    def put(self, data: bytes, media_type: str, run_id: str = "") -> Evidence:
        sha = hashlib.sha256(data).hexdigest()
        p = self.root / sha[:2] / sha
        if not p.exists():
            p.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            tmp = p.with_suffix(".tmp")
            fd = os.open(tmp, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, p)
        return Evidence(sha256=sha, media_type=media_type, path=str(p), run_id=run_id)

    def get(self, sha256: str) -> bytes:
        if len(sha256) != 64 or any(c not in "0123456789abcdef" for c in sha256):
            raise StoreError("bad evidence hash")
        data = (self.root / sha256[:2] / sha256).read_bytes()
        if hashlib.sha256(data).hexdigest() != sha256:
            raise StoreError("evidence integrity check failed")
        return data


class Store:
    """Runs and findings (JSON blobs keyed for query)."""

    def __init__(self, path: Path | str):
        self._con = _connect(Path(path))
        self._lock = threading.Lock()
        self._con.executescript("""
            CREATE TABLE IF NOT EXISTS runs (id TEXT PRIMARY KEY, tool TEXT, scope_id TEXT, body TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS findings (id TEXT PRIMARY KEY, host TEXT, severity TEXT, body TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS evidence (sha256 TEXT, run_id TEXT, media_type TEXT, path TEXT,
                                                 PRIMARY KEY (sha256, run_id));
        """)

    def save_run(self, run: ScanRun) -> None:
        with self._lock:
            self._con.execute("INSERT OR REPLACE INTO runs VALUES (?,?,?,?)",
                              (run.id, run.tool, run.scope_id, run.model_dump_json()))

    def get_run(self, run_id: str) -> ScanRun:
        with self._lock:
            row = self._con.execute("SELECT body FROM runs WHERE id=?", (run_id,)).fetchone()
        if not row:
            raise KeyError(run_id)
        return ScanRun.model_validate_json(row[0])

    def save_findings(self, fs: FindingSet) -> None:
        with self._lock:
            for f in fs.findings:
                self._con.execute("INSERT OR REPLACE INTO findings VALUES (?,?,?,?)",
                                  (f.id, f.host, f.severity, f.model_dump_json()))

    def findings(self, severity: str | None = None) -> FindingSet:
        q, a = "SELECT body FROM findings", ()
        if severity:
            q, a = q + " WHERE severity=?", (severity,)
        with self._lock:
            rows = self._con.execute(q + " ORDER BY id", a).fetchall()
        return FindingSet(findings=[schema.Finding.model_validate_json(r[0]) for r in rows])

    def save_evidence(self, ev: Evidence) -> None:
        with self._lock:
            self._con.execute("INSERT OR REPLACE INTO evidence VALUES (?,?,?,?)",
                              (ev.sha256, ev.run_id, ev.media_type, ev.path))

    def evidence_for_runs(self, run_ids) -> list[Evidence]:
        ids = list(run_ids)
        if not ids:
            return []
        q = "SELECT sha256, media_type, path, run_id FROM evidence WHERE run_id IN (%s) ORDER BY run_id, sha256" % ",".join("?" * len(ids))
        with self._lock:
            rows = self._con.execute(q, ids).fetchall()
        return [Evidence(sha256=r[0], media_type=r[1], path=r[2], run_id=r[3]) for r in rows]

    def runs(self, run_ids) -> list[ScanRun]:
        out = []
        for r in sorted(set(run_ids)):
            try:
                out.append(self.get_run(r))
            except KeyError:
                pass
        return out
