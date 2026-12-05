"""Run environment shared by glyphs in one workspace run (passed via a ContextVar, never via params)."""
from __future__ import annotations

import contextvars
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterator

from .guarded import GuardContext

_ENV: contextvars.ContextVar["RunEnv | None"] = contextvars.ContextVar("vulnlab_run_env", default=None)


@dataclass
class RunEnv:
    guard: GuardContext
    store: Any = None          # store.Store
    evidence: Any = None       # store.EvidenceStore
    nvd: Any = None            # nvd.NvdClient (mocked transport in tests)
    kev: frozenset = frozenset()
    epss: dict = field(default_factory=dict)
    out_dir: Path = Path("state/reports")
    now: Any = None            # optional callable for deterministic reports


class NoRunEnv(Exception):
    pass


def current_env() -> RunEnv:
    env = _ENV.get()
    if env is None:
        raise NoRunEnv("no run environment: NET/VULN glyphs can only run inside run_env()")
    return env


@contextmanager
def run_env(env: RunEnv) -> Iterator[RunEnv]:
    tok = _ENV.set(env)
    try:
        yield env
    finally:
        _ENV.reset(tok)
