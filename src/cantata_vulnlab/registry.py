"""G3 structural guard + G4 plug-in discovery.

NET/VULN glyphs can only exist as GuardedOperator instances (constructible only through
`glyph(...)`), which refuse to run outside a RunEnv, audit every call, and re-check scope at
execution time. Wildcard ('*') fallback is disabled for those toolboxes. `audit_registry`
introspects the registry so a test (and the pre-run validator) can prove nothing slipped in.
"""
from __future__ import annotations

import importlib.metadata as md
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Mapping

from khoros_cantata.workspace_runtime import NativeOperator, NativeOperatorRegistry

from .guarded import GuardDenied
from .redact import scrub
from .runtime import current_env

GUARDED_TOOLBOXES = frozenset({"NET", "VULN"})
EP_GROUP = "cantata.toolboxes"
_MINT = object()
SENSITIVE_PARAM_KEYS = ("password", "passwd", "secret", "token", "apikey", "api_key", "private_key", "signature", "approval")


class RegistryGuardError(Exception):
    pass


@dataclass(frozen=True)
class GlyphSpec:
    toolbox: str
    oname: str
    inputs: Mapping[str, type]
    outputs: Mapping[str, type]
    kind: str                       # "net" | "compute" | "report" | "exploit"
    params: frozenset = frozenset()
    tool: str | None = None         # guarded_run tool name, for ROE pre-check
    profile: str | None = None

    @property
    def full(self) -> str:
        return f"{self.toolbox}:{self.oname}"


class GuardedOperator(NativeOperator):
    def __init__(self, fn: Callable, spec: GlyphSpec, _token: object = None):
        if _token is not _MINT:
            raise RegistryGuardError("GuardedOperator can only be created via glyph(...)")
        super().__init__(fn, list(spec.inputs), list(spec.outputs))
        self.spec = spec
        self._inner = fn

    def __call__(self, params, inputs):
        env = current_env()  # raises NoRunEnv outside run_env()
        audit, actor = env.guard.audit, env.guard.operator
        audit.append("glyph.start", {"glyph": self.spec.full, "kind": self.spec.kind,
                                      "params": {k: scrub(str(v))[:200] for k, v in params.items()},
                                      "scope_id": env.guard.roe.scope_id}, actor=actor)
        if self.spec.kind in ("net", "exploit") and not env.guard.roe.in_window(env.guard.now()):
            audit.append("glyph.deny", {"glyph": self.spec.full, "reason": "outside ROE window"}, actor=actor)
            raise GuardDenied("outside ROE time window")
        if self.spec.kind == "exploit" and "approval" not in inputs:
            audit.append("glyph.deny", {"glyph": self.spec.full, "reason": "no approval input"}, actor=actor)
            raise GuardDenied("exploit glyph requires an approval input")
        try:
            out = self._inner(env, params, inputs)
        except Exception as exc:
            audit.append("glyph.error", {"glyph": self.spec.full, "error": type(exc).__name__}, actor=actor)
            raise
        audit.append("glyph.end", {"glyph": self.spec.full, "outputs": sorted(out)}, actor=actor)
        return out


class GuardedRegistry(NativeOperatorRegistry):
    def __init__(self):
        self._guarded_names: set[str] = set()
        super().__init__()

    def register(self, tb, oname, fn, inputs=None, outputs=None):
        if tb.upper() in GUARDED_TOOLBOXES or oname.lower() in self._guarded_names:
            if not isinstance(fn, GuardedOperator):
                raise RegistryGuardError(f"{tb}:{oname} is a guarded glyph: register it with @glyph(...) only")
            self._ops[(tb.upper(), oname.lower())] = fn
            self._guarded_names.add(oname.lower())
            return
        super().register(tb, oname, fn, inputs, outputs)

    def resolve(self, tb, oname):
        key = (tb.upper(), oname.lower())
        if tb.upper() in GUARDED_TOOLBOXES or oname.lower() in self._guarded_names:
            op = self._ops.get(key)           # exact match only: no wildcard fallback
            if op is not None and not isinstance(op, GuardedOperator):
                raise RegistryGuardError(f"{tb}:{oname} resolves to an unguarded operator")
            return op
        return super().resolve(tb, oname)

    def glyph(self, toolbox: str, oname: str, *, inputs: Mapping[str, type] | None = None,
              outputs: Mapping[str, type] | None = None, kind: str = "compute", params: Iterable[str] = (),
              tool: str | None = None, profile: str | None = None):
        if toolbox.upper() not in GUARDED_TOOLBOXES:
            raise RegistryGuardError("glyph(...) is for NET/VULN toolboxes")
        if kind not in ("net", "compute", "report", "exploit"):
            raise RegistryGuardError("bad glyph kind")
        spec = GlyphSpec(toolbox.upper(), oname.lower(), dict(inputs or {}), dict(outputs or {}), kind,
                         frozenset(params), tool, profile)

        def deco(fn):
            op = GuardedOperator(fn, spec, _MINT)
            self.register(toolbox, oname, op)
            return fn
        return deco


def audit_registry(reg: NativeOperatorRegistry) -> list[str]:
    """Introspect: every NET/VULN (or guarded-named) operator must be a GuardedOperator. Returns problems."""
    names = getattr(reg, "_guarded_names", set())
    bad = []
    for (tb, name), op in reg._ops.items():  # noqa: SLF001 - deliberate introspection
        if (tb in GUARDED_TOOLBOXES or name in names) and not isinstance(op, GuardedOperator):
            bad.append(f"{tb}:{name} is not a GuardedOperator")
        if tb == "*" and name in names:
            bad.append(f"wildcard shadow for guarded glyph {name}")
    return bad


def discover_toolboxes(reg: GuardedRegistry, entry_points: Iterable[Any] | None = None,
                       allowed_dists: Iterable[str] = ("cantata-vulnlab",)) -> list[str]:
    """Load `cantata.toolboxes` entry points. Only allowlisted distributions are loaded, and plugins get
    the GuardedRegistry, so anything they add to NET/VULN is forced through glyph(...)."""
    eps = list(entry_points) if entry_points is not None else list(md.entry_points(group=EP_GROUP))
    allowed = {a.lower() for a in allowed_dists}
    loaded = []
    for ep in eps:
        dist = getattr(getattr(ep, "dist", None), "name", None) or ""
        if dist.lower() not in allowed:
            continue
        ep.load()(reg)
        loaded.append(ep.name)
    return loaded
