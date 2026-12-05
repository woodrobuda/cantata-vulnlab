"""G5 pre-run policy validator + workspace builder.

Static checks BEFORE anything runs: glyphs exist and are guarded, params known, no secrets in
params, targets within ROE and box policy, required inputs wired with compatible types, exploit
glyphs have a wired 'approval' input, tool permitted by ROE, no cycles. (Scope is re-checked at
execution time by guarded_run as well; this is defence in depth, never the only check.)
"""
from __future__ import annotations

import hashlib
import json
import re
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from .engine import VulnWorkspace, make_glyph
from .redact import scrub
from .registry import GuardedOperator, GuardedRegistry, SENSITIVE_PARAM_KEYS, audit_registry
from .runtime import RunEnv, run_env
from .scope import ScopeError, check_target

_SECRET_VALUE = re.compile(r"(?i)(apikey|api_key|password|passwd|token|secret)\s*[=:]")


class PolicyViolation(Exception):
    def __init__(self, issues: list[str]):
        super().__init__("; ".join(issues))
        self.issues = issues


class NodeSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str = Field(pattern=r"^[A-Za-z0-9_\-]{1,40}$")
    glyph: str
    params: dict[str, Any] = Field(default_factory=dict)


class WorkflowSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")
    nodes: list[NodeSpec]
    connections: list[tuple[str, str]] = Field(default_factory=list)

    def sha256(self) -> str:
        return hashlib.sha256(json.dumps(self.model_dump(), sort_keys=True).encode()).hexdigest()


def _targets_of(params: dict) -> list[str]:
    t = params.get("targets")
    if t is None:
        return []
    return [t] if isinstance(t, str) else list(t) if isinstance(t, (list, tuple)) else ["<invalid>"]


def validate(spec: WorkflowSpec | dict, reg: GuardedRegistry, env: RunEnv) -> list[str]:
    spec = spec if isinstance(spec, WorkflowSpec) else WorkflowSpec.model_validate(spec)
    issues: list[str] = list(audit_registry(reg))
    guard = env.guard
    ops: dict[str, GuardedOperator] = {}
    ids = [n.id for n in spec.nodes]
    if len(ids) != len(set(ids)):
        issues.append("duplicate node ids")
    for n in spec.nodes:
        if ":" not in n.glyph:
            issues.append(f"{n.id}: glyph must be TOOLBOX:name"); continue
        tb, name = n.glyph.split(":", 1)
        op = reg.resolve(tb, name)
        if not isinstance(op, GuardedOperator):
            issues.append(f"{n.id}: unknown or unguarded glyph {n.glyph}"); continue
        ops[n.id] = op
        s = op.spec
        for k, v in n.params.items():
            if k not in s.params:
                issues.append(f"{n.id}: unknown param {k!r}")
            if k.lower() in SENSITIVE_PARAM_KEYS or _SECRET_VALUE.search(str(v)) or scrub(str(v)) != str(v):
                issues.append(f"{n.id}: param {k!r} looks like a secret; secrets are never stored in workspaces")
        for t in _targets_of(n.params):
            try:
                check_target(guard.roe, guard.config.policy, t, guard.now())
            except ScopeError as exc:
                issues.append(f"{n.id}: target {t!r} out of scope: {exc}")
        if s.tool and not guard.roe.tool_allowed(s.tool, s.profile or n.params.get("profile")):
            issues.append(f"{n.id}: tool {s.tool} (profile {n.params.get('profile')}) not permitted by ROE")

    wired: set[str] = set()
    edges: dict[str, set[str]] = {i: set() for i in ids}
    for o, i in spec.connections:
        try:
            on, op_ = o.split(".", 1); inn, ip = i.split(".", 1)
        except ValueError:
            issues.append(f"bad connection {o}->{i}"); continue
        if on not in ops or inn not in ops:
            issues.append(f"connection {o}->{i}: unknown node"); continue
        so, si = ops[on].spec, ops[inn].spec
        if op_ not in so.outputs or ip not in si.inputs:
            issues.append(f"connection {o}->{i}: unknown port"); continue
        if not issubclass(so.outputs[op_], si.inputs[ip]):
            issues.append(f"connection {o}->{i}: type mismatch")
        if i in wired:
            issues.append(f"input {i} connected twice")
        wired.add(i)
        edges[on].add(inn)
    for nid, op in ops.items():
        for port in op.spec.inputs:
            if f"{nid}.{port}" not in wired:
                issues.append(f"{nid}: required input {port!r} not connected")
        if op.spec.kind == "exploit" and "approval" not in op.spec.inputs:
            issues.append(f"{nid}: exploit glyph must declare an 'approval' input")
    # cycle detection
    state: dict[str, int] = {}

    def dfs(u: str) -> bool:
        state[u] = 1
        for v in edges.get(u, ()):
            if state.get(v) == 1 or (state.get(v) is None and dfs(v)):
                return True
        state[u] = 2
        return False
    if any(state.get(u) is None and dfs(u) for u in ids):
        issues.append("workflow contains a cycle")
    return issues


def build_workspace(spec: WorkflowSpec | dict, reg: GuardedRegistry, env: RunEnv, *, transport=None,
                    max_concurrency: int = 2, timeout: float = 120.0) -> VulnWorkspace:
    spec = spec if isinstance(spec, WorkflowSpec) else WorkflowSpec.model_validate(spec)
    issues = validate(spec, reg, env)
    if issues:
        env.guard.audit.append("workspace.refused", {"issues": issues, "spec_sha256": spec.sha256()},
                               actor=env.guard.operator)
        raise PolicyViolation(issues)
    ws = VulnWorkspace(transport=transport, max_concurrency=max_concurrency)
    nodes = {}
    for n in spec.nodes:
        op = reg.resolve(*n.glyph.split(":", 1))
        s = op.spec

        def fn(node, vals, op=op, params=dict(n.params)):
            return op(params, vals)
        nodes[n.id] = make_glyph(ws, n.id, s.inputs, s.outputs, fn, timeout=timeout, meta={"glyph": s.full})
    for o, i in spec.connections:
        on, op_ = o.split(".", 1); inn, ip = i.split(".", 1)
        ws.connect(nodes[on].outputs[op_], nodes[inn].inputs[ip])
    ws.spec_sha256 = spec.sha256()  # type: ignore[attr-defined]
    return ws


def run_workflow(spec, reg: GuardedRegistry, env: RunEnv, **kw) -> VulnWorkspace:
    ws = build_workspace(spec, reg, env, **kw)
    env.guard.audit.append("workspace.run", {"spec_sha256": ws.spec_sha256, "roe_sha256": env.guard.roe.sha256,
                                              "scope_id": env.guard.roe.scope_id}, actor=env.guard.operator)
    with run_env(env):
        ok = ws.run()
    env.guard.audit.append("workspace.end", {"spec_sha256": ws.spec_sha256, "ok": ok,
                                              "error": type(ws.error).__name__ if ws.error else None},
                           actor=env.guard.operator)
    return ws
