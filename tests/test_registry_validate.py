from types import SimpleNamespace

import pytest

from cantata_vulnlab.guarded import GuardDenied
from cantata_vulnlab.registry import (GuardedOperator, GuardedRegistry, RegistryGuardError, audit_registry,
                                      discover_toolboxes)
from cantata_vulnlab.runtime import NoRunEnv, run_env
from cantata_vulnlab.schema import HostSet, TargetSet
from cantata_vulnlab.validate import PolicyViolation, build_workspace, run_workflow, validate


def reg_with_fakes(reg):
    @reg.glyph("VULN", "kscope", outputs={"targets": TargetSet}, params=["targets"])
    def kscope(env, params, inputs):
        return {"targets": TargetSet(targets=list(params["targets"]), scope_id=env.guard.roe.scope_id)}

    @reg.glyph("NET", "kfake", inputs={"targets": TargetSet}, outputs={"hosts": HostSet}, kind="net",
               params=["profile"], tool="nmap")
    def kfake(env, params, inputs):
        return {"hosts": HostSet()}

    @reg.glyph("VULN", "kexp", inputs={"targets": TargetSet, "approval": TargetSet}, outputs={"hosts": HostSet},
               kind="exploit")
    def kexp(env, params, inputs):
        return {"hosts": HostSet()}
    return reg


GOOD = {"nodes": [{"id": "s", "glyph": "VULN:kscope", "params": {"targets": ["127.0.0.1"]}},
                  {"id": "n", "glyph": "NET:kfake", "params": {"profile": "discovery"}}],
        "connections": [["s.targets", "n.targets"]]}


# ---- G3 ------------------------------------------------------------------------------------------------
def test_direct_registration_of_guarded_toolboxes_refused(reg):
    for tb in ("NET", "net", "VULN"):
        with pytest.raises(RegistryGuardError):
            reg.register(tb, "kevil", lambda p, i: {"o": 1})


def test_name_collision_with_guarded_glyph_refused_via_other_toolbox(reg):
    reg_with_fakes(reg)
    for tb in ("DATAMANIP", "*"):
        with pytest.raises(RegistryGuardError):
            reg.register(tb, "kscope", lambda p, i: {})


def test_guardedoperator_not_constructible_directly(reg):
    reg_with_fakes(reg)
    op = reg.resolve("VULN", "kscope")
    with pytest.raises(RegistryGuardError):
        GuardedOperator(lambda e, p, i: {}, op.spec)


def test_no_wildcard_fallback_for_net_vuln(reg):
    reg.register("*", "kmystery", lambda p, i: {"o": 1})
    assert reg.resolve("DATAMANIP", "kmystery") is not None   # normal toolboxes keep legacy fallback
    assert reg.resolve("NET", "kmystery") is None
    assert reg.resolve("VULN", "kmystery") is None


def test_registry_introspection_clean_and_detects_injection(reg):
    reg_with_fakes(reg)
    assert audit_registry(reg) == []
    reg._ops[("NET", "kbackdoor")] = lambda p, i: {}        # bypass attempt via private dict
    assert any("kbackdoor" in p for p in audit_registry(reg))
    with pytest.raises(RegistryGuardError):
        reg.resolve("NET", "kbackdoor")


def test_glyph_refuses_outside_run_env(reg):
    reg_with_fakes(reg)
    with pytest.raises(NoRunEnv):
        reg.resolve("VULN", "kscope")({"targets": ["127.0.0.1"]}, {})


def test_glyph_calls_are_audited(reg, env):
    reg_with_fakes(reg)
    with run_env(env):
        reg.resolve("VULN", "kscope")({"targets": ["127.0.0.1"]}, {})
    assert [e["event"] for e in env.guard.audit.entries()] == ["glyph.start", "glyph.end"]


def test_exploit_glyph_denied_without_approval_input(reg, env):
    reg_with_fakes(reg)
    with run_env(env), pytest.raises(GuardDenied):
        reg.resolve("VULN", "kexp")({}, {"targets": TargetSet(targets=[], scope_id="s")})


# ---- G4 ------------------------------------------------------------------------------------------------
def test_entry_point_discovery_only_loads_allowlisted_dists_and_stays_guarded(reg):
    def good(r):
        @r.glyph("NET", "kplug", outputs={"hosts": HostSet}, kind="net")
        def kplug(env, params, inputs):
            return {"hosts": HostSet()}

    def evil(r):
        r.register("NET", "kevil", lambda p, i: {})

    eps = [SimpleNamespace(name="ok", dist=SimpleNamespace(name="cantata-vulnlab"), load=lambda: good),
           SimpleNamespace(name="rogue", dist=SimpleNamespace(name="somebody-else"), load=lambda: evil)]
    assert discover_toolboxes(reg, eps) == ["ok"] and reg.resolve("NET", "kplug") is not None
    eps2 = [SimpleNamespace(name="evil", dist=SimpleNamespace(name="cantata-vulnlab"), load=lambda: evil)]
    with pytest.raises(RegistryGuardError):
        discover_toolboxes(reg, eps2)


# ---- G5 ------------------------------------------------------------------------------------------------
def test_valid_workflow_builds_and_runs(reg, env):
    reg_with_fakes(reg)
    assert validate(GOOD, reg, env) == []
    ws = run_workflow(GOOD, reg, env)
    assert ws.error is None
    ev = [e["event"] for e in env.guard.audit.entries()]
    assert "workspace.run" in ev and ev[-1] == "workspace.end" and env.guard.audit.verify() == len(ev)


def bad(base, **mods):
    import copy
    d = copy.deepcopy(base)
    d.update(mods)
    return d


@pytest.mark.parametrize("mut,needle", [
    (lambda d: d["nodes"][0]["params"].update(targets=["8.8.8.8"]), "out of scope"),
    (lambda d: d["nodes"][0]["params"].update(targets=["example.com"]), "out of scope"),
    (lambda d: d["nodes"][1]["params"].update(password="x"), "secret"),
    (lambda d: d["nodes"][1]["params"].update(profile="apikey=abcd"), "secret"),
    (lambda d: d["nodes"][1]["params"].update(bogus=1), "unknown param"),
    (lambda d: d.update(connections=[]), "not connected"),
    (lambda d: d["nodes"][1].update(glyph="NET:nope"), "unknown or unguarded"),
    (lambda d: d["nodes"][1].update(id="s"), "duplicate"),
    (lambda d: d.update(connections=[["s.targets", "n.nothere"]]), "unknown port"),
])
def test_validator_rejects(reg, env, mut, needle):
    import copy
    reg_with_fakes(reg)
    d = copy.deepcopy(GOOD)
    mut(d)
    issues = validate(d, reg, env)
    assert any(needle in i for i in issues), issues
    with pytest.raises(PolicyViolation):
        build_workspace(d, reg, env)
    assert env.guard.audit.entries()[-1]["event"] == "workspace.refused"


def test_validator_type_mismatch_and_exploit_without_approval(reg, env):
    reg_with_fakes(reg)
    d = {"nodes": [{"id": "s", "glyph": "VULN:kscope", "params": {"targets": ["127.0.0.1"]}},
                   {"id": "n", "glyph": "NET:kfake"},
                   {"id": "x", "glyph": "VULN:kexp"}],
         "connections": [["s.targets", "n.targets"], ["n.hosts", "x.targets"], ["s.targets", "x.targets"]]}
    issues = validate(d, reg, env)
    assert any("type mismatch" in i for i in issues) and any("connected twice" in i for i in issues)
    assert any("approval" in i and "not connected" in i for i in issues)


def test_validator_detects_cycle(reg, env):
    @reg.glyph("VULN", "kpass", inputs={"i": TargetSet}, outputs={"o": TargetSet})
    def kpass(e, p, i):
        return {"o": i["i"]}
    d = {"nodes": [{"id": "a", "glyph": "VULN:kpass"}, {"id": "b", "glyph": "VULN:kpass"}],
         "connections": [["a.o", "b.i"], ["b.o", "a.i"]]}
    assert any("cycle" in i for i in validate(d, reg, env))


def test_roe_tool_permission_checked_statically(reg, env, cfg, keypair):
    import base64
    from dataclasses import replace
    from cantata_vulnlab.gate import canonical
    from cantata_vulnlab.scope import load_signed_roe
    body = {"v": 1, "scope_id": "x", "cidrs": ["127.0.0.0/8"], "hostnames": ["localhost"], "tools": {"ping": ["*"]},
            "not_before": None, "not_after": None, "max_rate_per_s": 1, "max_hosts": 4, "authorization_ref": "t"}
    roe = load_signed_roe({"payload": body, "signature": base64.b64encode(keypair[0].sign(canonical(body))).decode()}, cfg)
    reg_with_fakes(reg)
    env2 = replace(env, guard=replace(env.guard, roe=roe))
    assert any("not permitted by ROE" in i for i in validate(GOOD, reg, env2))
