"""Recon glyphs. Every network action goes through guarded_run; parsing is offline and XXE-safe."""
from __future__ import annotations

import ipaddress
import uuid
from pathlib import Path

from ..guarded import GuardDenied, guarded_run, RunResult
from ..registry import GuardedRegistry
from ..runtime import RunEnv
from ..schema import Evidence, Host, HostSet, TargetSet
from ..scope import ScopeError, check_target
from .parsers import (ParseError, parse_mtr_json, parse_nmap_xml, parse_pdml, parse_ping, parse_traceroute)

NMAP_PROFILES: dict[str, list[str]] = {
    "discovery": ["-sn", "-n"],
    "top100": ["-sT", "-n", "-F"],
    "services": ["-sT", "-sV", "-n", "--top-ports", "100"],
    "safe-scripts": ["-sT", "-sV", "-n", "--top-ports", "100", "--script", "safe"],
}


def _in_scope(env: RunEnv):
    def f(ip: str) -> bool:
        try:
            check_target(env.guard.roe, env.guard.config.policy, ip, env.guard.now())
            return True
        except ScopeError:
            return False
    return f


def _record(env: RunEnv, res: RunResult, media: str) -> Evidence | None:
    if env.store is not None:
        env.store.save_run(res.run)
    if env.evidence is None:
        return None
    ev = env.evidence.put(res.stdout.encode(), media, res.run.id)
    if env.store is not None:
        env.store.save_evidence(ev)
    return ev


def _stamp(hs: HostSet, res: RunResult) -> HostSet:
    hs.run_ids = sorted(set(hs.run_ids) | {res.run.id})
    return hs


def register(reg: GuardedRegistry) -> None:
    @reg.glyph("VULN", "kscope", outputs={"targets": TargetSet}, params=["targets"])
    def kscope(env: RunEnv, params, inputs):
        t = params.get("targets")
        targets = [t] if isinstance(t, str) else list(t or [])
        if not targets:
            raise GuardDenied("kscope needs at least one target")
        out = []
        for x in targets:  # re-checked at execution time, not only at graph build
            try:
                out += check_target(env.guard.roe, env.guard.config.policy, x, env.guard.now())
            except ScopeError as exc:
                raise GuardDenied(f"target refused: {exc}") from None
        return {"targets": TargetSet(targets=out, scope_id=env.guard.roe.scope_id)}

    @reg.glyph("NET", "kping", inputs={"targets": TargetSet}, outputs={"hosts": HostSet}, kind="net",
               params=["count"], tool="ping")
    def kping(env: RunEnv, params, inputs):
        count = str(int(params.get("count", 2)))
        hosts, runs = [], []
        for t in inputs["targets"].targets:
            if "/" in t:
                raise GuardDenied("kping takes single hosts, not CIDRs (use knmap discovery)")
            res = guarded_run(env.guard, "ping", ["-c", count, "-n"], [t])
            _record(env, res, "text/plain")
            runs.append(res.run.id)
            try:
                alive = parse_ping(res.stdout)["alive"]
            except ParseError:
                alive = False
            addr = "127.0.0.1" if t == "localhost" else t
            hosts.append(Host(addrs=[addr], status="up" if alive else "down", sources=["ping"]))
        return {"hosts": HostSet(hosts=hosts, run_ids=sorted(runs))}

    @reg.glyph("NET", "ktraceroute", inputs={"targets": TargetSet}, outputs={"hosts": HostSet}, kind="net",
               params=["method", "max_hops"], tool="traceroute")
    def ktraceroute(env: RunEnv, params, inputs):
        method = params.get("method", "traceroute")
        max_hops = str(int(params.get("max_hops", 15)))
        hops, runs = [], []
        for t in inputs["targets"].targets:
            if "/" in t:
                raise GuardDenied("traceroute takes single hosts")
            if method == "mtr":
                res = guarded_run(env.guard, "mtr", ["--json", "-n", "-c", "1", "-m", max_hops], [t])
                parsed = parse_mtr_json(res.stdout)
            elif method == "traceroute":
                res = guarded_run(env.guard, "traceroute", ["-n", "-m", max_hops, "-q", "1"], [t])
                parsed = parse_traceroute(res.stdout)
            else:
                raise GuardDenied("method must be mtr or traceroute")
            _record(env, res, "application/json" if method == "mtr" else "text/plain")
            for h in parsed:
                h.run_id = res.run.id
            # Hops outside scope are RECORDED but never probed further (no target is derived from them).
            hops += parsed
            runs.append(res.run.id)
        return {"hosts": HostSet(hops=hops, run_ids=sorted(runs))}

    @reg.glyph("NET", "knmap", inputs={"targets": TargetSet}, outputs={"hosts": HostSet}, kind="net",
               params=["profile"], tool="nmap")
    def knmap(env: RunEnv, params, inputs):
        profile = params.get("profile", "discovery")
        if profile not in NMAP_PROFILES:
            raise GuardDenied(f"unknown nmap profile {profile!r}")
        merged = HostSet()
        in_scope = _in_scope(env)
        for t in inputs["targets"].targets:
            res = guarded_run(env.guard, "nmap", [*NMAP_PROFILES[profile], "-oX", "-"], [t], profile=profile,
                              timeout=300)
            _record(env, res, "application/xml")
            hs = parse_nmap_xml(res.stdout)
            # defensive: drop anything the tool reported outside scope (never trust tool output)
            hs.hosts = [h for h in hs.hosts if all(in_scope(a) for a in h.addrs)]
            merged = merged.merge(_stamp(hs, res))
        return {"hosts": merged}

    @reg.glyph("NET", "kcapture", inputs={"targets": TargetSet}, outputs={"hosts": HostSet}, kind="net",
               params=["seconds", "interface"], tool="dumpcap")
    def kcapture(env: RunEnv, params, inputs):
        secs = int(params.get("seconds", 10))
        iface = params.get("interface", "lo")
        pcap = Path(env.guard.evidence_dir) / f"capture-{uuid.uuid4().hex}.pcap"
        res = guarded_run(env.guard, "dumpcap", ["-i", iface, "-a", f"duration:{secs}", "-w", str(pcap), "-q"],
                          inputs["targets"].targets, timeout=secs + 30)
        _record(env, res, "text/plain")
        if env.evidence is not None and pcap.exists():
            ev = env.evidence.put(pcap.read_bytes(), "application/vnd.tcpdump.pcap", res.run.id)
            if env.store is not None:
                env.store.save_evidence(ev)
        # decode offline with tshark (no network access, no targets)
        dec = guarded_run(env.guard, "tshark", ["-r", str(pcap), "-T", "pdml", "-n"], [], timeout=120)
        summary, hs = parse_pdml(dec.stdout, in_scope=_in_scope(env))
        if env.evidence is not None:
            env.evidence.put(summary.model_dump_json().encode(), "application/json", res.run.id)
        return {"hosts": _stamp(hs, res)}

    @reg.glyph("VULN", "kmerge", inputs={"a": HostSet, "b": HostSet}, outputs={"hosts": HostSet})
    def kmerge(env: RunEnv, params, inputs):
        return {"hosts": inputs["a"].merge(inputs["b"])}
