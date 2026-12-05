"""Rules of engagement (ROE): what may be touched, by which tools, when, how fast.

The built-in ROE is loopback-only and unsigned. Any custom ROE must be Ed25519-signed by Roy
(same key as the exploit gate) and is STILL capped by the box-level NetworkPolicy ceiling, so a
signed ROE can never put a public address in scope from this machine.
"""
from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping

from cryptography.exceptions import InvalidSignature

from .config import Config
from .gate import canonical, load_public_key, GateError
from .netpolicy import NetworkPolicy, PolicyError

ROE_VERSION = 1


class ScopeError(Exception):
    pass


@dataclass(frozen=True)
class VerifiedRoe:
    scope_id: str
    networks: tuple
    hostnames: tuple
    tools: Mapping[str, tuple]  # tool -> permitted profiles ("*" = any known)
    not_before: float | None
    not_after: float | None
    max_rate_per_s: float
    max_hosts: int
    authorization_ref: str
    sha256: str
    signed: bool

    def in_window(self, now: float) -> bool:
        return (self.not_before is None or now >= self.not_before) and (self.not_after is None or now <= self.not_after)

    def tool_allowed(self, tool: str, profile: str | None) -> bool:
        profs = self.tools.get(tool)
        if profs is None:
            return False
        return "*" in profs or profile is None or profile in profs


def builtin_lab_roe() -> VerifiedRoe:
    body = {"v": ROE_VERSION, "scope_id": "builtin-loopback-lab", "cidrs": ["127.0.0.0/8", "::1/128"],
            "hostnames": ["localhost"],
            "tools": {t: ["*"] for t in ("ping", "mtr", "traceroute", "nmap", "dumpcap", "tshark")},
            "not_before": None, "not_after": None, "max_rate_per_s": 5.0, "max_hosts": 16,
            "authorization_ref": "builtin: loopback only, no authorization needed"}
    return _build(body, signed=False)


def _build(body: dict, signed: bool) -> VerifiedRoe:
    required = {"v", "scope_id", "cidrs", "hostnames", "tools", "not_before", "not_after",
                "max_rate_per_s", "max_hosts", "authorization_ref"}
    if set(body) != required or body["v"] != ROE_VERSION:
        raise ScopeError("ROE fields/version invalid")
    nets = []
    for c in body["cidrs"]:
        n = ipaddress.ip_network(c, strict=False)
        nets.append(n)
    for h in body["hostnames"]:
        if h.lower() != "localhost":
            raise ScopeError("ROE hostnames other than localhost are not supported (no DNS)")
    if not isinstance(body["max_rate_per_s"], (int, float)) or body["max_rate_per_s"] <= 0:
        raise ScopeError("max_rate_per_s must be positive")
    return VerifiedRoe(
        scope_id=str(body["scope_id"]), networks=tuple(nets), hostnames=tuple(h.lower() for h in body["hostnames"]),
        tools={k: tuple(v) for k, v in body["tools"].items()},
        not_before=body["not_before"], not_after=body["not_after"],
        max_rate_per_s=float(body["max_rate_per_s"]), max_hosts=int(body["max_hosts"]),
        authorization_ref=str(body["authorization_ref"]),
        sha256=hashlib.sha256(canonical(body)).hexdigest(), signed=signed)


def load_signed_roe(doc: str | bytes | Mapping | Path, config: Config) -> VerifiedRoe:
    """Verify signature with the configured public key; fail closed on anything wrong."""
    try:
        pub = load_public_key(config.gate_pubkey_path)
    except GateError as exc:
        raise ScopeError(f"cannot verify ROE: {exc}") from None
    if isinstance(doc, Path):
        doc = doc.read_text()
    if isinstance(doc, (str, bytes)):
        doc = json.loads(doc)
    if not isinstance(doc, Mapping) or set(doc) != {"payload", "signature"}:
        raise ScopeError("malformed signed ROE")
    try:
        pub.verify(base64.b64decode(doc["signature"], validate=True), canonical(doc["payload"]))
    except (InvalidSignature, ValueError, TypeError):
        raise ScopeError("ROE signature invalid") from None
    roe = _build(dict(doc["payload"]), signed=True)
    # ceiling: every ROE network must lie within the box policy; public space is never reachable from here
    for n in roe.networks:
        if not any(n.version == p.version and n.subnet_of(p) for p in config.policy.networks):
            raise ScopeError(f"ROE network {n} exceeds the box-level network policy ceiling")
    return roe


def check_target(roe: VerifiedRoe, policy: NetworkPolicy, target: str, now: float | None = None) -> list[str]:
    """Validate one target (host literal, 'localhost' or CIDR). Return list of explicit hosts (CIDR kept as str).

    Raises ScopeError. Runs at EXECUTION time, in every NET glyph, never only at graph build.
    No DNS is ever performed (hostnames other than localhost are refused).
    """
    now = time.time() if now is None else now
    if not roe.in_window(now):
        raise ScopeError("outside ROE time window")
    t = target.strip()
    if not t or t.startswith("-") or any(c.isspace() for c in t):
        raise ScopeError(f"invalid target {target!r}")
    if t.lower() == "localhost":
        if "localhost" not in roe.hostnames:
            raise ScopeError("localhost not in ROE")
        return [t.lower()]
    try:
        if "/" in t:
            net = ipaddress.ip_network(t, strict=False)
            if net.num_addresses > roe.max_hosts:
                raise ScopeError(f"CIDR {t} larger than ROE max_hosts {roe.max_hosts}")
            ok = any(net.version == n.version and net.subnet_of(n) for n in roe.networks)
            if not ok:
                raise ScopeError(f"{t} not within ROE scope")
            if not any(net.version == p.version and net.subnet_of(p) for p in policy.networks):
                raise ScopeError(f"{t} exceeds the box network policy")
            return [str(net)]
        addr = ipaddress.ip_address(t.strip("[]"))
    except ValueError:
        raise ScopeError(f"target {target!r} must be 'localhost', an IP literal or a CIDR (no DNS)") from None
    if not any(addr.version == n.version and addr in n for n in roe.networks):
        raise ScopeError(f"{t} not within ROE scope")
    try:
        policy.check_host(str(addr))
    except PolicyError as exc:
        raise ScopeError(str(exc)) from None
    return [str(addr)]
