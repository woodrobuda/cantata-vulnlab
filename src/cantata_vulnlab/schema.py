"""Common record schema (pydantic v2). The same models flow on wires and back the store."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Literal, Optional

from pydantic import BaseModel, ConfigDict, Field

SCHEMA_VERSION = 1


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Rec(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=False)


class ScanRun(Rec):
    id: str
    tool: str
    tool_version: str = ""
    args_redacted: list[str] = Field(default_factory=list)
    scope_id: str
    roe_sha256: str = ""
    started: datetime = Field(default_factory=utcnow)  # stored UTC, shown in America/Chicago
    ended: Optional[datetime] = None
    operator: str = "unknown"
    audit_seq: int = -1


class OsGuess(Rec):
    name: str
    accuracy: int = 0
    cpe: list[str] = Field(default_factory=list)


class Service(Rec):
    name: str = ""
    product: str = ""
    version: str = ""
    extrainfo: str = ""
    cpe: list[str] = Field(default_factory=list)
    tunnel: str = ""
    banner_hash: str = ""


class PortRec(Rec):
    proto: Literal["tcp", "udp", "sctp"] = "tcp"
    number: int
    state: str = "open"
    reason: str = ""
    service: Optional[Service] = None


class Host(Rec):
    addrs: list[str]
    hostnames: list[str] = Field(default_factory=list)
    mac: Optional[str] = None
    os_guess: list[OsGuess] = Field(default_factory=list)
    status: str = "up"
    ports: list[PortRec] = Field(default_factory=list)
    sources: list[str] = Field(default_factory=list)
    first_seen: datetime = Field(default_factory=utcnow)
    last_seen: datetime = Field(default_factory=utcnow)

    @property
    def key(self) -> str:
        return self.addrs[0]


class Hop(Rec):
    run_id: str = ""
    ttl: int
    ip: Optional[str] = None
    rtt_ms: Optional[float] = None
    asn: Optional[str] = None


class HostSet(Rec):
    hosts: list[Host] = Field(default_factory=list)
    hops: list[Hop] = Field(default_factory=list)
    run_ids: list[str] = Field(default_factory=list)

    def merge(self, other: "HostSet") -> "HostSet":
        """Dedupe by host address and (proto, port); union sources."""
        by = {h.key: h.model_copy(deep=True) for h in self.hosts}
        for h in other.hosts:
            cur = by.get(h.key)
            if cur is None:
                by[h.key] = h.model_copy(deep=True)
                continue
            cur.sources = sorted(set(cur.sources) | set(h.sources))
            cur.hostnames = sorted(set(cur.hostnames) | set(h.hostnames))
            ports = {(p.proto, p.number): p for p in cur.ports}
            for p in h.ports:
                ports.setdefault((p.proto, p.number), p)
                if ports[(p.proto, p.number)].service is None and p.service:
                    ports[(p.proto, p.number)].service = p.service
            cur.ports = sorted(ports.values(), key=lambda p: (p.proto, p.number))
            cur.last_seen = max(cur.last_seen, h.last_seen)
        return HostSet(hosts=list(by.values()), hops=[*self.hops, *other.hops],
                       run_ids=sorted(set(self.run_ids) | set(other.run_ids)))


class Cvss(Rec):
    version: str = ""
    vector: str = ""
    base: float = 0.0


class Finding(Rec):
    id: str
    host: str
    port: Optional[int] = None
    proto: str = "tcp"
    source: Literal["nmap-nse", "openvas", "msf-aux", "manual", "nvd-correlate"] = "nvd-correlate"
    title: str
    severity: Literal["none", "low", "medium", "high", "critical", "info"] = "info"
    cvss: Cvss = Field(default_factory=Cvss)
    cve: list[str] = Field(default_factory=list)
    cwe: list[str] = Field(default_factory=list)
    epss: Optional[float] = None
    kev: bool = False
    confidence: float = 0.0
    evidence_refs: list[str] = Field(default_factory=list)
    status: Literal["open", "fp", "accepted", "fixed"] = "open"
    description: str = ""
    matched_cpe: str = ""


class FindingSet(Rec):
    findings: list[Finding] = Field(default_factory=list)
    run_ids: list[str] = Field(default_factory=list)

    def merge(self, other: "FindingSet") -> "FindingSet":
        """Dedupe on (cve set, host, port)."""
        seen = {}
        for f in [*self.findings, *other.findings]:
            seen.setdefault((tuple(sorted(f.cve)), f.host, f.port), f)
        return FindingSet(findings=list(seen.values()), run_ids=sorted(set(self.run_ids) | set(other.run_ids)))


class Evidence(Rec):
    sha256: str
    media_type: str
    path: str
    run_id: str = ""


SEVERITY_ORDER = ["critical", "high", "medium", "low", "info", "none"]


def severity_from_cvss(score: float) -> str:
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0:
        return "low"
    return "none"


class TargetSet(Rec):
    """Scope-checked targets flowing from kscope into network glyphs."""
    targets: list[str]
    scope_id: str


class ReportBundle(Rec):
    json_path: str
    html_path: str
    sha256_json: str
    sha256_html: str


class Flow(Rec):
    src: str
    dst: str
    proto: str
    dport: Optional[int] = None
    packets: int = 1


class CaptureSummary(Rec):
    packets: int = 0
    protocols: dict[str, int] = Field(default_factory=dict)
    hosts: list[str] = Field(default_factory=list)
    flows: list[Flow] = Field(default_factory=list)
    out_of_scope_hosts_dropped: int = 0
