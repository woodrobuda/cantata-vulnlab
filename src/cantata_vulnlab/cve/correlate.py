"""CPE -> CVE correlation producing FindingSet, with confidence scoring (banner-derived CPEs are noisy)."""
from __future__ import annotations

import hashlib
from typing import Iterable

from ..schema import Cvss, Finding, FindingSet, HostSet, severity_from_cvss
from .cpe import Cpe, CpeError, parse_cpe
from .match import eval_configurations
from .nvdsvc import NvdService

BASE_CONF_EXACT = 0.90
BASE_CONF_RANGE = 0.85
BASE_CONF_ANYVER = 0.25
BANNER_FACTOR = 0.9          # nmap -sV CPEs come from banners/probes, not an authoritative inventory
PLATFORM_UNCONFIRMED = 0.7
UNKNOWN_VERSION_FACTOR = 0.5


def _best_metric(cve: dict) -> Cvss:
    metrics = cve.get("metrics", {})
    for key, ver in (("cvssMetricV40", "4.0"), ("cvssMetricV31", "3.1"), ("cvssMetricV30", "3.0"),
                     ("cvssMetricV2", "2.0")):
        ms = metrics.get(key)
        if ms:
            prim = next((m for m in ms if m.get("type") == "Primary"), ms[0])
            d = prim.get("cvssData", {})
            return Cvss(version=d.get("version", ver), vector=d.get("vectorString", ""),
                        base=float(d.get("baseScore", 0.0)))
    return Cvss()


def _cwes(cve: dict) -> list[str]:
    out = []
    for w in cve.get("weaknesses", []):
        for d in w.get("description", []):
            v = d.get("value", "")
            if v.startswith("CWE-") and v not in out:
                out.append(v)
    return out


def _desc(cve: dict) -> str:
    for d in cve.get("descriptions", []):
        if d.get("lang") == "en":
            return d.get("value", "")[:500]
    return ""


def finding_id(cve: str, host: str, port: int | None) -> str:
    return "F-" + hashlib.sha1(f"{cve}|{host}|{port}".encode()).hexdigest()[:10]


def correlate(hosts: HostSet, nvd: NvdService, kev: Iterable[str] = (), epss: dict | None = None) -> FindingSet:
    kevs, epss = set(kev), epss or {}
    findings: dict[str, Finding] = {}
    for h in hosts.hosts:
        host_cpes: list[Cpe] = []
        for o in h.os_guess[:3]:
            for c in o.cpe:
                try:
                    host_cpes.append(parse_cpe(c))
                except CpeError:
                    pass
        for p in h.ports:
            if p.state != "open" or p.service is None:
                continue
            for raw in p.service.cpe:
                try:
                    svc = parse_cpe(raw)
                except CpeError:
                    continue
                if svc.part != "a":
                    continue
                all_cpes = [svc, *host_cpes]
                vms = Cpe(svc.part, svc.vendor, svc.product, svc.version if svc.version_known else "*",
                          svc.update).to_23()
                for cve in nvd.cves_for_virtual_match(vms):
                    if cve.get("vulnStatus") in ("Rejected",):
                        continue
                    res = eval_configurations(cve.get("configurations", []), all_cpes, svc)
                    if not res.matched:
                        continue
                    conf = BASE_CONF_EXACT if res.exact_version else (
                        BASE_CONF_ANYVER if res.version_unknown or not svc.version_known else BASE_CONF_RANGE)
                    conf *= BANNER_FACTOR
                    if res.platform_unconfirmed:
                        conf *= PLATFORM_UNCONFIRMED
                    if not svc.version_known:
                        conf *= UNKNOWN_VERSION_FACTOR
                    cvss = _best_metric(cve)
                    cid = cve["id"]
                    f = Finding(id=finding_id(cid, h.key, p.number), host=h.key, port=p.number, proto=p.proto,
                                source="nvd-correlate", title=f"{cid}: {svc.product} {svc.version if svc.version_known else ''}".strip(),
                                severity=severity_from_cvss(cvss.base) if cvss.base else "info", cvss=cvss,
                                cve=[cid], cwe=_cwes(cve), epss=epss.get(cid), kev=cid in kevs,
                                confidence=round(min(conf, 0.99), 3), description=_desc(cve),
                                matched_cpe=res.criteria[0] if res.criteria else vms)
                    old = findings.get(f.id)
                    if old is None or f.confidence > old.confidence:
                        findings[f.id] = f
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "none": 5}
    items = sorted(findings.values(), key=lambda f: (order[f.severity], -f.confidence, f.host, f.port or 0, f.id))
    return FindingSet(findings=items, run_ids=list(hosts.run_ids))
