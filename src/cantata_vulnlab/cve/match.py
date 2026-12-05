"""Evaluate NVD CVE API 2.0 `configurations` against a host's CPEs."""
from __future__ import annotations

from dataclasses import dataclass, field

from .cpe import Cpe, CpeError, compare_versions, parse_cpe


@dataclass
class MatchResult:
    matched: bool = False
    criteria: list = field(default_factory=list)   # vulnerable criteria that matched
    exact_version: bool = False                    # matched on a concrete version (vs range / all versions)
    platform_unconfirmed: bool = False             # an AND platform node couldn't be checked (no OS info)
    version_unknown: bool = False                  # candidate had no usable version (all-versions match only)


def _wild(x: str) -> bool:
    return x in ("*", "")


def match_cpe(m: dict, cpe: Cpe) -> tuple[bool, bool, bool]:
    """(matches, exact_version, version_unknown) for one cpeMatch entry vs one candidate CPE."""
    try:
        crit = parse_cpe(m["criteria"])
    except (CpeError, KeyError):
        return False, False, False
    if crit.part != cpe.part or not (_wild(crit.vendor) or crit.vendor == cpe.vendor) \
            or not (_wild(crit.product) or crit.product == cpe.product):
        return False, False, False
    ranges = [m.get(k) for k in ("versionStartIncluding", "versionStartExcluding",
                                  "versionEndIncluding", "versionEndExcluding")]
    has_range = any(ranges)
    if not _wild(crit.version) and crit.version != "-":
        if not cpe.version_known:
            return False, False, True
        if compare_versions(crit.version, cpe.version) != 0:
            return False, False, False
        if not _wild(crit.update) and crit.update != "-" and not _wild(cpe.update) and crit.update != cpe.update:
            return False, False, False
        return True, True, False
    if has_range:
        if not cpe.version_known:
            return False, False, True
        v = cpe.version
        if m.get("versionStartIncluding") and compare_versions(v, m["versionStartIncluding"]) < 0:
            return False, False, False
        if m.get("versionStartExcluding") and compare_versions(v, m["versionStartExcluding"]) <= 0:
            return False, False, False
        if m.get("versionEndIncluding") and compare_versions(v, m["versionEndIncluding"]) > 0:
            return False, False, False
        if m.get("versionEndExcluding") and compare_versions(v, m["versionEndExcluding"]) >= 0:
            return False, False, False
        return True, False, False
    # criteria version is wildcard with no range = all versions affected
    return True, False, not cpe.version_known


def eval_node(node: dict, cpes: list[Cpe], have_platform: bool, target: Cpe) -> MatchResult:
    """`target` is the service CPE under test; vulnerable matches are checked against it, non-vulnerable
    ('running on') matches against any host CPE (OS etc.)."""
    op = (node.get("operator") or "OR").upper()
    parts: list[MatchResult] = []
    for m in node.get("cpeMatch", []):
        if m.get("vulnerable", True):
            ok, exact, unk = match_cpe(m, target)
            parts.append(MatchResult(ok, [m["criteria"]] if ok else [], exact, False, unk and ok))
        else:
            if not have_platform:
                parts.append(MatchResult(True, [], False, True, False))      # cannot check: partial credit
            else:
                ok = any(match_cpe(m, c)[0] for c in cpes)
                parts.append(MatchResult(ok))
    for child in node.get("nodes", []):
        parts.append(eval_node(child, cpes, have_platform, target))
    if not parts:
        res = MatchResult(False)
    elif op == "AND":
        ok = all(p.matched for p in parts)
        res = MatchResult(ok)
    else:
        ok = any(p.matched for p in parts)
        res = MatchResult(ok)
    if res.matched:
        used = [p for p in parts if p.matched] if op == "OR" else parts
        res.criteria = [c for p in used for c in p.criteria]
        res.exact_version = any(p.exact_version for p in used)
        res.platform_unconfirmed = any(p.platform_unconfirmed for p in used)
        res.version_unknown = any(p.version_unknown for p in used)
    if node.get("negate"):
        return MatchResult(not res.matched)
    return res


def eval_configurations(configs: list[dict], cpes: list[Cpe], target: Cpe) -> MatchResult:
    have_platform = any(c.part == "o" for c in cpes)
    best = MatchResult(False)
    for cfg in configs:
        op = (cfg.get("operator") or "OR").upper()
        nodes = cfg.get("nodes", [])
        results = [eval_node(n, cpes, have_platform, target) for n in nodes]
        if not results:
            continue
        ok = all(r.matched for r in results) if op == "AND" else any(r.matched for r in results)
        if ok:
            used = [r for r in results if r.matched]
            cand = MatchResult(True, [c for r in used for c in r.criteria], any(r.exact_version for r in used),
                               any(r.platform_unconfirmed for r in used), any(r.version_unknown for r in used))
            if not best.matched or (cand.exact_version and not best.exact_version):
                best = cand
    return best
