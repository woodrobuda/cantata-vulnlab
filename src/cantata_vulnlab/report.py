"""Phase 3 report output: schema-versioned JSON + self-contained HTML (Jinja2, autoescape on).

Times are stored/emitted in UTC in JSON and shown in America/Chicago in HTML. Structure follows
/workspace/plans/pentest/TEMPLATE_REPORT.md (exec summary, scope/ROE, methodology, environment,
findings, remediation, evidence appendix). PDF is out of scope for this phase.
"""
from __future__ import annotations

import hashlib
import json
import os
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from zoneinfo import ZoneInfo

from jinja2 import DictLoader, Environment, select_autoescape

from .audit import AuditLog
from .scope import VerifiedRoe
from .schema import (Evidence, FindingSet, HostSet, SEVERITY_ORDER, ScanRun, ReportBundle)

REPORT_SCHEMA_VERSION = 1
CHICAGO = ZoneInfo("America/Chicago")
DISCLAIMER = ("Private, owner-use lab assessment. Automated correlation of service banners to NVD records is "
              "heuristic: every finding carries a confidence score and must be validated before action. "
              "This is not a substitute for independent third-party testing.")


def _iso(d: datetime | None) -> str | None:
    return d.astimezone(timezone.utc).isoformat() if d else None


def build_model(hosts: HostSet, findings: FindingSet, roe: VerifiedRoe, runs: list[ScanRun],
                evidence: list[Evidence], audit: AuditLog | None, now: datetime | None = None,
                title: str = "Cantata VulnLab assessment") -> dict:
    now = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    sev = Counter(f.severity for f in findings.findings)
    head = audit.head() if audit else None
    body = {
        "schema_version": REPORT_SCHEMA_VERSION,
        "title": title,
        "generated_utc": now.isoformat(),
        "classification": "PRIVATE",
        "scope": {"scope_id": roe.scope_id, "networks": [str(n) for n in roe.networks],
                  "hostnames": list(roe.hostnames), "tools": {k: list(v) for k, v in roe.tools.items()},
                  "not_before": roe.not_before, "not_after": roe.not_after, "max_hosts": roe.max_hosts,
                  "authorization_ref": roe.authorization_ref, "roe_sha256": roe.sha256, "roe_signed": roe.signed},
        "summary": {"hosts": len(hosts.hosts), "open_ports": sum(1 for h in hosts.hosts for p in h.ports if p.state == "open"),
                    "findings": len(findings.findings), "by_severity": {s: sev.get(s, 0) for s in SEVERITY_ORDER if sev.get(s, 0)},
                    "kev": sum(1 for f in findings.findings if f.kev)},
        "methodology": {"runs": [{"id": r.id, "tool": r.tool, "args": r.args_redacted, "started_utc": _iso(r.started),
                                  "ended_utc": _iso(r.ended), "audit_seq": r.audit_seq} for r in runs]},
        "environment": {"audit_head_seq": head.seq if head else None, "audit_head_hash": head.hash if head else None},
        "hosts": [json.loads(h.model_dump_json()) for h in hosts.hosts],
        "hops": [json.loads(h.model_dump_json()) for h in hosts.hops],
        "findings": [json.loads(f.model_dump_json()) for f in findings.findings],
        "evidence": [{"sha256": e.sha256, "media_type": e.media_type, "run_id": e.run_id} for e in evidence],
        "disclaimer": DISCLAIMER,
    }
    body["body_sha256"] = hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    return body


def _remediation(f: dict) -> str:
    return ("Upgrade or patch the affected component to a fixed release, restrict exposure, and re-scan to verify."
            if f["severity"] in ("critical", "high", "medium") else "Review; schedule with routine maintenance.")


def _ct(iso: str | None) -> str:
    if not iso:
        return "-"
    return datetime.fromisoformat(iso).astimezone(CHICAGO).strftime("%a %b %d, %Y %I:%M %p %Z")


HTML = """<!doctype html><html lang="en"><head><meta charset="utf-8"><title>{{ m.title }}</title>
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>body{font:15px/1.5 system-ui,sans-serif;max-width:60rem;margin:2rem auto;padding:0 1rem;color:#1b1b1b}
table{border-collapse:collapse;width:100%;margin:.5rem 0}th,td{border:1px solid #ccc;padding:.3rem .5rem;text-align:left;vertical-align:top}
th{background:#f3f3f3}.sev-critical{background:#f8d7da}.sev-high{background:#fde2c8}.sev-medium{background:#fff3cd}.sev-low{background:#e2f0d9}
.banner{background:#222;color:#fff;padding:.4rem .8rem}code{font-size:.85em;word-break:break-all}</style></head><body>
<div class="banner">PRIVATE &mdash; owner use only. Copyright 2026 Roy Woods.</div>
<h1>{{ m.title }}</h1>
<p>Generated {{ ct(m.generated_utc) }} (stored UTC {{ m.generated_utc }}). Report schema v{{ m.schema_version }}. Body SHA-256 <code>{{ m.body_sha256 }}</code></p>
<h2>1. Executive summary</h2>
<p>{{ m.summary.hosts }} host(s), {{ m.summary.open_ports }} open port(s), {{ m.summary.findings }} finding(s)
{% if m.summary.by_severity %}(
{%- for s, n in m.summary.by_severity.items() %}{{ n }} {{ s }}{{ ", " if not loop.last }}{% endfor %}){% endif %}.
{% if m.summary.kev %}{{ m.summary.kev }} finding(s) appear in the CISA KEV list.{% endif %}</p>
{% if top %}<p>Top risks:</p><ol>{% for f in top %}<li>{{ f.title }} on {{ f.host }}{% if f.port %}:{{ f.port }}{% endif %}
 &mdash; {{ f.severity }}{% if f.cvss.base %} (CVSS {{ f.cvss.base }}){% endif %}, confidence {{ "%.0f"|format(f.confidence*100) }}%</li>{% endfor %}</ol>{% else %}<p>No findings.</p>{% endif %}
<p><em>{{ m.disclaimer }}</em></p>
<h2>2. Scope and rules of engagement</h2>
<table><tr><th>Scope ID</th><td>{{ m.scope.scope_id }}</td></tr>
<tr><th>Networks</th><td>{{ m.scope.networks|join(", ") }}{% if m.scope.hostnames %}; hostnames: {{ m.scope.hostnames|join(", ") }}{% endif %}</td></tr>
<tr><th>Tools permitted</th><td>{{ m.scope.tools.keys()|list|join(", ") }}</td></tr>
<tr><th>Max hosts per target</th><td>{{ m.scope.max_hosts }}</td></tr>
<tr><th>Authorization</th><td>{{ m.scope.authorization_ref }}</td></tr>
<tr><th>ROE</th><td>{{ "signed by Roy Woods" if m.scope.roe_signed else "built-in loopback-only ROE (unsigned)" }}; SHA-256 <code>{{ m.scope.roe_sha256 }}</code></td></tr></table>
<h2>3. Methodology</h2>
<table><tr><th>Run</th><th>Tool</th><th>Arguments</th><th>Started (CT)</th></tr>
{% for r in m.methodology.runs %}<tr><td><code>{{ r.id[:8] }}</code></td><td>{{ r.tool }}</td><td><code>{{ r.args|join(" ") }}</code></td><td>{{ ct(r.started_utc) }}</td></tr>{% endfor %}</table>
<h2>4. Environment</h2>
<p>Audit log head: seq {{ m.environment.audit_head_seq }}, hash <code>{{ m.environment.audit_head_hash }}</code> (verify with <code>vulnlab audit verify</code>).</p>
<h2>5. Hosts and services</h2>
{% for h in m.hosts %}<h3>{{ h.addrs|join(", ") }}{% if h.hostnames %} ({{ h.hostnames|join(", ") }}){% endif %} &mdash; {{ h.status }}</h3>
<p>Sources: {{ h.sources|join(", ") }}{% if h.os_guess %}; OS guess: {{ h.os_guess[0].name }} ({{ h.os_guess[0].accuracy }}%){% endif %}</p>
{% if h.ports %}<table><tr><th>Port</th><th>State</th><th>Service</th></tr>{% for p in h.ports %}<tr><td>{{ p.number }}/{{ p.proto }}</td><td>{{ p.state }}</td>
<td>{% if p.service %}{{ p.service.name }} {{ p.service.product }} {{ p.service.version }}{% endif %}</td></tr>{% endfor %}</table>{% endif %}{% endfor %}
<h2>6. Findings</h2>
<table><tr><th>ID</th><th>Title</th><th>Where</th><th>Severity</th><th>CVSS</th><th>Confidence</th><th>KEV</th></tr>
{% for f in m.findings %}<tr class="sev-{{ f.severity }}"><td>{{ f.id }}</td><td>{{ f.title }}</td><td>{{ f.host }}{% if f.port %}:{{ f.port }}/{{ f.proto }}{% endif %}</td>
<td>{{ f.severity }}</td><td>{{ f.cvss.base or "-" }}</td><td>{{ "%.0f"|format(f.confidence*100) }}%</td><td>{{ "yes" if f.kev else "no" }}</td></tr>{% endfor %}</table>
{% for f in m.findings %}<h3>{{ f.id }} &mdash; {{ f.title }}</h3>
<p>{{ f.description }}</p><p>CVE: {{ f.cve|join(", ") }}; CWE: {{ f.cwe|join(", ") or "-" }}; vector: <code>{{ f.cvss.vector or "-" }}</code>; matched CPE: <code>{{ f.matched_cpe }}</code>{% if f.epss is not none %}; EPSS {{ f.epss }}{% endif %}</p>
<p><strong>Remediation:</strong> {{ remediation(f) }}</p>{% endfor %}
<h2>7. Evidence appendix</h2>
<table><tr><th>SHA-256</th><th>Type</th><th>Run</th></tr>{% for e in m.evidence %}<tr><td><code>{{ e.sha256 }}</code></td><td>{{ e.media_type }}</td><td><code>{{ e.run_id[:8] }}</code></td></tr>{% endfor %}</table>
</body></html>"""

_env = Environment(loader=DictLoader({"r.html": HTML}), autoescape=select_autoescape(default=True, default_for_string=True))


def render_html(m: dict) -> str:
    top = [f for f in m["findings"] if f["severity"] in ("critical", "high")][:5]
    return _env.get_template("r.html").render(m=m, top=top, ct=_ct, remediation=_remediation)


def _write(path: Path, data: str) -> str:
    fd = os.open(path, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(data)
    return hashlib.sha256(data.encode()).hexdigest()


def write_report(model: dict, out_dir: Path | str, stem: str = "report") -> ReportBundle:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True, mode=0o700)
    jp, hp = out / f"{stem}.json", out / f"{stem}.html"
    jh = _write(jp, json.dumps(model, indent=2, sort_keys=True))
    hh = _write(hp, render_html(model))
    return ReportBundle(json_path=str(jp), html_path=str(hp), sha256_json=jh, sha256_html=hh)
