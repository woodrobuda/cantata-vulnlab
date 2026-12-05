from __future__ import annotations

from datetime import datetime, timezone

from .registry import GuardedRegistry
from .report import build_model, write_report
from .runtime import RunEnv
from .schema import FindingSet, HostSet, ReportBundle


def register(reg: GuardedRegistry) -> None:
    @reg.glyph("VULN", "kreport", inputs={"hosts": HostSet, "findings": FindingSet}, outputs={"report": ReportBundle},
               kind="report", params=["title", "stem"])
    def kreport(env: RunEnv, params, inputs):
        hosts, fs = inputs["hosts"], inputs["findings"]
        run_ids = set(hosts.run_ids) | set(fs.run_ids)
        runs = env.store.runs(run_ids) if env.store else []
        evidence = env.store.evidence_for_runs(run_ids) if env.store else []
        now = env.now() if env.now else datetime.now(timezone.utc)
        model = build_model(hosts, fs, env.guard.roe, runs, evidence, env.guard.audit, now,
                            title=params.get("title", "Cantata VulnLab assessment"))
        bundle = write_report(model, env.out_dir, params.get("stem", "report"))
        env.guard.audit.append("report.written", {"json_sha256": bundle.sha256_json, "html_sha256": bundle.sha256_html,
                                                   "findings": len(fs.findings)}, actor=env.guard.operator)
        return {"report": bundle}
