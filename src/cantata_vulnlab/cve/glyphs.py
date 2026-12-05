from __future__ import annotations

from ..guarded import GuardDenied
from ..registry import GuardedRegistry
from ..runtime import RunEnv
from ..schema import FindingSet, HostSet
from .correlate import correlate


def register(reg: GuardedRegistry) -> None:
    @reg.glyph("VULN", "kcve", inputs={"hosts": HostSet}, outputs={"findings": FindingSet})
    def kcve(env: RunEnv, params, inputs):
        if env.nvd is None:
            raise GuardDenied("kcve needs an NvdService (mock/recorded fixtures offline; live NVD needs Roy's OK)")
        fs = correlate(inputs["hosts"], env.nvd, env.kev, env.epss)
        if env.store is not None:
            env.store.save_findings(fs)
        return {"findings": fs}
