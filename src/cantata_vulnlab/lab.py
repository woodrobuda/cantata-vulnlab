"""Lab-mode isolation check: refuse to run 'lab' mode if this machine has a default route that reaches
outside. On this shared box a default route exists, so lab mode is refused by design; the real lab
runs on Roy's own machine (disposable VM), never here."""
from __future__ import annotations

from pathlib import Path
from typing import Callable


class LabNotIsolated(Exception):
    pass


def default_routes(route_text: str) -> list[str]:
    """Parse /proc/net/route text; return interfaces carrying a default route (destination 00000000, mask 00000000)."""
    out = []
    for line in route_text.splitlines()[1:]:
        f = line.split()
        if len(f) >= 8 and f[1] == "00000000" and f[7] == "00000000":
            out.append(f[0])
    return out


def assert_lab_isolated(read_routes: Callable[[], str] = lambda: Path("/proc/net/route").read_text(),
                        read_routes6: Callable[[], str] = lambda: (Path("/proc/net/ipv6_route").read_text()
                                                                    if Path("/proc/net/ipv6_route").exists() else "")) -> None:
    try:
        v4 = default_routes(read_routes())
    except OSError as exc:  # cannot prove isolation -> refuse
        raise LabNotIsolated(f"cannot read routing table: {exc}") from None
    v6 = [l.split()[-1] for l in read_routes6().splitlines()
          if len(l.split()) >= 10 and l.split()[0] == "0" * 32 and l.split()[1] == "00" and l.split()[-1] != "lo"]
    if v4 or v6:
        raise LabNotIsolated(f"default route present via {sorted(set(v4 + v6))}: lab mode refused (egress possible)")
