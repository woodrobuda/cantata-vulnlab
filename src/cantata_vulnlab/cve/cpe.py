"""CPE 2.2 URI / 2.3 formatted-string parsing and version comparison (best effort, documented)."""
from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import unquote


class CpeError(ValueError):
    pass


@dataclass(frozen=True)
class Cpe:
    part: str
    vendor: str
    product: str
    version: str = "*"
    update: str = "*"
    rest: tuple = ("*",) * 6

    def to_23(self) -> str:
        return ":".join(["cpe", "2.3", self.part, self.vendor, self.product, self.version, self.update, *self.rest])

    @property
    def version_known(self) -> bool:
        return self.version not in ("*", "-", "")


def _unesc(s: str) -> str:
    return re.sub(r"\\(.)", r"\1", s)


def _split23(s: str) -> list[str]:
    return [x.replace("\x00", ":") for x in s.replace("\\:", "\x00").split(":")]


def parse_cpe(s: str) -> Cpe:
    s = s.strip()
    if s.startswith("cpe:2.3:"):
        f = _split23(s)
        if len(f) != 13:
            raise CpeError(f"bad CPE 2.3 string: {s!r}")
        return Cpe(f[2], f[3].lower(), f[4].lower(), _unesc(f[5]), _unesc(f[6]), tuple(f[7:]))
    if s.startswith("cpe:/"):
        f = [unquote(x) for x in s[5:].split(":")]
        if len(f) < 3 or f[0] not in ("a", "o", "h"):
            raise CpeError(f"bad CPE 2.2 URI: {s!r}")
        f += [""] * (6 - len(f))
        v = f[3] or "*"
        u = f[4] or "*"
        m = re.fullmatch(r"(\d+(?:\.\d+)*)(p\d+)", v)
        if f[2].lower() == "openssh" and m and u == "*":   # banner '8.9p1' is NVD version 8.9 + update p1
            v, u = m.group(1), m.group(2)
        return Cpe(f[0], f[1].lower(), f[2].lower(), v, u, ("*",) * 6)
    raise CpeError(f"unrecognised CPE: {s!r}")


_TOK = re.compile(r"\d+|[A-Za-z]+")
_PRE = {"alpha": -3, "a": -3, "beta": -2, "b": -2, "pre": -2, "rc": -1, "dev": -4, "snapshot": -4}


def _key(v: str) -> list[tuple[int, int | str]]:
    out: list[tuple[int, int | str]] = []
    for t in _TOK.findall(v.lower()):
        if t.isdigit():
            out.append((1, int(t)))
        else:
            out.append((0, _PRE.get(t, 2) if t in _PRE else 2))  # prerelease tags sort below, others (p, sp, update) above
    return out


def compare_versions(a: str, b: str) -> int:
    """-1/0/1. Numeric tokens compare numerically; known pre-release tags sort before a release; other letter
    tags (p, sp, u ...) sort after it. Heuristic: banner versions are messy, so callers lower confidence."""
    ka, kb = _key(a), _key(b)
    n = max(len(ka), len(kb))
    for i in range(n):
        x = ka[i] if i < len(ka) else (1, 0)
        y = kb[i] if i < len(kb) else (1, 0)
        if i >= len(ka) and y[0] == 0 and isinstance(y[1], int) and y[1] < 0:
            return 1       # a is release, b is pre-release
        if i >= len(kb) and x[0] == 0 and isinstance(x[1], int) and x[1] < 0:
            return -1
        if x == y:
            continue
        # compare as (type-weighted) tuples: letters-above-release only when appended after numbers
        tx = (x[1] if x[0] == 1 else (x[1] if isinstance(x[1], int) and x[1] < 0 else 1000))
        ty = (y[1] if y[0] == 1 else (y[1] if isinstance(y[1], int) and y[1] < 0 else 1000))
        if tx != ty:
            return -1 if tx < ty else 1
    return 0
