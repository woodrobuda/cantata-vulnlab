"""guarded_run: the ONLY way a network-facing tool may be executed by this package.

Order (every step audited; any failure fails closed and is audited as a denial):
  tool known -> not root -> ROE tool/profile permitted -> time window -> targets validated at
  execution time (ROE and box policy, no DNS) -> argv strictly allowlisted (no shell, no
  positionals, nothing outside the tool's flag catalogue) -> rate limit + concurrency slot ->
  run with minimal env and timeout -> audit end with output hash.
"""
from __future__ import annotations

import hashlib
import os
import re
import shutil
import subprocess
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Mapping, Sequence

from .audit import AuditLog
from .config import Config
from .netpolicy import NetworkPolicy
from .ratelimit import Limiter, RateLimited
from .schema import ScanRun
from .scope import ScopeError, VerifiedRoe, builtin_lab_roe, check_target

SAFE_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
NMAP_MAX_RATE = 100
SAFE_NSE = frozenset({"banner", "http-title", "ssl-cert", "ssh-hostkey", "safe", "default", "version"})
CAPTURE_MAX_SECONDS = 300


class GuardDenied(Exception):
    """Refusal by policy (scope, ROE, args, rate, privilege). Always audited."""


class ToolMissing(GuardDenied):
    pass


@dataclass
class RunResult:
    run: ScanRun
    argv: list
    returncode: int
    stdout: str
    stderr: str


@dataclass
class GuardContext:
    config: Config
    audit: AuditLog
    roe: VerifiedRoe = field(default_factory=builtin_lab_roe)
    limiter: Limiter = field(default_factory=Limiter)
    operator: str = "unknown"
    evidence_dir: Path = Path("state/evidence")
    interfaces: tuple = ("lo",)
    runner: Callable[..., subprocess.CompletedProcess] = None  # type: ignore[assignment]
    which: Callable[[str], str | None] = None  # type: ignore[assignment]
    euid: Callable[[], int] = os.geteuid
    now: Callable[[], float] = time.time

    def __post_init__(self):
        if self.runner is None:
            self.runner = _default_runner
        if self.which is None:
            self.which = lambda b: shutil.which(b, path=SAFE_PATH)


def _default_runner(argv, timeout, env):
    # shell=False and argv list ONLY. stdin closed. Minimal environment.
    return subprocess.run(argv, shell=False, capture_output=True, text=True, timeout=timeout, env=env,
                          stdin=subprocess.DEVNULL, check=False)


# ---- argument validators ------------------------------------------------------------------------------

def _int(lo, hi):
    def v(x):
        if not re.fullmatch(r"\d{1,6}", x) or not lo <= int(x) <= hi:
            raise GuardDenied(f"value {x!r} outside {lo}..{hi}")
    return v


def _enum(*vals):
    def v(x):
        if x not in vals:
            raise GuardDenied(f"value {x!r} not one of {vals}")
    return v


def _ports(x):
    if not re.fullmatch(r"[0-9]{1,5}(-[0-9]{1,5})?(,[0-9]{1,5}(-[0-9]{1,5})?){0,63}", x):
        raise GuardDenied(f"bad port spec {x!r}")


def _scripts(x):
    for s in x.split(","):
        if s not in SAFE_NSE:
            raise GuardDenied(f"NSE script/category {s!r} not allowed (exploit/dos/brute/intrusive/etc. need approval)")


def _timeout_spec(x):
    if not re.fullmatch(r"\d{1,3}[sm]", x):
        raise GuardDenied("bad host-timeout")


def _under(root: Path):
    def v(x):
        p = Path(os.path.abspath(x))
        r = Path(os.path.abspath(root))
        if r != p and r not in p.parents:
            raise GuardDenied(f"path {x!r} outside evidence dir")
        if ".." in Path(x).parts:
            raise GuardDenied("path traversal")
    return v


@dataclass(frozen=True)
class ToolSpec:
    name: str
    binary: str
    net: bool                      # touches the network (needs targets)
    bool_flags: frozenset
    value_flags: Mapping[str, Callable]
    regex_flags: tuple = ()        # single-token flags matched by regex, e.g. -T3

    def build(self, ctx: "GuardContext", targets: list[str]):
        return self.bool_flags, self.value_flags


NMAP_REFUSED_HINT = {"-iR", "-iL", "-oN", "-oG", "-oA", "-oS", "-D", "-S", "-e", "--script-args", "--datadir",
                     "--resume", "--proxies", "--spoof-mac", "--send-eth", "--privileged", "--interactive", "--stylesheet"}


def _specs(ctx: GuardContext, targets: list[str]) -> dict[str, ToolSpec]:
    return {
        "ping": ToolSpec("ping", "ping", True, frozenset({"-n", "-4", "-6"}),
                         {"-c": _int(1, 5), "-W": _int(1, 5), "-w": _int(1, 10)}),
        "mtr": ToolSpec("mtr", "mtr", True, frozenset({"--json", "-n", "--report", "-j"}),
                        {"-c": _int(1, 10), "-m": _int(1, 30)}),
        "traceroute": ToolSpec("traceroute", "traceroute", True, frozenset({"-n"}),
                               {"-m": _int(1, 30), "-q": _int(1, 3), "-w": _int(1, 5)}),
        "nmap": ToolSpec("nmap", "nmap", True,
                         frozenset({"-sT", "-sS", "-sV", "-sn", "-Pn", "-n", "-F", "--open", "-sU"}),
                         {"-p": _ports, "--top-ports": _int(1, 1000), "--max-rate": _int(1, NMAP_MAX_RATE),
                          "--script": _scripts, "--host-timeout": _timeout_spec, "-oX": _enum("-"),
                          "--version-intensity": _int(0, 5)},
                         regex_flags=(re.compile(r"-T[0-3]"),)),
        "dumpcap": ToolSpec("dumpcap", "dumpcap", True, frozenset({"-q", "-P"}),
                            {"-i": _enum(*ctx.interfaces), "-a": _capture_dur, "-b": _capture_ring,
                             "-f": _enum(build_bpf(targets)) if targets else _enum(),
                             "-w": _under(ctx.evidence_dir)}),
        "tshark": ToolSpec("tshark", "tshark", False, frozenset({"-n"}),
                           {"-r": _under(ctx.evidence_dir), "-T": _enum("pdml")}),
    }


def _capture_dur(x):
    m = re.fullmatch(r"duration:(\d{1,4})", x)
    if not m or not 1 <= int(m.group(1)) <= CAPTURE_MAX_SECONDS:
        raise GuardDenied(f"capture duration must be duration:1..{CAPTURE_MAX_SECONDS}")


def _capture_ring(x):
    m = re.fullmatch(r"(filesize|files):(\d{1,6})", x)
    if not m or (m.group(1) == "filesize" and int(m.group(2)) > 100_000) or (m.group(1) == "files" and int(m.group(2)) > 10):
        raise GuardDenied("ring buffer limits exceeded (filesize<=100000 kB, files<=10)")


def build_bpf(targets: Sequence[str]) -> str:
    """BPF filter limited to the (already scope-checked) targets. Targets are validated IPs/CIDRs/localhost."""
    parts = []
    for t in targets:
        t = "127.0.0.1" if t == "localhost" else t
        parts.append(f"net {t}" if "/" in t else f"host {t}")
    return " or ".join(parts)


def validate_args(spec: ToolSpec, args: Sequence[str], ctx: GuardContext, targets: list[str]) -> list[str]:
    bools, vals = spec.build(ctx, targets)
    out: list[str] = []
    i = 0
    args = list(args)
    while i < len(args):
        a = args[i]
        if not isinstance(a, str) or "\x00" in a:
            raise GuardDenied("non-string argument")
        if a in NMAP_REFUSED_HINT and spec.name == "nmap":
            raise GuardDenied(f"nmap flag {a} is refused (needs a signed approval; not available in this build)")
        if a in bools:
            out.append(a); i += 1
        elif a in vals:
            if i + 1 >= len(args):
                raise GuardDenied(f"flag {a} needs a value")
            v = args[i + 1]
            if not isinstance(v, str) or v.startswith("-") and a != "-oX":
                raise GuardDenied(f"flag {a} needs a plain value")
            vals[a](v)
            out += [a, v]; i += 2
        elif any(r.fullmatch(a) for r in spec.regex_flags):
            out.append(a); i += 1
        elif a.startswith("-"):
            raise GuardDenied(f"{spec.name}: flag {a!r} is not in the allowlist")
        else:
            raise GuardDenied(f"{spec.name}: positional argument {a!r} refused (targets are passed separately)")
    return out


def _deny(ctx: GuardContext, tool: str, reason: str, **extra) -> GuardDenied:
    ctx.audit.append("guarded_run.deny", {"tool": tool, "reason": reason, "scope_id": ctx.roe.scope_id,
                                           "roe_sha256": ctx.roe.sha256, **extra}, actor=ctx.operator)
    return GuardDenied(reason)


def guarded_run(ctx: GuardContext, tool: str, args: Sequence[str], targets: Sequence[str],
                profile: str | None = None, timeout: float = 60.0) -> RunResult:
    targets = list(targets)
    safe_args = [str(a)[:200] for a in args]
    try:
        specs = _specs(ctx, [])  # catalogue lookup without needing targets yet
        if tool not in specs:
            raise _deny(ctx, tool, "unknown tool", args=safe_args)
        if ctx.euid() == 0:
            raise _deny(ctx, tool, "refusing to run as root", args=safe_args)
        if not ctx.roe.tool_allowed(tool, profile):
            raise _deny(ctx, tool, "tool/profile not permitted by ROE", args=safe_args, profile=profile)
        now = ctx.now()
        if not ctx.roe.in_window(now):
            raise _deny(ctx, tool, "outside ROE time window", args=safe_args)

        explicit: list[str] = []
        spec = specs[tool]
        if spec.net:
            if not targets:
                raise _deny(ctx, tool, "network tool requires at least one target", args=safe_args)
            for t in targets:
                try:
                    explicit += check_target(ctx.roe, ctx.config.policy, t, now)
                except ScopeError as exc:
                    raise _deny(ctx, tool, f"target refused: {exc}", args=safe_args, targets=targets) from None
        elif targets:
            raise _deny(ctx, tool, "offline tool takes no targets", args=safe_args)

        spec = _specs(ctx, explicit)[tool]
        try:
            argv_args = validate_args(spec, args, ctx, explicit)
        except GuardDenied as exc:
            raise _deny(ctx, tool, f"argument refused: {exc}", args=safe_args, targets=explicit) from None
        if tool == "nmap" and "--max-rate" not in argv_args:
            argv_args += ["--max-rate", str(NMAP_MAX_RATE)]
        if tool == "nmap" and not any(re.fullmatch(r"-T[0-3]", a) for a in argv_args):
            argv_args.append("-T3")
        if tool == "dumpcap" and not ("-w" in argv_args and "-a" in argv_args):
            raise _deny(ctx, tool, "dumpcap requires -w <file in evidence dir> and -a duration:N", args=safe_args)
        if tool == "dumpcap" and "-f" not in argv_args:
            argv_args += ["-f", build_bpf(explicit)]

        binary = ctx.which(spec.binary)
        if not binary:
            raise _deny(ctx, tool, f"tool binary {spec.binary!r} not installed", args=safe_args)
        argv = [binary, *argv_args, *([] if tool == "dumpcap" else explicit)]

        try:
            ctx.limiter.acquire(tool, explicit)
        except RateLimited as exc:
            raise _deny(ctx, tool, str(exc), args=safe_args, targets=explicit) from None
    except GuardDenied:
        raise

    run = ScanRun(id=str(uuid.uuid4()), tool=tool, args_redacted=argv[1:], scope_id=ctx.roe.scope_id,
                  roe_sha256=ctx.roe.sha256, operator=ctx.operator)
    try:
        start = ctx.audit.append("guarded_run.start", {"run_id": run.id, "tool": tool, "argv": argv,
                                                        "targets": explicit, "scope_id": ctx.roe.scope_id,
                                                        "roe_sha256": ctx.roe.sha256, "decision": "allow",
                                                        "profile": profile}, actor=ctx.operator)
        run.audit_seq = start.seq
        env = {"PATH": SAFE_PATH, "LC_ALL": "C", "LANG": "C"}
        try:
            cp = ctx.runner(argv, timeout, env)
        except subprocess.TimeoutExpired:
            ctx.audit.append("guarded_run.timeout", {"run_id": run.id, "tool": tool}, actor=ctx.operator)
            raise GuardDenied(f"{tool} timed out after {timeout}s") from None
        out, err = cp.stdout or "", cp.stderr or ""
        from .schema import utcnow
        run.ended = utcnow()
        ctx.audit.append("guarded_run.end", {"run_id": run.id, "tool": tool, "returncode": cp.returncode,
                                              "stdout_sha256": hashlib.sha256(out.encode()).hexdigest(),
                                              "stdout_bytes": len(out), "stderr_bytes": len(err)}, actor=ctx.operator)
        return RunResult(run, argv, cp.returncode, out, err)
    finally:
        ctx.limiter.release()
