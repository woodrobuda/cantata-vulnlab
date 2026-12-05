import base64
import json
import subprocess
import time
from dataclasses import replace

import pytest

from cantata_vulnlab.gate import canonical
from cantata_vulnlab.guarded import GuardContext, GuardDenied, build_bpf, guarded_run
from cantata_vulnlab.ratelimit import Limiter, RateLimited, TokenBucket
from cantata_vulnlab.scope import ScopeError, builtin_lab_roe, check_target, load_signed_roe


def roe_doc(priv, **over):
    body = {"v": 1, "scope_id": "lab-1", "cidrs": ["127.0.0.0/8"], "hostnames": ["localhost"],
            "tools": {"nmap": ["discovery", "top1000"], "ping": ["*"]}, "not_before": None, "not_after": None,
            "max_rate_per_s": 2, "max_hosts": 16, "authorization_ref": "test"}
    body.update(over)
    return {"payload": body, "signature": base64.b64encode(priv.sign(canonical(body))).decode()}


# ---- ROE -----------------------------------------------------------------------------------------------
def test_builtin_roe_is_loopback_only_unsigned(cfg):
    roe = builtin_lab_roe()
    assert not roe.signed
    assert check_target(roe, cfg.policy, "127.0.0.1") == ["127.0.0.1"]
    assert check_target(roe, cfg.policy, "localhost") == ["localhost"]
    assert check_target(roe, cfg.policy, "127.0.0.0/30") == ["127.0.0.0/30"]


@pytest.mark.parametrize("t", ["8.8.8.8", "10.0.0.1", "example.com", "-iR", "127.0.0.1 8.8.8.8", "", "0.0.0.0/0",
                               "127.0.0.0/8"])
def test_builtin_roe_refuses(cfg, t):
    with pytest.raises(ScopeError):
        check_target(builtin_lab_roe(), cfg.policy, t)


def test_signed_roe_verifies_and_is_hashed(cfg, keypair):
    roe = load_signed_roe(roe_doc(keypair[0]), cfg)
    assert roe.signed and len(roe.sha256) == 64 and roe.tool_allowed("nmap", "discovery")
    assert not roe.tool_allowed("nmap", "exploit") and not roe.tool_allowed("msf", None)


def test_signed_roe_fail_closed(cfg, keypair, tmp_path):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    with pytest.raises(ScopeError):
        load_signed_roe(roe_doc(Ed25519PrivateKey.generate()), cfg)       # wrong key
    with pytest.raises(ScopeError):
        load_signed_roe(roe_doc(keypair[0]), replace(cfg, gate_pubkey_path=None))  # no key configured
    d = roe_doc(keypair[0]); d["payload"]["cidrs"] = ["10.0.0.0/8"]
    with pytest.raises(ScopeError):
        load_signed_roe(d, cfg)                                           # tampered
    with pytest.raises(ScopeError):
        load_signed_roe({"payload": {}}, cfg)


def test_signed_roe_cannot_exceed_box_policy_ceiling(cfg, keypair):
    with pytest.raises(ScopeError, match="ceiling"):
        load_signed_roe(roe_doc(keypair[0], cidrs=["8.8.8.0/24"]), cfg)
    with pytest.raises(ScopeError, match="ceiling"):
        load_signed_roe(roe_doc(keypair[0], cidrs=["10.0.0.0/24"]), cfg)  # private but not allowlisted on this box


def test_roe_hostnames_other_than_localhost_unsupported(cfg, keypair):
    with pytest.raises(ScopeError):
        load_signed_roe(roe_doc(keypair[0], hostnames=["lab.example"]), cfg)


def test_roe_time_window(cfg, keypair):
    now = time.time()
    roe = load_signed_roe(roe_doc(keypair[0], not_before=now + 100, not_after=now + 200), cfg)
    with pytest.raises(ScopeError, match="window"):
        check_target(roe, cfg.policy, "127.0.0.1", now)
    assert check_target(roe, cfg.policy, "127.0.0.1", now + 150)


# ---- rate limit ----------------------------------------------------------------------------------------
def test_token_bucket_refills_with_injected_clock():
    t = [0.0]
    b = TokenBucket(1.0, 2.0, clock=lambda: t[0])
    assert b.try_take() and b.try_take() and not b.try_take()
    t[0] = 1.0
    assert b.try_take() and not b.try_take()
    assert b.wait_time() == pytest.approx(1.0)


def test_limiter_all_or_nothing_and_concurrency():
    t = [0.0]
    L = Limiter(global_rate=1, global_burst=10, tool_rate=1, tool_burst=10, target_rate=1, target_burst=1,
                max_concurrent=1, clock=lambda: t[0])
    L.acquire("nmap", ["127.0.0.1"])
    with pytest.raises(RateLimited, match="concurrency"):
        L.acquire("nmap", ["127.0.0.2"])
    L.release()
    with pytest.raises(RateLimited):  # per-target bucket empty for .1
        L.acquire("nmap", ["127.0.0.1"])
    t[0] = 5.0
    L.acquire("nmap", ["127.0.0.1"])
    L.release()


# ---- guarded_run ---------------------------------------------------------------------------------------
def denials(audit):
    return [e for e in audit.entries() if e["event"] == "guarded_run.deny"]


def test_happy_path_nmap_runs_with_argv_list_and_audit(gctx, runner):
    r = guarded_run(gctx, "nmap", ["-sT", "-p", "22,80", "-oX", "-"], ["127.0.0.1"], profile="discovery")
    argv = runner.calls[0][0]
    assert argv[0] == "/usr/bin/nmap" and argv[-1] == "127.0.0.1"
    assert "--max-rate" in argv and "-T3" in argv                      # defaults injected
    assert runner.calls[0][2] == {"PATH": runner.calls[0][2]["PATH"], "LC_ALL": "C", "LANG": "C"}
    ev = [e["event"] for e in gctx.audit.entries()]
    assert ev == ["guarded_run.start", "guarded_run.end"] and gctx.audit.verify() == 2
    assert r.run.audit_seq == 0 and r.run.scope_id == "builtin-loopback-lab"


def test_subprocess_default_runner_never_uses_shell(monkeypatch, cfg, audit):
    seen = {}

    def fake_run(argv, **kw):
        seen.update(kw, argv=argv)
        return subprocess.CompletedProcess(argv, 0, "", "")
    monkeypatch.setattr(subprocess, "run", fake_run)
    ctx = GuardContext(config=cfg, audit=audit, which=lambda b: "/usr/bin/" + b, euid=lambda: 1000)
    guarded_run(ctx, "ping", ["-c", "1"], ["127.0.0.1"])
    assert seen["shell"] is False and isinstance(seen["argv"], list) and seen["stdin"] == subprocess.DEVNULL


@pytest.mark.parametrize("tool,args,targets", [
    ("nmap", ["-sT"], ["8.8.8.8"]),                        # out of scope
    ("nmap", ["-sT"], ["example.com"]),                    # hostname, no DNS
    ("nmap", ["-iR", "10"], ["127.0.0.1"]),
    ("nmap", ["-iL", "/etc/hosts"], ["127.0.0.1"]),
    ("nmap", ["-oN", "/tmp/x"], ["127.0.0.1"]),
    ("nmap", ["--script", "exploit"], ["127.0.0.1"]),
    ("nmap", ["--script", "vuln,brute"], ["127.0.0.1"]),
    ("nmap", ["--script", "banner,intrusive"], ["127.0.0.1"]),
    ("nmap", ["--script-args", "x=1"], ["127.0.0.1"]),
    ("nmap", ["-T5"], ["127.0.0.1"]),
    ("nmap", ["--max-rate", "100000"], ["127.0.0.1"]),
    ("nmap", ["-D", "RND:10"], ["127.0.0.1"]),
    ("nmap", ["8.8.8.8"], ["127.0.0.1"]),                  # positional smuggling
    ("nmap", ["-p"], ["127.0.0.1"]),
    ("nmap", ["-p", "80; rm -rf /"], ["127.0.0.1"]),
    ("nmap", ["-sT;id"], ["127.0.0.1"]),
    ("ping", ["-c", "1000"], ["127.0.0.1"]),
    ("ping", ["-f"], ["127.0.0.1"]),                       # flood
    ("ping", [], []),
    ("rm", ["-rf", "/"], ["127.0.0.1"]),
    ("msfconsole", [], ["127.0.0.1"]),
    ("tshark", ["-r", "/etc/passwd"], []),
    ("tshark", ["-r", "x"], ["127.0.0.1"]),
    ("dumpcap", ["-i", "eth0", "-a", "duration:10", "-w", "w.pcap"], ["127.0.0.1"]),
    ("dumpcap", ["-i", "lo", "-a", "duration:99999", "-w", "w.pcap"], ["127.0.0.1"]),
    ("dumpcap", ["-i", "lo"], ["127.0.0.1"]),
])
def test_denials_fail_closed_audited_and_nothing_runs(gctx, runner, tool, args, targets):
    with pytest.raises(GuardDenied):
        guarded_run(gctx, tool, args, targets)
    assert runner.calls == []
    assert len(denials(gctx.audit)) == 1 and gctx.audit.verify() == 1


def test_refuses_root(gctx, runner):
    ctx = replace(gctx, euid=lambda: 0)
    with pytest.raises(GuardDenied, match="root"):
        guarded_run(ctx, "ping", ["-c", "1"], ["127.0.0.1"])
    assert runner.calls == []


def test_missing_binary_denied(gctx, runner):
    ctx = replace(gctx, which=lambda b: None)
    with pytest.raises(GuardDenied, match="not installed"):
        guarded_run(ctx, "ping", ["-c", "1"], ["127.0.0.1"])


def test_roe_profile_enforced(gctx, cfg, keypair, runner):
    roe = load_signed_roe(roe_doc(keypair[0]), cfg)
    ctx = replace(gctx, roe=roe)
    guarded_run(ctx, "nmap", ["-sT"], ["127.0.0.1"], profile="discovery")
    with pytest.raises(GuardDenied, match="ROE"):
        guarded_run(ctx, "nmap", ["-sT"], ["127.0.0.1"], profile="intrusive")
    with pytest.raises(GuardDenied, match="ROE"):
        guarded_run(ctx, "dumpcap", ["-i", "lo"], ["127.0.0.1"])


def test_rate_limit_denial_audited(gctx, runner):
    t = [0.0]
    ctx = replace(gctx, limiter=Limiter(global_rate=1, global_burst=1, clock=lambda: t[0]))
    guarded_run(ctx, "ping", ["-c", "1"], ["127.0.0.1"])
    with pytest.raises(GuardDenied, match="rate"):
        guarded_run(ctx, "ping", ["-c", "1"], ["127.0.0.1"])
    assert len(runner.calls) == 1 and len(denials(gctx.audit)) == 1


def test_concurrency_slot_released_after_failure(gctx):
    def boom(argv, timeout, env):
        raise subprocess.TimeoutExpired(argv, timeout)
    ctx = replace(gctx, runner=boom, limiter=Limiter(max_concurrent=1, global_rate=1000, global_burst=1000,
                                                      tool_rate=1000, tool_burst=1000, target_rate=1000, target_burst=1000))
    for _ in range(3):  # would raise 'concurrency' on attempt 2 if the slot leaked
        with pytest.raises(GuardDenied, match="timed out"):
            guarded_run(ctx, "ping", ["-c", "1"], ["127.0.0.1"])
    assert "guarded_run.timeout" in [e["event"] for e in ctx.audit.entries()]


def test_capture_filter_limited_to_scope_and_interface(gctx, runner, tmp_path):
    w = str(tmp_path / "evidence" / "c.pcap")
    guarded_run(gctx, "dumpcap", ["-i", "lo", "-a", "duration:5", "-w", w], ["127.0.0.1"])
    argv = runner.calls[0][0]
    assert argv[argv.index("-f") + 1] == build_bpf(["127.0.0.1"]) == "host 127.0.0.1"
    with pytest.raises(GuardDenied):  # caller-supplied filter that widens scope is refused
        guarded_run(gctx, "dumpcap", ["-i", "lo", "-a", "duration:5", "-w", w, "-f", "host 8.8.8.8"], ["127.0.0.1"])
    with pytest.raises(GuardDenied):  # output outside evidence dir
        guarded_run(gctx, "dumpcap", ["-i", "lo", "-a", "duration:5", "-w", "/tmp/x.pcap"], ["127.0.0.1"])


def test_audit_has_no_secret_values(gctx):
    from cantata_vulnlab.redact import Secret
    Secret("zz-very-secret-token-123")
    guarded_run(gctx, "ping", ["-c", "1"], ["127.0.0.1"])
    assert "zz-very-secret-token-123" not in gctx.audit.path.read_text()
