// Copyright 2026 Roy Woods
// Licensed under the Apache License, Version 2.0
//! guarded_run: the ONLY way a network-facing tool may be executed by this package.
//! Tests inject a fake runner; this module never opens sockets itself.
use crate::audit::AuditLog;
use crate::config::Config;
pub use crate::error::GuardDenied;
use crate::ratelimit::Limiter;
use crate::schema::ScanRun;
use crate::scope::{builtin_lab_roe, check_target, VerifiedRoe};
use regex::Regex;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;

pub const SAFE_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
pub const NMAP_MAX_RATE: i64 = 100;
pub const CAPTURE_MAX_SECONDS: i64 = 300;

pub const SAFE_NSE: &[&str] = &[
    "banner",
    "http-title",
    "ssl-cert",
    "ssh-hostkey",
    "safe",
    "default",
    "version",
];

pub const NMAP_REFUSED_HINT: &[&str] = &[
    "-iR",
    "-iL",
    "-oN",
    "-oG",
    "-oA",
    "-oS",
    "-D",
    "-S",
    "-e",
    "--script-args",
    "--datadir",
    "--resume",
    "--proxies",
    "--spoof-mac",
    "--send-eth",
    "--privileged",
    "--interactive",
    "--stylesheet",
];

#[derive(Debug, Clone)]
pub struct Completed {
    pub returncode: i32,
    pub stdout: String,
    pub stderr: String,
}

pub type Runner = Arc<
    dyn Fn(&[String], f64, &HashMap<String, String>) -> Result<Completed, GuardDenied>
        + Send
        + Sync,
>;
pub type Which = Arc<dyn Fn(&str) -> Option<String> + Send + Sync>;
pub type Euid = Arc<dyn Fn() -> u32 + Send + Sync>;
pub type NowFn = Arc<dyn Fn() -> f64 + Send + Sync>;

#[derive(Debug, Clone)]
pub struct RunResult {
    pub run: ScanRun,
    pub argv: Vec<String>,
    pub returncode: i32,
    pub stdout: String,
    pub stderr: String,
}

fn wall_now() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

fn default_which(binary: &str) -> Option<String> {
    for dir in SAFE_PATH.split(':') {
        let p = Path::new(dir).join(binary);
        if p.is_file() {
            return Some(p.to_string_lossy().into_owned());
        }
    }
    None
}

fn default_euid() -> u32 {
    unsafe { libc::geteuid() }
}

/// Default runner: argv list only, no shell, stdin closed, minimal environment.
pub fn default_runner(
    argv: &[String],
    timeout: f64,
    env: &HashMap<String, String>,
) -> Result<Completed, GuardDenied> {
    if argv.is_empty() {
        return Err(GuardDenied::new("empty argv"));
    }
    let mut cmd = Command::new(&argv[0]);
    cmd.args(&argv[1..])
        .env_clear()
        .envs(env)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().map_err(|e| GuardDenied::new(e.to_string()))?;
    let start = std::time::Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let mut stdout = String::new();
                let mut stderr = String::new();
                use std::io::Read;
                if let Some(mut out) = child.stdout.take() {
                    let _ = out.read_to_string(&mut stdout);
                }
                if let Some(mut err) = child.stderr.take() {
                    let _ = err.read_to_string(&mut stderr);
                }
                return Ok(Completed {
                    returncode: status.code().unwrap_or(-1),
                    stdout,
                    stderr,
                });
            }
            Ok(None) => {
                if start.elapsed().as_secs_f64() > timeout {
                    let _ = child.kill();
                    return Err(GuardDenied::new(format!("timed out after {timeout}s")));
                }
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            Err(e) => return Err(GuardDenied::new(e.to_string())),
        }
    }
}

pub struct GuardContext {
    pub config: Config,
    pub audit: AuditLog,
    pub roe: VerifiedRoe,
    pub limiter: Limiter,
    pub operator: String,
    pub evidence_dir: PathBuf,
    pub interfaces: Vec<String>,
    pub runner: Runner,
    pub which: Which,
    pub euid: Euid,
    pub now: NowFn,
}

impl GuardContext {
    pub fn new(config: Config, audit: AuditLog) -> Self {
        Self {
            config,
            audit,
            roe: builtin_lab_roe(),
            limiter: Limiter::default(),
            operator: "unknown".into(),
            evidence_dir: PathBuf::from("state/evidence"),
            interfaces: vec!["lo".into()],
            runner: Arc::new(default_runner),
            which: Arc::new(default_which),
            euid: Arc::new(default_euid),
            now: Arc::new(wall_now),
        }
    }
}

fn deny(ctx: &GuardContext, tool: &str, reason: &str, extra: serde_json::Value) -> GuardDenied {
    let mut data = json!({
        "tool": tool,
        "reason": reason,
        "scope_id": ctx.roe.scope_id,
        "roe_sha256": ctx.roe.sha256,
    });
    if let (Some(dst), Some(src)) = (data.as_object_mut(), extra.as_object()) {
        for (k, v) in src {
            dst.insert(k.clone(), v.clone());
        }
    }
    let _ = ctx
        .audit
        .append("guarded_run.deny", data, Some(&ctx.operator));
    GuardDenied::new(reason)
}

fn int_range(lo: i64, hi: i64, x: &str) -> Result<(), GuardDenied> {
    let re = Regex::new(r"^\d{1,6}$").unwrap();
    if !re.is_match(x) {
        return Err(GuardDenied::new(format!("value {x:?} outside {lo}..{hi}")));
    }
    let n: i64 = x.parse().unwrap();
    if n < lo || n > hi {
        return Err(GuardDenied::new(format!("value {x:?} outside {lo}..{hi}")));
    }
    Ok(())
}

fn ports_ok(x: &str) -> Result<(), GuardDenied> {
    let re = Regex::new(r"^[0-9]{1,5}(-[0-9]{1,5})?(,[0-9]{1,5}(-[0-9]{1,5})?){0,63}$").unwrap();
    if !re.is_match(x) {
        return Err(GuardDenied::new(format!("bad port spec {x:?}")));
    }
    Ok(())
}

fn scripts_ok(x: &str) -> Result<(), GuardDenied> {
    let allowed: HashSet<&str> = SAFE_NSE.iter().copied().collect();
    for s in x.split(',') {
        if !allowed.contains(s) {
            return Err(GuardDenied::new(format!(
                "NSE script/category {s:?} not allowed (exploit/dos/brute/intrusive/etc. need approval)"
            )));
        }
    }
    Ok(())
}

fn timeout_spec(x: &str) -> Result<(), GuardDenied> {
    let re = Regex::new(r"^\d{1,3}[sm]$").unwrap();
    if !re.is_match(x) {
        return Err(GuardDenied::new("bad host-timeout"));
    }
    Ok(())
}

fn under(root: &Path, x: &str) -> Result<(), GuardDenied> {
    if Path::new(x)
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(GuardDenied::new("path traversal"));
    }
    let p = std::fs::canonicalize(x).unwrap_or_else(|_| PathBuf::from(abspath(x)));
    let r = std::fs::canonicalize(root)
        .unwrap_or_else(|_| PathBuf::from(abspath(&root.to_string_lossy())));
    if p != r && !p.starts_with(&r) {
        return Err(GuardDenied::new(format!("path {x:?} outside evidence dir")));
    }
    Ok(())
}

fn abspath(x: &str) -> String {
    let p = Path::new(x);
    let abs = if p.is_absolute() {
        p.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("/"))
            .join(p)
    };
    abs.to_string_lossy().into_owned()
}

fn capture_dur(x: &str) -> Result<(), GuardDenied> {
    let re = Regex::new(r"^duration:(\d{1,4})$").unwrap();
    let Some(c) = re.captures(x) else {
        return Err(GuardDenied::new(format!(
            "capture duration must be duration:1..{CAPTURE_MAX_SECONDS}"
        )));
    };
    let n: i64 = c[1].parse().unwrap();
    if !(1..=CAPTURE_MAX_SECONDS).contains(&n) {
        return Err(GuardDenied::new(format!(
            "capture duration must be duration:1..{CAPTURE_MAX_SECONDS}"
        )));
    }
    Ok(())
}

fn capture_ring(x: &str) -> Result<(), GuardDenied> {
    let re = Regex::new(r"^(filesize|files):(\d{1,6})$").unwrap();
    let Some(c) = re.captures(x) else {
        return Err(GuardDenied::new(
            "ring buffer limits exceeded (filesize<=100000 kB, files<=10)",
        ));
    };
    let n: i64 = c[2].parse().unwrap();
    if (&c[1] == "filesize" && n > 100_000) || (&c[1] == "files" && n > 10) {
        return Err(GuardDenied::new(
            "ring buffer limits exceeded (filesize<=100000 kB, files<=10)",
        ));
    }
    Ok(())
}

pub fn build_bpf(targets: &[String]) -> String {
    let mut parts = Vec::new();
    for t in targets {
        let t = if t == "localhost" {
            "127.0.0.1"
        } else {
            t.as_str()
        };
        if t.contains('/') {
            parts.push(format!("net {t}"));
        } else {
            parts.push(format!("host {t}"));
        }
    }
    parts.join(" or ")
}

#[derive(Clone)]
struct ToolSpec {
    name: &'static str,
    binary: &'static str,
    net: bool,
    bool_flags: HashSet<&'static str>,
    value_flags: HashSet<&'static str>,
}

fn specs() -> HashMap<&'static str, ToolSpec> {
    let mut m = HashMap::new();
    m.insert(
        "ping",
        ToolSpec {
            name: "ping",
            binary: "ping",
            net: true,
            bool_flags: ["-n", "-4", "-6"].into_iter().collect(),
            value_flags: ["-c", "-W", "-w"].into_iter().collect(),
        },
    );
    m.insert(
        "mtr",
        ToolSpec {
            name: "mtr",
            binary: "mtr",
            net: true,
            bool_flags: ["--json", "-n", "--report", "-j"].into_iter().collect(),
            value_flags: ["-c", "-m"].into_iter().collect(),
        },
    );
    m.insert(
        "traceroute",
        ToolSpec {
            name: "traceroute",
            binary: "traceroute",
            net: true,
            bool_flags: ["-n"].into_iter().collect(),
            value_flags: ["-m", "-q", "-w"].into_iter().collect(),
        },
    );
    m.insert(
        "nmap",
        ToolSpec {
            name: "nmap",
            binary: "nmap",
            net: true,
            bool_flags: [
                "-sT", "-sS", "-sV", "-sn", "-Pn", "-n", "-F", "--open", "-sU",
            ]
            .into_iter()
            .collect(),
            value_flags: [
                "-p",
                "--top-ports",
                "--max-rate",
                "--script",
                "--host-timeout",
                "-oX",
                "--version-intensity",
            ]
            .into_iter()
            .collect(),
        },
    );
    m.insert(
        "dumpcap",
        ToolSpec {
            name: "dumpcap",
            binary: "dumpcap",
            net: true,
            bool_flags: ["-q", "-P"].into_iter().collect(),
            value_flags: ["-i", "-a", "-b", "-f", "-w"].into_iter().collect(),
        },
    );
    m.insert(
        "tshark",
        ToolSpec {
            name: "tshark",
            binary: "tshark",
            net: false,
            bool_flags: ["-n"].into_iter().collect(),
            value_flags: ["-r", "-T"].into_iter().collect(),
        },
    );
    m
}

fn validate_value(
    spec: &ToolSpec,
    flag: &str,
    value: &str,
    ctx: &GuardContext,
    targets: &[String],
) -> Result<(), GuardDenied> {
    match (spec.name, flag) {
        ("ping", "-c") => int_range(1, 5, value),
        ("ping", "-W") => int_range(1, 5, value),
        ("ping", "-w") => int_range(1, 10, value),
        ("mtr", "-c") => int_range(1, 10, value),
        ("mtr", "-m") => int_range(1, 30, value),
        ("traceroute", "-m") => int_range(1, 30, value),
        ("traceroute", "-q") => int_range(1, 3, value),
        ("traceroute", "-w") => int_range(1, 5, value),
        ("nmap", "-p") => ports_ok(value),
        ("nmap", "--top-ports") => int_range(1, 1000, value),
        ("nmap", "--max-rate") => int_range(1, NMAP_MAX_RATE, value),
        ("nmap", "--script") => scripts_ok(value),
        ("nmap", "--host-timeout") => timeout_spec(value),
        ("nmap", "-oX") => {
            if value != "-" {
                Err(GuardDenied::new(format!(
                    "value {value:?} not one of (\"-\",)"
                )))
            } else {
                Ok(())
            }
        }
        ("nmap", "--version-intensity") => int_range(0, 5, value),
        ("dumpcap", "-i") => {
            if ctx.interfaces.iter().any(|i| i == value) {
                Ok(())
            } else {
                Err(GuardDenied::new(format!(
                    "value {value:?} not one of interfaces"
                )))
            }
        }
        ("dumpcap", "-a") => capture_dur(value),
        ("dumpcap", "-b") => capture_ring(value),
        ("dumpcap", "-f") => {
            let want = if targets.is_empty() {
                String::new()
            } else {
                build_bpf(targets)
            };
            if value == want && !targets.is_empty() {
                Ok(())
            } else {
                Err(GuardDenied::new(format!("value {value:?} not one of bpf")))
            }
        }
        ("dumpcap", "-w") => under(&ctx.evidence_dir, value),
        ("tshark", "-r") => under(&ctx.evidence_dir, value),
        ("tshark", "-T") => {
            if value == "pdml" {
                Ok(())
            } else {
                Err(GuardDenied::new(format!(
                    "value {value:?} not one of (\"pdml\",)"
                )))
            }
        }
        _ => Err(GuardDenied::new(format!("flag {flag} needs a plain value"))),
    }
}

pub fn validate_args(
    spec_name: &str,
    args: &[String],
    ctx: &GuardContext,
    targets: &[String],
) -> Result<Vec<String>, GuardDenied> {
    let specs = specs();
    let spec = specs
        .get(spec_name)
        .ok_or_else(|| GuardDenied::new("unknown tool"))?;
    let t_re = Regex::new(r"^-T[0-3]$").unwrap();
    let refused: HashSet<&str> = NMAP_REFUSED_HINT.iter().copied().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if a.contains('\0') {
            return Err(GuardDenied::new("non-string argument"));
        }
        if spec.name == "nmap" && refused.contains(a.as_str()) {
            return Err(GuardDenied::new(format!(
                "nmap flag {a} is refused (needs a signed approval; not available in this build)"
            )));
        }
        if spec.bool_flags.contains(a.as_str()) {
            out.push(a.clone());
            i += 1;
        } else if spec.value_flags.contains(a.as_str()) {
            if i + 1 >= args.len() {
                return Err(GuardDenied::new(format!("flag {a} needs a value")));
            }
            let v = &args[i + 1];
            if v.starts_with('-') && a != "-oX" {
                return Err(GuardDenied::new(format!("flag {a} needs a plain value")));
            }
            validate_value(spec, a, v, ctx, targets)?;
            out.push(a.clone());
            out.push(v.clone());
            i += 2;
        } else if spec.name == "nmap" && t_re.is_match(a) {
            out.push(a.clone());
            i += 1;
        } else if a.starts_with('-') {
            return Err(GuardDenied::new(format!(
                "{}: flag {a:?} is not in the allowlist",
                spec.name
            )));
        } else {
            return Err(GuardDenied::new(format!(
                "{}: positional argument {a:?} refused (targets are passed separately)",
                spec.name
            )));
        }
    }
    Ok(out)
}

pub fn guarded_run(
    ctx: &GuardContext,
    tool: &str,
    args: &[String],
    targets: &[String],
    profile: Option<&str>,
    timeout: f64,
) -> Result<RunResult, GuardDenied> {
    let safe_args: Vec<String> = args.iter().map(|a| a.chars().take(200).collect()).collect();
    let specs = specs();
    if !specs.contains_key(tool) {
        return Err(deny(ctx, tool, "unknown tool", json!({"args": safe_args})));
    }
    if (ctx.euid)() == 0 {
        return Err(deny(
            ctx,
            tool,
            "refusing to run as root",
            json!({"args": safe_args}),
        ));
    }
    if !ctx.roe.tool_allowed(tool, profile) {
        return Err(deny(
            ctx,
            tool,
            "tool/profile not permitted by ROE",
            json!({"args": safe_args, "profile": profile}),
        ));
    }
    let now = (ctx.now)();
    if !ctx.roe.in_window(now) {
        return Err(deny(
            ctx,
            tool,
            "outside ROE time window",
            json!({"args": safe_args}),
        ));
    }
    let spec = specs.get(tool).unwrap();
    let mut explicit: Vec<String> = Vec::new();
    if spec.net {
        if targets.is_empty() {
            return Err(deny(
                ctx,
                tool,
                "network tool requires at least one target",
                json!({"args": safe_args}),
            ));
        }
        for t in targets {
            match check_target(&ctx.roe, &ctx.config.policy, t, Some(now)) {
                Ok(mut hosts) => explicit.append(&mut hosts),
                Err(exc) => {
                    return Err(deny(
                        ctx,
                        tool,
                        &format!("target refused: {exc}"),
                        json!({"args": safe_args, "targets": targets}),
                    ));
                }
            }
        }
    } else if !targets.is_empty() {
        return Err(deny(
            ctx,
            tool,
            "offline tool takes no targets",
            json!({"args": safe_args}),
        ));
    }

    let mut argv_args = match validate_args(tool, args, ctx, &explicit) {
        Ok(v) => v,
        Err(exc) => {
            return Err(deny(
                ctx,
                tool,
                &format!("argument refused: {exc}"),
                json!({"args": safe_args, "targets": explicit}),
            ));
        }
    };
    if tool == "nmap" && !argv_args.iter().any(|a| a == "--max-rate") {
        argv_args.push("--max-rate".into());
        argv_args.push(NMAP_MAX_RATE.to_string());
    }
    let t_re = Regex::new(r"^-T[0-3]$").unwrap();
    if tool == "nmap" && !argv_args.iter().any(|a| t_re.is_match(a)) {
        argv_args.push("-T3".into());
    }
    if tool == "dumpcap"
        && !(argv_args.iter().any(|a| a == "-w") && argv_args.iter().any(|a| a == "-a"))
    {
        return Err(deny(
            ctx,
            tool,
            "dumpcap requires -w <file in evidence dir> and -a duration:N",
            json!({"args": safe_args}),
        ));
    }
    if tool == "dumpcap" && !argv_args.iter().any(|a| a == "-f") {
        argv_args.push("-f".into());
        argv_args.push(build_bpf(&explicit));
    }

    let binary = match (ctx.which)(spec.binary) {
        Some(b) => b,
        None => {
            return Err(deny(
                ctx,
                tool,
                &format!("tool binary {:?} not installed", spec.binary),
                json!({"args": safe_args}),
            ));
        }
    };
    let mut argv = vec![binary];
    argv.extend(argv_args);
    if tool != "dumpcap" {
        argv.extend(explicit.clone());
    }

    if let Err(exc) = ctx.limiter.acquire(tool, &explicit) {
        return Err(deny(
            ctx,
            tool,
            &exc.0,
            json!({"args": safe_args, "targets": explicit}),
        ));
    }

    let mut run = ScanRun::new(Uuid::new_v4().to_string(), tool, ctx.roe.scope_id.clone());
    run.args_redacted = argv[1..].to_vec();
    run.roe_sha256 = ctx.roe.sha256.clone();
    run.operator = ctx.operator.clone();

    let result = (|| {
        let start = ctx
            .audit
            .append(
                "guarded_run.start",
                json!({
                    "run_id": run.id,
                    "tool": tool,
                    "argv": argv,
                    "targets": explicit,
                    "scope_id": ctx.roe.scope_id,
                    "roe_sha256": ctx.roe.sha256,
                    "decision": "allow",
                    "profile": profile,
                }),
                Some(&ctx.operator),
            )
            .map_err(|e| GuardDenied::new(e.0))?;
        run.audit_seq = start.seq;
        let mut env = HashMap::new();
        env.insert("PATH".into(), SAFE_PATH.into());
        env.insert("LC_ALL".into(), "C".into());
        env.insert("LANG".into(), "C".into());
        let cp = match (ctx.runner)(&argv, timeout, &env) {
            Ok(cp) => cp,
            Err(e) => {
                if e.0.contains("timed out") {
                    let _ = ctx.audit.append(
                        "guarded_run.timeout",
                        json!({"run_id": run.id, "tool": tool}),
                        Some(&ctx.operator),
                    );
                    return Err(GuardDenied::new(format!(
                        "{tool} timed out after {timeout}s"
                    )));
                }
                return Err(e);
            }
        };
        run.ended = Some(chrono::Utc::now());
        let _ = ctx.audit.append(
            "guarded_run.end",
            json!({
                "run_id": run.id,
                "tool": tool,
                "returncode": cp.returncode,
                "stdout_sha256": hex::encode(Sha256::digest(cp.stdout.as_bytes())),
                "stdout_bytes": cp.stdout.len(),
                "stderr_bytes": cp.stderr.len(),
            }),
            Some(&ctx.operator),
        );
        Ok(RunResult {
            run,
            argv,
            returncode: cp.returncode,
            stdout: cp.stdout,
            stderr: cp.stderr,
        })
    })();
    ctx.limiter.release();
    result
}
