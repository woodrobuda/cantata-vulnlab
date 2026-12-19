// Copyright 2026 Roy Woods
// Licensed under the Apache License, Version 2.0
//! Fail-closed tests for scope, netpolicy, gate, audit, redaction, guarded_run, registry, validate.
use cantata_vulnlab::audit::AuditLog;
use cantata_vulnlab::config::Config;
use cantata_vulnlab::gate::{mint_token, require_grant, verifying_key_pem, ExploitGate, Grant};
use cantata_vulnlab::guarded::{build_bpf, GuardContext};
use cantata_vulnlab::netpolicy::NetworkPolicy;
use cantata_vulnlab::ratelimit::Limiter;
use cantata_vulnlab::redact::{clear_registered_secrets, Secret};
use cantata_vulnlab::registry::{
    audit_registry, discover_toolboxes, GuardedOperator, GuardedRegistry, Plugin,
};
use cantata_vulnlab::runtime::{current_env, run_env, RunEnv};
use cantata_vulnlab::schema::RecordType;
use cantata_vulnlab::scope::{builtin_lab_roe, check_target, load_signed_roe};
use cantata_vulnlab::validate::{build_workspace, run_workflow, validate, WorkflowSpec};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::json;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::sync::{Arc, Mutex};

fn signing() -> SigningKey {
    SigningKey::from_bytes(&[0x11u8; 32])
}

fn cfg_with_key(dir: &std::path::Path) -> Config {
    let pem = dir.join("test.pub.pem");
    fs::write(&pem, verifying_key_pem(&signing().verifying_key())).unwrap();
    Config {
        gate_pubkey_path: Some(pem),
        state_dir: dir.join("state"),
        lab_url: Some("http://127.0.0.1:55553".into()),
        nvd_key_path: dir.join("nokey.txt"),
        ..Config::default()
    }
}

fn roe_doc(over: serde_json::Value) -> serde_json::Value {
    let mut body = json!({
        "v": 1,
        "scope_id": "lab-1",
        "cidrs": ["127.0.0.0/8"],
        "hostnames": ["localhost"],
        "tools": {"nmap": ["discovery", "top1000"], "ping": ["*"]},
        "not_before": null,
        "not_after": null,
        "max_rate_per_s": 2,
        "max_hosts": 16,
        "authorization_ref": "test"
    });
    if let (Some(dst), Some(src)) = (body.as_object_mut(), over.as_object()) {
        for (k, v) in src {
            dst.insert(k.clone(), v.clone());
        }
    }
    let sig = signing().sign(&cantata_vulnlab::jsoncanon::canonical(&body));
    json!({
        "payload": body,
        "signature": base64::Engine::encode(&base64::engine::general_purpose::STANDARD, sig.to_bytes()),
    })
}

#[test]
fn builtin_roe_loopback_only_and_fail_closed() {
    let cfg = Config::default();
    let roe = builtin_lab_roe();
    assert!(!roe.signed);
    assert_eq!(
        check_target(&roe, &cfg.policy, "127.0.0.1", Some(0.0)).unwrap(),
        vec!["127.0.0.1"]
    );
    assert_eq!(
        check_target(&roe, &cfg.policy, "localhost", Some(0.0)).unwrap(),
        vec!["localhost"]
    );
    for t in [
        "8.8.8.8",
        "10.0.0.1",
        "example.com",
        "-iR",
        "127.0.0.1 8.8.8.8",
        "",
        "0.0.0.0/0",
        "127.0.0.0/8",
    ] {
        assert!(
            check_target(&roe, &cfg.policy, t, Some(0.0)).is_err(),
            "{t}"
        );
    }
}

#[test]
fn signed_roe_verifies_and_fail_closed() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = cfg_with_key(dir.path());
    let roe = load_signed_roe(&roe_doc(json!({})), &cfg).unwrap();
    assert!(roe.signed && roe.sha256.len() == 64);
    assert!(roe.tool_allowed("nmap", Some("discovery")));
    assert!(!roe.tool_allowed("nmap", Some("exploit")));
    assert!(!roe.tool_allowed("msf", None));

    let other = SigningKey::from_bytes(&[0x22u8; 32]);
    let mut bad = roe_doc(json!({}));
    let sig = other.sign(&cantata_vulnlab::jsoncanon::canonical(&bad["payload"]));
    bad["signature"] = json!(base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        sig.to_bytes()
    ));
    assert!(load_signed_roe(&bad, &cfg).is_err());

    let mut nokey = cfg.clone();
    nokey.gate_pubkey_path = None;
    assert!(load_signed_roe(&roe_doc(json!({})), &nokey).is_err());

    let mut tampered = roe_doc(json!({}));
    tampered["payload"]["cidrs"] = json!(["10.0.0.0/8"]);
    assert!(load_signed_roe(&tampered, &cfg).is_err());
    assert!(load_signed_roe(&json!({"payload": {}}), &cfg).is_err());

    let err = load_signed_roe(&roe_doc(json!({"cidrs": ["8.8.8.0/24"]})), &cfg).unwrap_err();
    assert!(err.0.contains("ceiling"));
    let err = load_signed_roe(&roe_doc(json!({"cidrs": ["10.0.0.0/24"]})), &cfg).unwrap_err();
    assert!(err.0.contains("ceiling"));
    assert!(load_signed_roe(&roe_doc(json!({"hostnames": ["lab.example"]})), &cfg).is_err());
}

#[test]
fn gate_fail_closed_and_replay() {
    let dir = tempfile::tempdir().unwrap();
    let now = 1_700_000_000.0;
    let clock = Arc::new(move || now);
    let g_nokey = ExploitGate::with_clock(
        Config {
            state_dir: dir.path().join("nokey"),
            ..Config::default()
        },
        clock.clone(),
    );
    let token = mint_token(
        &signing(),
        "exploit/unix/test/x",
        json!({"RHOSTS": "127.0.0.1"}),
        &["127.0.0.1".into()],
        "lab-1",
        &"n".repeat(24),
        now,
        now + 600.0,
    );
    let err = g_nokey
        .authorize(
            Some(&token),
            "exploit/unix/test/x",
            &json!({"RHOSTS": "127.0.0.1"}),
            &["127.0.0.1".into()],
            "lab-1",
        )
        .unwrap_err();
    assert!(err.0.contains("no signing public key"));

    let cfg = cfg_with_key(dir.path());
    let gate = ExploitGate::with_clock(cfg.clone(), clock.clone());
    let grant = gate
        .authorize(
            Some(&token),
            "exploit/unix/test/x",
            &json!({"RHOSTS": "127.0.0.1"}),
            &["127.0.0.1".into()],
            "lab-1",
        )
        .unwrap();
    require_grant(
        Some(&grant),
        "exploit/unix/test/x",
        &json!({"RHOSTS": "127.0.0.1"}),
        &["127.0.0.1".into()],
    )
    .unwrap();
    let replay = gate
        .authorize(
            Some(&token),
            "exploit/unix/test/x",
            &json!({"RHOSTS": "127.0.0.1"}),
            &["127.0.0.1".into()],
            "lab-1",
        )
        .unwrap_err();
    assert!(replay.0.contains("replay"));

    assert!(gate
        .authorize(
            None,
            "exploit/unix/test/x",
            &json!({"RHOSTS": "127.0.0.1"}),
            &["127.0.0.1".into()],
            "lab-1"
        )
        .is_err());
    assert!(Grant::try_new("m", "h", vec!["127.0.0.1".into()], "s", "n").is_err());
    assert!(require_grant(None, "m", &json!({}), &["127.0.0.1".into()]).is_err());

    let expired = mint_token(
        &signing(),
        "exploit/unix/test/x",
        json!({"RHOSTS": "127.0.0.1"}),
        &["127.0.0.1".into()],
        "lab-1",
        &"e".repeat(24),
        now - 1000.0,
        now - 10.0,
    );
    assert!(gate
        .authorize(
            Some(&expired),
            "exploit/unix/test/x",
            &json!({"RHOSTS": "127.0.0.1"}),
            &["127.0.0.1".into()],
            "lab-1"
        )
        .unwrap_err()
        .0
        .contains("expired"));

    let public = mint_token(
        &signing(),
        "exploit/x",
        json!({"RHOSTS": "8.8.8.8"}),
        &["8.8.8.8".into()],
        "lab-1",
        &"p".repeat(24),
        now,
        now + 600.0,
    );
    assert!(gate
        .authorize(
            Some(&public),
            "exploit/x",
            &json!({"RHOSTS": "8.8.8.8"}),
            &["8.8.8.8".into()],
            "lab-1"
        )
        .unwrap_err()
        .0
        .contains("network policy"));
}

fn fake_ctx(dir: &std::path::Path) -> (GuardContext, Arc<Mutex<Vec<Vec<String>>>>) {
    let cfg = cfg_with_key(dir);
    let audit = AuditLog::new(dir.join("audit.jsonl"), "vulnlab").unwrap();
    let calls = Arc::new(Mutex::new(Vec::new()));
    let calls2 = calls.clone();
    let mut ctx = GuardContext::new(cfg, audit);
    ctx.runner = Arc::new(move |argv, _t, _e| {
        calls2.lock().unwrap().push(argv.to_vec());
        Ok(cantata_vulnlab::guarded::Completed {
            returncode: 0,
            stdout: String::new(),
            stderr: String::new(),
        })
    });
    ctx.which = Arc::new(|b| Some(format!("/usr/bin/{b}")));
    ctx.euid = Arc::new(|| 1000);
    ctx.evidence_dir = dir.join("evidence");
    ctx.limiter = Limiter::new(
        1000.0,
        1000.0,
        1000.0,
        1000.0,
        1000.0,
        1000.0,
        4,
        cantata_vulnlab::ratelimit::monotonic_clock(),
    );
    (ctx, calls)
}

#[test]
fn guarded_run_happy_path_and_denials() {
    let dir = tempfile::tempdir().unwrap();
    let (ctx, calls) = fake_ctx(dir.path());
    let r = cantata_vulnlab::guarded::guarded_run(
        &ctx,
        "nmap",
        &[
            "-sT".into(),
            "-p".into(),
            "22,80".into(),
            "-oX".into(),
            "-".into(),
        ],
        &["127.0.0.1".into()],
        Some("discovery"),
        60.0,
    )
    .unwrap();
    let argv = calls.lock().unwrap()[0].clone();
    assert_eq!(argv[0], "/usr/bin/nmap");
    assert_eq!(argv.last().unwrap(), "127.0.0.1");
    assert!(argv.iter().any(|a| a == "--max-rate"));
    assert!(argv.iter().any(|a| a == "-T3"));
    assert_eq!(r.run.scope_id, "builtin-loopback-lab");
    let events: Vec<String> = ctx
        .audit
        .entries()
        .unwrap()
        .iter()
        .map(|e| e["event"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(events, vec!["guarded_run.start", "guarded_run.end"]);

    let denials = [
        ("nmap", vec!["-sT"], vec!["8.8.8.8"]),
        ("nmap", vec!["-sT"], vec!["example.com"]),
        ("nmap", vec!["-iR", "10"], vec!["127.0.0.1"]),
        ("nmap", vec!["--script", "exploit"], vec!["127.0.0.1"]),
        ("nmap", vec!["-T5"], vec!["127.0.0.1"]),
        ("nmap", vec!["8.8.8.8"], vec!["127.0.0.1"]),
        ("ping", vec!["-f"], vec!["127.0.0.1"]),
        ("rm", vec!["-rf", "/"], vec!["127.0.0.1"]),
        ("msfconsole", vec![], vec!["127.0.0.1"]),
    ];
    for (tool, args, targets) in denials {
        let dir = tempfile::tempdir().unwrap();
        let (ctx, calls) = fake_ctx(dir.path());
        let args: Vec<String> = args.into_iter().map(|s| s.to_string()).collect();
        let targets: Vec<String> = targets.into_iter().map(|s| s.to_string()).collect();
        let err = cantata_vulnlab::guarded::guarded_run(&ctx, tool, &args, &targets, None, 60.0);
        assert!(err.is_err(), "{tool}");
        assert!(calls.lock().unwrap().is_empty());
        let dens: Vec<_> = ctx
            .audit
            .entries()
            .unwrap()
            .into_iter()
            .filter(|e| e["event"] == "guarded_run.deny")
            .collect();
        assert_eq!(dens.len(), 1);
        ctx.audit.verify(None).unwrap();
    }

    let dir = tempfile::tempdir().unwrap();
    let (mut ctx, calls) = fake_ctx(dir.path());
    ctx.euid = Arc::new(|| 0);
    let err = cantata_vulnlab::guarded::guarded_run(
        &ctx,
        "ping",
        &["-c".into(), "1".into()],
        &["127.0.0.1".into()],
        None,
        60.0,
    )
    .unwrap_err();
    assert!(err.0.contains("root"));
    assert!(calls.lock().unwrap().is_empty());
}

#[test]
fn guarded_root_and_capture_filter() {
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir_all(dir.path().join("evidence")).unwrap();
    let (ctx, calls) = fake_ctx(dir.path());
    let w = dir.path().join("evidence").join("c.pcap");
    cantata_vulnlab::guarded::guarded_run(
        &ctx,
        "dumpcap",
        &[
            "-i".into(),
            "lo".into(),
            "-a".into(),
            "duration:5".into(),
            "-w".into(),
            w.to_string_lossy().into(),
        ],
        &["127.0.0.1".into()],
        None,
        60.0,
    )
    .unwrap();
    let argv = calls.lock().unwrap()[0].clone();
    let i = argv.iter().position(|a| a == "-f").unwrap();
    assert_eq!(argv[i + 1], build_bpf(&["127.0.0.1".into()]));
    assert_eq!(argv[i + 1], "host 127.0.0.1");
}

#[test]
fn redaction_fail_closed_in_audit() {
    clear_registered_secrets();
    let _s = Secret::new("zz-very-secret-token-123");
    let dir = tempfile::tempdir().unwrap();
    let (ctx, _) = fake_ctx(dir.path());
    cantata_vulnlab::guarded::guarded_run(
        &ctx,
        "ping",
        &["-c".into(), "1".into()],
        &["127.0.0.1".into()],
        None,
        60.0,
    )
    .unwrap();
    let raw = fs::read_to_string(&ctx.audit.path).unwrap();
    assert!(!raw.contains("zz-very-secret-token-123"));
}

fn register_fakes(reg: &mut GuardedRegistry) {
    let mut outs = HashMap::new();
    outs.insert("targets".into(), RecordType::TargetSet);
    let mut params = HashSet::new();
    params.insert("targets".into());
    reg.glyph(
        "VULN",
        "kscope",
        HashMap::new(),
        outs,
        "compute",
        params,
        None,
        None,
        Arc::new(|env, p, _i| {
            let targets = p
                .get("targets")
                .and_then(|v| v.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str().map(|s| s.to_string()))
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            let mut out = HashMap::new();
            out.insert(
                "targets".into(),
                json!({"targets": targets, "scope_id": env.guard.roe.scope_id}),
            );
            Ok(out)
        }),
    )
    .unwrap();

    let mut ins = HashMap::new();
    ins.insert("targets".into(), RecordType::TargetSet);
    let mut outs = HashMap::new();
    outs.insert("hosts".into(), RecordType::HostSet);
    let mut params = HashSet::new();
    params.insert("profile".into());
    reg.glyph(
        "NET",
        "kfake",
        ins,
        outs,
        "net",
        params,
        Some("nmap".into()),
        None,
        Arc::new(|_e, _p, _i| {
            let mut out = HashMap::new();
            out.insert(
                "hosts".into(),
                json!({"hosts": [], "hops": [], "run_ids": []}),
            );
            Ok(out)
        }),
    )
    .unwrap();

    let mut ins = HashMap::new();
    ins.insert("targets".into(), RecordType::TargetSet);
    ins.insert("approval".into(), RecordType::TargetSet);
    let mut outs = HashMap::new();
    outs.insert("hosts".into(), RecordType::HostSet);
    reg.glyph(
        "VULN",
        "kexp",
        ins,
        outs,
        "exploit",
        HashSet::new(),
        None,
        None,
        Arc::new(|_e, _p, _i| {
            let mut out = HashMap::new();
            out.insert(
                "hosts".into(),
                json!({"hosts": [], "hops": [], "run_ids": []}),
            );
            Ok(out)
        }),
    )
    .unwrap();
}

fn good_spec() -> WorkflowSpec {
    serde_json::from_value(json!({
        "nodes": [
            {"id": "s", "glyph": "VULN:kscope", "params": {"targets": ["127.0.0.1"]}},
            {"id": "n", "glyph": "NET:kfake", "params": {"profile": "discovery"}}
        ],
        "connections": [["s.targets", "n.targets"]]
    }))
    .unwrap()
}

#[test]
fn registry_and_validate_fail_closed() {
    let dir = tempfile::tempdir().unwrap();
    let (ctx, _) = fake_ctx(dir.path());
    let env = RunEnv::new(ctx);
    let mut reg = GuardedRegistry::new();
    assert!(reg.register_native("NET", "kevil").is_err());
    register_fakes(&mut reg);
    assert!(reg.register_native("DATAMANIP", "kscope").is_err());
    let op = match reg.resolve("VULN", "kscope").unwrap() {
        Some(cantata_vulnlab::registry::Operator::Guarded(op)) => op.clone(),
        _ => panic!("missing"),
    };
    assert!(
        GuardedOperator::try_new(op.spec.clone(), Arc::new(|_, _, _| Ok(HashMap::new()))).is_err()
    );

    reg.register_native("*", "kmystery").unwrap();
    assert!(reg.resolve("DATAMANIP", "kmystery").unwrap().is_some());
    assert!(reg.resolve("NET", "kmystery").unwrap().is_none());

    assert!(audit_registry(&reg).is_empty());
    reg.inject_unguarded("NET", "kbackdoor");
    assert!(audit_registry(&reg).iter().any(|p| p.contains("kbackdoor")));
    assert!(reg.resolve("NET", "kbackdoor").is_err());

    assert!(current_env().is_err());
    {
        let _g = run_env(env.clone());
        let op = match reg.resolve("VULN", "kscope").unwrap() {
            Some(cantata_vulnlab::registry::Operator::Guarded(op)) => op.clone(),
            _ => panic!(),
        };
        let mut params = HashMap::new();
        params.insert("targets".into(), json!(["127.0.0.1"]));
        op.call(&params, &HashMap::new()).unwrap();
    }
    let events: Vec<String> = env
        .guard
        .audit
        .entries()
        .unwrap()
        .iter()
        .map(|e| e["event"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(events, vec!["glyph.start", "glyph.end"]);

    {
        let _g = run_env(env.clone());
        let op = match reg.resolve("VULN", "kexp").unwrap() {
            Some(cantata_vulnlab::registry::Operator::Guarded(op)) => op.clone(),
            _ => panic!(),
        };
        let mut inputs = HashMap::new();
        inputs.insert("targets".into(), json!({"targets": [], "scope_id": "s"}));
        assert!(op.call(&HashMap::new(), &inputs).is_err());
    }

    // rebuild clean registry for validator (previous one has injection)
    let mut reg = GuardedRegistry::new();
    register_fakes(&mut reg);
    let spec = good_spec();
    assert!(validate(&spec, &reg, &env).is_empty());
    let ws = run_workflow(&spec, &reg, &env).unwrap();
    assert!(ws.error.is_none());

    let mut bad = spec.clone();
    bad.nodes[0]
        .params
        .insert("targets".into(), json!(["8.8.8.8"]));
    let issues = validate(&bad, &reg, &env);
    assert!(issues.iter().any(|i| i.contains("out of scope")));
    assert!(build_workspace(&bad, &reg, &env, 2).is_err());
    let last = env.guard.audit.entries().unwrap().last().unwrap().clone();
    assert_eq!(last["event"], "workspace.refused");

    let plugins = vec![
        Plugin {
            name: "ok".into(),
            dist: "cantata-vulnlab".into(),
            load: Arc::new(|r| {
                let mut outs = HashMap::new();
                outs.insert("hosts".into(), RecordType::HostSet);
                r.glyph(
                    "NET",
                    "kplug",
                    HashMap::new(),
                    outs,
                    "net",
                    HashSet::new(),
                    None,
                    None,
                    Arc::new(|_, _, _| Ok(HashMap::new())),
                )
            }),
        },
        Plugin {
            name: "rogue".into(),
            dist: "somebody-else".into(),
            load: Arc::new(|r| r.register_native("NET", "kevil")),
        },
    ];
    let mut reg = GuardedRegistry::new();
    assert_eq!(
        discover_toolboxes(&mut reg, &plugins, &["cantata-vulnlab"]).unwrap(),
        vec!["ok"]
    );
}

#[test]
fn netpolicy_default_deny() {
    let p = NetworkPolicy::default();
    assert!(p.allows("127.0.0.1"));
    assert!(!p.allows("8.8.8.8"));
}
