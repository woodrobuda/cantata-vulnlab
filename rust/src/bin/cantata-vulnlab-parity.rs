// Copyright 2026 Roy Woods
// Licensed under the Apache License, Version 2.0
//! Offline parity checker against goldens captured from the frozen Python reference.
use cantata_vulnlab::audit::{verify_file, AuditLog};
use cantata_vulnlab::config::Config;
use cantata_vulnlab::gate::{canonical_payload, load_public_key, verifying_key_pem, ExploitGate};
use cantata_vulnlab::jsoncanon::canonical_str;
use cantata_vulnlab::netpolicy::NetworkPolicy;
use cantata_vulnlab::redact::{clear_registered_secrets, scrub};
use cantata_vulnlab::schema::severity_from_cvss;
use cantata_vulnlab::scope::{builtin_lab_roe, check_target};
use cantata_vulnlab::store::EvidenceStore;
use ed25519_dalek::SigningKey;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

fn goldens_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("goldens")
}

fn load_json(path: &Path) -> Value {
    serde_json::from_str(
        &fs::read_to_string(path).unwrap_or_else(|e| panic!("{}: {e}", path.display())),
    )
    .unwrap()
}

fn check_eq(id: &str, got: &Value, expected: &Value, fails: &mut Vec<String>) {
    if got != expected {
        fails.push(format!("{id}: got {got} expected {expected}"));
    }
}

fn run_checks() -> (usize, usize, Vec<String>) {
    let dir = goldens_dir();
    let source = fs::read_to_string(dir.join("SOURCE_COMMIT")).unwrap_or_default();
    if source.trim().is_empty() {
        return (0, 1, vec!["SOURCE_COMMIT missing".into()]);
    }
    let golden = load_json(&dir.join("step1.json"));
    let cases = golden["cases"].as_array().cloned().unwrap_or_default();
    let mut fails = Vec::new();

    // Recompute selected deterministic cases and compare to goldens.
    let policy = NetworkPolicy::default();
    let roe = builtin_lab_roe();

    for case in &cases {
        let id = case["id"].as_str().unwrap_or("?");
        let expected = &case["expected"];
        let got = match id {
            "schema.severity.9.8" => json!(severity_from_cvss(9.8)),
            "schema.severity.7.0" => json!(severity_from_cvss(7.0)),
            "schema.severity.5.0" => json!(severity_from_cvss(5.0)),
            "schema.severity.0.1" => json!(severity_from_cvss(0.1)),
            "schema.severity.0" => json!(severity_from_cvss(0.0)),
            "netpolicy.localhost" => json!(policy.allows("localhost")),
            "netpolicy.loopback" => json!(policy.allows("127.0.0.1")),
            "netpolicy.public" => json!(policy.allows("8.8.8.8")),
            "netpolicy.hostname" => json!(policy.allows("example.com")),
            "netpolicy.mapped_loopback" => json!(policy.allows("::ffff:127.0.0.1")),
            "netpolicy.private_default" => json!(policy.allows("10.0.0.5")),
            "scope.builtin.sha256" => json!(roe.sha256),
            "scope.builtin.loopback" => {
                json!(check_target(&roe, &policy, "127.0.0.1", Some(0.0)).unwrap())
            }
            "scope.builtin.localhost" => {
                json!(check_target(&roe, &policy, "localhost", Some(0.0)).unwrap())
            }
            "scope.builtin.public_refused" => {
                json!(check_target(&roe, &policy, "8.8.8.8", Some(0.0)).is_err())
            }
            "scope.builtin.dns_refused" => {
                json!(check_target(&roe, &policy, "example.com", Some(0.0)).is_err())
            }
            "redact.uuid" => {
                clear_registered_secrets();
                json!(scrub("id 11111111-2222-3333-4444-555555555555"))
            }
            "redact.kv" => json!(scrub("password: hunter2")),
            "config.default.nvd_live" => json!(Config::default().nvd_live),
            "config.lab_url.loopback" => {
                let c = Config {
                    lab_url: Some("http://127.0.0.1:55553".into()),
                    ..Config::default()
                };
                json!(c.lab_url_is_localhost())
            }
            "config.lab_url.public" => {
                let c = Config {
                    lab_url: Some("http://evil.com".into()),
                    ..Config::default()
                };
                json!(c.lab_url_is_localhost())
            }
            "gate.canonical.sample" => {
                let v = json!({"b": 2, "a": true, "scope_id": "lab-1"});
                json!(canonical_str(&v))
            }
            "gate.no_key_fail_closed" => {
                let dir = tempfile_dir();
                let g = ExploitGate::new(Config {
                    state_dir: dir.clone(),
                    ..Config::default()
                });
                json!(g
                    .authorize(
                        Some(&json!({"payload": {}, "signature": "x"})),
                        "exploit/x",
                        &json!({}),
                        &["127.0.0.1".into()],
                        "lab-1"
                    )
                    .is_err())
            }
            "gate.fixed_seed_verifies" => {
                json!(fixed_seed_gate_ok())
            }
            "store.evidence.sha256" => {
                let dir = tempfile_dir();
                let ev = EvidenceStore::new(dir.join("ev")).unwrap();
                json!(ev.put(b"<xml/>", "application/xml", "r1").unwrap().sha256)
            }
            "audit.chain_verifies" => {
                let dir = tempfile_dir();
                let a = AuditLog::new(dir.join("a.jsonl"), "vulnlab").unwrap();
                a.append("start", json!({"x": 1}), None).unwrap();
                a.append("next", json!({}), None).unwrap();
                json!(a.verify(None).unwrap())
            }
            "audit.redacts_password" => {
                let dir = tempfile_dir();
                let a = AuditLog::new(dir.join("a.jsonl"), "vulnlab").unwrap();
                a.append("x", json!({"password": "hunter2"}), None).unwrap();
                let raw = fs::read_to_string(&a.path).unwrap();
                json!(!raw.contains("hunter2") && verify_file(&a.path, None).is_ok())
            }
            other => {
                fails.push(format!("gap: unhandled golden case {other}"));
                continue;
            }
        };
        check_eq(id, &got, expected, &mut fails);
    }

    // Every golden case must be handled: gap if we skipped.
    let gaps = fails.iter().filter(|f| f.starts_with("gap:")).count();
    let fail_n = fails.len() - gaps;
    let _ = canonical_payload;
    let _ = load_public_key;
    (gaps, fail_n, fails)
}

fn tempfile_dir() -> PathBuf {
    let p = env::temp_dir().join(format!("cvl-parity-{}", std::process::id()));
    let _ = fs::create_dir_all(&p);
    p
}

fn fixed_seed_gate_ok() -> bool {
    let seed = [0x11u8; 32];
    let signing = SigningKey::from_bytes(&seed);
    let dir = tempfile_dir().join("gate");
    let _ = fs::create_dir_all(&dir);
    let pem_path = dir.join("k.pub.pem");
    fs::write(&pem_path, verifying_key_pem(&signing.verifying_key())).unwrap();
    let now = 1_700_000_000.0;
    let token = cantata_vulnlab::gate::mint_token(
        &signing,
        "exploit/unix/test/x",
        json!({"RHOSTS": "127.0.0.1"}),
        &["127.0.0.1".into()],
        "lab-1",
        &"n".repeat(24),
        now,
        now + 600.0,
    );
    let gate = ExploitGate::with_clock(
        Config {
            gate_pubkey_path: Some(pem_path),
            state_dir: dir.join("state"),
            ..Config::default()
        },
        std::sync::Arc::new(move || now),
    );
    gate.authorize(
        Some(&token),
        "exploit/unix/test/x",
        &json!({"RHOSTS": "127.0.0.1"}),
        &["127.0.0.1".into()],
        "lab-1",
    )
    .is_ok()
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    if !args.iter().any(|a| a == "--check") {
        eprintln!("usage: cantata-vulnlab-parity --check");
        return ExitCode::from(2);
    }
    let (gaps, fail_n, fails) = run_checks();
    for f in &fails {
        eprintln!("{f}");
    }
    println!("{gaps} gap / {fail_n} fail");
    if gaps == 0 && fail_n == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

#[allow(dead_code)]
fn _unused() {
    let _m: HashMap<String, String> = HashMap::new();
}
