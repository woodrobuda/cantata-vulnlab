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

    check_step2(&dir, &mut fails);

    // Every golden case must be handled: gap if we skipped.
    let gaps = fails.iter().filter(|f| f.starts_with("gap:")).count();
    let fail_n = fails.len() - gaps;
    let _ = canonical_payload;
    let _ = load_public_key;
    (gaps, fail_n, fails)
}

fn fixtures_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../tests/fixtures")
}

fn fx(name: &str) -> String {
    fs::read_to_string(fixtures_dir().join(name)).unwrap()
}

fn decode_qs(s: &str) -> String {
    let mut out = Vec::new();
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn fake_nvd_transport() -> cantata_vulnlab::nvd::Transport {
    std::sync::Arc::new(|url, _headers| {
        let q = url.split_once('?').map(|(_, q)| q).unwrap_or("");
        let mut vms = String::new();
        let mut start = 0i64;
        for part in q.split('&') {
            let (k, v) = part.split_once('=').unwrap_or((part, ""));
            let decoded = decode_qs(v);
            if k == "virtualMatchString" {
                vms = decoded;
            } else if k == "startIndex" {
                start = decoded.parse().unwrap_or(0);
            }
        }
        let body = if vms.contains(":apache:http_server") {
            fs::read(fixtures_dir().join("nvd/apache_http_server.json")).unwrap()
        } else if vms.contains(":openbsd:openssh") {
            fs::read(fixtures_dir().join("nvd/openssh.json")).unwrap()
        } else if vms.contains(":examplecorp:widget") {
            let f = if start == 0 {
                "nvd/widget_p0.json"
            } else {
                "nvd/widget_p1.json"
            };
            fs::read(fixtures_dir().join(f)).unwrap()
        } else {
            br#"{"totalResults":0,"vulnerabilities":[]}"#.to_vec()
        };
        Ok((200, body))
    })
}

fn check_step2(dir: &Path, fails: &mut Vec<String>) {
    use cantata_vulnlab::cve::correlate::{correlate, finding_id};
    use cantata_vulnlab::cve::cpe::{compare_versions, parse_cpe};
    use cantata_vulnlab::cve::nvdsvc::NvdService;
    use cantata_vulnlab::lab::default_routes;
    use cantata_vulnlab::msf::MsfRpcClient;
    use cantata_vulnlab::nvd::NvdClient;
    use cantata_vulnlab::recon::parsers::{
        parse_mtr_json, parse_nmap_xml, parse_pdml, parse_ping, parse_traceroute,
    };
    use cantata_vulnlab::report::{build_model, render_html};
    use cantata_vulnlab::schema::{FindingSet, HostSet};
    use chrono::{TimeZone, Utc};
    use std::collections::{HashMap, HashSet};

    let golden = load_json(&dir.join("step2.json"));
    let cases = golden["cases"].as_array().cloned().unwrap_or_default();
    let ping_ok = parse_ping(&fx("ping_ok.txt")).unwrap();
    let ping_down = parse_ping(&fx("ping_down.txt")).unwrap();
    let hops = parse_traceroute(&fx("traceroute.txt"));
    let mtr = parse_mtr_json(&fx("mtr.json")).unwrap();
    let hs = parse_nmap_xml(&fx("nmap_services.xml"), "nmap").unwrap();
    let (summary, cap_hosts) =
        parse_pdml(&fx("capture.pdml"), &|ip| ip.starts_with("127.")).unwrap();
    let xxe = parse_nmap_xml(&fx("nmap_xxe.xml"), "nmap")
        .err()
        .map(|e| e.0.contains("unsafe"))
        .unwrap_or(false);
    let bomb = r#"<?xml version="1.0"?><!DOCTYPE l [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;&a;&a;">]><nmaprun>&b;</nmaprun>"#;
    let laughs = parse_nmap_xml(bomb, "nmap").is_err();
    let openssh = parse_cpe("cpe:/a:openbsd:openssh:8.9p1").unwrap();
    let tmp = tempfile_dir().join("nvd");
    let _ = fs::create_dir_all(&tmp);
    let client = NvdClient::new(
        Config {
            nvd_key_path: tmp.join("nokey"),
            ..Config::default()
        },
        Some(fake_nvd_transport()),
        None,
    )
    .unwrap();
    let mut svc = NvdService::new(client);
    let findings = correlate(&hs, &mut svc, &HashSet::new(), &HashMap::new()).unwrap();
    let mut ids: Vec<String> = findings.findings.iter().map(|f| f.cve[0].clone()).collect();
    ids.sort();
    let by: HashMap<_, _> = findings
        .findings
        .iter()
        .map(|f| (f.cve[0].clone(), f))
        .collect();
    let widget = svc
        .cves_for_virtual_match("cpe:2.3:a:examplecorp:widget:1.0:*:*:*:*:*:*:*")
        .unwrap();
    let mut msf = MsfRpcClient::new(Config::default(), None, None, None);
    let msf_disabled = msf.login().is_err();
    let route =
        "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n\
eth0\t00000000\t0100A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n\
eth0\t0000A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n";
    let now = Utc.with_ymd_and_hms(2026, 12, 5, 4, 30, 0).unwrap();
    let empty = build_model(
        &HostSet::default(),
        &FindingSet::default(),
        &builtin_lab_roe(),
        &[],
        &[],
        None,
        now,
        "Cantata VulnLab assessment",
    );
    let html_empty = render_html(&empty);
    let port80 = hs.hosts[0].ports.iter().find(|p| p.number == 80).unwrap();

    for case in &cases {
        let id = case["id"].as_str().unwrap_or("?");
        let expected = &case["expected"];
        let got = match id {
            "parsers.ping.ok.alive" => json!(ping_ok.alive),
            "parsers.ping.ok.received" => json!(ping_ok.received),
            "parsers.ping.ok.rtt_avg_ms" => json!(ping_ok.rtt_avg_ms),
            "parsers.ping.down.alive" => json!(ping_down.alive),
            "parsers.ping.down.loss_pct" => json!(ping_down.loss_pct),
            "parsers.traceroute.hops" => json!(hops
                .iter()
                .map(|h| json!([h.ttl, h.ip]))
                .collect::<Vec<_>>()),
            "parsers.mtr.hops" => {
                json!(mtr.iter().map(|h| json!([h.ttl, h.ip])).collect::<Vec<_>>())
            }
            "parsers.nmap.services.host_count" => json!(hs.hosts.len()),
            "parsers.nmap.services.first.addrs" => json!(hs.hosts[0].addrs),
            "parsers.nmap.services.first.hostnames" => json!(hs.hosts[0].hostnames),
            "parsers.nmap.services.port80.product" => {
                json!(port80.service.as_ref().unwrap().product)
            }
            "parsers.nmap.services.port80.cpe" => json!(port80.service.as_ref().unwrap().cpe),
            "parsers.nmap.xxe.refused" => json!(xxe),
            "parsers.nmap.billion_laughs.refused" => json!(laughs),
            "parsers.pdml.packets" => json!(summary.packets),
            "parsers.pdml.http" => json!(summary.protocols.get("http").copied().unwrap_or(0)),
            "parsers.pdml.hosts" => json!(summary.hosts),
            "parsers.pdml.dropped" => json!(summary.out_of_scope_hosts_dropped),
            "parsers.pdml.capture_hosts" => {
                json!(cap_hosts
                    .hosts
                    .iter()
                    .map(|h| h.addrs.clone())
                    .collect::<Vec<_>>())
            }
            "cpe.apache.to_23" => json!(parse_cpe("cpe:/a:Apache:http_server:2.4.49")
                .unwrap()
                .to_23()),
            "cpe.openssh.banner" => json!([openssh.version, openssh.update]),
            "cpe.compare.1.10_1.9" => json!(compare_versions("1.10", "1.9")),
            "cpe.compare.1.0rc1_1.0" => json!(compare_versions("1.0rc1", "1.0")),
            "cve.finding_id.0001" => json!(finding_id("CVE-2099-0001", "127.0.0.1", Some(80))),
            "cve.correlate.ids" => json!(ids),
            "cve.correlate.0001.severity" => json!(by["CVE-2099-0001"].severity),
            "cve.correlate.0001.confidence" => json!(by["CVE-2099-0001"].confidence),
            "cve.correlate.0002.confidence" => json!(by["CVE-2099-0002"].confidence),
            "cve.correlate.0001.id" => json!(by["CVE-2099-0001"].id),
            "nvd.widget.pagination.count" => json!(widget.len()),
            "msf.default_disabled" => json!(msf_disabled),
            "lab.default_routes" => json!(default_routes(route)),
            "report.empty.findings" => empty["summary"]["findings"].clone(),
            "report.empty.html_no_findings" => json!(html_empty.contains("No findings.")),
            "report.empty.chicago" => json!(html_empty.contains("Fri Dec 04, 2026 10:30 PM CST")),
            other => {
                fails.push(format!("gap: unhandled golden case {other}"));
                continue;
            }
        };
        check_eq(id, &got, expected, fails);
    }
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
