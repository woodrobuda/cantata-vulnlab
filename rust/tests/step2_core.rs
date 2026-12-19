// Copyright 2026 Roy Woods
// Licensed under the Apache License, Version 2.0
//! Step 2 tests: parsers (XXE), NVD/CPE, reports, stubbed msf, CLI, offline pipeline.
use cantata_vulnlab::audit::AuditLog;
use cantata_vulnlab::cli;
use cantata_vulnlab::config::Config;
use cantata_vulnlab::cve::correlate::{correlate, finding_id};
use cantata_vulnlab::cve::cpe::{compare_versions, parse_cpe};
use cantata_vulnlab::cve::nvdsvc::{NvdCache, NvdService};
use cantata_vulnlab::cve::r#match::eval_configurations;
use cantata_vulnlab::gate::{mint_token, verifying_key_pem, ExploitGate};
use cantata_vulnlab::guarded::{Completed, GuardContext};
use cantata_vulnlab::lab::{assert_lab_isolated_with, default_routes};
use cantata_vulnlab::msf::MsfRpcClient;
use cantata_vulnlab::nvd::{key_file_status, load_nvd_key, NvdClient};
use cantata_vulnlab::ratelimit::{monotonic_clock, Limiter};
use cantata_vulnlab::recon::parsers::{
    parse_mtr_json, parse_nmap_xml, parse_pdml, parse_ping, parse_traceroute,
};
use cantata_vulnlab::redact::{clear_registered_secrets, Secret};
use cantata_vulnlab::registry::audit_registry;
use cantata_vulnlab::report::{build_model, render_html};
use cantata_vulnlab::runtime::RunEnv;
use cantata_vulnlab::schema::{Finding, FindingSet, Host, HostSet};
use cantata_vulnlab::scope::builtin_lab_roe;
use cantata_vulnlab::store::{EvidenceStore, Store};
use cantata_vulnlab::toolbox::build_registry;
use cantata_vulnlab::validate::{run_workflow, WorkflowSpec};
use chrono::{TimeZone, Utc};
use ed25519_dalek::SigningKey;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

fn fixtures() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../tests/fixtures")
}

fn fx(name: &str) -> String {
    fs::read_to_string(fixtures().join(name)).unwrap()
}

fn signing() -> SigningKey {
    SigningKey::from_bytes(&[0x11u8; 32])
}

struct FakeNvd {
    urls: Mutex<Vec<String>>,
}

impl FakeNvd {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            urls: Mutex::new(Vec::new()),
        })
    }

    fn transport(self: &Arc<Self>) -> cantata_vulnlab::nvd::Transport {
        let this = self.clone();
        Arc::new(move |url, _headers| {
            this.urls.lock().unwrap().push(url.to_string());
            let q = url.split_once('?').map(|(_, q)| q).unwrap_or("");
            let mut vms = String::new();
            let mut start = 0i64;
            for part in q.split('&') {
                let (k, v) = part.split_once('=').unwrap_or((part, ""));
                let decoded = urlencoding_decode(v);
                if k == "virtualMatchString" {
                    vms = decoded;
                } else if k == "startIndex" {
                    start = decoded.parse().unwrap_or(0);
                }
            }
            let body = if vms.contains(":apache:http_server") {
                fs::read(fixtures().join("nvd/apache_http_server.json")).unwrap()
            } else if vms.contains(":openbsd:openssh") {
                fs::read(fixtures().join("nvd/openssh.json")).unwrap()
            } else if vms.contains(":examplecorp:widget") {
                let f = if start == 0 {
                    "nvd/widget_p0.json"
                } else {
                    "nvd/widget_p1.json"
                };
                fs::read(fixtures().join(f)).unwrap()
            } else {
                br#"{"totalResults":0,"vulnerabilities":[]}"#.to_vec()
            };
            Ok((200, body))
        })
    }
}

fn urlencoding_decode(s: &str) -> String {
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
        } else if b[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn nvd_svc(dir: &Path, fake: &Arc<FakeNvd>) -> NvdService {
    let client = NvdClient::new(
        Config {
            nvd_key_path: dir.join("nokey"),
            ..Config::default()
        },
        Some(fake.transport()),
        None,
    )
    .unwrap();
    NvdService::new(client)
}

fn hosts_fixture() -> HostSet {
    parse_nmap_xml(&fx("nmap_services.xml"), "nmap").unwrap()
}

#[test]
fn ping_parse() {
    let r = parse_ping(&fx("ping_ok.txt")).unwrap();
    assert!(r.alive && r.received == 2 && (r.rtt_avg_ms.unwrap() - 0.043).abs() < 1e-9);
    let d = parse_ping(&fx("ping_down.txt")).unwrap();
    assert!(!d.alive && d.loss_pct == 100.0 && d.rtt_avg_ms.is_none());
    assert!(parse_ping("garbage").is_err());
}

#[test]
fn traceroute_and_mtr_parse() {
    let hops = parse_traceroute(&fx("traceroute.txt"));
    assert_eq!(
        hops.iter()
            .map(|h| (h.ttl, h.ip.clone()))
            .collect::<Vec<_>>(),
        vec![
            (1, Some("127.0.0.1".into())),
            (2, None),
            (3, Some("10.9.0.1".into()))
        ]
    );
    assert!((hops[0].rtt_ms.unwrap() - 0.0293).abs() < 1e-3);
    assert!(hops[1].rtt_ms.is_none());
    let hops = parse_mtr_json(&fx("mtr.json")).unwrap();
    assert_eq!(
        hops.iter()
            .map(|h| (h.ttl, h.ip.clone()))
            .collect::<Vec<_>>(),
        vec![(1, Some("127.0.0.1".into())), (2, None)]
    );
    assert!(parse_mtr_json("{}").is_err());
}

#[test]
fn nmap_services_parse() {
    let hs = hosts_fixture();
    let h = &hs.hosts[0];
    assert_eq!(h.addrs, vec!["127.0.0.1"]);
    assert_eq!(h.hostnames, vec!["localhost"]);
    assert_eq!(h.sources, vec!["nmap"]);
    let by: HashMap<_, _> = h.ports.iter().map(|p| (p.number, p)).collect();
    assert_eq!(by[&80].service.as_ref().unwrap().product, "Apache httpd");
    assert_eq!(
        by[&80].service.as_ref().unwrap().cpe,
        vec!["cpe:/a:apache:http_server:2.4.49"]
    );
    assert_eq!(by[&23].state, "closed");
    assert_eq!(by[&8080].service.as_ref().unwrap().version, "");
    assert_eq!(h.os_guess[0].accuracy, 95);
    assert_eq!(h.os_guess[0].cpe, vec!["cpe:/o:linux:linux_kernel:5"]);
    assert_eq!(hs.hosts.len(), 2);
}

#[test]
fn nmap_xxe_malformed_and_billion_laughs_refused() {
    let err = parse_nmap_xml(&fx("nmap_xxe.xml"), "nmap").unwrap_err();
    assert!(err.0.contains("unsafe"), "{}", err.0);
    assert!(parse_nmap_xml("<nmaprun><host>", "nmap").is_err());
    assert!(parse_nmap_xml("<other/>", "nmap").is_err());
    let bomb = r#"<?xml version="1.0"?><!DOCTYPE l [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;&a;&a;">]><nmaprun>&b;</nmaprun>"#;
    assert!(parse_nmap_xml(bomb, "nmap").is_err());
}

#[test]
fn pdml_summary_and_scope_filter() {
    let (s, hs) = parse_pdml(&fx("capture.pdml"), &|ip| ip.starts_with("127.")).unwrap();
    assert_eq!(s.packets, 3);
    assert_eq!(s.protocols.get("http"), Some(&2));
    assert_eq!(s.hosts, vec!["127.0.0.1"]);
    assert_eq!(s.out_of_scope_hosts_dropped, 1);
    assert_eq!(
        s.flows
            .iter()
            .map(|f| (f.proto.clone(), f.dport, f.packets))
            .collect::<Vec<_>>(),
        vec![("http".into(), Some(80), 2)]
    );
    assert_eq!(hs.hosts[0].addrs, vec!["127.0.0.1"]);
    assert_eq!(hs.hosts[0].sources, vec!["capture"]);
    assert!(parse_pdml("<x/>", &|_| true).is_err());
}

#[test]
fn cpe_parsing_and_versions() {
    assert_eq!(
        parse_cpe("cpe:/a:Apache:http_server:2.4.49")
            .unwrap()
            .to_23(),
        "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"
    );
    let c = parse_cpe("cpe:/a:openbsd:openssh:8.9p1").unwrap();
    assert_eq!((c.version.as_str(), c.update.as_str()), ("8.9", "p1"));
    assert_eq!(
        parse_cpe("cpe:2.3:a:v:p:1.0:*:*:*:*:*:*:*")
            .unwrap()
            .version,
        "1.0"
    );
    for bad in ["", "cpe:/", "cpe:2.3:a:b", "http://x"] {
        assert!(parse_cpe(bad).is_err(), "{bad}");
    }
    let cases = [
        ("2.4.49", "2.4.51", -1),
        ("2.4.51", "2.4.51", 0),
        ("1.10", "1.9", 1),
        ("1.0rc1", "1.0", -1),
        ("1.0", "1.0.0", 0),
        ("2.4.0", "2.4", 0),
        ("1.0beta2", "1.0rc1", -1),
        ("3", "2.99.9", 1),
    ];
    for (a, b, r) in cases {
        assert_eq!(compare_versions(a, b), r, "{a} vs {b}");
        assert_eq!(compare_versions(b, a), -r, "{b} vs {a}");
    }
}

fn cfg_range(extra: Value) -> Vec<Value> {
    let mut m = json!({
        "vulnerable": true,
        "criteria": "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*"
    });
    if let (Some(dst), Some(src)) = (m.as_object_mut(), extra.as_object()) {
        for (k, v) in src {
            dst.insert(k.clone(), v.clone());
        }
    }
    vec![json!({"nodes": [{"operator": "OR", "cpeMatch": [m]}]})]
}

#[test]
fn range_boundaries_and_unknown_version() {
    let c = parse_cpe("cpe:/a:apache:http_server:2.4.50").unwrap();
    assert!(
        eval_configurations(
            &cfg_range(json!({"versionEndExcluding": "2.4.51"})),
            std::slice::from_ref(&c),
            &c
        )
        .matched
    );
    assert!(
        !eval_configurations(
            &cfg_range(json!({"versionEndExcluding": "2.4.50"})),
            std::slice::from_ref(&c),
            &c
        )
        .matched
    );
    assert!(
        eval_configurations(
            &cfg_range(json!({"versionEndIncluding": "2.4.50"})),
            std::slice::from_ref(&c),
            &c
        )
        .matched
    );
    assert!(
        !eval_configurations(
            &cfg_range(json!({"versionStartExcluding": "2.4.50"})),
            std::slice::from_ref(&c),
            &c
        )
        .matched
    );
    let unk = parse_cpe("cpe:/a:apache:http_server").unwrap();
    assert!(
        !eval_configurations(
            &cfg_range(json!({"versionEndExcluding": "2.4.51"})),
            std::slice::from_ref(&unk),
            &unk
        )
        .matched
    );
    let r = eval_configurations(&cfg_range(json!({})), std::slice::from_ref(&unk), &unk);
    assert!(r.matched && r.version_unknown);
}

#[test]
fn negate_and_product_mismatch() {
    let c = parse_cpe("cpe:/a:apache:http_server:1.0").unwrap();
    let cfg = vec![
        json!({"nodes": [{"operator": "OR", "negate": true, "cpeMatch": [{
            "vulnerable": true,
            "criteria": "cpe:2.3:a:apache:http_server:1.0:*:*:*:*:*:*:*"
        }]}]}),
    ];
    assert!(!eval_configurations(&cfg, std::slice::from_ref(&c), &c).matched);
    let other = parse_cpe("cpe:/a:nginx:nginx:1.0").unwrap();
    assert!(
        !eval_configurations(&cfg_range(json!({})), std::slice::from_ref(&other), &other).matched
    );
}

#[test]
fn correlate_expected_findings() {
    let dir = tempfile::tempdir().unwrap();
    let fake = FakeNvd::new();
    let mut svc = nvd_svc(dir.path(), &fake);
    let fs = correlate(&hosts_fixture(), &mut svc, &HashSet::new(), &HashMap::new()).unwrap();
    let by: HashMap<_, _> = fs.findings.iter().map(|f| (f.cve[0].clone(), f)).collect();
    let ids: HashSet<_> = by.keys().cloned().collect();
    assert_eq!(
        ids,
        HashSet::from([
            "CVE-2099-0001".into(),
            "CVE-2099-0002".into(),
            "CVE-2099-0006".into(),
            "CVE-2099-0007".into()
        ])
    );
    let f1 = by["CVE-2099-0001"];
    assert_eq!(
        (
            f1.host.as_str(),
            f1.port,
            f1.severity.as_str(),
            f1.cvss.base
        ),
        ("127.0.0.1", Some(80), "critical", 9.8)
    );
    assert_eq!(f1.cwe, vec!["CWE-22"]);
    assert!(f1.cvss.vector.starts_with("CVSS:3.1"));
    assert_eq!(f1.id, finding_id("CVE-2099-0001", "127.0.0.1", Some(80)));
    assert_eq!(
        finding_id("CVE-2099-0001", "127.0.0.1", Some(80)),
        "F-06013eefe0"
    );
    assert_eq!(by["CVE-2099-0002"].port, Some(22));
    assert!((by["CVE-2099-0002"].confidence - 0.81).abs() < 1e-9);
    assert!(by["CVE-2099-0002"].cwe.is_empty());
    assert!((f1.confidence - 0.765).abs() < 1e-9);
    assert!(fs
        .findings
        .iter()
        .all(|f| f.description.contains("SYNTHETIC")));
}

#[test]
fn platform_unconfirmed_and_kev_epss() {
    let dir = tempfile::tempdir().unwrap();
    let fake = FakeNvd::new();
    let mut hosts = hosts_fixture();
    for h in &mut hosts.hosts {
        h.os_guess.clear();
    }
    let mut svc = nvd_svc(dir.path(), &fake);
    let fs = correlate(&hosts, &mut svc, &HashSet::new(), &HashMap::new()).unwrap();
    let by: HashMap<_, _> = fs.findings.iter().map(|f| (f.cve[0].clone(), f)).collect();
    assert!(by.contains_key("CVE-2099-0003"));
    assert!((by["CVE-2099-0003"].confidence - 0.85 * 0.9 * 0.7).abs() < 1e-3);
    assert!(by["CVE-2099-0001"].confidence > by["CVE-2099-0003"].confidence);

    let fake = FakeNvd::new();
    let mut svc = nvd_svc(dir.path(), &fake);
    let mut kev = HashSet::new();
    kev.insert("CVE-2099-0001".into());
    let mut epss = HashMap::new();
    epss.insert("CVE-2099-0001".into(), 0.97);
    let fs = correlate(&hosts_fixture(), &mut svc, &kev, &epss).unwrap();
    let by: HashMap<_, _> = fs.findings.iter().map(|f| (f.cve[0].clone(), f)).collect();
    assert!(by["CVE-2099-0001"].kev);
    assert_eq!(by["CVE-2099-0001"].epss, Some(0.97));
    assert!(!by["CVE-2099-0002"].kev);
}

#[test]
fn closed_ports_skipped_cache_and_pagination() {
    let dir = tempfile::tempdir().unwrap();
    let fake = FakeNvd::new();
    let mut svc = nvd_svc(dir.path(), &fake);
    correlate(&hosts_fixture(), &mut svc, &HashSet::new(), &HashMap::new()).unwrap();
    {
        let urls = fake.urls.lock().unwrap();
        assert!(urls
            .iter()
            .all(|u| u.contains("apache") || u.contains("openssh")));
    }
    let n = fake.urls.lock().unwrap().len();
    correlate(&hosts_fixture(), &mut svc, &HashSet::new(), &HashMap::new()).unwrap();
    assert_eq!(fake.urls.lock().unwrap().len(), n);
    assert_eq!(svc.requests_made, n);

    let t = Arc::new(Mutex::new(1000.0));
    let t2 = t.clone();
    let cache = NvdCache::new(
        Some(&dir.path().join("c.db")),
        10.0,
        Arc::new(move || *t2.lock().unwrap()),
    )
    .unwrap();
    let fake = FakeNvd::new();
    let client = NvdClient::new(
        Config {
            nvd_key_path: dir.path().join("nokey"),
            ..Config::default()
        },
        Some(fake.transport()),
        None,
    )
    .unwrap();
    let mut svc = NvdService::with_opts(
        client,
        cache,
        false,
        Arc::new(|| 0.0),
        Arc::new(|_| {}),
        20,
        200,
    );
    correlate(&hosts_fixture(), &mut svc, &HashSet::new(), &HashMap::new()).unwrap();
    let n = fake.urls.lock().unwrap().len();
    *t.lock().unwrap() += 11.0;
    correlate(&hosts_fixture(), &mut svc, &HashSet::new(), &HashMap::new()).unwrap();
    assert_eq!(fake.urls.lock().unwrap().len(), 2 * n);

    let t3 = t.clone();
    let cache = NvdCache::new(
        Some(&dir.path().join("c.db")),
        10.0,
        Arc::new(move || *t3.lock().unwrap()),
    )
    .unwrap();
    let fake2 = FakeNvd::new();
    let client = NvdClient::new(
        Config {
            nvd_key_path: dir.path().join("nokey"),
            ..Config::default()
        },
        Some(fake2.transport()),
        None,
    )
    .unwrap();
    let mut svc2 = NvdService::with_opts(
        client,
        cache,
        false,
        Arc::new(|| 0.0),
        Arc::new(|_| {}),
        20,
        200,
    );
    correlate(
        &hosts_fixture(),
        &mut svc2,
        &HashSet::new(),
        &HashMap::new(),
    )
    .unwrap();
    assert!(fake2.urls.lock().unwrap().is_empty());

    let fake = FakeNvd::new();
    let mut svc = nvd_svc(dir.path(), &fake);
    let cves = svc
        .cves_for_virtual_match("cpe:2.3:a:examplecorp:widget:1.0:*:*:*:*:*:*:*")
        .unwrap();
    assert_eq!(cves.len(), 5);
    assert_eq!(fake.urls.lock().unwrap().len(), 2);
    assert!(fake.urls.lock().unwrap()[1].contains("startIndex=3"));
}

#[test]
fn nvd_rate_limiter_and_http_error_no_key_leak() {
    let dir = tempfile::tempdir().unwrap();
    let t = Arc::new(Mutex::new(0.0));
    let slept = Arc::new(Mutex::new(Vec::new()));
    let t2 = t.clone();
    let slept2 = slept.clone();
    let fake = FakeNvd::new();
    let client = NvdClient::new(
        Config {
            nvd_key_path: dir.path().join("nokey"),
            ..Config::default()
        },
        Some(fake.transport()),
        None,
    )
    .unwrap();
    let mut svc = NvdService::with_opts(
        client,
        NvdCache::memory(),
        false,
        Arc::new(move || *t2.lock().unwrap()),
        Arc::new(move |d| {
            slept2.lock().unwrap().push(d);
            *t.lock().unwrap() += d;
        }),
        20,
        200,
    );
    for i in 0..7 {
        svc.cves_for_virtual_match(&format!("cpe:2.3:a:v:p{i}:1:*:*:*:*:*:*:*"))
            .unwrap();
    }
    assert_eq!(fake.urls.lock().unwrap().len(), 7);
    let total: f64 = slept.lock().unwrap().iter().sum();
    assert!(total >= 6.0, "{total}");

    let fake = FakeNvd::new();
    let client = NvdClient::new(
        Config {
            nvd_key_path: dir.path().join("nokey"),
            ..Config::default()
        },
        Some(fake.transport()),
        None,
    )
    .unwrap();
    let mut svc = NvdService::with_opts(
        client,
        NvdCache::memory(),
        true,
        Arc::new(|| 0.0),
        Arc::new(|_| panic!("key tier should not wait for 7 requests")),
        20,
        200,
    );
    for i in 0..7 {
        svc.cves_for_virtual_match(&format!("cpe:2.3:a:v:q{i}:1:*:*:*:*:*:*:*"))
            .unwrap();
    }

    let k = Secret::new("22222222-3333-4444-5555-666666666666");
    let client = NvdClient::new(
        Config {
            nvd_key_path: dir.path().join("x"),
            ..Config::default()
        },
        Some(Arc::new(|_u, _h| Ok((503, Vec::new())))),
        Some(k.clone()),
    )
    .unwrap();
    let mut svc = NvdService::new(client);
    let err = svc
        .cves_for_virtual_match("cpe:2.3:a:v:p:1:*:*:*:*:*:*:*")
        .unwrap_err();
    assert!(!err.contains(k.reveal()));
}

#[test]
fn nvd_key_loading_and_no_live() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("k.txt");
    fs::write(&p, "11111111-2222-3333-4444-555555555555\n").unwrap();
    fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
    let cfg = Config {
        nvd_key_path: p.clone(),
        ..Config::default()
    };
    let mut env = HashMap::new();
    env.insert("NVD_API_KEY".into(), "from-env-key".into());
    assert_eq!(
        load_nvd_key(&cfg, Some(&env)).unwrap().unwrap().reveal(),
        "from-env-key"
    );
    assert_eq!(
        load_nvd_key(&cfg, Some(&HashMap::new()))
            .unwrap()
            .unwrap()
            .reveal(),
        "11111111-2222-3333-4444-555555555555"
    );
    assert_eq!(key_file_status(&cfg), "ok");
    assert_eq!(
        key_file_status(&Config {
            nvd_key_path: dir.path().join("none"),
            ..Config::default()
        }),
        "missing"
    );
    fs::set_permissions(&p, fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(key_file_status(&cfg), "insecure-mode");
    assert!(load_nvd_key(&cfg, Some(&HashMap::new())).is_err());

    let client = NvdClient::new(
        Config {
            nvd_key_path: dir.path().join("none"),
            ..Config::default()
        },
        None,
        None,
    )
    .unwrap();
    let err = client.query(None, Some("CVE-1"), None, 0, 200).unwrap_err();
    assert!(err.0.contains("not implemented"));
    assert!(NvdClient::new(
        Config {
            nvd_key_path: dir.path().join("none"),
            nvd_live: true,
            ..Config::default()
        },
        None,
        None
    )
    .is_err());
}

fn cfg_lab(dir: &Path) -> Config {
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

#[test]
fn msf_stub_fail_closed_and_grant_required() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = MsfRpcClient::new(Config::default(), None, None, None);
    assert!(c.login().is_err());

    let t = Arc::new(Mutex::new(Vec::<Vec<Value>>::new()));
    let t2 = t.clone();
    let transport: cantata_vulnlab::msf::Transport = Arc::new(move |call| {
        t2.lock().unwrap().push(call.to_vec());
        if call[0] == json!("auth.login") {
            Ok(json!({"result": "success", "token": "TEMPTOKEN123"}))
        } else {
            Ok(json!({"job_id": 1}))
        }
    });
    let cfg = cfg_lab(dir.path());
    let mut disabled = MsfRpcClient::new(
        Config {
            lab_url: None,
            ..cfg.clone()
        },
        Some("u".into()),
        Some(Secret::new("lab-password-fixture")),
        Some(transport.clone()),
    );
    assert!(disabled.login().unwrap_err().0.contains("localhost"));
    let mut remote = MsfRpcClient::new(
        Config {
            lab_url: Some("http://10.0.0.5:55553".into()),
            ..cfg.clone()
        },
        Some("u".into()),
        Some(Secret::new("lab-password-fixture")),
        Some(transport.clone()),
    );
    assert!(remote.login().is_err());

    let mut client = MsfRpcClient::new(
        cfg.clone(),
        Some("msf".into()),
        Some(Secret::new("pw-123456")),
        Some(transport.clone()),
    );
    client.login().unwrap();
    let sent = t.lock().unwrap().len();
    let mut opts = HashMap::new();
    opts.insert("RHOSTS".into(), json!("127.0.0.1"));
    opts.insert("LPORT".into(), json!(4444));
    assert!(client.execute("exploit/unix/test/x", &opts, None).is_err());
    let mut scan = HashMap::new();
    scan.insert("RHOSTS".into(), json!("127.0.0.1"));
    assert!(client
        .execute("auxiliary/scanner/portscan/tcp", &scan, None)
        .is_err());
    assert_eq!(t.lock().unwrap().len(), sent);

    let now = 1_700_000_000.0;
    let token = mint_token(
        &signing(),
        "exploit/unix/test/x",
        json!({"RHOSTS": "127.0.0.1", "LPORT": 4444}),
        &["127.0.0.1".into()],
        "lab-1",
        &"n".repeat(24),
        now,
        now + 600.0,
    );
    let gate = ExploitGate::with_clock(cfg.clone(), Arc::new(move || now));
    let grant = gate
        .authorize(
            Some(&token),
            "exploit/unix/test/x",
            &json!({"RHOSTS": "127.0.0.1", "LPORT": 4444}),
            &["127.0.0.1".into()],
            "lab-1",
        )
        .unwrap();
    let res = client
        .execute("exploit/unix/test/x", &opts, Some(&grant))
        .unwrap();
    assert_eq!(res, json!({"job_id": 1}));
    let last = t.lock().unwrap().last().cloned().unwrap();
    assert_eq!(last[0], json!("module.execute"));
    assert_eq!(last[1], json!("TEMPTOKEN123"));
    assert_eq!(last[2], json!("exploit"));
    let mut bad = opts.clone();
    bad.insert("LPORT".into(), json!(1));
    assert!(client
        .execute("exploit/unix/test/x", &bad, Some(&grant))
        .is_err());
    let mut publichost = HashMap::new();
    publichost.insert("RHOSTS".into(), json!("8.8.8.8"));
    assert!(client
        .execute("exploit/unix/test/x", &publichost, None)
        .is_err());
    assert_eq!(
        MsfRpcClient::shape_search("exploits").unwrap(),
        vec![json!("module.exploits")]
    );
    assert!(MsfRpcClient::shape_search("../../x").is_err());
}

#[test]
fn report_html_escapes_and_empty_findings() {
    let now = Utc.with_ymd_and_hms(2026, 12, 5, 4, 30, 0).unwrap();
    let mut f = Finding::new("F-1", "127.0.0.1", "<script>alert(1)</script>");
    f.port = Some(80);
    f.severity = "high".into();
    f.description = "<img src=x onerror=alert(1)>".into();
    f.cve = vec!["CVE-2099-9".into()];
    f.confidence = 0.5;
    let mut h = Host::new(vec!["127.0.0.1".into()]);
    h.hostnames = vec!["<b>evil</b>".into()];
    let m = build_model(
        &HostSet {
            hosts: vec![h],
            ..HostSet::default()
        },
        &FindingSet {
            findings: vec![f],
            ..FindingSet::default()
        },
        &builtin_lab_roe(),
        &[],
        &[],
        None,
        now,
        "Cantata VulnLab assessment",
    );
    let html = render_html(&m);
    assert!(!html.contains("<script>alert(1)"));
    assert!(html.contains("&lt;script&gt;"));
    assert!(!html.contains("<img src=x"));
    assert!(!html.contains("<b>evil</b>"));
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
    assert_eq!(empty["summary"]["findings"], 0);
    assert!(render_html(&empty).contains("No findings."));
}

fn router_ctx(
    dir: &Path,
    mapping: HashMap<String, String>,
) -> (GuardContext, Arc<Mutex<Vec<Vec<String>>>>) {
    let cfg = cfg_lab(dir);
    let audit = AuditLog::new(dir.join("audit.jsonl"), "vulnlab").unwrap();
    let calls = Arc::new(Mutex::new(Vec::new()));
    let calls2 = calls.clone();
    let mut ctx = GuardContext::new(cfg, audit);
    ctx.runner = Arc::new(move |argv, _t, _e| {
        calls2.lock().unwrap().push(argv.to_vec());
        let tool = Path::new(&argv[0])
            .file_name()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        Ok(Completed {
            returncode: 0,
            stdout: mapping.get(&tool).cloned().unwrap_or_default(),
            stderr: String::new(),
        })
    });
    ctx.which = Arc::new(|b| Some(format!("/usr/bin/{b}")));
    ctx.euid = Arc::new(|| 1000);
    ctx.evidence_dir = dir.join("evidence");
    fs::create_dir_all(&ctx.evidence_dir).unwrap();
    ctx.limiter = Limiter::new(
        1000.0,
        1000.0,
        1000.0,
        1000.0,
        1000.0,
        1000.0,
        4,
        monotonic_clock(),
    );
    (ctx, calls)
}

fn wf(glyph: &str, params: Value, targets: &[&str]) -> WorkflowSpec {
    serde_json::from_value(json!({
        "nodes": [
            {"id": "s", "glyph": "VULN:kscope", "params": {"targets": targets}},
            {"id": "n", "glyph": glyph, "params": params}
        ],
        "connections": [["s.targets", "n.targets"]]
    }))
    .unwrap()
}

#[test]
fn recon_glyphs_offline_fixtures() {
    clear_registered_secrets();
    let dir = tempfile::tempdir().unwrap();
    let mut mapping = HashMap::new();
    mapping.insert("ping".into(), fx("ping_ok.txt"));
    mapping.insert("nmap".into(), fx("nmap_services.xml"));
    mapping.insert("traceroute".into(), fx("traceroute.txt"));
    mapping.insert("mtr".into(), fx("mtr.json"));
    mapping.insert("dumpcap".into(), String::new());
    mapping.insert("tshark".into(), fx("capture.pdml"));
    let (ctx, calls) = router_ctx(dir.path(), mapping);
    let mut env = RunEnv::new(ctx);
    env.store = Some(Arc::new(Store::new(dir.path().join("s.db")).unwrap()));
    env.evidence = Some(Arc::new(EvidenceStore::new(dir.path().join("ev")).unwrap()));
    env.out_dir = dir.path().join("reports");
    let mut reg = build_registry();
    assert!(audit_registry(&reg).is_empty());

    let ws = run_workflow(
        &wf("NET:kping", json!({"count": 2}), &["127.0.0.1"]),
        &reg,
        &env,
    )
    .unwrap();
    assert!(ws.error.is_none(), "{:?}", ws.error);
    let hs: HostSet = serde_json::from_value(ws.nodes["n"].values_out["hosts"].clone()).unwrap();
    assert_eq!(hs.hosts[0].status, "up");

    let ws = run_workflow(
        &wf("NET:knmap", json!({"profile": "services"}), &["127.0.0.1"]),
        &reg,
        &env,
    )
    .unwrap();
    assert!(ws.error.is_none(), "{:?}", ws.error);
    let hs: HostSet = serde_json::from_value(ws.nodes["n"].values_out["hosts"].clone()).unwrap();
    assert_eq!(hs.hosts.len(), 1);
    assert_eq!(hs.hosts[0].addrs, vec!["127.0.0.1"]);
    let argv = calls.lock().unwrap().last().cloned().unwrap();
    assert!(argv.iter().any(|a| a == "-sV"));
    assert_eq!(argv.last().unwrap(), "127.0.0.1");

    let ws = run_workflow(
        &wf("NET:ktraceroute", json!({}), &["127.0.0.1"]),
        &reg,
        &env,
    )
    .unwrap();
    let hs: HostSet = serde_json::from_value(ws.nodes["n"].values_out["hosts"].clone()).unwrap();
    assert_eq!(
        hs.hops.iter().map(|h| h.ip.clone()).collect::<Vec<_>>(),
        vec![Some("127.0.0.1".into()), None, Some("10.9.0.1".into())]
    );

    let ws = run_workflow(
        &wf("NET:kcapture", json!({"seconds": 5}), &["127.0.0.1"]),
        &reg,
        &env,
    )
    .unwrap();
    assert!(ws.error.is_none(), "{:?}", ws.error);
    let hs: HostSet = serde_json::from_value(ws.nodes["n"].values_out["hosts"].clone()).unwrap();
    assert_eq!(hs.hosts[0].addrs, vec!["127.0.0.1"]);

    let mut mapping = HashMap::new();
    mapping.insert("nmap".into(), fx("nmap_xxe.xml"));
    let (ctx, _) = router_ctx(dir.path(), mapping);
    let env2 = RunEnv::new(ctx);
    let ws = run_workflow(&wf("NET:knmap", json!({}), &["127.0.0.1"]), &reg, &env2).unwrap();
    assert!(ws.error.as_ref().unwrap().contains("unsafe"));

    let _ = &mut reg;
}

#[test]
fn m3_pipeline_scope_to_report() {
    clear_registered_secrets();
    let dir = tempfile::tempdir().unwrap();
    let mut mapping = HashMap::new();
    mapping.insert("nmap".into(), fx("nmap_services.xml"));
    let (ctx, calls) = router_ctx(dir.path(), mapping);
    let mut env = RunEnv::new(ctx);
    env.store = Some(Arc::new(Store::new(dir.path().join("s.db")).unwrap()));
    env.evidence = Some(Arc::new(EvidenceStore::new(dir.path().join("ev")).unwrap()));
    env.out_dir = dir.path().join("reports");
    let fake = FakeNvd::new();
    let svc = nvd_svc(dir.path(), &fake);
    env.nvd = Some(Arc::new(Mutex::new(svc)));
    env.kev.insert("CVE-2099-0001".into());
    env.now = Some(Arc::new(|| {
        Utc.with_ymd_and_hms(2026, 12, 5, 4, 30, 0).unwrap()
    }));
    let spec: WorkflowSpec = serde_json::from_value(json!({
        "nodes": [
            {"id": "scope", "glyph": "VULN:kscope", "params": {"targets": ["127.0.0.1"]}},
            {"id": "nmap", "glyph": "NET:knmap", "params": {"profile": "services"}},
            {"id": "cve", "glyph": "VULN:kcve"},
            {"id": "rep", "glyph": "VULN:kreport", "params": {"title": "Loopback fixture assessment", "stem": "m3"}}
        ],
        "connections": [
            ["scope.targets", "nmap.targets"],
            ["nmap.hosts", "cve.hosts"],
            ["nmap.hosts", "rep.hosts"],
            ["cve.findings", "rep.findings"]
        ]
    }))
    .unwrap();
    let reg = build_registry();
    let ws = run_workflow(&spec, &reg, &env).unwrap();
    assert!(ws.error.is_none(), "{:?}", ws.error);
    let bundle: cantata_vulnlab::schema::ReportBundle =
        serde_json::from_value(ws.nodes["rep"].values_out["report"].clone()).unwrap();
    let j: Value = serde_json::from_str(&fs::read_to_string(&bundle.json_path).unwrap()).unwrap();
    assert_eq!(j["schema_version"], 1);
    assert_eq!(j["summary"]["hosts"], 1);
    assert_eq!(j["summary"]["findings"], 4);
    assert_eq!(j["summary"]["kev"], 1);
    assert_eq!(j["summary"]["by_severity"]["critical"], 1);
    let html = fs::read_to_string(&bundle.html_path).unwrap();
    for needle in [
        "AUTHORIZED USE ONLY",
        "Copyright 2026 Roy Woods",
        "CVE-2099-0001",
        "Executive summary",
        "Evidence appendix",
        "Fri Dec 04, 2026 10:30 PM CST",
        "SYNTHETIC",
    ] {
        assert!(html.contains(needle), "missing {needle}");
    }
    let mode = fs::metadata(&bundle.json_path)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600);
    assert_eq!(calls.lock().unwrap().len(), 1);
    assert_eq!(calls.lock().unwrap()[0].last().unwrap(), "127.0.0.1");
}

#[test]
fn lab_check_and_cli() {
    let route =
        "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n\
eth0\t00000000\t0100A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n\
eth0\t0000A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n";
    assert_eq!(default_routes(route), vec!["eth0"]);
    assert!(assert_lab_isolated_with(|| Ok(route.into()), || "".into()).is_err());
    let internal = format!(
        "{}\n{}\n",
        route.lines().next().unwrap(),
        route.lines().nth(2).unwrap()
    );
    assert!(assert_lab_isolated_with(|| Ok(internal.clone()), || "".into()).is_ok());
    let v6 = format!(
        "{} 00 {} 00 {} 00000400 00000001 00000000 00000003 eth0\n",
        "0".repeat(32),
        "0".repeat(32),
        "0".repeat(32)
    );
    assert!(assert_lab_isolated_with(|| Ok(internal), || v6).is_err());
    assert!(assert_lab_isolated_with(|| Err("nope".into()), || "".into()).is_err());

    let dir = tempfile::tempdir().unwrap();
    let a = AuditLog::new(dir.path().join("a.jsonl"), "vulnlab").unwrap();
    a.append("x", json!({}), None).unwrap();
    let head = a.append("y", json!({}), None).unwrap();
    assert_eq!(
        cli::main(&[
            "audit".into(),
            "verify".into(),
            a.path.to_string_lossy().into()
        ]),
        0
    );
    assert_eq!(
        cli::main(&[
            "audit".into(),
            "verify".into(),
            a.path.to_string_lossy().into(),
            "--anchor".into(),
            format!("{}:{}", head.seq, head.hash)
        ]),
        0
    );
    assert_eq!(
        cli::main(&[
            "audit".into(),
            "verify".into(),
            a.path.to_string_lossy().into(),
            "--anchor".into(),
            format!("1:{}", "0".repeat(64))
        ]),
        2
    );
    let raw = fs::read_to_string(&a.path)
        .unwrap()
        .replace("\"event\":\"x\"", "\"event\":\"z\"");
    fs::write(&a.path, raw).unwrap();
    assert_eq!(
        cli::main(&[
            "audit".into(),
            "verify".into(),
            a.path.to_string_lossy().into()
        ]),
        2
    );
    assert_eq!(cli::main(&["key-status".into()]), 0);
}

#[test]
fn engine_fanout_supported() {
    use cantata_vulnlab::engine::{GlyphNode, VulnWorkspace};
    use cantata_vulnlab::schema::RecordType;
    let mut ws = VulnWorkspace::new(2);
    let mut outputs = HashMap::new();
    outputs.insert("o".into(), RecordType::TargetSet);
    ws.nodes.insert(
        "a".into(),
        GlyphNode {
            id: "a".into(),
            inputs: HashMap::new(),
            outputs: outputs.clone(),
            values_in: HashMap::new(),
            values_out: HashMap::new(),
            func: Box::new(|_| {
                let mut m = HashMap::new();
                m.insert(
                    "o".into(),
                    json!({"targets": ["127.0.0.1"], "scope_id": "s"}),
                );
                Ok(m)
            }),
        },
    );
    for id in ["b", "c"] {
        let mut inputs = HashMap::new();
        inputs.insert("i".into(), RecordType::TargetSet);
        ws.nodes.insert(
            id.into(),
            GlyphNode {
                id: id.into(),
                inputs,
                outputs: HashMap::new(),
                values_in: HashMap::new(),
                values_out: HashMap::new(),
                func: Box::new(|vals| {
                    assert_eq!(vals["i"]["targets"][0], "127.0.0.1");
                    Ok(HashMap::new())
                }),
            },
        );
        ws.connect("a", "o", id, "i").unwrap();
    }
    assert!(ws.run());
}
