// Copyright 2026 Roy Woods
// Licensed under the Apache License, Version 2.0
//! CPE -> CVE correlation producing FindingSet, with confidence scoring (banner-derived CPEs are noisy).
use crate::cve::cpe::{parse_cpe, Cpe};
use crate::cve::r#match::eval_configurations;
use crate::nvd::NvdLookup;
use crate::schema::{severity_from_cvss, Cvss, Finding, FindingSet, HostSet};
use serde_json::Value;
use sha1::{Digest, Sha1};
use std::collections::{HashMap, HashSet};

pub const BASE_CONF_EXACT: f64 = 0.90;
pub const BASE_CONF_RANGE: f64 = 0.85;
pub const BASE_CONF_ANYVER: f64 = 0.25;
pub const BANNER_FACTOR: f64 = 0.9;
pub const PLATFORM_UNCONFIRMED: f64 = 0.7;
pub const UNKNOWN_VERSION_FACTOR: f64 = 0.5;

fn best_metric(cve: &Value) -> Cvss {
    let metrics = cve.get("metrics").cloned().unwrap_or(Value::Null);
    for (key, ver) in [
        ("cvssMetricV40", "4.0"),
        ("cvssMetricV31", "3.1"),
        ("cvssMetricV30", "3.0"),
        ("cvssMetricV2", "2.0"),
    ] {
        if let Some(ms) = metrics.get(key).and_then(|v| v.as_array()) {
            if ms.is_empty() {
                continue;
            }
            let prim = ms
                .iter()
                .find(|m| m.get("type").and_then(|t| t.as_str()) == Some("Primary"))
                .unwrap_or(&ms[0]);
            let d = prim.get("cvssData").cloned().unwrap_or(Value::Null);
            return Cvss {
                version: d
                    .get("version")
                    .and_then(|v| v.as_str())
                    .unwrap_or(ver)
                    .to_string(),
                vector: d
                    .get("vectorString")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
                base: d.get("baseScore").and_then(|v| v.as_f64()).unwrap_or(0.0),
            };
        }
    }
    Cvss::default()
}

fn cwes(cve: &Value) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(ws) = cve.get("weaknesses").and_then(|v| v.as_array()) {
        for w in ws {
            if let Some(ds) = w.get("description").and_then(|v| v.as_array()) {
                for d in ds {
                    let v = d.get("value").and_then(|x| x.as_str()).unwrap_or("");
                    if v.starts_with("CWE-") && !out.iter().any(|x| x == v) {
                        out.push(v.to_string());
                    }
                }
            }
        }
    }
    out
}

fn desc(cve: &Value) -> String {
    if let Some(ds) = cve.get("descriptions").and_then(|v| v.as_array()) {
        for d in ds {
            if d.get("lang").and_then(|v| v.as_str()) == Some("en") {
                let v = d.get("value").and_then(|x| x.as_str()).unwrap_or("");
                return v.chars().take(500).collect();
            }
        }
    }
    String::new()
}

pub fn finding_id(cve: &str, host: &str, port: Option<i64>) -> String {
    let port_s = match port {
        Some(p) => p.to_string(),
        None => "None".into(),
    };
    let digest = Sha1::digest(format!("{cve}|{host}|{port_s}").as_bytes());
    format!("F-{}", &hex::encode(digest)[..10])
}

fn round3(x: f64) -> f64 {
    (x * 1000.0).round() / 1000.0
}

pub fn correlate(
    hosts: &HostSet,
    nvd: &mut dyn NvdLookup,
    kev: &HashSet<String>,
    epss: &HashMap<String, f64>,
) -> Result<FindingSet, String> {
    let mut findings: HashMap<String, Finding> = HashMap::new();
    for h in &hosts.hosts {
        let mut host_cpes: Vec<Cpe> = Vec::new();
        for o in h.os_guess.iter().take(3) {
            for c in &o.cpe {
                if let Ok(cpe) = parse_cpe(c) {
                    host_cpes.push(cpe);
                }
            }
        }
        for p in &h.ports {
            if p.state != "open" {
                continue;
            }
            let Some(svc_rec) = &p.service else {
                continue;
            };
            for raw in &svc_rec.cpe {
                let Ok(svc) = parse_cpe(raw) else {
                    continue;
                };
                if svc.part != "a" {
                    continue;
                }
                let mut all_cpes = vec![svc.clone()];
                all_cpes.extend(host_cpes.iter().cloned());
                let vms = Cpe {
                    part: svc.part.clone(),
                    vendor: svc.vendor.clone(),
                    product: svc.product.clone(),
                    version: if svc.version_known() {
                        svc.version.clone()
                    } else {
                        "*".into()
                    },
                    update: svc.update.clone(),
                    rest: svc.rest.clone(),
                }
                .to_23();
                for cve in nvd.cves_for_virtual_match(&vms)? {
                    if cve.get("vulnStatus").and_then(|v| v.as_str()) == Some("Rejected") {
                        continue;
                    }
                    let configs = cve
                        .get("configurations")
                        .and_then(|v| v.as_array())
                        .cloned()
                        .unwrap_or_default();
                    let res = eval_configurations(&configs, &all_cpes, &svc);
                    if !res.matched {
                        continue;
                    }
                    let mut conf = if res.exact_version {
                        BASE_CONF_EXACT
                    } else if res.version_unknown || !svc.version_known() {
                        BASE_CONF_ANYVER
                    } else {
                        BASE_CONF_RANGE
                    };
                    conf *= BANNER_FACTOR;
                    if res.platform_unconfirmed {
                        conf *= PLATFORM_UNCONFIRMED;
                    }
                    if !svc.version_known() {
                        conf *= UNKNOWN_VERSION_FACTOR;
                    }
                    let cvss = best_metric(&cve);
                    let cid = cve
                        .get("id")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    let ver_txt = if svc.version_known() {
                        svc.version.clone()
                    } else {
                        String::new()
                    };
                    let title = format!("{cid}: {} {ver_txt}", svc.product)
                        .trim()
                        .to_string();
                    let f = Finding {
                        id: finding_id(&cid, h.key(), Some(p.number)),
                        host: h.key().to_string(),
                        port: Some(p.number),
                        proto: p.proto.clone(),
                        source: "nvd-correlate".into(),
                        title,
                        severity: if cvss.base != 0.0 {
                            severity_from_cvss(cvss.base).into()
                        } else {
                            "info".into()
                        },
                        cvss,
                        cve: vec![cid.clone()],
                        cwe: cwes(&cve),
                        epss: epss.get(&cid).copied(),
                        kev: kev.contains(&cid),
                        confidence: round3(conf.min(0.99)),
                        evidence_refs: Vec::new(),
                        status: "open".into(),
                        description: desc(&cve),
                        matched_cpe: res.criteria.first().cloned().unwrap_or_else(|| vms.clone()),
                    };
                    match findings.get(&f.id) {
                        None => {
                            findings.insert(f.id.clone(), f);
                        }
                        Some(old) if f.confidence > old.confidence => {
                            findings.insert(f.id.clone(), f);
                        }
                        _ => {}
                    }
                }
            }
        }
    }
    let order = |s: &str| match s {
        "critical" => 0,
        "high" => 1,
        "medium" => 2,
        "low" => 3,
        "info" => 4,
        "none" => 5,
        _ => 9,
    };
    let mut items: Vec<Finding> = findings.into_values().collect();
    items.sort_by(|a, b| {
        order(&a.severity)
            .cmp(&order(&b.severity))
            .then_with(|| {
                b.confidence
                    .partial_cmp(&a.confidence)
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
            .then_with(|| a.host.cmp(&b.host))
            .then_with(|| a.port.unwrap_or(0).cmp(&b.port.unwrap_or(0)))
            .then_with(|| a.id.cmp(&b.id))
    });
    Ok(FindingSet {
        findings: items,
        run_ids: hosts.run_ids.clone(),
    })
}
