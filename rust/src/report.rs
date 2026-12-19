// Copyright 2026 Roy Woods
// Licensed under the Apache License, Version 2.0
//! Phase 3 report output: schema-versioned JSON + self-contained HTML (autoescape on).
//!
//! Times are stored/emitted in UTC in JSON and shown in America/Chicago in HTML.
use crate::audit::AuditLog;
use crate::jsoncanon::canonical_str;
use crate::r#use::AUTHORIZED_USE;
use crate::schema::{Evidence, FindingSet, HostSet, ReportBundle, ScanRun, SEVERITY_ORDER};
use crate::scope::VerifiedRoe;
use chrono::{DateTime, Utc};
use chrono_tz::America::Chicago;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

pub const REPORT_SCHEMA_VERSION: i64 = 1;

pub fn disclaimer() -> String {
    format!(
        "{AUTHORIZED_USE} Automated correlation of service banners to NVD records is \
heuristic: every finding carries a confidence score and must be validated before action. \
This is not a substitute for independent third-party testing."
    )
}

fn iso(d: Option<DateTime<Utc>>) -> Value {
    match d {
        Some(t) => json!(t.to_rfc3339()),
        None => Value::Null,
    }
}

fn python_iso(d: DateTime<Utc>) -> String {
    // pydantic/datetime.isoformat() uses +00:00
    d.to_rfc3339_opts(chrono::SecondsFormat::AutoSi, false)
        .replace('Z', "+00:00")
}

#[allow(clippy::too_many_arguments)]
pub fn build_model(
    hosts: &HostSet,
    findings: &FindingSet,
    roe: &VerifiedRoe,
    runs: &[ScanRun],
    evidence: &[Evidence],
    audit: Option<&AuditLog>,
    now: DateTime<Utc>,
    title: &str,
) -> Value {
    let now = now.with_timezone(&Utc);
    let mut sev: BTreeMap<String, i64> = BTreeMap::new();
    for f in &findings.findings {
        *sev.entry(f.severity.clone()).or_insert(0) += 1;
    }
    let mut by_severity = Map::new();
    for s in SEVERITY_ORDER {
        if let Some(n) = sev.get(*s) {
            if *n > 0 {
                by_severity.insert((*s).to_string(), json!(n));
            }
        }
    }
    let head = audit.and_then(|a| a.head().ok().flatten());
    let mut tools = Map::new();
    for (k, v) in &roe.tools {
        tools.insert(k.clone(), json!(v));
    }
    let mut body = json!({
        "schema_version": REPORT_SCHEMA_VERSION,
        "title": title,
        "generated_utc": python_iso(now),
        "classification": "AUTHORIZED-USE-ONLY",
        "scope": {
            "scope_id": roe.scope_id,
            "networks": roe.networks.iter().map(|n| n.to_string()).collect::<Vec<_>>(),
            "hostnames": roe.hostnames,
            "tools": tools,
            "not_before": roe.not_before,
            "not_after": roe.not_after,
            "max_hosts": roe.max_hosts,
            "authorization_ref": roe.authorization_ref,
            "roe_sha256": roe.sha256,
            "roe_signed": roe.signed,
        },
        "summary": {
            "hosts": hosts.hosts.len(),
            "open_ports": hosts.hosts.iter().flat_map(|h| h.ports.iter()).filter(|p| p.state == "open").count(),
            "findings": findings.findings.len(),
            "by_severity": by_severity,
            "kev": findings.findings.iter().filter(|f| f.kev).count(),
        },
        "methodology": {
            "runs": runs.iter().map(|r| json!({
                "id": r.id,
                "tool": r.tool,
                "args": r.args_redacted,
                "started_utc": iso(Some(r.started)),
                "ended_utc": iso(r.ended),
                "audit_seq": r.audit_seq,
            })).collect::<Vec<_>>(),
        },
        "environment": {
            "audit_head_seq": head.as_ref().map(|h| h.seq),
            "audit_head_hash": head.as_ref().map(|h| h.hash.clone()),
        },
        "hosts": hosts.hosts.iter().map(|h| serde_json::to_value(h).unwrap()).collect::<Vec<_>>(),
        "hops": hosts.hops.iter().map(|h| serde_json::to_value(h).unwrap()).collect::<Vec<_>>(),
        "findings": findings.findings.iter().map(|f| serde_json::to_value(f).unwrap()).collect::<Vec<_>>(),
        "evidence": evidence.iter().map(|e| json!({
            "sha256": e.sha256,
            "media_type": e.media_type,
            "run_id": e.run_id,
        })).collect::<Vec<_>>(),
        "disclaimer": disclaimer(),
    });
    let digest = hex::encode(Sha256::digest(canonical_str(&body).as_bytes()));
    body.as_object_mut()
        .unwrap()
        .insert("body_sha256".into(), json!(digest));
    body
}

fn remediation(f: &Value) -> &'static str {
    let sev = f.get("severity").and_then(|v| v.as_str()).unwrap_or("");
    if ["critical", "high", "medium"].contains(&sev) {
        "Upgrade or patch the affected component to a fixed release, restrict exposure, and re-scan to verify."
    } else {
        "Review; schedule with routine maintenance."
    }
}

fn ct(iso: Option<&str>) -> String {
    let Some(iso) = iso.filter(|s| !s.is_empty()) else {
        return "-".into();
    };
    let parsed = DateTime::parse_from_rfc3339(&iso.replace("+00:00", "Z"))
        .or_else(|_| DateTime::parse_from_rfc3339(iso));
    match parsed {
        Ok(dt) => dt
            .with_timezone(&Chicago)
            .format("%a %b %d, %Y %I:%M %p %Z")
            .to_string(),
        Err(_) => "-".into(),
    }
}

fn esc(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&#34;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

fn jstr(v: &Value, k: &str) -> String {
    match v.get(k) {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        Some(Value::Bool(b)) => b.to_string(),
        Some(Value::Null) | None => String::new(),
        Some(other) => other.to_string(),
    }
}

fn join_arr(v: &Value, k: &str, sep: &str) -> String {
    v.get(k)
        .and_then(|x| x.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|x| {
                    x.as_str()
                        .map(|s| s.to_string())
                        .or_else(|| Some(x.to_string()))
                })
                .collect::<Vec<_>>()
                .join(sep)
        })
        .unwrap_or_default()
}

pub fn render_html(m: &Value) -> String {
    let findings = m
        .get("findings")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    let top: Vec<&Value> = findings
        .iter()
        .filter(|f| {
            matches!(
                f.get("severity").and_then(|v| v.as_str()),
                Some("critical") | Some("high")
            )
        })
        .take(5)
        .collect();
    let summary = m.get("summary").cloned().unwrap_or(json!({}));
    let scope = m.get("scope").cloned().unwrap_or(json!({}));
    let env = m.get("environment").cloned().unwrap_or(json!({}));
    let mut html = String::new();
    html.push_str("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>");
    html.push_str(&esc(&jstr(m, "title")));
    html.push_str(
        "</title>\n<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n",
    );
    html.push_str("<style>body{font:15px/1.5 system-ui,sans-serif;max-width:60rem;margin:2rem auto;padding:0 1rem;color:#1b1b1b}\n");
    html.push_str("table{border-collapse:collapse;width:100%;margin:.5rem 0}th,td{border:1px solid #ccc;padding:.3rem .5rem;text-align:left;vertical-align:top}\n");
    html.push_str("th{background:#f3f3f3}.sev-critical{background:#f8d7da}.sev-high{background:#fde2c8}.sev-medium{background:#fff3cd}.sev-low{background:#e2f0d9}\n");
    html.push_str(".banner{background:#222;color:#fff;padding:.4rem .8rem}code{font-size:.85em;word-break:break-all}</style></head><body>\n");
    html.push_str("<div class=\"banner\">AUTHORIZED USE ONLY &mdash; lab assessment. Copyright 2026 Roy Woods.</div>\n");
    html.push_str(&format!("<h1>{}</h1>\n", esc(&jstr(m, "title"))));
    html.push_str(&format!(
        "<p>Generated {} (stored UTC {}). Report schema v{}. Body SHA-256 <code>{}</code></p>\n",
        esc(&ct(m.get("generated_utc").and_then(|v| v.as_str()))),
        esc(&jstr(m, "generated_utc")),
        jstr(m, "schema_version"),
        esc(&jstr(m, "body_sha256")),
    ));
    html.push_str("<h2>1. Executive summary</h2>\n");
    html.push_str(&format!(
        "<p>{} host(s), {} open port(s), {} finding(s)\n",
        jstr(&summary, "hosts"),
        jstr(&summary, "open_ports"),
        jstr(&summary, "findings"),
    ));
    if let Some(bs) = summary.get("by_severity").and_then(|v| v.as_object()) {
        if !bs.is_empty() {
            html.push('(');
            let items: Vec<String> = bs.iter().map(|(s, n)| format!("{} {}", n, s)).collect();
            html.push_str(&items.join(", "));
            html.push(')');
        }
    }
    html.push_str(". \n");
    let kev = summary.get("kev").and_then(|v| v.as_i64()).unwrap_or(0);
    if kev > 0 {
        html.push_str(&format!("{kev} finding(s) appear in the CISA KEV list."));
    }
    html.push_str("</p>\n");
    if !top.is_empty() {
        html.push_str("<p>Top risks:</p><ol>");
        for f in &top {
            let port = f.get("port").and_then(|v| v.as_i64());
            let cvss = f
                .get("cvss")
                .and_then(|c| c.get("base"))
                .and_then(|v| v.as_f64())
                .unwrap_or(0.0);
            let conf = f.get("confidence").and_then(|v| v.as_f64()).unwrap_or(0.0);
            let port_s = port.map(|p| format!(":{p}")).unwrap_or_default();
            let cvss_s = if cvss != 0.0 {
                format!(" (CVSS {cvss})")
            } else {
                String::new()
            };
            html.push_str(&format!(
                "<li>{} on {}{} &mdash; {}{}, confidence {:.0}%</li>",
                esc(&jstr(f, "title")),
                esc(&jstr(f, "host")),
                port_s,
                esc(&jstr(f, "severity")),
                cvss_s,
                conf * 100.0,
            ));
        }
        html.push_str("</ol>");
    } else {
        html.push_str("<p>No findings.</p>");
    }
    html.push_str(&format!(
        "\n<p><em>{}</em></p>\n",
        esc(&jstr(m, "disclaimer"))
    ));
    html.push_str("<h2>2. Scope and rules of engagement</h2>\n<table>");
    html.push_str(&format!(
        "<tr><th>Scope ID</th><td>{}</td></tr>\n",
        esc(&jstr(&scope, "scope_id"))
    ));
    let mut nets = join_arr(&scope, "networks", ", ");
    let hostnames = join_arr(&scope, "hostnames", ", ");
    if !hostnames.is_empty() {
        nets.push_str(&format!("; hostnames: {hostnames}"));
    }
    html.push_str(&format!(
        "<tr><th>Networks</th><td>{}</td></tr>\n",
        esc(&nets)
    ));
    let tools = scope
        .get("tools")
        .and_then(|v| v.as_object())
        .map(|o| o.keys().cloned().collect::<Vec<_>>().join(", "))
        .unwrap_or_default();
    html.push_str(&format!(
        "<tr><th>Tools permitted</th><td>{}</td></tr>\n",
        esc(&tools)
    ));
    html.push_str(&format!(
        "<tr><th>Max hosts per target</th><td>{}</td></tr>\n",
        jstr(&scope, "max_hosts")
    ));
    html.push_str(&format!(
        "<tr><th>Authorization</th><td>{}</td></tr>\n",
        esc(&jstr(&scope, "authorization_ref"))
    ));
    let signed = scope
        .get("roe_signed")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    html.push_str(&format!(
        "<tr><th>ROE</th><td>{}; SHA-256 <code>{}</code></td></tr></table>\n",
        if signed {
            "signed by Roy Woods"
        } else {
            "built-in loopback-only ROE (unsigned)"
        },
        esc(&jstr(&scope, "roe_sha256")),
    ));
    html.push_str("<h2>3. Methodology</h2>\n<table><tr><th>Run</th><th>Tool</th><th>Arguments</th><th>Started (CT)</th></tr>\n");
    if let Some(runs) = m
        .get("methodology")
        .and_then(|v| v.get("runs"))
        .and_then(|v| v.as_array())
    {
        for r in runs {
            let id = jstr(r, "id");
            let short: String = id.chars().take(8).collect();
            html.push_str(&format!(
                "<tr><td><code>{}</code></td><td>{}</td><td><code>{}</code></td><td>{}</td></tr>",
                esc(&short),
                esc(&jstr(r, "tool")),
                esc(&join_arr(r, "args", " ")),
                esc(&ct(r.get("started_utc").and_then(|v| v.as_str()))),
            ));
        }
    }
    html.push_str("</table>\n<h2>4. Environment</h2>\n");
    html.push_str(&format!(
        "<p>Audit log head: seq {}, hash <code>{}</code> (verify with <code>vulnlab audit verify</code>).</p>\n",
        env.get("audit_head_seq")
            .map(|v| v.to_string())
            .unwrap_or_else(|| "None".into()),
        esc(&jstr(&env, "audit_head_hash")),
    ));
    html.push_str("<h2>5. Hosts and services</h2>\n");
    if let Some(hosts) = m.get("hosts").and_then(|v| v.as_array()) {
        for h in hosts {
            let names = join_arr(h, "hostnames", ", ");
            html.push_str(&format!(
                "<h3>{}{} &mdash; {}</h3>\n",
                esc(&join_arr(h, "addrs", ", ")),
                if names.is_empty() {
                    String::new()
                } else {
                    format!(" ({})", esc(&names))
                },
                esc(&jstr(h, "status")),
            ));
            let mut src = format!("Sources: {}", join_arr(h, "sources", ", "));
            if let Some(os) = h.get("os_guess").and_then(|v| v.as_array()) {
                if let Some(first) = os.first() {
                    src.push_str(&format!(
                        "; OS guess: {} ({}%)",
                        jstr(first, "name"),
                        jstr(first, "accuracy")
                    ));
                }
            }
            html.push_str(&format!("<p>{}</p>\n", esc(&src)));
            if let Some(ports) = h.get("ports").and_then(|v| v.as_array()) {
                if !ports.is_empty() {
                    html.push_str("<table><tr><th>Port</th><th>State</th><th>Service</th></tr>");
                    for p in ports {
                        let svc = p.get("service").cloned().unwrap_or(Value::Null);
                        let svc_txt = if svc.is_object() {
                            format!(
                                "{} {} {}",
                                jstr(&svc, "name"),
                                jstr(&svc, "product"),
                                jstr(&svc, "version")
                            )
                        } else {
                            String::new()
                        };
                        html.push_str(&format!(
                            "<tr><td>{}/{}</td><td>{}</td>\n<td>{}</td></tr>",
                            jstr(p, "number"),
                            esc(&jstr(p, "proto")),
                            esc(&jstr(p, "state")),
                            esc(&svc_txt),
                        ));
                    }
                    html.push_str("</table>");
                }
            }
        }
    }
    html.push_str("<h2>6. Findings</h2>\n<table><tr><th>ID</th><th>Title</th><th>Where</th><th>Severity</th><th>CVSS</th><th>Confidence</th><th>KEV</th></tr>\n");
    for f in &findings {
        let port = f.get("port").and_then(|v| v.as_i64());
        let cvss = f
            .get("cvss")
            .and_then(|c| c.get("base"))
            .and_then(|v| v.as_f64())
            .unwrap_or(0.0);
        let conf = f.get("confidence").and_then(|v| v.as_f64()).unwrap_or(0.0);
        let where_s = port
            .map(|p| format!(":{}/{}", p, jstr(f, "proto")))
            .unwrap_or_default();
        let cvss_s = if cvss != 0.0 {
            cvss.to_string()
        } else {
            "-".into()
        };
        html.push_str(&format!(
            "<tr class=\"sev-{}\"><td>{}</td><td>{}</td><td>{}{}</td>\n<td>{}</td><td>{}</td><td>{:.0}%</td><td>{}</td></tr>",
            esc(&jstr(f, "severity")),
            esc(&jstr(f, "id")),
            esc(&jstr(f, "title")),
            esc(&jstr(f, "host")),
            where_s,
            esc(&jstr(f, "severity")),
            cvss_s,
            conf * 100.0,
            if f.get("kev").and_then(|v| v.as_bool()).unwrap_or(false) {
                "yes"
            } else {
                "no"
            },
        ));
    }
    html.push_str("</table>\n");
    for f in &findings {
        html.push_str(&format!(
            "<h3>{} &mdash; {}</h3>\n<p>{}</p>",
            esc(&jstr(f, "id")),
            esc(&jstr(f, "title")),
            esc(&jstr(f, "description")),
        ));
        let cwe = join_arr(f, "cwe", ", ");
        let vector = f
            .get("cvss")
            .and_then(|c| c.get("vector"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        html.push_str(&format!(
            "<p>CVE: {}; CWE: {}; vector: <code>{}</code>; matched CPE: <code>{}</code>",
            esc(&join_arr(f, "cve", ", ")),
            esc(if cwe.is_empty() { "-" } else { &cwe }),
            esc(if vector.is_empty() { "-" } else { vector }),
            esc(&jstr(f, "matched_cpe")),
        ));
        if let Some(epss) = f.get("epss") {
            if !epss.is_null() {
                html.push_str(&format!("; EPSS {epss}"));
            }
        }
        html.push_str("</p>\n");
        html.push_str(&format!(
            "<p><strong>Remediation:</strong> {}</p>",
            esc(remediation(f))
        ));
    }
    html.push_str(
        "<h2>7. Evidence appendix</h2>\n<table><tr><th>SHA-256</th><th>Type</th><th>Run</th></tr>",
    );
    if let Some(evs) = m.get("evidence").and_then(|v| v.as_array()) {
        for e in evs {
            let rid = jstr(e, "run_id");
            let short: String = rid.chars().take(8).collect();
            html.push_str(&format!(
                "<tr><td><code>{}</code></td><td>{}</td><td><code>{}</code></td></tr>",
                esc(&jstr(e, "sha256")),
                esc(&jstr(e, "media_type")),
                esc(&short),
            ));
        }
    }
    html.push_str("</table>\n</body></html>");
    html
}

fn python_dumps_indent(v: &Value) -> String {
    serde_json::to_string_pretty(&sort_value(v)).unwrap()
}

fn sort_value(v: &Value) -> Value {
    match v {
        Value::Object(map) => {
            let mut keys: Vec<_> = map.keys().cloned().collect();
            keys.sort();
            let mut out = Map::new();
            for k in keys {
                out.insert(k.clone(), sort_value(&map[&k]));
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(sort_value).collect()),
        other => other.clone(),
    }
}

fn write_mode600(path: &Path, data: &str) -> Result<String, String> {
    let mut f = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| e.to_string())?;
    f.write_all(data.as_bytes()).map_err(|e| e.to_string())?;
    Ok(hex::encode(Sha256::digest(data.as_bytes())))
}

pub fn write_report(
    model: &Value,
    out_dir: impl AsRef<Path>,
    stem: &str,
) -> Result<ReportBundle, String> {
    let out = out_dir.as_ref();
    fs::create_dir_all(out).map_err(|e| e.to_string())?;
    let _ = fs::set_permissions(out, std::os::unix::fs::PermissionsExt::from_mode(0o700));
    let jp: PathBuf = out.join(format!("{stem}.json"));
    let hp: PathBuf = out.join(format!("{stem}.html"));
    let jh = write_mode600(&jp, &python_dumps_indent(model))?;
    let hh = write_mode600(&hp, &render_html(model))?;
    Ok(ReportBundle {
        json_path: jp.to_string_lossy().into_owned(),
        html_path: hp.to_string_lossy().into_owned(),
        sha256_json: jh,
        sha256_html: hh,
    })
}
