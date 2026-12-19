// Copyright 2026 Roy Woods
// Licensed under the Apache License, Version 2.0
//! Common record schema. Extra fields are forbidden (pydantic extra="forbid" parity).
use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const SCHEMA_VERSION: i64 = 1;

pub fn utcnow() -> DateTime<Utc> {
    Utc::now()
}

pub fn utcnow_iso() -> String {
    utcnow().to_rfc3339_opts(SecondsFormat::Micros, false)
}

fn default_tcp() -> String {
    "tcp".into()
}
fn default_open() -> String {
    "open".into()
}
fn default_up() -> String {
    "up".into()
}
fn default_unknown() -> String {
    "unknown".into()
}
fn default_audit_seq() -> i64 {
    -1
}
fn default_source() -> String {
    "nvd-correlate".into()
}
fn default_info() -> String {
    "info".into()
}
fn default_status_open() -> String {
    "open".into()
}
fn default_packets() -> i64 {
    1
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ScanRun {
    pub id: String,
    pub tool: String,
    #[serde(default)]
    pub tool_version: String,
    #[serde(default)]
    pub args_redacted: Vec<String>,
    pub scope_id: String,
    #[serde(default)]
    pub roe_sha256: String,
    #[serde(default = "utcnow")]
    pub started: DateTime<Utc>,
    #[serde(default)]
    pub ended: Option<DateTime<Utc>>,
    #[serde(default = "default_unknown")]
    pub operator: String,
    #[serde(default = "default_audit_seq")]
    pub audit_seq: i64,
}

impl ScanRun {
    pub fn new(
        id: impl Into<String>,
        tool: impl Into<String>,
        scope_id: impl Into<String>,
    ) -> Self {
        Self {
            id: id.into(),
            tool: tool.into(),
            tool_version: String::new(),
            args_redacted: Vec::new(),
            scope_id: scope_id.into(),
            roe_sha256: String::new(),
            started: utcnow(),
            ended: None,
            operator: "unknown".into(),
            audit_seq: -1,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct OsGuess {
    pub name: String,
    #[serde(default)]
    pub accuracy: i64,
    #[serde(default)]
    pub cpe: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(deny_unknown_fields)]
pub struct Service {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub product: String,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub extrainfo: String,
    #[serde(default)]
    pub cpe: Vec<String>,
    #[serde(default)]
    pub tunnel: String,
    #[serde(default)]
    pub banner_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct PortRec {
    #[serde(default = "default_tcp")]
    pub proto: String,
    pub number: i64,
    #[serde(default = "default_open")]
    pub state: String,
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub service: Option<Service>,
}

impl PortRec {
    pub fn new(number: i64) -> Self {
        Self {
            proto: "tcp".into(),
            number,
            state: "open".into(),
            reason: String::new(),
            service: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Host {
    pub addrs: Vec<String>,
    #[serde(default)]
    pub hostnames: Vec<String>,
    #[serde(default)]
    pub mac: Option<String>,
    #[serde(default)]
    pub os_guess: Vec<OsGuess>,
    #[serde(default = "default_up")]
    pub status: String,
    #[serde(default)]
    pub ports: Vec<PortRec>,
    #[serde(default)]
    pub sources: Vec<String>,
    #[serde(default = "utcnow")]
    pub first_seen: DateTime<Utc>,
    #[serde(default = "utcnow")]
    pub last_seen: DateTime<Utc>,
}

impl Host {
    pub fn new(addrs: Vec<String>) -> Self {
        let now = utcnow();
        Self {
            addrs,
            hostnames: Vec::new(),
            mac: None,
            os_guess: Vec::new(),
            status: "up".into(),
            ports: Vec::new(),
            sources: Vec::new(),
            first_seen: now,
            last_seen: now,
        }
    }

    pub fn key(&self) -> &str {
        &self.addrs[0]
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Hop {
    #[serde(default)]
    pub run_id: String,
    pub ttl: i64,
    #[serde(default)]
    pub ip: Option<String>,
    #[serde(default)]
    pub rtt_ms: Option<f64>,
    #[serde(default)]
    pub asn: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(deny_unknown_fields)]
pub struct HostSet {
    #[serde(default)]
    pub hosts: Vec<Host>,
    #[serde(default)]
    pub hops: Vec<Hop>,
    #[serde(default)]
    pub run_ids: Vec<String>,
}

impl HostSet {
    /// Dedupe by host address and (proto, port); union sources.
    pub fn merge(&self, other: &HostSet) -> HostSet {
        let mut order: Vec<String> = Vec::new();
        let mut by: BTreeMap<String, Host> = BTreeMap::new();
        for h in &self.hosts {
            let k = h.key().to_string();
            if !by.contains_key(&k) {
                order.push(k.clone());
            }
            by.insert(k, h.clone());
        }
        for h in &other.hosts {
            let k = h.key().to_string();
            match by.get_mut(&k) {
                None => {
                    order.push(k.clone());
                    by.insert(k, h.clone());
                }
                Some(cur) => {
                    let mut sources: BTreeSet<String> = cur.sources.iter().cloned().collect();
                    sources.extend(h.sources.iter().cloned());
                    cur.sources = sources.into_iter().collect();
                    let mut hostnames: BTreeSet<String> = cur.hostnames.iter().cloned().collect();
                    hostnames.extend(h.hostnames.iter().cloned());
                    cur.hostnames = hostnames.into_iter().collect();
                    let mut ports: BTreeMap<(String, i64), PortRec> = BTreeMap::new();
                    for p in &cur.ports {
                        ports.insert((p.proto.clone(), p.number), p.clone());
                    }
                    for p in &h.ports {
                        let key = (p.proto.clone(), p.number);
                        ports.entry(key.clone()).or_insert_with(|| p.clone());
                        if ports[&key].service.is_none() && p.service.is_some() {
                            ports.get_mut(&key).unwrap().service = p.service.clone();
                        }
                    }
                    let mut plist: Vec<PortRec> = ports.into_values().collect();
                    plist.sort_by(|a, b| (&a.proto, a.number).cmp(&(&b.proto, b.number)));
                    cur.ports = plist;
                    if h.last_seen > cur.last_seen {
                        cur.last_seen = h.last_seen;
                    }
                }
            }
        }
        let mut hops = self.hops.clone();
        hops.extend(other.hops.clone());
        let mut run_ids: BTreeSet<String> = self.run_ids.iter().cloned().collect();
        run_ids.extend(other.run_ids.iter().cloned());
        HostSet {
            hosts: order.into_iter().map(|k| by.remove(&k).unwrap()).collect(),
            hops,
            run_ids: run_ids.into_iter().collect(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(deny_unknown_fields)]
pub struct Cvss {
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub vector: String,
    #[serde(default)]
    pub base: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Finding {
    pub id: String,
    pub host: String,
    #[serde(default)]
    pub port: Option<i64>,
    #[serde(default = "default_tcp")]
    pub proto: String,
    #[serde(default = "default_source")]
    pub source: String,
    pub title: String,
    #[serde(default = "default_info")]
    pub severity: String,
    #[serde(default)]
    pub cvss: Cvss,
    #[serde(default)]
    pub cve: Vec<String>,
    #[serde(default)]
    pub cwe: Vec<String>,
    #[serde(default)]
    pub epss: Option<f64>,
    #[serde(default)]
    pub kev: bool,
    #[serde(default)]
    pub confidence: f64,
    #[serde(default)]
    pub evidence_refs: Vec<String>,
    #[serde(default = "default_status_open")]
    pub status: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub matched_cpe: String,
}

impl Finding {
    pub fn new(id: impl Into<String>, host: impl Into<String>, title: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            host: host.into(),
            port: None,
            proto: "tcp".into(),
            source: "nvd-correlate".into(),
            title: title.into(),
            severity: "info".into(),
            cvss: Cvss::default(),
            cve: Vec::new(),
            cwe: Vec::new(),
            epss: None,
            kev: false,
            confidence: 0.0,
            evidence_refs: Vec::new(),
            status: "open".into(),
            description: String::new(),
            matched_cpe: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(deny_unknown_fields)]
pub struct FindingSet {
    #[serde(default)]
    pub findings: Vec<Finding>,
    #[serde(default)]
    pub run_ids: Vec<String>,
}

impl FindingSet {
    /// Dedupe on (cve set, host, port).
    pub fn merge(&self, other: &FindingSet) -> FindingSet {
        let mut seen: BTreeMap<(Vec<String>, String, Option<i64>), Finding> = BTreeMap::new();
        let mut order: Vec<(Vec<String>, String, Option<i64>)> = Vec::new();
        for f in self.findings.iter().chain(other.findings.iter()) {
            let mut cve = f.cve.clone();
            cve.sort();
            let key = (cve, f.host.clone(), f.port);
            seen.entry(key.clone()).or_insert_with(|| {
                order.push(key);
                f.clone()
            });
        }
        let mut run_ids: BTreeSet<String> = self.run_ids.iter().cloned().collect();
        run_ids.extend(other.run_ids.iter().cloned());
        FindingSet {
            findings: order
                .into_iter()
                .map(|k| seen.remove(&k).unwrap())
                .collect(),
            run_ids: run_ids.into_iter().collect(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Evidence {
    pub sha256: String,
    pub media_type: String,
    pub path: String,
    #[serde(default)]
    pub run_id: String,
}

pub const SEVERITY_ORDER: &[&str] = &["critical", "high", "medium", "low", "info", "none"];

pub fn severity_from_cvss(score: f64) -> &'static str {
    if score >= 9.0 {
        "critical"
    } else if score >= 7.0 {
        "high"
    } else if score >= 4.0 {
        "medium"
    } else if score > 0.0 {
        "low"
    } else {
        "none"
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct TargetSet {
    pub targets: Vec<String>,
    pub scope_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ReportBundle {
    pub json_path: String,
    pub html_path: String,
    pub sha256_json: String,
    pub sha256_html: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Flow {
    pub src: String,
    pub dst: String,
    pub proto: String,
    #[serde(default)]
    pub dport: Option<i64>,
    #[serde(default = "default_packets")]
    pub packets: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(deny_unknown_fields)]
pub struct CaptureSummary {
    #[serde(default)]
    pub packets: i64,
    #[serde(default)]
    pub protocols: BTreeMap<String, i64>,
    #[serde(default)]
    pub hosts: Vec<String>,
    #[serde(default)]
    pub flows: Vec<Flow>,
    #[serde(default)]
    pub out_of_scope_hosts_dropped: i64,
}

/// Type tags used by the registry/validator (Python class identity).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RecordType {
    ScanRun,
    OsGuess,
    Service,
    PortRec,
    Host,
    Hop,
    HostSet,
    Cvss,
    Finding,
    FindingSet,
    Evidence,
    TargetSet,
    ReportBundle,
    Flow,
    CaptureSummary,
}

impl RecordType {
    pub fn name(self) -> &'static str {
        match self {
            Self::ScanRun => "ScanRun",
            Self::OsGuess => "OsGuess",
            Self::Service => "Service",
            Self::PortRec => "PortRec",
            Self::Host => "Host",
            Self::Hop => "Hop",
            Self::HostSet => "HostSet",
            Self::Cvss => "Cvss",
            Self::Finding => "Finding",
            Self::FindingSet => "FindingSet",
            Self::Evidence => "Evidence",
            Self::TargetSet => "TargetSet",
            Self::ReportBundle => "ReportBundle",
            Self::Flow => "Flow",
            Self::CaptureSummary => "CaptureSummary",
        }
    }

    pub fn is_subclass_of(self, other: RecordType) -> bool {
        self == other
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hostset_merge_dedupes_and_unions_sources() {
        let mut h1 = Host::new(vec!["127.0.0.1".into()]);
        h1.sources = vec!["nmap".into()];
        h1.ports = vec![PortRec::new(80)];
        let mut h2 = Host::new(vec!["127.0.0.1".into()]);
        h2.sources = vec!["ping".into()];
        let mut p80 = PortRec::new(80);
        p80.service = Some(Service {
            name: "http".into(),
            ..Service::default()
        });
        h2.ports = vec![p80, PortRec::new(22)];
        let m = HostSet {
            hosts: vec![h1],
            ..HostSet::default()
        }
        .merge(&HostSet {
            hosts: vec![h2],
            ..HostSet::default()
        });
        assert_eq!(m.hosts.len(), 1);
        assert_eq!(
            m.hosts[0].sources,
            vec!["nmap".to_string(), "ping".to_string()]
        );
        assert_eq!(
            m.hosts[0]
                .ports
                .iter()
                .map(|p| p.number)
                .collect::<Vec<_>>(),
            vec![22, 80]
        );
        assert_eq!(m.hosts[0].ports[1].service.as_ref().unwrap().name, "http");
    }

    #[test]
    fn findingset_merge_dedupes() {
        let mut f = Finding::new("1", "127.0.0.1", "t");
        f.port = Some(80);
        f.cve = vec!["CVE-1".into()];
        let mut g = Finding::new("2", "127.0.0.1", "t2");
        g.port = Some(80);
        g.cve = vec!["CVE-1".into()];
        let m = FindingSet {
            findings: vec![f],
            ..FindingSet::default()
        }
        .merge(&FindingSet {
            findings: vec![g],
            ..FindingSet::default()
        });
        assert_eq!(m.findings.len(), 1);
    }

    #[test]
    fn schema_forbids_extra_fields() {
        let err = serde_json::from_str::<Host>(r#"{"addrs":["1.1.1.1"],"bogus":1}"#);
        assert!(err.is_err());
    }

    #[test]
    fn severity_bands() {
        assert_eq!(severity_from_cvss(9.8), "critical");
        assert_eq!(severity_from_cvss(7.0), "high");
        assert_eq!(severity_from_cvss(5.0), "medium");
        assert_eq!(severity_from_cvss(0.1), "low");
        assert_eq!(severity_from_cvss(0.0), "none");
    }
}
