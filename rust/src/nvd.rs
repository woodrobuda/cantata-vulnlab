// Copyright 2026 Roy Woods
// Licensed under the Apache License, Version 2.0
//! NVD CVE API 2.0 client stub. No live HTTP unless explicitly enabled (VULNLAB_NVD_LIVE=1).
//!
//! The API key is read from env NVD_API_KEY or the file NVD_API_KEY_FILE
//! (default ~/.config/cantata-vulnlab/nvd-api-key.txt), wrapped in Secret, sent
//! only as the 'apiKey' header, and never logged. Never commit the key.
use crate::config::{Config, ENV_NVD_KEY, NVD_HOST};
use crate::redact::{install_log_redaction, Secret};
use serde_json::Value;
use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;

pub const NVD_BASE: &str = "https://services.nvd.nist.gov/rest/json/cves/2.0";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NvdError(pub String);

impl std::fmt::Display for NvdError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for NvdError {}

impl NvdError {
    pub fn new(msg: impl Into<String>) -> Self {
        Self(msg.into())
    }
}

/// transport(url, headers) -> (status, body_bytes)
pub type Transport =
    Arc<dyn Fn(&str, &HashMap<String, String>) -> Result<(u16, Vec<u8>), NvdError> + Send + Sync>;

pub trait NvdLookup {
    fn cves_for_virtual_match(&mut self, vms: &str) -> Result<Vec<Value>, String>;
}

pub fn load_nvd_key(
    config: &Config,
    env: Option<&HashMap<String, String>>,
) -> Result<Option<Secret>, NvdError> {
    let from_env = if let Some(m) = env {
        m.get(ENV_NVD_KEY).cloned().unwrap_or_default()
    } else {
        std::env::var(ENV_NVD_KEY).unwrap_or_default()
    };
    let v = from_env.trim().to_string();
    if !v.is_empty() {
        return Ok(Some(Secret::new(v)));
    }
    let p = Path::new(&config.nvd_key_path);
    let st = match fs::metadata(p) {
        Ok(s) => s,
        Err(_) => return Ok(None),
    };
    if st.permissions().mode() & 0o077 != 0 {
        return Err(NvdError::new(
            "NVD key file must not be group/world accessible (chmod 600)",
        ));
    }
    let v = fs::read_to_string(p).unwrap_or_default().trim().to_string();
    Ok(if v.is_empty() {
        None
    } else {
        Some(Secret::new(v))
    })
}

/// Safe check: 'ok' | 'missing' | 'empty' | 'insecure-mode'. Never returns content.
pub fn key_file_status(config: &Config) -> String {
    let p = Path::new(&config.nvd_key_path);
    let st = match fs::metadata(p) {
        Ok(s) => s,
        Err(_) => return "missing".into(),
    };
    if st.permissions().mode() & 0o077 != 0 {
        return "insecure-mode".into();
    }
    let text = fs::read_to_string(p).unwrap_or_default();
    if st.len() > 0 && !text.trim().is_empty() {
        "ok".into()
    } else {
        "empty".into()
    }
}

fn no_live_transport(
    _url: &str,
    _headers: &HashMap<String, String>,
) -> Result<(u16, Vec<u8>), NvdError> {
    Err(NvdError::new(
        "live NVD access is not implemented/enabled in this build",
    ))
}

fn quote_plus(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

pub struct NvdClient {
    _config: Config,
    key: Option<Secret>,
    transport: Transport,
}

impl NvdClient {
    pub fn new(
        config: Config,
        transport: Option<Transport>,
        key: Option<Secret>,
    ) -> Result<Self, NvdError> {
        install_log_redaction();
        let key = match key {
            Some(k) => Some(k),
            None => load_nvd_key(&config, None)?,
        };
        let transport = match transport {
            Some(t) => t,
            None => {
                if !config.nvd_live {
                    Arc::new(no_live_transport)
                } else {
                    return Err(NvdError::new(
                        "live transport is not implemented in this build",
                    ));
                }
            }
        };
        Ok(Self {
            _config: config,
            key,
            transport,
        })
    }

    pub fn build_url(
        cpe_name: Option<&str>,
        cve_id: Option<&str>,
        virtual_match: Option<&str>,
        start_index: i64,
        results_per_page: i64,
    ) -> String {
        let mut q: Vec<(String, String)> = Vec::new();
        if let Some(id) = cve_id {
            q.push(("cveId".into(), id.into()));
        }
        if let Some(cpe) = cpe_name {
            q.push(("cpeName".into(), cpe.into()));
        }
        if let Some(vms) = virtual_match {
            q.push(("virtualMatchString".into(), vms.into()));
        }
        q.push(("startIndex".into(), start_index.to_string()));
        q.push(("resultsPerPage".into(), results_per_page.to_string()));
        let qs = q
            .iter()
            .map(|(k, v)| format!("{}={}", quote_plus(k), quote_plus(v)))
            .collect::<Vec<_>>()
            .join("&");
        format!("{NVD_BASE}?{qs}")
    }

    pub fn query(
        &self,
        cpe_name: Option<&str>,
        cve_id: Option<&str>,
        virtual_match: Option<&str>,
        start_index: i64,
        results_per_page: i64,
    ) -> Result<Value, NvdError> {
        let url = Self::build_url(
            cpe_name,
            cve_id,
            virtual_match,
            start_index,
            results_per_page,
        );
        let mut headers = HashMap::new();
        headers.insert("Accept".into(), "application/json".into());
        headers.insert("User-Agent".into(), "cantata-vulnlab/0.0.1".into());
        if let Some(k) = &self.key {
            headers.insert("apiKey".into(), k.reveal().to_string());
        }
        let _ = NVD_HOST;
        let (status, body) = (self.transport)(&url, &headers)?;
        if status != 200 {
            return Err(NvdError::new(format!("NVD returned HTTP {status}")));
        }
        serde_json::from_slice(&body).map_err(|e| NvdError::new(e.to_string()))
    }

    pub fn cve_ids(result: &Value) -> Vec<String> {
        result
            .get("vulnerabilities")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| {
                        v.get("cve")
                            .and_then(|c| c.get("id"))
                            .and_then(|id| id.as_str())
                            .map(|s| s.to_string())
                    })
                    .collect()
            })
            .unwrap_or_default()
    }
}
