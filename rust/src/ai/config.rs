// Copyright 2026 Roy Woods
// Licensed under the Apache License, Version 2.0
//! AI runtime configuration. Off unless compiled with `ai` and `REPO_AI_ENABLED=1`.
//! `REPO_AI_DISABLED=1` always wins.
use std::collections::HashMap;
use std::env;
use std::net::IpAddr;
use std::path::PathBuf;
use std::str::FromStr;

pub const ENV_AI_ENABLED: &str = "REPO_AI_ENABLED";
pub const ENV_AI_DISABLED: &str = "REPO_AI_DISABLED";
pub const ENV_AI_MOCK: &str = "REPO_AI_MOCK";
pub const ENV_AI_BASE_URL: &str = "REPO_AI_BASE_URL";
pub const ENV_AI_API_KEY: &str = "REPO_AI_API_KEY";
pub const ENV_AI_MODEL: &str = "REPO_AI_MODEL";
pub const ENV_AI_STORE: &str = "REPO_AI_STORE";
pub const ENV_AI_REPORTS: &str = "REPO_AI_REPORTS";
pub const ENV_AI_AUDIT: &str = "REPO_AI_AUDIT";
pub const ENV_AI_WEB_BIND: &str = "REPO_AI_WEB_BIND";
pub const ENV_STATE_DIR: &str = "VULNLAB_STATE_DIR";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AiError(pub String);

impl std::fmt::Display for AiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for AiError {}

impl AiError {
    pub fn new(msg: impl Into<String>) -> Self {
        Self(msg.into())
    }
}

#[derive(Debug, Clone)]
pub struct AiConfig {
    pub enabled_flag: bool,
    pub disabled_flag: bool,
    pub mock: bool,
    pub base_url: Option<String>,
    pub api_key: Option<String>,
    pub model: String,
    pub store_path: PathBuf,
    pub reports_dir: PathBuf,
    pub audit_path: PathBuf,
    pub web_bind: String,
}

impl Default for AiConfig {
    fn default() -> Self {
        Self::from_map(&HashMap::new())
    }
}

fn truthy_one(v: Option<&String>) -> bool {
    v.map(|s| s == "1").unwrap_or(false)
}

fn get_map<'a>(map: &'a HashMap<String, String>, key: &str) -> Option<&'a String> {
    map.get(key).filter(|s| !s.is_empty())
}

impl AiConfig {
    pub fn from_env() -> Self {
        let mut map = HashMap::new();
        for key in [
            ENV_AI_ENABLED,
            ENV_AI_DISABLED,
            ENV_AI_MOCK,
            ENV_AI_BASE_URL,
            ENV_AI_API_KEY,
            ENV_AI_MODEL,
            ENV_AI_STORE,
            ENV_AI_REPORTS,
            ENV_AI_AUDIT,
            ENV_AI_WEB_BIND,
            ENV_STATE_DIR,
        ] {
            if let Ok(v) = env::var(key) {
                map.insert(key.to_string(), v);
            }
        }
        Self::from_map(&map)
    }

    pub fn from_map(map: &HashMap<String, String>) -> Self {
        let state = get_map(map, ENV_STATE_DIR)
            .cloned()
            .unwrap_or_else(|| "state".into());
        let state_path = PathBuf::from(&state);
        Self {
            enabled_flag: truthy_one(get_map(map, ENV_AI_ENABLED)),
            disabled_flag: truthy_one(get_map(map, ENV_AI_DISABLED)),
            mock: truthy_one(get_map(map, ENV_AI_MOCK)),
            base_url: get_map(map, ENV_AI_BASE_URL).cloned(),
            api_key: get_map(map, ENV_AI_API_KEY).cloned(),
            model: get_map(map, ENV_AI_MODEL)
                .cloned()
                .unwrap_or_else(|| "lab-advisory".into()),
            store_path: get_map(map, ENV_AI_STORE)
                .map(PathBuf::from)
                .unwrap_or_else(|| state_path.join("findings.db")),
            reports_dir: get_map(map, ENV_AI_REPORTS)
                .map(PathBuf::from)
                .unwrap_or_else(|| state_path.join("reports")),
            audit_path: get_map(map, ENV_AI_AUDIT)
                .map(PathBuf::from)
                .unwrap_or_else(|| state_path.join("audit.jsonl")),
            web_bind: get_map(map, ENV_AI_WEB_BIND)
                .cloned()
                .unwrap_or_else(|| "127.0.0.1:8787".into()),
        }
    }

    /// Runtime enablement: compiled feature is assumed; `REPO_AI_DISABLED=1` wins.
    pub fn runtime_enabled(&self) -> bool {
        if self.disabled_flag {
            return false;
        }
        self.enabled_flag
    }

    pub fn require_enabled(&self) -> Result<(), AiError> {
        if self.disabled_flag {
            return Err(AiError::new(
                "AI disabled: REPO_AI_DISABLED=1 takes precedence",
            ));
        }
        if !self.enabled_flag {
            return Err(AiError::new(
                "AI disabled by default; set REPO_AI_ENABLED=1 to opt in (advisory, read-only)",
            ));
        }
        Ok(())
    }
}

/// True only when the crate was built with `--features ai` and runtime flags allow it.
pub fn ai_runtime_enabled(cfg: &AiConfig) -> bool {
    cfg.runtime_enabled()
}

/// Parse a host from an http(s) URL. Hostnames other than localhost are refused (no DNS).
pub fn parse_http_url(url: &str) -> Result<(String, String, u16, String), AiError> {
    let (scheme, rest) = url
        .split_once("://")
        .ok_or_else(|| AiError::new("AI endpoint must be an http URL"))?;
    let scheme = scheme.to_ascii_lowercase();
    if scheme != "http" {
        return Err(AiError::new(
            "AI endpoint must use http on loopback (https/public hosts refused)",
        ));
    }
    let rest = rest.split(['?', '#']).next().unwrap_or(rest);
    let (hostport, path) = match rest.split_once('/') {
        Some((hp, p)) => (hp, format!("/{p}")),
        None => (rest, "/".into()),
    };
    if hostport.is_empty() {
        return Err(AiError::new("AI endpoint host is empty"));
    }
    let hostport = hostport
        .rsplit_once('@')
        .map(|(_, hp)| hp)
        .unwrap_or(hostport);
    let (host, port) = if let Some(inner) = hostport.strip_prefix('[') {
        let (h, rem) = inner
            .split_once(']')
            .ok_or_else(|| AiError::new("invalid IPv6 AI endpoint"))?;
        let port = rem
            .strip_prefix(':')
            .map(|p| p.parse::<u16>())
            .transpose()
            .map_err(|_| AiError::new("invalid AI endpoint port"))?
            .unwrap_or(80);
        (h.to_string(), port)
    } else if let Some((h, p)) = hostport.rsplit_once(':') {
        if p.chars().all(|c| c.is_ascii_digit()) {
            let port = p
                .parse::<u16>()
                .map_err(|_| AiError::new("invalid AI endpoint port"))?;
            (h.to_string(), port)
        } else {
            (hostport.to_string(), 80)
        }
    } else {
        (hostport.to_string(), 80)
    };
    Ok((scheme, host, port, path))
}

pub fn host_is_loopback(host: &str) -> bool {
    let h = host.to_ascii_lowercase();
    if h == "localhost" {
        return true;
    }
    IpAddr::from_str(&h)
        .map(|ip| ip.is_loopback())
        .unwrap_or(false)
}

/// Live OpenAI-compatible calls are loopback-only. Public hosts are refused (no DNS).
pub fn require_loopback_endpoint(url: &str) -> Result<(String, u16, String), AiError> {
    let (_scheme, host, port, path) = parse_http_url(url)?;
    if !host_is_loopback(&host) {
        return Err(AiError::new(format!(
            "AI endpoint {host} refused: loopback/offline only"
        )));
    }
    Ok((host, port, path))
}

pub fn require_loopback_bind(bind: &str) -> Result<(String, u16), AiError> {
    let (host, port) = if let Some(inner) = bind.strip_prefix('[') {
        let (h, rem) = inner
            .split_once(']')
            .ok_or_else(|| AiError::new("invalid web bind address"))?;
        let port = rem
            .strip_prefix(':')
            .ok_or_else(|| AiError::new("web bind requires host:port"))?
            .parse::<u16>()
            .map_err(|_| AiError::new("invalid web bind port"))?;
        (h.to_string(), port)
    } else {
        let (h, p) = bind
            .rsplit_once(':')
            .ok_or_else(|| AiError::new("web bind requires host:port"))?;
        let port = p
            .parse::<u16>()
            .map_err(|_| AiError::new("invalid web bind port"))?;
        (h.to_string(), port)
    };
    if !host_is_loopback(&host) {
        return Err(AiError::new(format!(
            "web bind {host} refused: loopback only"
        )));
    }
    Ok((host, port))
}
