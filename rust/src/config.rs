// Copyright 2026 Roy Woods
// Licensed under the Apache License, Version 2.0
//! Configuration. Everything defaults to deny; nothing is enabled by merely importing.
use crate::netpolicy::{NetworkPolicy, PolicyError};
use std::collections::HashMap;
use std::env;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::str::FromStr;

pub const ENV_NVD_KEY: &str = "NVD_API_KEY";
pub const ENV_NVD_KEY_FILE: &str = "NVD_API_KEY_FILE";
pub const ENV_GATE_PUBKEY: &str = "VULNLAB_GATE_PUBKEY";
pub const ENV_LAB_URL: &str = "VULNLAB_LAB_URL";
pub const ENV_NVD_LIVE: &str = "VULNLAB_NVD_LIVE";
pub const ENV_ALLOWLIST: &str = "VULNLAB_ALLOWLIST";
pub const ENV_STATE_DIR: &str = "VULNLAB_STATE_DIR";
pub const NVD_HOST: &str = "services.nvd.nist.gov";

pub fn default_nvd_key_path() -> PathBuf {
    dirs_home().join(".config/cantata-vulnlab/nvd-api-key.txt")
}

fn dirs_home() -> PathBuf {
    env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/"))
}

#[derive(Debug, Clone)]
pub struct Config {
    pub policy: NetworkPolicy,
    pub gate_pubkey_path: Option<PathBuf>,
    pub lab_url: Option<String>,
    pub nvd_live: bool,
    pub nvd_key_path: PathBuf,
    pub state_dir: PathBuf,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            policy: NetworkPolicy::default(),
            gate_pubkey_path: None,
            lab_url: None,
            nvd_live: false,
            nvd_key_path: default_nvd_key_path(),
            state_dir: PathBuf::from("state"),
        }
    }
}

impl Config {
    pub fn from_env(env_map: Option<&HashMap<String, String>>) -> Result<Self, PolicyError> {
        let get = |k: &str| -> Option<String> {
            if let Some(m) = env_map {
                m.get(k).cloned()
            } else {
                env::var(k).ok()
            }
        };
        let allow = get(ENV_ALLOWLIST).unwrap_or_default();
        let extra: Vec<&str> = allow.split(',').filter(|x| !x.trim().is_empty()).collect();
        let policy = NetworkPolicy::from_entries(extra)?;
        let pk = get(ENV_GATE_PUBKEY).filter(|s| !s.is_empty());
        let key_file = get(ENV_NVD_KEY_FILE).filter(|s| !s.is_empty());
        let lab = get(ENV_LAB_URL).filter(|s| !s.is_empty());
        Ok(Self {
            policy,
            gate_pubkey_path: pk.map(PathBuf::from),
            lab_url: lab,
            nvd_live: get(ENV_NVD_LIVE).as_deref() == Some("1"),
            nvd_key_path: key_file
                .map(PathBuf::from)
                .unwrap_or_else(default_nvd_key_path),
            state_dir: PathBuf::from(get(ENV_STATE_DIR).unwrap_or_else(|| "state".into())),
        })
    }

    /// True only if lab_url is set and its host is a loopback literal/localhost.
    pub fn lab_url_is_localhost(&self) -> bool {
        let Some(url) = self.lab_url.as_deref() else {
            return false;
        };
        let Some((scheme, host)) = parse_url_host(url) else {
            return false;
        };
        if scheme != "http" && scheme != "https" {
            return false;
        }
        let h = host.to_ascii_lowercase();
        if h == "localhost" {
            return true;
        }
        IpAddr::from_str(&h)
            .map(|ip| ip.is_loopback())
            .unwrap_or(false)
    }
}

/// Minimal URL host parse matching the cases Python `urlparse` is used for here.
fn parse_url_host(url: &str) -> Option<(String, String)> {
    let (scheme, rest) = url.split_once("://")?;
    if scheme.is_empty() {
        return None;
    }
    let rest = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    if rest.is_empty() {
        return None;
    }
    let hostport = rest.rsplit_once('@').map(|(_, hp)| hp).unwrap_or(rest);
    let host = if let Some(inner) = hostport.strip_prefix('[') {
        inner.split_once(']')?.0.to_string()
    } else {
        hostport
            .rsplit_once(':')
            .filter(|(_, p)| p.chars().all(|c| c.is_ascii_digit()))
            .map(|(h, _)| h.to_string())
            .unwrap_or_else(|| hostport.to_string())
    };
    if host.is_empty() {
        return None;
    }
    Some((scheme.to_ascii_lowercase(), host))
}

impl Config {
    pub fn with_state_dir(mut self, p: impl AsRef<Path>) -> Self {
        self.state_dir = p.as_ref().to_path_buf();
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_is_localhost_only() {
        let c = Config::default();
        assert!(c.policy.allows("127.0.0.1"));
        assert!(!c.policy.allows("192.168.0.10"));
        assert!(c.gate_pubkey_path.is_none());
        assert!(!c.nvd_live);
        assert!(c.lab_url.is_none());
    }

    #[test]
    fn env_allowlist_rejects_public() {
        let mut env = HashMap::new();
        env.insert("VULNLAB_ALLOWLIST".into(), "8.8.8.0/24".into());
        assert!(Config::from_env(Some(&env)).is_err());
        env.insert("VULNLAB_ALLOWLIST".into(), "10.9.0.0/24".into());
        assert!(Config::from_env(Some(&env))
            .unwrap()
            .policy
            .allows("10.9.0.4"));
    }

    #[test]
    fn lab_url_localhost_check() {
        let cases = [
            ("http://127.0.0.1:55553", true),
            ("https://localhost:55553", true),
            ("http://[::1]:1", true),
            ("http://10.0.0.5:55553", false),
            ("http://evil.com", false),
            ("ftp://localhost", false),
            ("http://localhost.evil.com", false),
            ("garbage", false),
        ];
        for (url, ok) in cases {
            let c = Config {
                lab_url: Some(url.into()),
                ..Config::default()
            };
            assert_eq!(c.lab_url_is_localhost(), ok, "{url}");
        }
        assert!(!Config::default().lab_url_is_localhost());
    }
}
