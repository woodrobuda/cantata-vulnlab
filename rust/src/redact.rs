// Copyright 2026 Roy Woods
// Licensed under the Apache License, Version 2.0
//! Secret wrapper and log redaction. Secrets never appear in repr/str/logs.
use regex::Regex;
use std::collections::HashSet;
use std::fmt;
use std::sync::{Mutex, OnceLock};

pub const REDACTED: &str = "[REDACTED]";

fn registered() -> &'static Mutex<HashSet<String>> {
    static R: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();
    R.get_or_init(|| Mutex::new(HashSet::new()))
}

fn uuid_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
            .unwrap()
    })
}

fn kv_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)(apikey|api_key|password|passwd|token|secret)(\s*[=:]\s*)\S+").unwrap()
    })
}

pub fn register_secret(value: &str) {
    if !value.is_empty() {
        registered().lock().unwrap().insert(value.to_string());
    }
}

pub fn clear_registered_secrets() {
    registered().lock().unwrap().clear();
}

pub fn scrub(text: &str) -> String {
    let mut values: Vec<String> = registered().lock().unwrap().iter().cloned().collect();
    values.sort_by_key(|v| std::cmp::Reverse(v.len()));
    let mut out = text.to_string();
    for v in values {
        out = out.replace(&v, REDACTED);
    }
    out = uuid_re().replace_all(&out, REDACTED).into_owned();
    out = kv_re()
        .replace_all(&out, |caps: &regex::Captures| {
            format!("{}{}{}", &caps[1], &caps[2], REDACTED)
        })
        .into_owned();
    out
}

/// Holds a secret; Debug/Display/format never reveal it. Use `.reveal()` at the point of use only.
#[derive(Clone)]
pub struct Secret {
    v: String,
}

impl Secret {
    pub fn new(value: impl Into<String>) -> Self {
        let v = value.into();
        register_secret(&v);
        Self { v }
    }

    pub fn reveal(&self) -> &str {
        &self.v
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Secret({REDACTED})")
    }
}

impl fmt::Display for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Secret({REDACTED})")
    }
}

impl PartialEq for Secret {
    fn eq(&self, other: &Self) -> bool {
        self.v == other.v
    }
}
impl Eq for Secret {}

impl Secret {
    pub fn is_empty(&self) -> bool {
        self.v.is_empty()
    }
}

static LOG_REDACTION: OnceLock<()> = OnceLock::new();

/// Process-wide marker that log redaction is installed. Callers should pass messages through `scrub`.
pub fn install_log_redaction() {
    let _ = LOG_REDACTION.set(());
}

pub fn log_redaction_installed() -> bool {
    LOG_REDACTION.get().is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    const FAKE_KEY: &str = "11111111-2222-3333-4444-555555555555";

    #[test]
    fn secret_never_in_debug_display() {
        clear_registered_secrets();
        let s = Secret::new(FAKE_KEY);
        for out in [format!("{s:?}"), format!("{s}"), format!("{:?}", vec![&s])] {
            assert!(!out.contains(FAKE_KEY), "{out}");
        }
        assert_eq!(s.reveal(), FAKE_KEY);
    }

    #[test]
    fn scrub_function() {
        clear_registered_secrets();
        register_secret("zzTopSecretValue");
        assert!(!scrub("x zzTopSecretValue y").contains("zzTopSecretValue"));
        assert!(!scrub(&format!("id {FAKE_KEY}")).contains(FAKE_KEY));
        let scrubbed = scrub("password: hunter2");
        assert!(!scrubbed.contains("hunter2"));
        assert!(scrubbed.contains(REDACTED));
    }
}
