// Copyright 2026 Roy Woods
// Licensed under the Apache License, Version 2.0
//! Append-only JSONL audit log with a SHA-256 hash chain.
use crate::error::AuditError;
use crate::jsoncanon::canonical;
use crate::redact::scrub;
use chrono::{SecondsFormat, Utc};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Seek, SeekFrom, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

const SENSITIVE_KEYS: &[&str] = &[
    "password",
    "passwd",
    "secret",
    "token",
    "apikey",
    "api_key",
    "signature",
    "private_key",
];

pub fn entry_hash(body: &Value) -> String {
    hex::encode(Sha256::digest(canonical(body)))
}

fn redact_obj(o: &Value) -> Value {
    match o {
        Value::String(s) => Value::String(scrub(s)),
        Value::Object(map) => {
            let mut out = Map::new();
            for (k, v) in map {
                let key = k.to_string();
                if SENSITIVE_KEYS.iter().any(|s| key.eq_ignore_ascii_case(s)) {
                    out.insert(key, Value::String("[REDACTED]".into()));
                } else {
                    out.insert(key, redact_obj(v));
                }
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(redact_obj).collect()),
        Value::Number(_) | Value::Bool(_) | Value::Null => o.clone(),
    }
}

fn flock_ex(file: &File) -> std::io::Result<()> {
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

fn flock_un(file: &File) {
    unsafe {
        libc::flock(file.as_raw_fd(), libc::LOCK_UN);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEntry {
    pub seq: i64,
    pub hash: String,
}

pub struct AuditLog {
    pub path: PathBuf,
    pub actor: String,
    lock: Mutex<()>,
}

impl AuditLog {
    pub fn new(path: impl AsRef<Path>, actor: impl Into<String>) -> std::io::Result<Self> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        if !path.exists() {
            OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(false)
                .mode(0o600)
                .open(&path)?;
        }
        Ok(Self {
            path,
            actor: actor.into(),
            lock: Mutex::new(()),
        })
    }

    fn tail(file: &mut File) -> Result<(i64, String), AuditError> {
        file.seek(SeekFrom::Start(0))
            .map_err(|e| AuditError::new(e.to_string()))?;
        let reader = BufReader::new(file);
        let mut seq = -1;
        let mut h = GENESIS.to_string();
        for line in reader.lines() {
            let line = line.map_err(|e| AuditError::new(e.to_string()))?;
            if line.trim().is_empty() {
                continue;
            }
            let e: Value =
                serde_json::from_str(&line).map_err(|_| AuditError::new("unparseable"))?;
            seq = e.get("seq").and_then(|v| v.as_i64()).unwrap_or(seq);
            h = e
                .get("hash")
                .and_then(|v| v.as_str())
                .unwrap_or(&h)
                .to_string();
        }
        Ok((seq, h))
    }

    pub fn append(
        &self,
        event: &str,
        data: Value,
        actor: Option<&str>,
    ) -> Result<AuditEntry, AuditError> {
        let _g = self.lock.lock().unwrap();
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&self.path)
            .map_err(|e| AuditError::new(e.to_string()))?;
        flock_ex(&file).map_err(|e| AuditError::new(e.to_string()))?;
        let result = (|| {
            let (seq, prev) = Self::tail(&mut file)?;
            let ts = Utc::now().to_rfc3339_opts(SecondsFormat::Micros, false);
            let body = json!({
                "seq": seq + 1,
                "prev": prev,
                "ts": ts,
                "actor": actor.unwrap_or(&self.actor),
                "event": event,
                "data": redact_obj(&data),
            });
            let hash = entry_hash(&body);
            let mut entry = body.as_object().cloned().unwrap();
            entry.insert("hash".into(), Value::String(hash.clone()));
            let line = canonical(&Value::Object(entry));
            file.seek(SeekFrom::End(0))
                .map_err(|e| AuditError::new(e.to_string()))?;
            file.write_all(&line)
                .and_then(|_| file.write_all(b"\n"))
                .and_then(|_| file.flush())
                .and_then(|_| file.sync_all())
                .map_err(|e| AuditError::new(e.to_string()))?;
            Ok(AuditEntry { seq: seq + 1, hash })
        })();
        flock_un(&file);
        result
    }

    pub fn head(&self) -> Result<Option<AuditEntry>, AuditError> {
        let mut file = File::open(&self.path).map_err(|e| AuditError::new(e.to_string()))?;
        let (seq, h) = Self::tail(&mut file)?;
        if seq < 0 {
            Ok(None)
        } else {
            Ok(Some(AuditEntry { seq, hash: h }))
        }
    }

    pub fn entries(&self) -> Result<Vec<Value>, AuditError> {
        let file = File::open(&self.path).map_err(|e| AuditError::new(e.to_string()))?;
        let reader = BufReader::new(file);
        let mut out = Vec::new();
        for line in reader.lines() {
            let line = line.map_err(|e| AuditError::new(e.to_string()))?;
            if line.trim().is_empty() {
                continue;
            }
            out.push(serde_json::from_str(&line).map_err(|e| AuditError::new(e.to_string()))?);
        }
        Ok(out)
    }

    pub fn verify(&self, anchor: Option<&AuditEntry>) -> Result<i64, AuditError> {
        verify_file(&self.path, anchor)
    }
}

pub fn verify_file(path: impl AsRef<Path>, anchor: Option<&AuditEntry>) -> Result<i64, AuditError> {
    let file = File::open(path.as_ref()).map_err(|e| AuditError::new(e.to_string()))?;
    let reader = BufReader::new(file);
    let mut prev = GENESIS.to_string();
    let mut n = 0i64;
    let mut anchored = anchor.is_none();
    for (i, line) in reader.lines().enumerate() {
        let line = line.map_err(|e| AuditError::new(e.to_string()))?;
        if line.trim().is_empty() {
            continue;
        }
        let mut e: Value = serde_json::from_str(&line)
            .map_err(|_| AuditError::new(format!("line {}: unparseable entry", i + 1)))?;
        let h = e
            .as_object_mut()
            .and_then(|m| m.remove("hash"))
            .and_then(|v| v.as_str().map(|s| s.to_string()))
            .ok_or_else(|| AuditError::new(format!("line {}: unparseable entry", i + 1)))?;
        let seq = e.get("seq").and_then(|v| v.as_i64());
        if seq != Some(n) {
            return Err(AuditError::new(format!(
                "line {}: sequence break (expected {n}, got {seq:?})",
                i + 1
            )));
        }
        if e.get("prev").and_then(|v| v.as_str()) != Some(prev.as_str()) {
            return Err(AuditError::new(format!(
                "line {}: prev-hash mismatch",
                i + 1
            )));
        }
        if entry_hash(&e) != h {
            return Err(AuditError::new(format!(
                "line {}: entry hash mismatch (tampered)",
                i + 1
            )));
        }
        prev = h.clone();
        if let Some(a) = anchor {
            if a.seq == n {
                if a.hash != h {
                    return Err(AuditError::new("anchor hash mismatch (history rewritten)"));
                }
                anchored = true;
            }
        }
        n += 1;
    }
    if !anchored {
        return Err(AuditError::new("anchor not found (log truncated)"));
    }
    Ok(n)
}

pub fn file_mode(path: &Path) -> u32 {
    fs::metadata(path)
        .map(|m| m.permissions().mode() & 0o777)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::redact::{clear_registered_secrets, Secret};
    use serde_json::json;
    use std::thread;

    #[test]
    fn chain_appends_and_verifies() {
        let dir = tempfile::tempdir().unwrap();
        let a = AuditLog::new(dir.path().join("a.jsonl"), "vulnlab").unwrap();
        let e0 = a.append("start", json!({"x": 1}), None).unwrap();
        let e1 = a.append("next", json!({}), None).unwrap();
        assert_eq!((e0.seq, e1.seq), (0, 1));
        assert_eq!(a.verify(None).unwrap(), 2);
        assert_eq!(a.head().unwrap(), Some(e1.clone()));
        assert_eq!(a.entries().unwrap()[1]["prev"], e0.hash);
        assert_eq!(file_mode(&a.path), 0o600);
    }

    #[test]
    fn tamper_detected() {
        for mutate in ["edit", "delete_mid", "reorder", "garbage"] {
            let dir = tempfile::tempdir().unwrap();
            let a = AuditLog::new(dir.path().join("a.jsonl"), "vulnlab").unwrap();
            for i in 0..4 {
                a.append("e", json!({"i": i}), None).unwrap();
            }
            let mut lines: Vec<String> = fs::read_to_string(&a.path)
                .unwrap()
                .lines()
                .map(|s| s.to_string())
                .collect();
            match mutate {
                "edit" => {
                    let mut d: Value = serde_json::from_str(&lines[1]).unwrap();
                    d["data"]["i"] = json!(99);
                    lines[1] = d.to_string();
                }
                "delete_mid" => {
                    lines.remove(1);
                }
                "reorder" => lines.swap(1, 2),
                _ => lines[2] = "not json".into(),
            }
            fs::write(&a.path, lines.join("\n") + "\n").unwrap();
            assert!(verify_file(&a.path, None).is_err(), "{mutate}");
        }
    }

    #[test]
    fn truncation_detected_by_anchor() {
        let dir = tempfile::tempdir().unwrap();
        let a = AuditLog::new(dir.path().join("a.jsonl"), "vulnlab").unwrap();
        for i in 0..3 {
            a.append("e", json!({"i": i}), None).unwrap();
        }
        let anchor = a.head().unwrap().unwrap();
        let text = fs::read_to_string(&a.path).unwrap();
        let kept: Vec<&str> = text.lines().take(2).collect();
        fs::write(&a.path, kept.join("\n") + "\n").unwrap();
        assert_eq!(verify_file(&a.path, None).unwrap(), 2);
        let err = verify_file(&a.path, Some(&anchor)).unwrap_err();
        assert!(err.0.contains("truncated"));
        assert!(verify_file(
            &a.path,
            Some(&AuditEntry {
                seq: 1,
                hash: "f".repeat(64)
            })
        )
        .is_err());
    }

    #[test]
    fn secrets_redacted_in_audit() {
        clear_registered_secrets();
        let s = Secret::new("super-secret-value-xyz");
        let dir = tempfile::tempdir().unwrap();
        let a = AuditLog::new(dir.path().join("a.jsonl"), "vulnlab").unwrap();
        a.append(
            "x",
            json!({
                "argv": ["tool", "super-secret-value-xyz"],
                "password": "hunter2",
                "nested": {"apiKey": "k", "n": [s.reveal()]}
            }),
            None,
        )
        .unwrap();
        let raw = fs::read_to_string(&a.path).unwrap();
        assert!(!raw.contains("super-secret-value-xyz"));
        assert!(!raw.contains("hunter2"));
        assert_eq!(a.verify(None).unwrap(), 1);
    }

    #[test]
    fn concurrent_appends_keep_chain() {
        let dir = tempfile::tempdir().unwrap();
        let a = std::sync::Arc::new(AuditLog::new(dir.path().join("a.jsonl"), "vulnlab").unwrap());
        let mut handles = Vec::new();
        for _ in 0..4 {
            let a = a.clone();
            handles.push(thread::spawn(move || {
                for _ in 0..10 {
                    a.append("e", json!({}), None).unwrap();
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(a.verify(None).unwrap(), 40);
    }
}
