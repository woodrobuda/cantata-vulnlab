// Copyright 2026 Roy Woods
// Licensed under the Apache License, Version 2.0
//! Persistence: SQLite transport, content-addressed evidence files, run/finding store.
//! No pickle: values are JSON, with records tagged by registered model name.
use crate::error::StoreError;
use crate::schema::{Evidence, Finding, FindingSet, ScanRun};
use rusqlite::{params, Connection};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

const MODELS: &[&str] = &[
    "ScanRun",
    "OsGuess",
    "Service",
    "PortRec",
    "Host",
    "Hop",
    "HostSet",
    "Cvss",
    "Finding",
    "FindingSet",
    "Evidence",
    "TargetSet",
    "ReportBundle",
    "Flow",
    "CaptureSummary",
];

fn model_set() -> HashSet<&'static str> {
    MODELS.iter().copied().collect()
}

pub fn encode(v: &Value) -> Result<Value, StoreError> {
    encode_inner(v, None)
}

pub fn encode_model(name: &str, data: &Value) -> Result<Value, StoreError> {
    if !model_set().contains(name) {
        return Err(StoreError::new(format!(
            "model {name} is not registered for persistence"
        )));
    }
    Ok(json!({"__model__": name, "data": data}))
}

fn encode_inner(v: &Value, model_hint: Option<&str>) -> Result<Value, StoreError> {
    if let Some(name) = model_hint {
        return encode_model(name, v);
    }
    match v {
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => Ok(v.clone()),
        Value::Array(items) => {
            let mut out = Vec::new();
            for x in items {
                out.push(encode_inner(x, None)?);
            }
            Ok(Value::Array(out))
        }
        Value::Object(map) => {
            if map.len() == 2 && map.contains_key("__model__") && map.contains_key("data") {
                let name = map
                    .get("__model__")
                    .and_then(|x| x.as_str())
                    .ok_or_else(|| StoreError::new("unknown model"))?;
                return encode_model(name, map.get("data").unwrap());
            }
            let mut out = Map::new();
            for (k, x) in map {
                out.insert(k.clone(), encode_inner(x, None)?);
            }
            Ok(Value::Object(out))
        }
    }
}

pub fn decode(v: &Value) -> Result<Value, StoreError> {
    match v {
        Value::Object(map)
            if map.len() == 2 && map.contains_key("__model__") && map.contains_key("data") =>
        {
            let name = map
                .get("__model__")
                .and_then(|x| x.as_str())
                .ok_or_else(|| StoreError::new("unknown model"))?;
            if !model_set().contains(name) {
                return Err(StoreError::new(format!("unknown model {name:?}")));
            }
            Ok(map.get("data").cloned().unwrap_or(Value::Null))
        }
        Value::Object(map) => {
            let mut out = Map::new();
            for (k, x) in map {
                out.insert(k.clone(), decode(x)?);
            }
            Ok(Value::Object(out))
        }
        Value::Array(items) => {
            let mut out = Vec::new();
            for x in items {
                out.push(decode(x)?);
            }
            Ok(Value::Array(out))
        }
        other => Ok(other.clone()),
    }
}

fn connect(path: &Path) -> Result<Connection, StoreError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| StoreError::new(e.to_string()))?;
    }
    let new = !path.exists();
    let con = Connection::open(path).map_err(|e| StoreError::new(e.to_string()))?;
    if new {
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    con.pragma_update(None, "journal_mode", "WAL")
        .map_err(|e| StoreError::new(e.to_string()))?;
    Ok(con)
}

#[derive(Debug, Clone)]
pub struct DataObject {
    pub value: Value,
    pub model: Option<String>,
    pub temporary: bool,
    pub protected: bool,
    pub modified: bool,
    pub metadata: Value,
}

impl DataObject {
    pub fn new(value: Value) -> Self {
        Self {
            value,
            model: None,
            temporary: true,
            protected: false,
            modified: false,
            metadata: json!({}),
        }
    }

    pub fn model(name: impl Into<String>, value: Value) -> Self {
        Self {
            value,
            model: Some(name.into()),
            temporary: true,
            protected: false,
            modified: false,
            metadata: json!({}),
        }
    }
}

pub struct SQLiteTransport {
    con: Mutex<Connection>,
    pub permanent: bool,
}

impl SQLiteTransport {
    pub fn new(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        let con = connect(path.as_ref())?;
        con.execute(
            "CREATE TABLE IF NOT EXISTS wires (id INTEGER PRIMARY KEY AUTOINCREMENT, body TEXT NOT NULL)",
            [],
        )
        .map_err(|e| StoreError::new(e.to_string()))?;
        Ok(Self {
            con: Mutex::new(con),
            permanent: true,
        })
    }

    pub fn put(&self, data: &DataObject) -> Result<String, StoreError> {
        let value = if let Some(name) = &data.model {
            encode_model(name, &data.value)?
        } else {
            encode(&data.value)?
        };
        let meta_src = match &data.metadata {
            Value::Object(m) => {
                let mut c = m.clone();
                c.remove("token");
                Value::Object(c)
            }
            other => other.clone(),
        };
        let body = json!({
            "value": value,
            "temporary": data.temporary,
            "protected": data.protected,
            "modified": data.modified,
            "metadata": encode(&meta_src)?,
        });
        let con = self.con.lock().unwrap();
        con.execute(
            "INSERT INTO wires(body) VALUES (?)",
            params![body.to_string()],
        )
        .map_err(|e| StoreError::new(e.to_string()))?;
        Ok(format!("sql:{}", con.last_insert_rowid()))
    }

    pub fn get(&self, token: &str) -> Result<DataObject, StoreError> {
        let id: i64 = token
            .split_once(':')
            .and_then(|(_, r)| r.parse().ok())
            .ok_or_else(|| StoreError::new(token))?;
        let con = self.con.lock().unwrap();
        let body: String = con
            .query_row("SELECT body FROM wires WHERE id=?", params![id], |r| {
                r.get(0)
            })
            .map_err(|_| StoreError::new(token))?;
        let d: Value = serde_json::from_str(&body).map_err(|e| StoreError::new(e.to_string()))?;
        let raw_value = d.get("value").cloned().unwrap_or(Value::Null);
        let model = raw_value
            .get("__model__")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        Ok(DataObject {
            value: decode(&raw_value)?,
            model,
            temporary: d.get("temporary").and_then(|v| v.as_bool()).unwrap_or(true),
            protected: d
                .get("protected")
                .and_then(|v| v.as_bool())
                .unwrap_or(false),
            modified: d.get("modified").and_then(|v| v.as_bool()).unwrap_or(false),
            metadata: decode(d.get("metadata").unwrap_or(&json!({})))?,
        })
    }

    pub fn delete(&self, token: &str) -> Result<(), StoreError> {
        let id: i64 = token
            .split_once(':')
            .and_then(|(_, r)| r.parse().ok())
            .ok_or_else(|| StoreError::new(token))?;
        let con = self.con.lock().unwrap();
        con.execute("DELETE FROM wires WHERE id=?", params![id])
            .map_err(|e| StoreError::new(e.to_string()))?;
        Ok(())
    }
}

pub struct EvidenceStore {
    pub root: PathBuf,
}

impl EvidenceStore {
    pub fn new(root: impl AsRef<Path>) -> Result<Self, StoreError> {
        let root = root.as_ref().to_path_buf();
        fs::create_dir_all(&root).map_err(|e| StoreError::new(e.to_string()))?;
        let _ = fs::set_permissions(&root, fs::Permissions::from_mode(0o700));
        Ok(Self { root })
    }

    pub fn put(&self, data: &[u8], media_type: &str, run_id: &str) -> Result<Evidence, StoreError> {
        let sha = hex::encode(Sha256::digest(data));
        let p = self.root.join(&sha[..2]).join(&sha);
        if !p.exists() {
            if let Some(parent) = p.parent() {
                fs::create_dir_all(parent).map_err(|e| StoreError::new(e.to_string()))?;
                let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
            }
            let tmp = p.with_extension("tmp");
            {
                let mut f = OpenOptions::new()
                    .create(true)
                    .write(true)
                    .truncate(true)
                    .mode(0o600)
                    .open(&tmp)
                    .map_err(|e| StoreError::new(e.to_string()))?;
                f.write_all(data)
                    .and_then(|_| f.flush())
                    .and_then(|_| f.sync_all())
                    .map_err(|e| StoreError::new(e.to_string()))?;
            }
            fs::rename(&tmp, &p).map_err(|e| StoreError::new(e.to_string()))?;
        }
        Ok(Evidence {
            sha256: sha,
            media_type: media_type.to_string(),
            path: p.to_string_lossy().into_owned(),
            run_id: run_id.to_string(),
        })
    }

    pub fn get(&self, sha256: &str) -> Result<Vec<u8>, StoreError> {
        if sha256.len() != 64 || !sha256.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f')) {
            return Err(StoreError::new("bad evidence hash"));
        }
        let data = fs::read(self.root.join(&sha256[..2]).join(sha256))
            .map_err(|e| StoreError::new(e.to_string()))?;
        if hex::encode(Sha256::digest(&data)) != sha256 {
            return Err(StoreError::new("evidence integrity check failed"));
        }
        Ok(data)
    }
}

pub struct Store {
    con: Mutex<Connection>,
}

impl Store {
    pub fn new(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        let con = connect(path.as_ref())?;
        con.execute_batch(
            "
            CREATE TABLE IF NOT EXISTS runs (id TEXT PRIMARY KEY, tool TEXT, scope_id TEXT, body TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS findings (id TEXT PRIMARY KEY, host TEXT, severity TEXT, body TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS evidence (sha256 TEXT, run_id TEXT, media_type TEXT, path TEXT,
                                                 PRIMARY KEY (sha256, run_id));
            ",
        )
        .map_err(|e| StoreError::new(e.to_string()))?;
        Ok(Self {
            con: Mutex::new(con),
        })
    }

    pub fn save_run(&self, run: &ScanRun) -> Result<(), StoreError> {
        let body = serde_json::to_string(run).map_err(|e| StoreError::new(e.to_string()))?;
        let con = self.con.lock().unwrap();
        con.execute(
            "INSERT OR REPLACE INTO runs VALUES (?,?,?,?)",
            params![run.id, run.tool, run.scope_id, body],
        )
        .map_err(|e| StoreError::new(e.to_string()))?;
        Ok(())
    }

    pub fn get_run(&self, run_id: &str) -> Result<ScanRun, StoreError> {
        let con = self.con.lock().unwrap();
        let body: String = con
            .query_row("SELECT body FROM runs WHERE id=?", params![run_id], |r| {
                r.get(0)
            })
            .map_err(|_| StoreError::new(run_id))?;
        serde_json::from_str(&body).map_err(|e| StoreError::new(e.to_string()))
    }

    pub fn save_findings(&self, fs: &FindingSet) -> Result<(), StoreError> {
        let con = self.con.lock().unwrap();
        for f in &fs.findings {
            let body = serde_json::to_string(f).map_err(|e| StoreError::new(e.to_string()))?;
            con.execute(
                "INSERT OR REPLACE INTO findings VALUES (?,?,?,?)",
                params![f.id, f.host, f.severity, body],
            )
            .map_err(|e| StoreError::new(e.to_string()))?;
        }
        Ok(())
    }

    pub fn findings(&self, severity: Option<&str>) -> Result<FindingSet, StoreError> {
        let con = self.con.lock().unwrap();
        let mut out = Vec::new();
        if let Some(sev) = severity {
            let mut stmt = con
                .prepare("SELECT body FROM findings WHERE severity=? ORDER BY id")
                .map_err(|e| StoreError::new(e.to_string()))?;
            let rows = stmt
                .query_map(params![sev], |r| r.get::<_, String>(0))
                .map_err(|e| StoreError::new(e.to_string()))?;
            for row in rows {
                let body = row.map_err(|e| StoreError::new(e.to_string()))?;
                out.push(
                    serde_json::from_str::<Finding>(&body)
                        .map_err(|e| StoreError::new(e.to_string()))?,
                );
            }
        } else {
            let mut stmt = con
                .prepare("SELECT body FROM findings ORDER BY id")
                .map_err(|e| StoreError::new(e.to_string()))?;
            let rows = stmt
                .query_map([], |r| r.get::<_, String>(0))
                .map_err(|e| StoreError::new(e.to_string()))?;
            for row in rows {
                let body = row.map_err(|e| StoreError::new(e.to_string()))?;
                out.push(
                    serde_json::from_str::<Finding>(&body)
                        .map_err(|e| StoreError::new(e.to_string()))?,
                );
            }
        }
        Ok(FindingSet {
            findings: out,
            run_ids: Vec::new(),
        })
    }

    pub fn save_evidence(&self, ev: &Evidence) -> Result<(), StoreError> {
        let con = self.con.lock().unwrap();
        con.execute(
            "INSERT OR REPLACE INTO evidence VALUES (?,?,?,?)",
            params![ev.sha256, ev.run_id, ev.media_type, ev.path],
        )
        .map_err(|e| StoreError::new(e.to_string()))?;
        Ok(())
    }

    pub fn evidence_for_runs(&self, run_ids: &[String]) -> Result<Vec<Evidence>, StoreError> {
        if run_ids.is_empty() {
            return Ok(Vec::new());
        }
        let placeholders = vec!["?"; run_ids.len()].join(",");
        let q = format!(
            "SELECT sha256, media_type, path, run_id FROM evidence WHERE run_id IN ({placeholders}) ORDER BY run_id, sha256"
        );
        let con = self.con.lock().unwrap();
        let mut stmt = con
            .prepare(&q)
            .map_err(|e| StoreError::new(e.to_string()))?;
        let params: Vec<&dyn rusqlite::types::ToSql> = run_ids
            .iter()
            .map(|s| s as &dyn rusqlite::types::ToSql)
            .collect();
        let rows = stmt
            .query_map(params.as_slice(), |r| {
                Ok(Evidence {
                    sha256: r.get(0)?,
                    media_type: r.get(1)?,
                    path: r.get(2)?,
                    run_id: r.get(3)?,
                })
            })
            .map_err(|e| StoreError::new(e.to_string()))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| StoreError::new(e.to_string()))?);
        }
        Ok(out)
    }

    pub fn runs(&self, run_ids: &[String]) -> Result<Vec<ScanRun>, StoreError> {
        let mut ids: Vec<String> = run_ids.to_vec();
        ids.sort();
        ids.dedup();
        let mut out = Vec::new();
        for id in ids {
            if let Ok(run) = self.get_run(&id) {
                out.push(run);
            }
        }
        Ok(out)
    }
}

/// Refuse unregistered / non-JSON values (parity with Python encode of arbitrary objects).
pub fn encode_unregistered_model(name: &str, data: &Value) -> Result<Value, StoreError> {
    encode_model(name, data)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::{Finding, Host, HostSet};

    #[test]
    fn evidence_content_addressed_and_integrity() {
        let dir = tempfile::tempdir().unwrap();
        let ev = EvidenceStore::new(dir.path().join("ev")).unwrap();
        let a = ev.put(b"<xml/>", "application/xml", "r1").unwrap();
        let b = ev.put(b"<xml/>", "application/xml", "r2").unwrap();
        assert_eq!(a.sha256, b.sha256);
        assert_eq!(a.path, b.path);
        assert_eq!(ev.get(&a.sha256).unwrap(), b"<xml/>");
        let mode = fs::metadata(&a.path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        fs::write(&a.path, b"tampered").unwrap();
        let err = ev.get(&a.sha256).unwrap_err();
        assert!(err.0.contains("integrity"));
        assert!(ev.get("../../etc/passwd").is_err());
    }

    #[test]
    fn store_runs_and_findings() {
        let dir = tempfile::tempdir().unwrap();
        let s = Store::new(dir.path().join("s.db")).unwrap();
        let r = ScanRun::new("r1", "nmap", "lab");
        s.save_run(&r).unwrap();
        assert_eq!(s.get_run("r1").unwrap().tool, "nmap");
        let mut f1 = Finding::new("f1", "127.0.0.1", "t");
        f1.severity = "high".into();
        let mut f2 = Finding::new("f2", "127.0.0.1", "u");
        f2.severity = "low".into();
        s.save_findings(&FindingSet {
            findings: vec![f1, f2],
            run_ids: vec![],
        })
        .unwrap();
        assert_eq!(
            s.findings(Some("high"))
                .unwrap()
                .findings
                .iter()
                .map(|f| f.id.clone())
                .collect::<Vec<_>>(),
            vec!["f1"]
        );
        assert_eq!(s.findings(None).unwrap().findings.len(), 2);
        assert!(s.get_run("nope").is_err());
    }

    #[test]
    fn transport_roundtrip_and_unregistered_refused() {
        let dir = tempfile::tempdir().unwrap();
        let t = SQLiteTransport::new(dir.path().join("t.db")).unwrap();
        let hs = HostSet {
            hosts: vec![Host::new(vec!["127.0.0.1".into()])],
            ..HostSet::default()
        };
        let mut obj = DataObject::model("HostSet", serde_json::to_value(&hs).unwrap());
        obj.metadata = json!({"k": [1, "a"]});
        let tok = t.put(&obj).unwrap();
        let back = t.get(&tok).unwrap();
        assert_eq!(back.value["hosts"][0]["addrs"][0], "127.0.0.1");
        assert_eq!(back.metadata, json!({"k": [1, "a"]}));
        t.delete(&tok).unwrap();
        assert!(t.get(&tok).is_err());
        assert!(t.permanent);
        let mode = fs::metadata(dir.path().join("t.db"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
        assert!(encode_model("Rogue", &json!({"x": 1})).is_err());
    }
}
