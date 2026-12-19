// Copyright 2026 Roy Woods
// Licensed under the Apache License, Version 2.0
//! NVD access for correlation: SQLite cache + rate limiter + pagination around NvdClient.
//!
//! Never calls the network by itself: it only uses the NvdClient's transport (mocked in tests; live
//! transport is disabled until Roy approves). Cache keys never include the API key.
use crate::nvd::{NvdClient, NvdLookup};
use crate::ratelimit::TokenBucket;
use rusqlite::{params, Connection};
use serde_json::Value;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

pub const NVD_WINDOW_S: f64 = 30.0;
pub const NVD_LIMIT_NO_KEY: f64 = 5.0;
pub const NVD_LIMIT_WITH_KEY: f64 = 50.0;

pub type Clock = Arc<dyn Fn() -> f64 + Send + Sync>;
pub type Sleep = Arc<dyn Fn(f64) + Send + Sync>;

fn wall_now() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

fn mono_now() -> f64 {
    use std::time::Instant;
    static START: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    START.get_or_init(Instant::now).elapsed().as_secs_f64()
}

pub struct NvdCache {
    ttl: f64,
    clock: Clock,
    con: Mutex<Connection>,
}

impl NvdCache {
    pub fn new(path: Option<&Path>, ttl_s: f64, clock: Clock) -> Result<Self, String> {
        let con = if let Some(path) = path {
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            Connection::open(path).map_err(|e| e.to_string())?
        } else {
            Connection::open_in_memory().map_err(|e| e.to_string())?
        };
        con.execute(
            "CREATE TABLE IF NOT EXISTS nvd_cache (k TEXT PRIMARY KEY, fetched REAL, body TEXT)",
            [],
        )
        .map_err(|e| e.to_string())?;
        Ok(Self {
            ttl: ttl_s,
            clock,
            con: Mutex::new(con),
        })
    }

    pub fn memory() -> Self {
        Self::new(None, 24.0 * 3600.0, Arc::new(wall_now)).expect("memory cache")
    }

    pub fn get(&self, k: &str) -> Option<Value> {
        let con = self.con.lock().unwrap();
        let row: Option<(f64, String)> = con
            .query_row(
                "SELECT fetched, body FROM nvd_cache WHERE k=?",
                params![k],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .ok();
        if let Some((fetched, body)) = row {
            if (self.clock)() - fetched <= self.ttl {
                return serde_json::from_str(&body).ok();
            }
        }
        None
    }

    pub fn put(&self, k: &str, body: &Value) {
        let con = self.con.lock().unwrap();
        let _ = con.execute(
            "INSERT OR REPLACE INTO nvd_cache VALUES (?,?,?)",
            params![k, (self.clock)(), body.to_string()],
        );
    }
}

pub struct NvdService {
    pub client: NvdClient,
    pub cache: NvdCache,
    bucket: TokenBucket,
    sleep: Sleep,
    pub max_pages: usize,
    pub page_size: i64,
    pub requests_made: usize,
}

impl NvdService {
    pub fn new(client: NvdClient) -> Self {
        Self::with_opts(
            client,
            NvdCache::memory(),
            false,
            Arc::new(mono_now),
            Arc::new(|d| std::thread::sleep(std::time::Duration::from_secs_f64(d.max(0.0)))),
            20,
            200,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn with_opts(
        client: NvdClient,
        cache: NvdCache,
        has_key: bool,
        clock: Clock,
        sleep: Sleep,
        max_pages: usize,
        page_size: i64,
    ) -> Self {
        let n = if has_key {
            NVD_LIMIT_WITH_KEY
        } else {
            NVD_LIMIT_NO_KEY
        };
        Self {
            client,
            cache,
            bucket: TokenBucket::new(n / NVD_WINDOW_S, n, clock).expect("bucket"),
            sleep,
            max_pages,
            page_size,
            requests_made: 0,
        }
    }

    fn take(&mut self) {
        while !self.bucket.try_take(1.0) {
            (self.sleep)(self.bucket.wait_time(1.0));
        }
    }

    pub fn cves_for_virtual_match(&mut self, vms: &str) -> Result<Vec<Value>, String> {
        let mut out = Vec::new();
        let mut start = 0i64;
        for _ in 0..self.max_pages {
            let url = NvdClient::build_url(None, None, Some(vms), start, self.page_size);
            let page = if let Some(p) = self.cache.get(&url) {
                p
            } else {
                self.take();
                let page = self
                    .client
                    .query(None, None, Some(vms), start, self.page_size)
                    .map_err(|e| e.0)?;
                self.requests_made += 1;
                self.cache.put(&url, &page);
                page
            };
            let vulns = page
                .get("vulnerabilities")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();
            for v in &vulns {
                if let Some(cve) = v.get("cve") {
                    out.push(cve.clone());
                }
            }
            start += vulns.len() as i64;
            let total = page
                .get("totalResults")
                .and_then(|v| v.as_i64())
                .unwrap_or(start);
            if vulns.is_empty() || start >= total {
                break;
            }
        }
        Ok(out)
    }
}

impl NvdLookup for NvdService {
    fn cves_for_virtual_match(&mut self, vms: &str) -> Result<Vec<Value>, String> {
        NvdService::cves_for_virtual_match(self, vms)
    }
}
