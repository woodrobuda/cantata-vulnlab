// Copyright 2026 Roy Woods
// Licensed under the Apache License, Version 2.0
//! cantata-vulnlab: governance foundation plus recon, NVD/CPE, reports, CLI.
//!
//! AUTHORIZED AND RESPONSIBLE USE ONLY. Lab-only by default (localhost).
//! Fail-closed scope, network policy, signed ROE, and Ed25519 exploit-gate
//! verification. Offline fixtures only; no live network client and no Metasploit.
//! Optional advisory AI (`--features ai`) is read-only and off by default.

#[cfg(feature = "ai")]
pub mod ai;
pub mod audit;
pub mod cli;
pub mod config;
pub mod cve;
pub mod engine;
pub mod error;
pub mod gate;
pub mod guarded;
pub mod jsoncanon;
pub mod lab;
pub mod msf;
pub mod netpolicy;
pub mod nvd;
pub mod ratelimit;
pub mod recon;
pub mod redact;
pub mod registry;
pub mod report;
pub mod report_glyph;
pub mod runtime;
pub mod schema;
pub mod scope;
pub mod store;
pub mod toolbox;
pub mod r#use;
pub mod validate;

pub use error::*;
