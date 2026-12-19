// Copyright 2026 Roy Woods
// Licensed under the Apache License, Version 2.0
//! CPE 2.2 URI / 2.3 formatted-string parsing and version comparison (best effort, documented).
use regex::Regex;
use std::sync::OnceLock;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CpeError(pub String);

impl std::fmt::Display for CpeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for CpeError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cpe {
    pub part: String,
    pub vendor: String,
    pub product: String,
    pub version: String,
    pub update: String,
    pub rest: Vec<String>,
}

impl Cpe {
    pub fn to_23(&self) -> String {
        let mut parts = vec![
            "cpe".into(),
            "2.3".into(),
            self.part.clone(),
            self.vendor.clone(),
            self.product.clone(),
            self.version.clone(),
            self.update.clone(),
        ];
        parts.extend(self.rest.iter().cloned());
        parts.join(":")
    }

    pub fn version_known(&self) -> bool {
        self.version != "*" && self.version != "-" && !self.version.is_empty()
    }
}

fn unesc(s: &str) -> String {
    let re = Regex::new(r"\\(.)").unwrap();
    re.replace_all(s, "$1").into_owned()
}

fn split23(s: &str) -> Vec<String> {
    s.replace("\\:", "\0")
        .split(':')
        .map(|x| x.replace('\0', ":"))
        .collect()
}

fn unquote(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn parse_cpe(s: &str) -> Result<Cpe, CpeError> {
    let s = s.trim();
    if s.starts_with("cpe:2.3:") {
        let f = split23(s);
        if f.len() != 13 {
            return Err(CpeError(format!("bad CPE 2.3 string: {s:?}")));
        }
        return Ok(Cpe {
            part: f[2].clone(),
            vendor: f[3].to_lowercase(),
            product: f[4].to_lowercase(),
            version: unesc(&f[5]),
            update: unesc(&f[6]),
            rest: f[7..].to_vec(),
        });
    }
    if let Some(rest) = s.strip_prefix("cpe:/") {
        let mut f: Vec<String> = rest.split(':').map(unquote).collect();
        if f.len() < 3 || !["a", "o", "h"].contains(&f[0].as_str()) {
            return Err(CpeError(format!("bad CPE 2.2 URI: {s:?}")));
        }
        while f.len() < 6 {
            f.push(String::new());
        }
        let mut v = if f[3].is_empty() {
            "*".into()
        } else {
            f[3].clone()
        };
        let mut u = if f[4].is_empty() {
            "*".into()
        } else {
            f[4].clone()
        };
        let re = Regex::new(r"^(\d+(?:\.\d+)*)(p\d+)$").unwrap();
        if f[2].eq_ignore_ascii_case("openssh") && u == "*" {
            if let Some(caps) = re.captures(&v.clone()) {
                v = caps[1].to_string();
                u = caps[2].to_string();
            }
        }
        return Ok(Cpe {
            part: f[0].clone(),
            vendor: f[1].to_lowercase(),
            product: f[2].to_lowercase(),
            version: v,
            update: u,
            rest: vec!["*".into(); 6],
        });
    }
    Err(CpeError(format!("unrecognised CPE: {s:?}")))
}

fn tok_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\d+|[A-Za-z]+").unwrap())
}

fn pre_rank(t: &str) -> Option<i64> {
    match t {
        "alpha" | "a" => Some(-3),
        "beta" | "b" | "pre" => Some(-2),
        "rc" => Some(-1),
        "dev" | "snapshot" => Some(-4),
        _ => None,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tok {
    Num(i64),
    Tag(i64),
}

fn key(v: &str) -> Vec<Tok> {
    let mut out = Vec::new();
    for t in tok_re().find_iter(&v.to_lowercase()) {
        let t = t.as_str();
        if t.chars().all(|c| c.is_ascii_digit()) {
            out.push(Tok::Num(t.parse().unwrap_or(0)));
        } else {
            out.push(Tok::Tag(pre_rank(t).unwrap_or(2)));
        }
    }
    out
}

fn weight(t: Tok) -> i64 {
    match t {
        Tok::Num(n) => n,
        Tok::Tag(n) if n < 0 => n,
        Tok::Tag(_) => 1000,
    }
}

pub fn compare_versions(a: &str, b: &str) -> i32 {
    let ka = key(a);
    let kb = key(b);
    let n = ka.len().max(kb.len());
    for i in 0..n {
        let x = if i < ka.len() { ka[i] } else { Tok::Num(0) };
        let y = if i < kb.len() { kb[i] } else { Tok::Num(0) };
        if i >= ka.len() {
            if let Tok::Tag(v) = y {
                if v < 0 {
                    return 1;
                }
            }
        }
        if i >= kb.len() {
            if let Tok::Tag(v) = x {
                if v < 0 {
                    return -1;
                }
            }
        }
        if x == y {
            continue;
        }
        let tx = weight(x);
        let ty = weight(y);
        if tx != ty {
            return if tx < ty { -1 } else { 1 };
        }
    }
    0
}
