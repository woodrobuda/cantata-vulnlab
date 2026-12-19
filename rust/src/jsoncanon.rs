// Copyright 2026 Roy Woods
// Licensed under the Apache License, Version 2.0
//! Python-compatible canonical JSON: `json.dumps(..., sort_keys=True, separators=(",", ":"))`
//! with the default `ensure_ascii=True`. Used for Ed25519 payloads and the audit hash chain.
use serde_json::Value;

pub fn canonical(value: &Value) -> Vec<u8> {
    let mut out = String::new();
    write_value(value, &mut out);
    out.into_bytes()
}

pub fn canonical_str(value: &Value) -> String {
    String::from_utf8(canonical(value)).expect("canonical JSON is UTF-8")
}

fn write_value(value: &Value, out: &mut String) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(n) => out.push_str(&python_number(n)),
        Value::String(s) => write_python_string(s, out),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_value(item, out);
            }
            out.push(']');
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            out.push('{');
            for (i, key) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_python_string(key, out);
                out.push(':');
                write_value(&map[*key], out);
            }
            out.push('}');
        }
    }
}

fn python_number(n: &serde_json::Number) -> String {
    if let Some(i) = n.as_i64() {
        return i.to_string();
    }
    if let Some(u) = n.as_u64() {
        return u.to_string();
    }
    if let Some(f) = n.as_f64() {
        return python_float(f);
    }
    n.to_string()
}

/// Match CPython `json.dumps` float formatting closely enough for lab payloads.
fn python_float(f: f64) -> String {
    if !f.is_finite() {
        // Python json.dumps raises on NaN/Inf by default; emit a token that cannot verify.
        return "null".into();
    }
    if f == 0.0 {
        return if f.is_sign_negative() {
            "-0.0".into()
        } else {
            "0.0".into()
        };
    }
    let abs = f.abs();
    // CPython uses repr-like formatting: scientific for large/small magnitudes.
    if !(1e-4..1e16).contains(&abs) {
        let mut s = format!("{f:e}");
        // Python uses e+20 / e-07 style with at least two exponent digits.
        if let Some(idx) = s.find('e') {
            let (mant, exp) = s.split_at(idx);
            let exp = &exp[1..];
            let (sign, digits) = if let Some(rest) = exp.strip_prefix('+') {
                ('+', rest)
            } else if let Some(rest) = exp.strip_prefix('-') {
                ('-', rest)
            } else {
                ('+', exp)
            };
            let digits = digits.trim_start_matches('0');
            let digits = if digits.is_empty() { "0" } else { digits };
            let padded = if digits.len() < 2 {
                format!("0{digits}")
            } else {
                digits.to_string()
            };
            let mant = mant.trim_end_matches('0').trim_end_matches('.');
            s = format!("{mant}e{sign}{padded}");
        }
        return s;
    }
    let mut s = format!("{f}");
    if !s.contains('.') && !s.contains('e') && !s.contains('E') {
        s.push_str(".0");
    }
    s
}

fn write_python_string(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c if (c as u32) < 0x7f => out.push(c),
            c => {
                let mut buf = [0u16; 2];
                for unit in c.encode_utf16(&mut buf) {
                    out.push_str(&format!("\\u{unit:04x}"));
                }
            }
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn matches_python_compact_sorted() {
        let v = json!({"b": 2, "a": true, "c": null, "d": 1.0, "e": "x/y"});
        assert_eq!(
            canonical_str(&v),
            r#"{"a":true,"b":2,"c":null,"d":1.0,"e":"x/y"}"#
        );
    }

    #[test]
    fn ensure_ascii_escapes_non_ascii() {
        let v = json!({"k": "é"});
        assert_eq!(canonical_str(&v), r#"{"k":"\u00e9"}"#);
    }
}
