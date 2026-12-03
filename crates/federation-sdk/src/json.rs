//! Minimal deterministic `#![no_std]` JSON parser and canonical serializer.
//!
//! Matches `veltrix-federation` Python canonical serialization:
//! `json.dumps(obj, ensure_ascii=False, separators=(",", ":"), sort_keys=True)`.

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::SdkError;

const MAX_JSON_DEPTH: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JsonValue {
    Null,
    Bool(bool),
    Int(i64),
    Str(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
}

impl JsonValue {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            JsonValue::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            JsonValue::Int(v) => Some(*v),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            JsonValue::Bool(v) => Some(*v),
            _ => None,
        }
    }

    pub fn as_object(&self) -> Option<&BTreeMap<String, JsonValue>> {
        match self {
            JsonValue::Object(m) => Some(m),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[JsonValue]> {
        match self {
            JsonValue::Array(a) => Some(a.as_slice()),
            _ => None,
        }
    }

    /// Serialize canonically with sorted object keys (`BTreeMap`), compact separators,
    /// and raw UTF-8 (`ensure_ascii=False`), escaping ASCII control bytes like Python.
    pub fn to_canonical_json(&self) -> String {
        let mut out = String::new();
        self.write_canonical(&mut out);
        out
    }

    fn write_canonical(&self, out: &mut String) {
        match self {
            JsonValue::Null => out.push_str("null"),
            JsonValue::Bool(true) => out.push_str("true"),
            JsonValue::Bool(false) => out.push_str("false"),
            JsonValue::Int(n) => {
                let _ = write!(out, "{n}");
            }
            JsonValue::Str(s) => write_json_str(out, s),
            JsonValue::Array(arr) => {
                out.push('[');
                for (i, item) in arr.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    item.write_canonical(out);
                }
                out.push(']');
            }
            JsonValue::Object(map) => {
                out.push('{');
                for (i, (k, v)) in map.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    write_json_str(out, k);
                    out.push(':');
                    v.write_canonical(out);
                }
                out.push('}');
            }
        }
    }

    /// Parse strict JSON (`#![no_std]`, bounded recursion depth, duplicate object keys rejected).
    pub fn parse(input: &str) -> Result<Self, SdkError> {
        let mut p = Parser {
            bytes: input.as_bytes(),
            pos: 0,
        };
        let val = p.parse_value(0)?;
        p.skip_ws();
        if p.pos != p.bytes.len() {
            return Err(SdkError::InvalidJson("trailing bytes"));
        }
        Ok(val)
    }
}

pub fn write_json_str(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b' ' | b'\t' | b'\r' | b'\n' => self.pos += 1,
                _ => break,
            }
        }
    }

    fn peek(&mut self) -> Option<u8> {
        self.skip_ws();
        self.bytes.get(self.pos).copied()
    }

    fn next(&mut self) -> Option<u8> {
        let b = self.bytes.get(self.pos).copied()?;
        self.pos += 1;
        Some(b)
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonValue, SdkError> {
        if depth > MAX_JSON_DEPTH {
            return Err(SdkError::InvalidJson("max nesting depth exceeded"));
        }
        let b = self.peek().ok_or(SdkError::InvalidJson("unexpected eof"))?;
        match b {
            b'n' => {
                self.expect_lit(b"null")?;
                Ok(JsonValue::Null)
            }
            b't' => {
                self.expect_lit(b"true")?;
                Ok(JsonValue::Bool(true))
            }
            b'f' => {
                self.expect_lit(b"false")?;
                Ok(JsonValue::Bool(false))
            }
            b'"' => Ok(JsonValue::Str(self.parse_string()?)),
            b'[' => self.parse_array(depth + 1),
            b'{' => self.parse_object(depth + 1),
            b'-' | b'0'..=b'9' => Ok(JsonValue::Int(self.parse_int()?)),
            _ => Err(SdkError::InvalidJson("unexpected token")),
        }
    }

    fn expect_lit(&mut self, lit: &[u8]) -> Result<(), SdkError> {
        if self.pos + lit.len() > self.bytes.len()
            || &self.bytes[self.pos..self.pos + lit.len()] != lit
        {
            return Err(SdkError::InvalidJson("invalid literal"));
        }
        self.pos += lit.len();
        Ok(())
    }

    fn parse_int(&mut self) -> Result<i64, SdkError> {
        let start = self.pos;
        if self.bytes.get(self.pos) == Some(&b'-') {
            self.pos += 1;
        }
        let digits_start = self.pos;
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
            self.pos += 1;
        }
        if self.pos == digits_start {
            return Err(SdkError::InvalidJson("invalid number"));
        }
        if matches!(self.bytes.get(self.pos), Some(b'.' | b'e' | b'E')) {
            return Err(SdkError::InvalidJson("floats not supported in strict VCP"));
        }
        let slice = core::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| SdkError::InvalidJson("utf8"))?;
        slice
            .parse::<i64>()
            .map_err(|_| SdkError::InvalidJson("integer overflow"))
    }

    fn parse_string(&mut self) -> Result<String, SdkError> {
        if self.next() != Some(b'"') {
            return Err(SdkError::InvalidJson("expected quote"));
        }
        let mut out = String::new();
        loop {
            let b = self.next().ok_or(SdkError::InvalidJson("unterminated string"))?;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let esc = self.next().ok_or(SdkError::InvalidJson("dangling escape"))?;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{08}'),
                        b'f' => out.push('\u{0c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code = self.parse_hex4()?;
                            if (0xD800..=0xDBFF).contains(&code) {
                                if self.next() != Some(b'\\') || self.next() != Some(b'u') {
                                    return Err(SdkError::InvalidJson("invalid UTF-16 surrogate"));
                                }
                                let lo = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&lo) {
                                    return Err(SdkError::InvalidJson("invalid low surrogate"));
                                }
                                let cp = 0x10000
                                    + (((code as u32 - 0xD800) << 10) | (lo as u32 - 0xDC00));
                                let ch = char::from_u32(cp)
                                    .ok_or(SdkError::InvalidJson("invalid codepoint"))?;
                                out.push(ch);
                            } else {
                                let ch = char::from_u32(code as u32)
                                    .ok_or(SdkError::InvalidJson("invalid unicode escape"))?;
                                out.push(ch);
                            }
                        }
                        _ => return Err(SdkError::InvalidJson("unknown escape")),
                    }
                }
                c if c < 0x20 => return Err(SdkError::InvalidJson("unescaped control char")),
                c => {
                    self.pos -= 1;
                    let rest = core::str::from_utf8(&self.bytes[self.pos..])
                        .map_err(|_| SdkError::InvalidJson("invalid utf8"))?;
                    let ch = rest
                        .chars()
                        .next()
                        .ok_or(SdkError::InvalidJson("eof"))?;
                    self.pos += ch.len_utf8();
                    let _ = c;
                    out.push(ch);
                }
            }
        }
    }

    fn parse_hex4(&mut self) -> Result<u16, SdkError> {
        let mut val: u16 = 0;
        for _ in 0..4 {
            let b = self.next().ok_or(SdkError::InvalidJson("short \\u escape"))?;
            let nib = match b {
                b'0'..=b'9' => b - b'0',
                b'a'..=b'f' => b - b'a' + 10,
                b'A'..=b'F' => b - b'A' + 10,
                _ => return Err(SdkError::InvalidJson("bad hex in \\u escape")),
            };
            val = (val << 4) | (nib as u16);
        }
        Ok(val)
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonValue, SdkError> {
        self.next();
        let mut out = Vec::new();
        if self.peek() == Some(b']') {
            self.next();
            return Ok(JsonValue::Array(out));
        }
        loop {
            out.push(self.parse_value(depth)?);
            match self.peek() {
                Some(b',') => {
                    self.next();
                }
                Some(b']') => {
                    self.next();
                    return Ok(JsonValue::Array(out));
                }
                _ => return Err(SdkError::InvalidJson("expected ',' or ']'")),
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonValue, SdkError> {
        self.next();
        let mut map = BTreeMap::new();
        if self.peek() == Some(b'}') {
            self.next();
            return Ok(JsonValue::Object(map));
        }
        loop {
            if self.peek() != Some(b'"') {
                return Err(SdkError::InvalidJson("expected object key"));
            }
            let k = self.parse_string()?;
            if self.peek() != Some(b':') {
                return Err(SdkError::InvalidJson("expected ':'"));
            }
            self.next();
            let v = self.parse_value(depth)?;
            if map.insert(k, v).is_some() {
                return Err(SdkError::InvalidJson("duplicate key rejected"));
            }
            match self.peek() {
                Some(b',') => {
                    self.next();
                }
                Some(b'}') => {
                    self.next();
                    return Ok(JsonValue::Object(map));
                }
                _ => return Err(SdkError::InvalidJson("expected ',' or '}'")),
            }
        }
    }
}

pub fn obj_opt_str(val: &Option<String>) -> JsonValue {
    match val {
        Some(s) => JsonValue::Str(s.clone()),
        None => JsonValue::Null,
    }
}

pub fn obj_opt_i64(val: &Option<i64>) -> JsonValue {
    match val {
        Some(v) => JsonValue::Int(*v),
        None => JsonValue::Null,
    }
}

pub fn forbid_sensitive_keys(obj: &BTreeMap<String, JsonValue>) -> Result<(), SdkError> {
    for (k, v) in obj {
        let lower = k.to_ascii_lowercase();
        if lower == "plaintext"
            || lower == "plaintext_body"
            || lower == "body_plaintext"
            || lower == "cleartext"
            || lower == "private_key"
            || lower == "secret"
            || lower == "secret_key"
            || lower == "passphrase"
            || lower == "api_key"
            || lower == "master_key"
            || lower.ends_with("_plaintext")
            || lower.starts_with("plaintext_")
            || lower.ends_with("_private_key")
        {
            return Err(SdkError::PlaintextForbidden(match lower.as_str() {
                "plaintext" => "plaintext",
                "plaintext_body" => "plaintext_body",
                "body_plaintext" => "body_plaintext",
                "cleartext" => "cleartext",
                "private_key" => "private_key",
                "secret" => "secret",
                "secret_key" => "secret_key",
                "passphrase" => "passphrase",
                "api_key" => "api_key",
                "master_key" => "master_key",
                _ => "sensitive_field",
            }));
        }
        forbid_sensitive_value(v)?;
    }
    Ok(())
}

fn forbid_sensitive_value(v: &JsonValue) -> Result<(), SdkError> {
    match v {
        JsonValue::Object(sub) => forbid_sensitive_keys(sub),
        JsonValue::Array(items) => {
            for item in items {
                forbid_sensitive_value(item)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

pub fn canonical_kv_str(pairs: &[(&str, &str)]) -> String {
    let mut map = BTreeMap::new();
    for (k, v) in pairs {
        map.insert((*k).to_string(), JsonValue::Str((*v).to_string()));
    }
    JsonValue::Object(map).to_canonical_json()
}
