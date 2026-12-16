use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use std::io::{self, Write};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::crypto::hex_encode;

const MIN_SECRET_LEN: usize = 4;

/// F-10: Zeroize secret values on drop.
#[derive(Debug, Clone, Zeroize, ZeroizeOnDrop)]
pub struct RedactTarget {
    pub label: String,
    pub value: String,
    /// Optional paired username for HTTP Basic Auth `base64(user:pass)` protection.
    pub pair_username: Option<String>,
}

/// Multi-pattern secret redactor covering raw, Base64 (incl. trailing `\n` from `echo "$K" | base64`),
/// hex (lower & upper), URL-encoded, JSON-escaped, and HTTP Basic Auth variants.
pub struct Redactor {
    ac: Option<AhoCorasick>,
    replacements: Vec<String>,
    max_pattern_len: usize,
}

impl Redactor {
    pub fn new(targets: &[RedactTarget]) -> Self {
        let mut patterns: Vec<Zeroizing<String>> = Vec::new();
        let mut replacements: Vec<String> = Vec::new();

        let mut add = |pat: String, label: &str| {
            let pat = Zeroizing::new(pat);
            if pat.len() < MIN_SECRET_LEN || patterns.iter().any(|p| p.as_str() == pat.as_str()) {
                return;
            }
            patterns.push(pat);
            replacements.push(format!("[REDACTED:{label}]"));
        };

        const MAX_MULTI_VARIANT_LEN: usize = 16 * 1024;
        const MIN_LINE_SECRET_LEN: usize = 16;

        for t in targets {
            let v = t.value.as_str();
            if v.len() < MIN_SECRET_LEN {
                continue;
            }
            add(v.to_string(), &t.label);
            if v.contains('\n') {
                // Also register normalized LF/CRLF variants and individual PEM/key body lines
                // so partial leaks (e.g. a few lines of a private key) are still redacted.
                let lf = v.replace("\r\n", "\n");
                if lf != v {
                    add(lf.clone(), &t.label);
                }
                for line in lf.lines() {
                    let trimmed = line.trim();
                    if trimmed.len() < MIN_LINE_SECRET_LEN {
                        continue;
                    }
                    if trimmed.starts_with("-----BEGIN ")
                        || trimmed.starts_with("-----END ")
                        || trimmed.starts_with("untrusted comment:")
                        || trimmed.starts_with("Proc-Type:")
                        || trimmed.starts_with("DEK-Info:")
                    {
                        continue;
                    }
                    add(trimmed.to_string(), &t.label);
                }
            }
            add(base64_encode(v.as_bytes(), false, true), &t.label);

            if v.len() <= MAX_MULTI_VARIANT_LEN {
                add(base64_encode(v.as_bytes(), false, false), &t.label);
                add(base64_encode(v.as_bytes(), true, false), &t.label);

                // F-10: `echo "$KEY" | base64` appends a trailing LF (`\n`) before encoding
                let mut with_nl = Zeroizing::new(Vec::with_capacity(v.len() + 1));
                with_nl.extend_from_slice(v.as_bytes());
                with_nl.push(b'\n');
                add(base64_encode(&with_nl, false, true), &t.label);
                add(base64_encode(&with_nl, false, false), &t.label);

                // F-10: Hex encoding (lowercase + uppercase, e.g. `xxd -p`, `od`, `printf`)
                let hex_lo = hex_encode(v.as_bytes());
                let hex_hi = hex_lo.to_ascii_uppercase();
                add(hex_lo, &t.label);
                add(hex_hi, &t.label);

                add(url_encode(v, true), &t.label);
                add(url_encode(v, false), &t.label);
                if let Ok(json_lit) = serde_json::to_string(v) {
                    let json_lit = Zeroizing::new(json_lit);
                    if let Some(inner) = json_lit.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
                        if inner != v {
                            add(inner.to_string(), &t.label);
                        }
                    }
                }
            }
            if let Some(ref user) = t.pair_username {
                if !user.is_empty() && v.len() <= MAX_MULTI_VARIANT_LEN {
                    let combined = Zeroizing::new(format!("{user}:{v}"));
                    add(base64_encode(combined.as_bytes(), false, true), &t.label);
                    add(base64_encode(combined.as_bytes(), false, false), &t.label);
                }
            }
        }

        let max_pattern_len = patterns.iter().map(|p| p.len()).max().unwrap_or(0);
        let ac = if patterns.is_empty() {
            None
        } else {
            let refs: Vec<&str> = patterns.iter().map(|p| p.as_str()).collect();
            AhoCorasickBuilder::new()
                .match_kind(MatchKind::LeftmostLongest)
                .build(&refs)
                .ok()
        };
        // `patterns` (Vec<Zeroizing<String>>) are automatically zeroized on drop here!

        Self { ac, replacements, max_pattern_len }
    }

    pub fn redact_str(&self, input: &str) -> (String, usize) {
        let mut out = Vec::with_capacity(input.len());
        let mut stream = self.stream(&mut out);
        let _ = stream.write_chunk(input.as_bytes());
        let count = stream.finish().unwrap_or(0);
        (String::from_utf8_lossy(&out).into_owned(), count)
    }

    pub fn stream<'a, W: Write>(&'a self, writer: W) -> StreamRedactor<'a, W> {
        StreamRedactor {
            redactor: self,
            writer,
            buf: Vec::new(),
            count: 0,
        }
    }
}

/// Chunk-boundary-safe streaming redactor using a `max_pattern_len - 1` sliding tail window.
pub struct StreamRedactor<'a, W: Write> {
    redactor: &'a Redactor,
    writer: W,
    buf: Vec<u8>,
    count: usize,
}

impl<'a, W: Write> StreamRedactor<'a, W> {
    pub fn write_chunk(&mut self, chunk: &[u8]) -> io::Result<()> {
        if chunk.is_empty() {
            return Ok(());
        }
        let Some(ref ac) = self.redactor.ac else {
            self.writer.write_all(chunk)?;
            return self.writer.flush();
        };

        self.buf.extend_from_slice(chunk);
        let overlap = self.redactor.max_pattern_len.saturating_sub(1);
        let safe_end = self.buf.len().saturating_sub(overlap);
        if safe_end == 0 {
            return Ok(());
        }

        let mut cursor = 0usize;
        for m in ac.find_iter(&self.buf) {
            if m.start() >= safe_end {
                break;
            }
            if m.start() > cursor {
                self.writer.write_all(&self.buf[cursor..m.start()])?;
            }
            let rep = &self.redactor.replacements[m.pattern().as_usize()];
            self.writer.write_all(rep.as_bytes())?;
            self.count += 1;
            cursor = m.end();
        }
        if cursor < safe_end {
            self.writer.write_all(&self.buf[cursor..safe_end])?;
            cursor = safe_end;
        }
        if cursor > 0 {
            self.buf.drain(..cursor);
            self.writer.flush()?;
        }
        Ok(())
    }

    pub fn finish(mut self) -> io::Result<usize> {
        if let Some(ref ac) = self.redactor.ac {
            if !self.buf.is_empty() {
                let mut cursor = 0usize;
                for m in ac.find_iter(&self.buf) {
                    if m.start() > cursor {
                        self.writer.write_all(&self.buf[cursor..m.start()])?;
                    }
                    let rep = &self.redactor.replacements[m.pattern().as_usize()];
                    self.writer.write_all(rep.as_bytes())?;
                    self.count += 1;
                    cursor = m.end();
                }
                if cursor < self.buf.len() {
                    self.writer.write_all(&self.buf[cursor..])?;
                }
                self.buf.clear();
            }
        }
        self.writer.flush()?;
        Ok(self.count)
    }
}

pub fn base64_encode(input: &[u8], url_safe: bool, pad: bool) -> String {
    const STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    const URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let tbl = if url_safe { URL } else { STD };
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(tbl[((n >> 18) & 0x3f) as usize] as char);
        out.push(tbl[((n >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(tbl[((n >> 6) & 0x3f) as usize] as char);
        } else if pad {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(tbl[(n & 0x3f) as usize] as char);
        } else if pad {
            out.push('=');
        }
    }
    out
}

pub fn base64_decode(input: &str) -> Result<Vec<u8>, &'static str> {
    let mut vals: Vec<u8> = Vec::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_whitespace() || b == b'=' {
            continue;
        }
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return Err("invalid base64 character"),
        };
        vals.push(v);
    }
    if vals.len() % 4 == 1 {
        return Err("invalid base64 length");
    }
    let mut out = Vec::with_capacity((vals.len() * 3) / 4);
    for chunk in vals.chunks(4) {
        let n0 = chunk[0] as u32;
        let n1 = chunk[1] as u32;
        out.push(((n0 << 2) | (n1 >> 4)) as u8);
        if chunk.len() > 2 {
            let n2 = chunk[2] as u32;
            out.push((((n1 & 0x0f) << 4) | (n2 >> 2)) as u8);
            if chunk.len() > 3 {
                let n3 = chunk[3] as u32;
                out.push((((n2 & 0x03) << 6) | n3) as u8);
            }
        }
    }
    Ok(out)
}

pub fn url_encode(input: &str, uppercase: bool) -> String {
    const UPPER: &[u8; 16] = b"0123456789ABCDEF";
    const LOWER: &[u8; 16] = b"0123456789abcdef";
    let hex = if uppercase { UPPER } else { LOWER };
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(hex[(b >> 4) as usize] as char);
            out.push(hex[(b & 0x0f) as usize] as char);
        }
    }
    out
}
