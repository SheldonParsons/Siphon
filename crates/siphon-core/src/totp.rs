use hmac::{Hmac, Mac};
use sha1::Sha1;
use sha2::{Sha256, Sha512};
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::model::{TotpAlgorithm, TotpCode, TotpConfig};

/// RFC 4648 Base32 decoder (case-insensitive, ignores spaces, hyphens, padding).
pub fn decode_base32(input: &str) -> Result<Zeroizing<Vec<u8>>> {
    let mut out = Vec::with_capacity(input.len() * 5 / 8);
    let mut buf: u32 = 0;
    let mut bits: u32 = 0;

    for b in input.bytes() {
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a',
            b'2'..=b'7' => b - b'2' + 26,
            b'=' | b' ' | b'-' | b'\t' | b'\r' | b'\n' => continue,
            _ => return Err(Error::InvalidInput("invalid base32 character in TOTP secret".into())),
        };
        buf = (buf << 5) | (val as u32);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
            buf &= (1u32 << bits) - 1;
        }
    }
    if out.is_empty() {
        return Err(Error::InvalidInput("empty TOTP secret".into()));
    }
    Ok(Zeroizing::new(out))
}

/// Generate RFC 6238 TOTP code at `unix_secs`.
pub fn generate_totp(cfg: &TotpConfig, unix_secs: i64) -> Result<TotpCode> {
    let period = if cfg.period == 0 { 30 } else { cfg.period };
    let digits = if (6..=8).contains(&cfg.digits) { cfg.digits } else { 6 };
    let key = decode_base32(&cfg.secret)?;
    let now = unix_secs.max(0) as u64;
    let counter = (now / period).to_be_bytes();

    let hash: Vec<u8> = match cfg.algorithm {
        TotpAlgorithm::Sha1 => {
            let mut mac = Hmac::<Sha1>::new_from_slice(&key).map_err(|e| Error::Crypto(e.to_string()))?;
            mac.update(&counter);
            mac.finalize().into_bytes().to_vec()
        }
        TotpAlgorithm::Sha256 => {
            let mut mac = Hmac::<Sha256>::new_from_slice(&key).map_err(|e| Error::Crypto(e.to_string()))?;
            mac.update(&counter);
            mac.finalize().into_bytes().to_vec()
        }
        TotpAlgorithm::Sha512 => {
            let mut mac = Hmac::<Sha512>::new_from_slice(&key).map_err(|e| Error::Crypto(e.to_string()))?;
            mac.update(&counter);
            mac.finalize().into_bytes().to_vec()
        }
    };

    let offset = (hash[hash.len() - 1] & 0x0f) as usize;
    let bin = ((hash[offset] as u32 & 0x7f) << 24)
        | ((hash[offset + 1] as u32) << 16)
        | ((hash[offset + 2] as u32) << 8)
        | (hash[offset + 3] as u32);
    let modulo = 10u32.pow(digits);
    let code = format!("{:0width$}", bin % modulo, width = digits as usize);
    let remaining = period - (now % period);

    Ok(TotpCode { code, remaining, period })
}

/// Parse `otpauth://totp/[issuer:]account?secret=...&issuer=...&digits=6&period=30&algorithm=SHA1`.
pub fn parse_otpauth_uri(uri: &str) -> Result<TotpConfig> {
    let rest = uri
        .trim()
        .strip_prefix("otpauth://totp/")
        .ok_or_else(|| Error::InvalidInput("URI must start with otpauth://totp/".into()))?;
    let (label_raw, query) = rest
        .split_once('?')
        .ok_or_else(|| Error::InvalidInput("missing query string in otpauth URI".into()))?;
    let label = percent_decode(label_raw);

    let (mut issuer, account) = match label.split_once(':') {
        Some((iss, acc)) => (Some(iss.trim().to_string()), Some(acc.trim().to_string())),
        None if !label.is_empty() => (None, Some(label)),
        None => (None, None),
    };

    let mut secret = String::new();
    let mut digits = 6u32;
    let mut period = 30u64;
    let mut algorithm = TotpAlgorithm::Sha1;

    for pair in query.split('&') {
        let Some((k, v)) = pair.split_once('=') else { continue };
        let val = percent_decode(v);
        match k.to_ascii_lowercase().as_str() {
            "secret" => secret = val,
            "issuer" if !val.is_empty() => issuer = Some(val),
            "digits" => if let Ok(d) = val.parse::<u32>() { digits = d; },
            "period" => if let Ok(p) = val.parse::<u64>() { period = p; },
            "algorithm" => {
                algorithm = match val.to_ascii_uppercase().as_str() {
                    "SHA256" => TotpAlgorithm::Sha256,
                    "SHA512" => TotpAlgorithm::Sha512,
                    _ => TotpAlgorithm::Sha1,
                };
            }
            _ => {}
        }
    }

    if secret.is_empty() {
        return Err(Error::InvalidInput("missing secret parameter in otpauth URI".into()));
    }
    // Validate base32 upfront
    decode_base32(&secret)?;

    Ok(TotpConfig { secret, issuer, account, digits, period, algorithm })
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        } else if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
