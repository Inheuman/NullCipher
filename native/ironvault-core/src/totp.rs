//! RFC 6238 TOTP + base32 + otpauth:// parsing - port of `Totp.kt`.

use hmac::{Hmac, Mac};
use sha1::Sha1;
use sha2::{Sha256, Sha512};

use crate::error::CoreError;

const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// A parsed otpauth://totp/ link (same fields as `ParsedOtp` in Kotlin).
#[derive(Debug, uniffi::Record)]
pub struct ParsedOtp {
    pub title: String,
    pub account: String,
    pub secret: String,
    pub digits: i32,
    pub period: i32,
    pub algo: String,
}

fn index_of_char(alphabet: &[u8], ch: char) -> Option<usize> {
    alphabet.iter().position(|&c| c as char == ch)
}

/// Forgiving base32 decode (case, spaces, dashes, padding). Invalid characters yield
/// null, like `Totp.decodeBase32`.
pub fn base32_decode(input: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;
    for ch in input.to_uppercase().chars() {
        if ch == ' ' || ch == '-' || ch == '=' {
            continue;
        }
        let v = index_of_char(ALPHABET, ch)? as u32;
        buffer = (buffer << 5) | v;
        bits += 5;
        if bits >= 8 {
            out.push(((buffer >> (bits - 8)) & 0xFF) as u8);
            bits -= 8;
            buffer &= (1 << bits) - 1;
        }
    }
    Some(out)
}

/// Unpadded base32, like `Totp.encodeBase32`.
pub fn base32_encode(data: &[u8]) -> String {
    let mut out = String::new();
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;
    for &b in data {
        buffer = (buffer << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            out.push(ALPHABET[((buffer >> (bits - 5)) & 31) as usize] as char);
            bits -= 5;
        }
        buffer &= (1 << bits) - 1;
    }
    if bits > 0 {
        out.push(ALPHABET[((buffer << (5 - bits)) & 31) as usize] as char);
    }
    out
}

fn hmac_bytes(key: &[u8], msg: &[u8], algo: &str) -> Result<Vec<u8>, CoreError> {
    macro_rules! run {
        ($t:ty) => {{
            let mut mac = <Hmac<$t> as Mac>::new_from_slice(key)
                .map_err(|e| CoreError::Crypto(format!("hmac key: {e}")))?;
            mac.update(msg);
            mac.finalize().into_bytes().to_vec()
        }};
    }
    Ok(match algo {
        "SHA256" => run!(Sha256),
        "SHA512" => run!(Sha512),
        _ => run!(Sha1),
    })
}

/// The TOTP code itself - same construction as `Totp.code`: counter from
/// `time_ms / 1000 / period` (period clamped 1..3600), HMAC-SHA1/256/512, dynamic
/// truncation, mod 10^digits (digits clamped 6..8), zero-padded.
pub fn code_raw(
    secret: &[u8],
    time_ms: i64,
    period_sec: i32,
    digit_count: i32,
    algo: &str,
) -> Result<String, CoreError> {
    let period = period_sec.clamp(1, 3600) as i64;
    let digits = digit_count.clamp(6, 8) as usize;
    let counter = time_ms / 1000 / period;
    let h = hmac_bytes(secret, &counter.to_be_bytes(), algo)?;
    let off = (h[h.len() - 1] & 0xF) as usize;
    let bin: u32 = (((h[off] & 0x7F) as u32) << 24)
        | ((h[off + 1] as u32) << 16)
        | ((h[off + 2] as u32) << 8)
        | (h[off + 3] as u32);
    let mut m: u64 = 1;
    for _ in 0..digits {
        m *= 10;
    }
    Ok(format!("{:0w$}", bin % m as u32, w = digits))
}

/// `Totp.codeFor`: base32 secret text from an entry, null for bad or empty keys.
pub fn code_b32(
    secret_b32: &str,
    time_ms: i64,
    period_sec: i32,
    digit_count: i32,
    algo: &str,
) -> Option<String> {
    let key = base32_decode(secret_b32)?;
    if key.is_empty() {
        return None;
    }
    code_raw(&key, time_ms, period_sec, digit_count, algo).ok()
}

#[uniffi::export]
pub fn totp_code(
    secret: Vec<u8>,
    time_ms: i64,
    period_sec: i32,
    digit_count: i32,
    algo: String,
) -> Result<String, CoreError> {
    code_raw(&secret, time_ms, period_sec, digit_count, &algo)
}

#[uniffi::export]
pub fn totp_code_b32(
    secret_b32: String,
    time_ms: i64,
    period_sec: i32,
    digit_count: i32,
    algo: String,
) -> Option<String> {
    code_b32(&secret_b32, time_ms, period_sec, digit_count, &algo)
}

#[uniffi::export]
pub fn totp_base32_decode(input: String) -> Option<Vec<u8>> {
    base32_decode(&input)
}

#[uniffi::export]
pub fn totp_base32_encode(data: Vec<u8>) -> String {
    base32_encode(&data)
}

#[uniffi::export]
pub fn totp_parse_uri(raw: String) -> Option<ParsedOtp> {
    parse_uri(&raw)
}

/// Parses `otpauth://totp/Issuer:account?secret=...` - port of `Totp.parseUri`,
/// including Java's URLDecoder semantics (+ = space, %XX = byte; malformed escapes
/// make the whole link invalid).
pub fn parse_uri(raw: &str) -> Option<ParsedOtp> {
    let s = raw.trim();
    let prefix = "otpauth://totp/";
    if s.len() < prefix.len() || !s[..prefix.len()].eq_ignore_ascii_case(prefix) {
        return None;
    }
    let mut rest = &s[prefix.len()..];
    if let Some(hash) = rest.find('#') {
        rest = &rest[..hash];
    }
    let (label_raw, query) = match rest.find('?') {
        Some(q) => (&rest[..q], &rest[q + 1..]),
        None => (rest, ""),
    };

    let mut params: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = match pair.find('=') {
            Some(eq) => (&pair[..eq], &pair[eq + 1..]),
            None => (pair, ""),
        };
        let key = url_decode(k)?.to_lowercase();
        let value = url_decode(v)?;
        params.insert(key, value);
    }
    // '+' in the label must stay a literal plus, so it is escaped before decoding.
    let label = url_decode(&label_raw.replace('+', "%2B"))?;

    let secret = params.get("secret")?.replace(' ', "").to_uppercase();
    if secret.is_empty() || base32_decode(&secret).is_none() {
        return None;
    }

    let (label_issuer, account) = match label.find(':') {
        Some(idx) => (
            label[..idx].trim().to_string(),
            label[idx + 1..].trim().to_string(),
        ),
        None => (String::new(), label.trim().to_string()),
    };
    let issuer_param = params.get("issuer").cloned();
    // Kotlin: issuerParam?.takeIf { it.isNotBlank() } ?: labelIssuer.ifBlank { account }
    let title = match issuer_param {
        Some(i) if !i.trim().is_empty() => i,
        _ if !label_issuer.trim().is_empty() => label_issuer,
        _ => account.clone(),
    };

    let algo = match params.get("algorithm").map(|s| s.to_uppercase()).as_deref() {
        Some("SHA256") => "SHA256".to_string(),
        Some("SHA512") => "SHA512".to_string(),
        _ => "SHA1".to_string(),
    };
    let digits = params
        .get("digits")
        .and_then(|s| s.parse::<i32>().ok())
        .filter(|d| (6..=8).contains(d))
        .unwrap_or(6);
    let period = params
        .get("period")
        .and_then(|s| s.parse::<i32>().ok())
        .filter(|p| (15..=120).contains(p))
        .unwrap_or(30);
    Some(ParsedOtp {
        title,
        account,
        secret,
        digits,
        period,
        algo,
    })
}

/// Java URLDecoder semantics: '+' becomes space, %XX sequences become bytes, the
/// byte string must decode as UTF-8. Null on malformed input.
fn url_decode(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' => {
                // need exactly two hex digits after the '%'
                if i + 2 >= b.len() {
                    return None;
                }
                let hex = &b[i + 1..i + 3];
                let hi = hex_val(hex[0])?;
                let lo = hex_val(hex[1])?;
                out.push(hi * 16 + lo);
                i += 3;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8(out).ok()
}

fn hex_val(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}
