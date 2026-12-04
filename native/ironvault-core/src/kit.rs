//! Encrypted emergency kit files - port of `KitCrypto.kt`.
//!
//! Format (JSON): `{"fmt":"ironvault-kit","v":1,"salt":"b64","m":65536,"t":3,"p":1,
//! "ct":"b64(nonce+ciphertext)"}`. The plaintext is the human-readable kit text with
//! the formatted Secret Key inside. AAD: `ironvault:v1:kit`.

use serde_json::{json, Value};
use zeroize::Zeroizing;

use crate::crypto::{self, NONCE_LEN};
use crate::error::CoreError;
use crate::rng;
use crate::vault::{ARGON_ITER, ARGON_MEM_KIB, ARGON_PAR};

const FORMAT: &str = "ironvault-kit";
const VERSION: i64 = 1;
const KIT_AAD: &[u8] = b"ironvault:v1:kit";

fn b64(data: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(data)
}

fn b64d(s: &str) -> Result<Vec<u8>, CoreError> {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD
        .decode(s)
        .map_err(|e| CoreError::InvalidFile(format!("bad base64 field: {e}")))
}

/// Exactly the kit text the Kotlin app shows and encrypts.
fn kit_text(secret_key_text: &str) -> String {
    format!(
        "IRONVAULT EMERGENCY KIT (encrypted)\n\nSecret Key: {secret_key_text}\n\n\
         You need this Secret Key AND your master password to open an IronVault backup on a new phone.\n\
         This file is encrypted with your kit passphrase, so syncing it is acceptable.\n\
         Never share it.\n"
    )
}

fn seal_with(
    secret_key_text: &str,
    kit_passphrase: &str,
    test_rng: Option<&mut rng::TestDrbg>,
) -> Result<String, CoreError> {
    if secret_key_text.trim().is_empty() {
        return Err(CoreError::InvalidInput("empty kit".to_string()));
    }
    let mut salt = [0u8; 16];
    let mut nonce = [0u8; NONCE_LEN];
    match test_rng {
        Some(r) => {
            r.fill(&mut salt);
            r.fill(&mut nonce);
        }
        None => {
            rng::fill(&mut salt)?;
            rng::fill(&mut nonce)?;
        }
    }
    let key = crypto::derive_key(
        kit_passphrase.as_bytes(),
        &salt,
        ARGON_MEM_KIB,
        ARGON_ITER,
        ARGON_PAR,
    )?;
    let ct = crypto::aead_seal(
        &key[..],
        &nonce,
        kit_text(secret_key_text).as_bytes(),
        KIT_AAD,
    )?;
    Ok(json!({
        "fmt": FORMAT,
        "v": VERSION,
        "salt": b64(&salt),
        "m": ARGON_MEM_KIB,
        "t": ARGON_ITER,
        "p": ARGON_PAR,
        "ct": b64(&ct),
    })
    .to_string())
}

/// Any failure while opening is reported as null, exactly like `KitCrypto.open`.
fn open_inner(text: &str, kit_passphrase: &str) -> Option<String> {
    let v: Value = serde_json::from_str(text).ok()?;
    if v.get("fmt").and_then(Value::as_str) != Some(FORMAT) {
        return None;
    }
    let m = v.get("m").and_then(Value::as_i64)?;
    let t = v.get("t").and_then(Value::as_i64)?;
    let p = v.get("p").and_then(Value::as_i64)?;
    if !(8192..=262_144).contains(&m) || !(1..=10).contains(&t) || !(1..=8).contains(&p) {
        return None;
    }
    let salt = b64d(v.get("salt")?.as_str()?).ok()?;
    let ct = b64d(v.get("ct")?.as_str()?).ok()?;
    let key = crypto::derive_key(
        kit_passphrase.as_bytes(),
        &salt,
        m as u32,
        t as u32,
        p as u32,
    )
    .ok()?;
    let plain = crypto::aead_open(&key[..], &ct, KIT_AAD).ok()?;
    String::from_utf8(plain.to_vec()).ok()
}

#[uniffi::export]
pub fn kit_seal(secret_key_text: String, kit_passphrase: String) -> Result<String, CoreError> {
    let secret_key_text = Zeroizing::new(secret_key_text);
    let kit_passphrase = Zeroizing::new(kit_passphrase);
    seal_with(&secret_key_text, &kit_passphrase, None)
}

#[uniffi::export]
pub fn kit_open(text: String, kit_passphrase: String) -> Option<String> {
    let text = Zeroizing::new(text);
    let kit_passphrase = Zeroizing::new(kit_passphrase);
    open_inner(&text, &kit_passphrase)
}

/// True when the text looks like one of our encrypted kit files.
#[uniffi::export]
pub fn kit_is_kit_file(text: String) -> bool {
    serde_json::from_str::<Value>(&text)
        .ok()
        .and_then(|v| v.get("fmt").and_then(Value::as_str).map(|f| f == FORMAT))
        .unwrap_or(false)
}

// ---- test support (not part of the FFI surface) ----

/// Seals a kit file with the deterministic DRBG, for the committed cross fixture.
#[doc(hidden)]
pub fn kit_seal_with_rng(
    secret_key_text: &str,
    kit_passphrase: &str,
    test_rng: &mut rng::TestDrbg,
) -> Result<String, CoreError> {
    seal_with(secret_key_text, kit_passphrase, Some(test_rng))
}

/// The kit plaintext for a given Secret Key text (what a correctly opened kit returns).
#[doc(hidden)]
pub fn kit_text_for(secret_key_text: &str) -> String {
    kit_text(secret_key_text)
}
