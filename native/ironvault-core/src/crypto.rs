//! The primitives the Kotlin side gets from JCE + Bouncy Castle: Argon2id key
//! derivation, the Secret-Key mix (HMAC-SHA256) and AES-256-GCM with a prepended
//! 12-byte nonce and a 128-bit tag. Byte-level equivalence with the Kotlin layer
//! is enforced by the golden vectors.

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::error::CoreError;

pub const NONCE_LEN: usize = 12;
pub const TAG_LEN: usize = 16;
pub const KEY_LEN: usize = 32;

/// Context string for the Secret-Key mix. Must match `VaultCrypto.mix` byte for byte.
const MIX_CONTEXT: &[u8] = b"ironvault:v2:secret-key";

/// Argon2id, v1.3, 32-byte output - same construction as `VaultCrypto.deriveKey`
/// (Bouncy Castle `Argon2BytesGenerator`).
pub fn derive_key(
    password: &[u8],
    salt: &[u8],
    mem_kib: u32,
    iter: u32,
    par: u32,
) -> Result<Zeroizing<[u8; KEY_LEN]>, CoreError> {
    let params = Params::new(mem_kib, iter, par, Some(KEY_LEN))
        .map_err(|e| CoreError::InvalidInput(format!("argon2 parameters: {e}")))?;
    let a2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    a2.hash_password_into(password, salt, &mut out[..])
        .map_err(|e| CoreError::Crypto(format!("argon2: {e}")))?;
    Ok(out)
}

/// Mixes the password-derived key with the Secret Key:
/// HMAC-SHA256(key = passwordKey, msg = "ironvault:v2:secret-key" || secretKey).
/// Same as `VaultCrypto.mix`.
pub fn mix_keys(
    password_key: &[u8],
    secret_key: &[u8],
) -> Result<Zeroizing<[u8; KEY_LEN]>, CoreError> {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(password_key)
        .map_err(|e| CoreError::Crypto(format!("hmac key: {e}")))?;
    mac.update(MIX_CONTEXT);
    mac.update(secret_key);
    let out = mac.finalize().into_bytes();
    let mut mixed = Zeroizing::new([0u8; KEY_LEN]);
    mixed.copy_from_slice(&out);
    Ok(mixed)
}

/// AES-256-GCM encrypt. Returns ciphertext + 16-byte tag (no nonce - callers prepend).
pub fn aead_encrypt_raw(
    key: &[u8],
    nonce: &[u8],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, CoreError> {
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|e| CoreError::InvalidInput(format!("aead key: {e}")))?;
    cipher
        .encrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CoreError::Crypto("encryption failed".to_string()))
}

/// AES-256-GCM encrypt with Kotlin `VaultCrypto.seal` semantics: returns
/// `nonce (12 bytes) || ciphertext + tag`.
pub fn aead_seal(
    key: &[u8],
    nonce: &[u8],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, CoreError> {
    let ct = aead_encrypt_raw(key, nonce, plaintext, aad)?;
    let mut blob = Vec::with_capacity(NONCE_LEN + ct.len());
    blob.extend_from_slice(nonce);
    blob.extend_from_slice(&ct);
    Ok(blob)
}

/// AES-256-GCM decrypt of a `nonce || ciphertext+tag` blob, exactly like
/// `VaultCrypto.open`. The result is zeroized on drop.
pub fn aead_open(key: &[u8], blob: &[u8], aad: &[u8]) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    if blob.len() < NONCE_LEN + TAG_LEN {
        return Err(CoreError::Crypto("encrypted blob too short".to_string()));
    }
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|e| CoreError::InvalidInput(format!("aead key: {e}")))?;
    let plaintext = cipher
        .decrypt(
            Nonce::from_slice(&blob[..NONCE_LEN]),
            Payload {
                msg: &blob[NONCE_LEN..],
                aad,
            },
        )
        .map_err(|_| {
            CoreError::Crypto("authentication failed (wrong key or tampered data)".to_string())
        })?;
    Ok(Zeroizing::new(plaintext))
}
