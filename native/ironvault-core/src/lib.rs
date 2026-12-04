//! IronVault native core.
//!
//! This crate is a byte-for-byte port of the Kotlin crypto layer of IronVault
//! (`VaultCrypto`, `VaultStore`'s envelope, `KitCrypto`, `Totp`, `AutofillMatch`).
//! Equivalence is enforced by shared golden vectors (`vectors/golden.json`) that are
//! generated from the Kotlin implementation and must be reproduced exactly by the
//! Rust tests, and by a cross fixture (`vectors/rust_sealed.json`) sealed by Rust and
//! re-opened by the Kotlin test suite.
//!
//! Design rules:
//!  - The vault key (DEK) and the decrypted entry list live in native memory and are
//!    zeroized on drop / on `lock()`. The master password only crosses the FFI once
//!    per unlock/verification and is zeroized right after use.
//!  - No file I/O here: the app hands in the vault file text and writes the returned
//!    header text back itself (atomic write stays on the Kotlin side).
//!  - Only audited primitives: Argon2id, AES-256-GCM, HMAC-SHA256/1/512 (RustCrypto).
//!
//! Exposed over UniFFI; see `docs/ANDROID_INTEGRATION.md` in the repository.

mod autofill;
mod crypto;
mod error;
mod kit;
mod rng;
mod totp;
mod vault;

pub use autofill::{
    app_package_of, autofill_app_package_of, autofill_base_domain, autofill_clean_web_domain,
    autofill_entry_matches, autofill_host_of, autofill_is_app_link, base_domain, clean_web_domain,
    entry_matches, host_of, is_app_link,
};
pub use crypto::{aead_open, aead_seal, derive_key, mix_keys, KEY_LEN, NONCE_LEN};
pub use error::CoreError;
pub use kit::{kit_is_kit_file, kit_open, kit_seal};
pub use totp::{
    base32_decode, base32_encode, code_b32, code_raw, parse_uri, totp_base32_decode,
    totp_base32_encode, totp_code, totp_code_b32, totp_parse_uri, ParsedOtp,
};
pub use vault::CoreVault;

/// Test-support helpers: deterministic RNG + kit seal/text hooks used by the vector
/// cross-fixture test and by the Kotlin GoldenVectorTest. Not part of the FFI surface.
#[doc(hidden)]
pub use kit::{kit_seal_with_rng, kit_text_for};
#[doc(hidden)]
pub use rng::TestDrbg;

uniffi::setup_scaffolding!();
