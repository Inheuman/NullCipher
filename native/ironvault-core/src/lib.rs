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
//!    zeroized on drop / on `lock()`. The DEK additionally sits in an `mlock`'ed buffer
//!    (`hardening.rs`), and the process disables core dumps and ptrace (`hardenProcess`,
//!    which the app calls at startup). The master password only crosses the FFI once
//!    per unlock/verification and is zeroized right after use.
//!  - Field-level reads: the app holds a secret-stripped metadata copy of the entries
//!    (`entriesMetaJson`) and asks for ONE field at a time (`revealField`) at the
//!    moment the UI reveals it - passwords are never loaded into the app in bulk.
//!  - Multi-layer vaults: `createHiddenPartition` adds a second, independent key wrap
//!    and entry list; the decoy password shows the mundane accounts, the second
//!    password opens the hidden partition, and every sealed blob is padded to a fixed
//!    size bucket so the file size reveals nothing about the entry count.
//!  - No file I/O here: the app hands in the vault file text and writes the returned
//!    header text back itself (atomic write stays on the Kotlin side).
//!  - Only audited primitives: Argon2id, AES-256-GCM, HMAC-SHA256/1/512 (RustCrypto).
//!
//! Exposed over UniFFI; see `docs/ANDROID_INTEGRATION.md` in the repository.

// No unsafe code anywhere in the core EXCEPT the deliberately-audited syscall layer
// in hardening.rs (mlock/memfd/seccomp), which opts back in at the top of the file.
#![deny(unsafe_code)]

mod autofill;
mod crypto;
mod error;
mod hardening;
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
/// Test-support: the raw seccomp deny-list installer (see hardening.rs - filters are
/// per-thread, so tests install it on their own thread). Not part of the FFI surface.
#[doc(hidden)]
pub use hardening::install_seccomp_deny_list;
/// Test-support: the memory-fencing and sharding primitives (FencedBuf/ShardedKey)
/// and the IntegrityWatch controls. Not part of the FFI surface.
#[doc(hidden)]
pub use hardening::{arm_watch, disarm_watch, verify_watch, FencedBuf, ShardedKey};
pub use hardening::{harden, LockedBuf};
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
