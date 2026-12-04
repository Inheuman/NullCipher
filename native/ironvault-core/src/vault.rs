//! Vault envelope: parse / unlock / seal the exact JSON format the Kotlin app writes.
//!
//! Header fields (see `VaultStore.kt`): `v`, `sk`, `vid`, `wv`, `rev`, `salt`,
//! `m`, `t`, `p`, `wrap`, `data`, `dv`, and the optional biometric wrap fields
//! `bio` / `bioIv` / `bioV`. GCM associated-data contexts:
//!   - wrap (wv >= 3): "ironvault:v3:wrap:$m:$t:$p:sk:$vid"
//!   - wrap (sk):      "ironvault:v2:wrap:$m:$t:$p:sk"   (no sk: v1 variant)
//!   - data (dv >= 3): "ironvault:v3:data:$vid:$rev"
//!   - data (legacy):  "ironvault:v1:data"
//!   - bio:            "ironvault:v2:bio:" + raw vault-id bytes
//!
//! The decrypted entry list stays inside the core as an opaque JSON array; the app
//! layer keeps parsing it into `Entry` objects. Unknown header fields are preserved
//! on save, so a header that round-trips through the core stays valid for the app.
//!
//! UniFFI hands objects to the FFI as `Arc<T>` (no mutable deref), so all state lives
//! in a `Mutex<VaultInner>` and every exported method takes `&self`.

use serde_json::{json, Map, Value};
use std::sync::{Mutex, MutexGuard, PoisonError};
use zeroize::Zeroizing;

use crate::crypto::{self, KEY_LEN, NONCE_LEN};
use crate::error::CoreError;
use crate::rng;

// Standard ("Maximum") Argon2id settings - identical to VaultCrypto.
pub const ARGON_MEM_KIB: u32 = 65536;
pub const ARGON_ITER: u32 = 3;
pub const ARGON_PAR: u32 = 1;
pub const MAX_MEM_KIB: u32 = 131072;
pub const MAX_ITER: u32 = 4;
pub const MAX_PAR: u32 = 1;

const BIO_AAD_PREFIX: &[u8] = b"ironvault:v2:bio:";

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

fn aad_wrap_v3(m: u32, t: u32, p: u32, vid: &str) -> Vec<u8> {
    format!("ironvault:v3:wrap:{m}:{t}:{p}:sk:{vid}").into_bytes()
}

fn aad_wrap_legacy(m: u32, t: u32, p: u32, sk: bool) -> Vec<u8> {
    if sk {
        format!("ironvault:v2:wrap:{m}:{t}:{p}:sk").into_bytes()
    } else {
        format!("ironvault:v1:wrap:{m}:{t}:{p}").into_bytes()
    }
}

fn aad_data_v3(vid: &str, rev: i64) -> Vec<u8> {
    format!("ironvault:v3:data:{vid}:{rev}").into_bytes()
}

fn aad_data_legacy() -> Vec<u8> {
    b"ironvault:v1:data".to_vec()
}

fn drop_bio_fields(h: &mut Map<String, Value>) {
    h.remove("bio");
    h.remove("bioIv");
    h.remove("bioV");
}

/// Why decrypted data could not be loaded. `Auth` maps to `unlock == false`, exactly
/// like the GeneralSecurityException the Kotlin unlock catches.
enum LoadFail {
    Auth,
    Json(String),
}

/// All mutable vault state. Held behind a Mutex inside the exported `CoreVault`.
struct VaultInner {
    header: Map<String, Value>,
    dek: Option<Zeroizing<Vec<u8>>>,
    data: Option<Zeroizing<String>>,
    test_rng: Option<rng::TestDrbg>,
}

/// A parsed vault header. Secrets (vault key, decrypted entries) live here in native
/// memory and are zeroized on `lock()` and on drop.
#[derive(uniffi::Object)]
pub struct CoreVault {
    inner: Mutex<VaultInner>,
}

// ---- private helpers ----
impl VaultInner {
    fn opt_int(h: &Map<String, Value>, key: &str, default: i64) -> i64 {
        h.get(key).and_then(Value::as_i64).unwrap_or(default)
    }

    fn req_int(h: &Map<String, Value>, key: &str) -> Result<i64, CoreError> {
        h.get(key)
            .and_then(Value::as_i64)
            .ok_or_else(|| CoreError::InvalidFile(format!("missing or non-numeric field '{key}'")))
    }

    fn req_str<'a>(h: &'a Map<String, Value>, key: &str) -> Result<&'a str, CoreError> {
        h.get(key)
            .and_then(Value::as_str)
            .ok_or_else(|| CoreError::InvalidFile(format!("missing field '{key}'")))
    }

    /// Same ranges as `VaultStore.readParams`.
    fn params(&self) -> Result<(u32, u32, u32), CoreError> {
        let m = Self::req_int(&self.header, "m")?;
        let t = Self::req_int(&self.header, "t")?;
        let p = Self::req_int(&self.header, "p")?;
        if !(8192..=262_144).contains(&m) || !(1..=10).contains(&t) || !(1..=8).contains(&p) {
            return Err(CoreError::UnsupportedParams(format!(
                "unsupported vault parameters m={m} t={t} p={p}"
            )));
        }
        Ok((m as u32, t as u32, p as u32))
    }

    fn params_for(maximum: bool) -> (u32, u32, u32) {
        if maximum {
            (MAX_MEM_KIB, MAX_ITER, MAX_PAR)
        } else {
            (ARGON_MEM_KIB, ARGON_ITER, ARGON_PAR)
        }
    }

    fn vault_id_or_empty(&self) -> Result<String, CoreError> {
        let id = self.header.get("vid").and_then(Value::as_str).unwrap_or("");
        if id.is_empty() {
            Err(CoreError::InvalidFile("vault id missing".to_string()))
        } else {
            Ok(id.to_owned())
        }
    }

    fn wrap_aad(&self, m: u32, t: u32, p: u32, sk: bool) -> Result<Vec<u8>, CoreError> {
        if Self::opt_int(&self.header, "wv", 1) >= 3 {
            Ok(aad_wrap_v3(m, t, p, &self.vault_id_or_empty()?))
        } else {
            Ok(aad_wrap_legacy(m, t, p, sk))
        }
    }

    /// Argon2id over the password, optionally mixed with the Secret Key.
    fn derive_kek(
        password: &str,
        salt: &[u8],
        m: u32,
        t: u32,
        p: u32,
        secret_key: Option<&[u8]>,
    ) -> Result<Zeroizing<[u8; KEY_LEN]>, CoreError> {
        let base = crypto::derive_key(password.as_bytes(), salt, m, t, p)?;
        match secret_key {
            None => Ok(base),
            Some(sk) => crypto::mix_keys(&base[..], sk),
        }
    }

    /// Decrypts the entry-list blob with the given vault key. Returns the plaintext
    /// JSON array text. Mirrors `VaultStore.loadData`.
    fn load_data(&self, d: &[u8]) -> Result<String, LoadFail> {
        let Some(data_b64) = self.header.get("data").and_then(Value::as_str) else {
            return Ok("[]".to_string());
        };
        // Kotlin would crash on corrupt base64 here; we report a damaged file instead.
        let blob = b64d(data_b64).map_err(|_| LoadFail::Auth)?;
        let dv = Self::opt_int(&self.header, "dv", 1);
        let plain = if dv >= 3 {
            let vid = self.header.get("vid").and_then(Value::as_str).unwrap_or("");
            if vid.is_empty() {
                return Err(LoadFail::Auth); // Kotlin: loadData returns false
            }
            let rev = Self::opt_int(&self.header, "rev", 0);
            crypto::aead_open(d, &blob, &aad_data_v3(vid, rev))
        } else {
            crypto::aead_open(d, &blob, &aad_data_legacy())
        }
        .map_err(|_| LoadFail::Auth)?;
        let text = String::from_utf8(plain.to_vec())
            .map_err(|_| LoadFail::Json("decrypted data is not UTF-8".to_string()))?;
        // Sanity only: the GCM tag already proved this content was not tampered with.
        let v: Value = serde_json::from_str(&text)
            .map_err(|e| LoadFail::Json(format!("decrypted data is not JSON: {e}")))?;
        if !v.is_array() {
            return Err(LoadFail::Json(
                "decrypted data is not a JSON array".to_string(),
            ));
        }
        Ok(text)
    }

    /// Creates the vault id (random 16 bytes, base64) if the header lacks one.
    /// Mirrors `VaultStore.ensureVaultId`.
    fn ensure_vault_id(&mut self) -> Result<String, CoreError> {
        if let Some(id) = self
            .header
            .get("vid")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            return Ok(id.to_owned());
        }
        let mut bytes = [0u8; 16];
        self.fill_random(&mut bytes)?;
        let id = b64(&bytes);
        self.header.insert("vid".into(), Value::String(id.clone()));
        Ok(id)
    }

    fn random_salt(&mut self) -> Result<[u8; 16], CoreError> {
        let mut salt = [0u8; 16];
        self.fill_random(&mut salt)?;
        Ok(salt)
    }

    fn random_nonce(&mut self) -> Result<[u8; NONCE_LEN], CoreError> {
        let mut nonce = [0u8; NONCE_LEN];
        self.fill_random(&mut nonce)?;
        Ok(nonce)
    }

    fn fill_random(&mut self, buf: &mut [u8]) -> Result<(), CoreError> {
        match &mut self.test_rng {
            Some(r) => {
                r.fill(buf);
                Ok(())
            }
            None => rng::fill(buf),
        }
    }

    // ---- the operations, on &mut self ----

    fn lock(&mut self) {
        self.dek = None;
        self.data = None;
    }

    fn unlock(&mut self, password: &str, secret_key: Option<&[u8]>) -> Result<bool, CoreError> {
        let (m, t, p) = self.params()?;
        let use_sk = self.header.get("sk").and_then(Value::as_i64).unwrap_or(0) == 1;
        if use_sk && secret_key.is_none() {
            return Ok(false);
        }
        let salt = b64d(Self::req_str(&self.header, "salt")?)?;
        let wrap = b64d(Self::req_str(&self.header, "wrap")?)?;
        let kek = Self::derive_kek(
            password,
            &salt,
            m,
            t,
            p,
            if use_sk { secret_key } else { None },
        )?;
        let aad = self.wrap_aad(m, t, p, use_sk)?;
        let d = match crypto::aead_open(&kek[..], &wrap, &aad) {
            Ok(v) => v,
            Err(_) => return Ok(false),
        };
        let entries = match self.load_data(&d) {
            Ok(s) => s,
            Err(LoadFail::Auth) => return Ok(false),
            Err(LoadFail::Json(msg)) => return Err(CoreError::Json(msg)),
        };
        self.data = Some(Zeroizing::new(entries));
        self.dek = Some(Zeroizing::new(d.to_vec()));
        Ok(true)
    }

    fn verify_password(
        &self,
        password: &str,
        secret_key: Option<&[u8]>,
    ) -> Result<bool, CoreError> {
        let (m, t, p) = self.params()?;
        let use_sk = self.header.get("sk").and_then(Value::as_i64).unwrap_or(0) == 1;
        if use_sk && secret_key.is_none() {
            return Ok(false);
        }
        let salt = b64d(Self::req_str(&self.header, "salt")?)?;
        let wrap = b64d(Self::req_str(&self.header, "wrap")?)?;
        let kek = Self::derive_kek(
            password,
            &salt,
            m,
            t,
            p,
            if use_sk { secret_key } else { None },
        )?;
        let aad = self.wrap_aad(m, t, p, use_sk)?;
        Ok(crypto::aead_open(&kek[..], &wrap, &aad).is_ok())
    }

    fn unlock_with_dek(&mut self, dek: &[u8]) -> Result<bool, CoreError> {
        if dek.len() != KEY_LEN {
            return Err(CoreError::InvalidInput(format!(
                "vault key must be {KEY_LEN} bytes"
            )));
        }
        match self.load_data(dek) {
            Ok(entries) => {
                self.data = Some(Zeroizing::new(entries));
                self.dek = Some(Zeroizing::new(dek.to_vec()));
                Ok(true)
            }
            Err(LoadFail::Auth) => Ok(false),
            Err(LoadFail::Json(msg)) => Err(CoreError::Json(msg)),
        }
    }

    fn entries_json(&self) -> Result<String, CoreError> {
        self.data
            .as_ref()
            .map(|d| d.to_string())
            .ok_or_else(|| CoreError::Locked("vault is locked".to_string()))
    }

    fn set_entries_json(&mut self, json: String) -> Result<(), CoreError> {
        let v: Value = serde_json::from_str(&json)
            .map_err(|e| CoreError::InvalidInput(format!("entries are not valid JSON: {e}")))?;
        if !v.is_array() {
            return Err(CoreError::InvalidInput(
                "entries must be a JSON array".to_string(),
            ));
        }
        self.data = Some(Zeroizing::new(json));
        Ok(())
    }

    fn dek_copy(&self) -> Result<Vec<u8>, CoreError> {
        self.dek
            .as_ref()
            .map(|d| d.to_vec())
            .ok_or_else(|| CoreError::Locked("vault is locked".to_string()))
    }

    fn seal_file(&mut self) -> Result<String, CoreError> {
        let vid = self.ensure_vault_id()?;
        let rev = Self::opt_int(&self.header, "rev", 0) + 1;
        self.header.insert("rev".into(), json!(rev));
        self.header.insert("dv".into(), json!(3));
        let nonce = self.random_nonce()?;
        let dek = self
            .dek
            .as_ref()
            .ok_or_else(|| CoreError::Locked("vault is locked".to_string()))?;
        let plain = self
            .data
            .as_ref()
            .ok_or_else(|| CoreError::Locked("no loaded data".to_string()))?;
        let blob = crypto::aead_seal(&dek[..], &nonce, plain.as_bytes(), &aad_data_v3(&vid, rev))?;
        self.header.insert("data".into(), Value::String(b64(&blob)));
        Ok(Value::Object(self.header.clone()).to_string())
    }

    fn change_password(
        &mut self,
        new_password: &str,
        secret_key: &[u8],
        maximum: bool,
    ) -> Result<String, CoreError> {
        if self.dek.is_none() {
            return Err(CoreError::Locked("vault is locked".to_string()));
        }
        let salt = self.random_salt()?;
        let (m, t, p) = Self::params_for(maximum);
        let vid = self.ensure_vault_id()?;
        let kek = Self::derive_kek(new_password, &salt, m, t, p, Some(secret_key))?;
        let mut new_dek = Zeroizing::new(vec![0u8; KEY_LEN]);
        self.fill_random(&mut new_dek)?;
        let nonce = self.random_nonce()?;
        let wrap = crypto::aead_seal(&kek[..], &nonce, &new_dek[..], &aad_wrap_v3(m, t, p, &vid))?;
        self.header.insert("v".into(), json!(2));
        self.header.insert("sk".into(), json!(1));
        self.header.insert("wv".into(), json!(3));
        self.header.insert("salt".into(), Value::String(b64(&salt)));
        self.header.insert("m".into(), json!(m));
        self.header.insert("t".into(), json!(t));
        self.header.insert("p".into(), json!(p));
        self.header.insert("wrap".into(), Value::String(b64(&wrap)));
        drop_bio_fields(&mut self.header);
        self.dek = Some(new_dek);
        self.seal_file()
    }

    fn change_strength(
        &mut self,
        password: &str,
        secret_key: Option<&[u8]>,
        maximum: bool,
    ) -> Result<Option<String>, CoreError> {
        if self.dek.is_none() {
            return Err(CoreError::Locked("vault is locked".to_string()));
        }
        let (m0, t0, p0) = self.params()?;
        let use_sk = self.header.get("sk").and_then(Value::as_i64).unwrap_or(0) == 1;
        if use_sk && secret_key.is_none() {
            return Ok(None);
        }
        let sk = if use_sk { secret_key } else { None };
        // 1) verify the password against the CURRENT settings
        let salt0 = b64d(Self::req_str(&self.header, "salt")?)?;
        let wrap0 = b64d(Self::req_str(&self.header, "wrap")?)?;
        let kek0 = Self::derive_kek(password, &salt0, m0, t0, p0, sk)?;
        let aad0 = self.wrap_aad(m0, t0, p0, use_sk)?;
        if crypto::aead_open(&kek0[..], &wrap0, &aad0).is_err() {
            return Ok(None);
        }
        // 2) re-wrap the SAME vault key under the new settings (fresh salt, v3 context)
        let salt = self.random_salt()?;
        let (m, t, p) = Self::params_for(maximum);
        let vid = self.ensure_vault_id()?;
        let kek = Self::derive_kek(password, &salt, m, t, p, sk)?;
        let nonce = self.random_nonce()?;
        let dek = self
            .dek
            .as_ref()
            .ok_or_else(|| CoreError::Locked("vault is locked".to_string()))?;
        let wrap = crypto::aead_seal(&kek[..], &nonce, &dek[..], &aad_wrap_v3(m, t, p, &vid))?;
        self.header.insert("wv".into(), json!(3));
        self.header.insert("salt".into(), Value::String(b64(&salt)));
        self.header.insert("m".into(), json!(m));
        self.header.insert("t".into(), json!(t));
        self.header.insert("p".into(), json!(p));
        self.header.insert("wrap".into(), Value::String(b64(&wrap)));
        Ok(Some(Value::Object(self.header.clone()).to_string()))
    }

    fn import_bytes(&mut self, text: &str) -> Result<String, CoreError> {
        let v: Value = serde_json::from_str(text)
            .map_err(|e| CoreError::Json(format!("not a vault file: {e}")))?;
        let mut h = v
            .as_object()
            .ok_or_else(|| CoreError::InvalidFile("vault file must be a JSON object".to_string()))?
            .clone();
        let m = Self::req_int(&h, "m")?;
        let t = Self::req_int(&h, "t")?;
        let p = Self::req_int(&h, "p")?;
        if !(8192..=262_144).contains(&m) || !(1..=10).contains(&t) || !(1..=8).contains(&p) {
            return Err(CoreError::UnsupportedParams(format!(
                "unsupported vault parameters m={m} t={t} p={p}"
            )));
        }
        b64d(Self::req_str(&h, "salt")?)?;
        b64d(Self::req_str(&h, "wrap")?)?;
        if !h.contains_key("data") {
            return Err(CoreError::InvalidInput("not a vault backup".to_string()));
        }
        drop_bio_fields(&mut h);
        self.lock();
        self.header = h;
        Ok(Value::Object(self.header.clone()).to_string())
    }

    fn bio_aad_for_wrap(&mut self) -> Result<Vec<u8>, CoreError> {
        let id = match self
            .header
            .get("vid")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            Some(s) => b64d(s)?,
            None => {
                let mut bytes = [0u8; 16];
                self.fill_random(&mut bytes)?;
                self.header.insert("vid".into(), Value::String(b64(&bytes)));
                bytes.to_vec()
            }
        };
        let mut out = BIO_AAD_PREFIX.to_vec();
        out.extend_from_slice(&id);
        Ok(out)
    }

    fn optional_b64_field(&self, name: &str) -> Result<Option<Vec<u8>>, CoreError> {
        match self.header.get(name).and_then(Value::as_str) {
            Some(s) if !s.is_empty() => Ok(Some(b64d(s)?)),
            _ => Ok(None),
        }
    }
}

impl CoreVault {
    fn with<T>(
        &self,
        f: impl FnOnce(&mut VaultInner) -> Result<T, CoreError>,
    ) -> Result<T, CoreError> {
        let mut guard: MutexGuard<'_, VaultInner> =
            self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        f(&mut guard)
    }

    fn with_plain<T>(&self, f: impl FnOnce(&mut VaultInner) -> T) -> T {
        let mut guard: MutexGuard<'_, VaultInner> =
            self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        f(&mut guard)
    }

    fn from_inner(header: Map<String, Value>) -> Result<Self, CoreError> {
        let vault = Self {
            inner: Mutex::new(VaultInner {
                header,
                dek: None,
                data: None,
                test_rng: None,
            }),
        };
        vault.with(|i| i.params().map(|_| ()))?;
        Ok(vault)
    }
    /// Test support: make this vault use a deterministic DRBG so `seal_file` output
    /// is reproducible for the committed cross fixture. Not part of the FFI surface.
    #[doc(hidden)]
    pub fn set_test_rng(&self, seed: &[u8]) {
        self.with_plain(|i| i.test_rng = Some(rng::TestDrbg::new(seed)));
    }
}

// ---- exported API ----
#[uniffi::export]
impl CoreVault {
    /// Parses and validates a vault file's header. Refuses absurd KDF parameters
    /// immediately (same ranges as `VaultStore.readParams`).
    #[uniffi::constructor]
    pub fn from_file(text: String) -> Result<Self, CoreError> {
        let v: Value = serde_json::from_str(&text)
            .map_err(|e| CoreError::Json(format!("not a vault file: {e}")))?;
        let header = v
            .as_object()
            .ok_or_else(|| CoreError::InvalidFile("vault file must be a JSON object".to_string()))?
            .clone();
        Self::from_inner(header)
    }

    /// True for vaults that need a Secret Key (all new vaults).
    pub fn uses_secret_key(&self) -> bool {
        self.with_plain(|i| VaultInner::opt_int(&i.header, "sk", 0) == 1)
    }

    /// True when the vault uses the heavier "Maximum" Argon2id settings.
    pub fn is_maximum(&self) -> bool {
        self.with_plain(|i| VaultInner::opt_int(&i.header, "m", 0) >= MAX_MEM_KIB as i64)
    }

    /// The vault ID (random 16 bytes, base64), or null for vaults without one yet.
    pub fn vault_id(&self) -> Option<String> {
        self.with_plain(|i| {
            i.header
                .get("vid")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
        })
    }

    /// How many times the encrypted data has been re-written.
    pub fn revision(&self) -> i64 {
        self.with_plain(|i| VaultInner::opt_int(&i.header, "rev", 0))
    }

    /// True when a biometric wrap is stored in the header.
    pub fn has_bio(&self) -> bool {
        self.with_plain(|i| i.header.contains_key("bio"))
    }

    /// The current header as JSON text (what the app would persist).
    pub fn header_json(&self) -> String {
        self.with_plain(|i| Value::Object(i.header.clone()).to_string())
    }

    /// Unlocks the vault with the master password (and Secret Key when the vault
    /// uses one). Returns false for a wrong password / Secret Key; errors mean the
    /// file itself is unusable. On success the decrypted entries are held natively.
    pub fn unlock(&self, password: String, secret_key: Option<Vec<u8>>) -> Result<bool, CoreError> {
        // Wipe the FFI-lifted secret copies as soon as they are no longer needed.
        let password = Zeroizing::new(password);
        let secret_key = secret_key.map(Zeroizing::new);
        self.with(|i| i.unlock(&password, secret_key.as_ref().map(|z| z.as_slice())))
    }

    /// Verifies a master password WITHOUT unlocking (step-up confirmation).
    /// Needs the Secret Key when the vault uses one.
    pub fn verify_password(
        &self,
        password: String,
        secret_key: Option<Vec<u8>>,
    ) -> Result<bool, CoreError> {
        let password = Zeroizing::new(password);
        let secret_key = secret_key.map(Zeroizing::new);
        self.with(|i| i.verify_password(&password, secret_key.as_ref().map(|z| z.as_slice())))
    }

    /// Biometric-style unlock with the vault key itself (the app obtains it from the
    /// Keystore-wrapped `bio` blob). Same result semantics as `unlock`.
    pub fn unlock_with_dek(&self, dek: Vec<u8>) -> Result<bool, CoreError> {
        let dek = Zeroizing::new(dek);
        self.with(|i| i.unlock_with_dek(&dek))
    }

    /// The decrypted entry list (a JSON array) - parse it into Entry objects on the
    /// app side. Errors with `Locked` when the vault is locked.
    pub fn entries_json(&self) -> Result<String, CoreError> {
        self.with(|i| i.entries_json())
    }

    /// Replaces the decrypted entry list (must be a JSON array) before `seal_file`.
    pub fn set_entries_json(&self, json: String) -> Result<(), CoreError> {
        self.with(|i| i.set_entries_json(json))
    }

    /// Forgets the vault key and the decrypted entries (zeroized, not just dropped).
    pub fn lock(&self) {
        self.with_plain(|i| {
            i.dek = None;
            i.data = None;
        })
    }

    /// A copy of the vault key - only for the biometric flow, which wraps it with a
    /// Keystore key and stores the wrap in the header. Errors when locked.
    pub fn dek_copy(&self) -> Result<Vec<u8>, CoreError> {
        self.with(|i| i.dek_copy())
    }

    /// Re-encrypts the entry list under the current key and returns the new file
    /// text (bumps `rev`, sets `dv` = 3, creates a vault id if missing).
    /// The app writes this text atomically, like `VaultStore.writeHeader`.
    pub fn seal_file(&self) -> Result<String, CoreError> {
        self.with(|i| i.seal_file())
    }

    /// Sets a new master password AND rotates the vault key: a brand-new random key
    /// wraps the data again, the old biometric wrap is removed, the vault is upgraded
    /// to Secret Key mode. Returns the new file text. Needs an unlocked vault.
    pub fn change_password(
        &self,
        new_password: String,
        secret_key: Vec<u8>,
        maximum: bool,
    ) -> Result<String, CoreError> {
        let new_password = Zeroizing::new(new_password);
        let secret_key = Zeroizing::new(secret_key);
        self.with(|i| i.change_password(&new_password, &secret_key, maximum))
    }

    /// Switches between standard and Maximum Argon2 settings; keeps the vault key
    /// and the biometric wrap. Returns null for a wrong password (file untouched).
    pub fn change_strength(
        &self,
        password: String,
        secret_key: Option<Vec<u8>>,
        maximum: bool,
    ) -> Result<Option<String>, CoreError> {
        let password = Zeroizing::new(password);
        let secret_key = secret_key.map(Zeroizing::new);
        self.with(|i| {
            i.change_strength(
                &password,
                secret_key.as_ref().map(|z| z.as_slice()),
                maximum,
            )
        })
    }

    /// The encrypted backup: the header minus the device-bound biometric part.
    pub fn export_bytes(&self) -> Result<String, CoreError> {
        Ok(self.with_plain(|i| {
            let mut h = i.header.clone();
            drop_bio_fields(&mut h);
            Value::Object(h).to_string()
        }))
    }

    /// Restores a vault from an exported backup. Validates like the Kotlin side,
    /// locks this vault and swaps in the restored header. Returns the header text
    /// the app must persist (Kotlin writes the file inside importBytes).
    pub fn import_bytes(&self, text: String) -> Result<String, CoreError> {
        self.with(|i| i.import_bytes(&text))
    }

    // ---- biometric wrap bookkeeping (crypto itself stays in the Keystore, app side) ----

    /// The stored biometric wrap (ciphertext), or null.
    pub fn bio_blob(&self) -> Result<Option<Vec<u8>>, CoreError> {
        self.with(|i| i.optional_b64_field("bio"))
    }

    /// The stored biometric wrap IV, or null.
    pub fn bio_iv(&self) -> Result<Option<Vec<u8>>, CoreError> {
        self.with(|i| i.optional_b64_field("bioIv"))
    }

    /// GCM context that ties a biometric wrap to THIS vault; creates the vault id
    /// (16 random bytes) if an older vault lacks one.
    pub fn bio_aad_for_wrap(&self) -> Result<Vec<u8>, CoreError> {
        self.with(|i| i.bio_aad_for_wrap())
    }

    /// The context for opening a biometric wrap, or null for older wraps made
    /// without one.
    pub fn bio_aad_for_unwrap(&self) -> Result<Option<Vec<u8>>, CoreError> {
        self.with_plain(|i| {
            if VaultInner::opt_int(&i.header, "bioV", 1) < 2 {
                return Ok(None);
            }
            let vid = i.header.get("vid").and_then(Value::as_str).unwrap_or("");
            if vid.is_empty() {
                return Ok(None);
            }
            let mut out = BIO_AAD_PREFIX.to_vec();
            out.extend_from_slice(&b64d(vid)?);
            Ok(Some(out))
        })
    }

    /// Stores a biometric wrap in the header. Returns the header text the app must
    /// persist (Kotlin writes the file inside setBio).
    pub fn set_bio(&self, ct: Vec<u8>, iv: Vec<u8>) -> Result<String, CoreError> {
        Ok(self.with_plain(|i| {
            i.header.insert("bio".into(), Value::String(b64(&ct)));
            i.header.insert("bioIv".into(), Value::String(b64(&iv)));
            i.header.insert("bioV".into(), json!(2));
            Value::Object(i.header.clone()).to_string()
        }))
    }

    /// Removes the biometric wrap. Returns the header text the app must persist.
    pub fn clear_bio(&self) -> Result<String, CoreError> {
        Ok(self.with_plain(|i| {
            drop_bio_fields(&mut i.header);
            Value::Object(i.header.clone()).to_string()
        }))
    }
}
