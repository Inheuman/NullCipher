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
//! Multi-layer vaults (plausible deniability) add independent decryption layers in
//! the same header - a decoy layer (the fields above, mundane accounts) plus hidden
//! slots, each with its own key material:
//!   - `pv` = 1 marks a multi-layer vault (v4: ONE hidden layer, `hsalt`/`hm`/`ht`/
//!     `hp`/`hwrap`/`hdata`); `pv` = 2 marks the v5 slot layout: TWO hidden slots,
//!     slot 1 keeping the legacy `h*` field names, slot 2 using `h2*`.
//!   - **Every v5 vault carries BOTH slots all the time** (fresh from `createNew`, and
//!     older files upgrade on their next save): unused slots are filler - a random key
//!     wrap plus a random blob sealed under a throwaway key that is destroyed
//!     immediately. A wrong password fails a filler slot exactly like it fails a real
//!     one, so the FILE no longer reveals whether a hidden partition exists or how
//!     many there are; only the slot passwords know. Field names and slot count are
//!     identical for every v5 vault.
//!   - `hdata` (hdv = 4) holds a slot's entry list, sealed under the slot key with
//!     AAD "ironvault:v4:hdata:$vid:$hrev" (no `rev` binding: a hidden save must not
//!     invalidate the decoy blob, which only the decoy key can re-seal).
//!
//! Unlocking with the decoy password shows only the decoy entries; each slot's
//! password opens only its own partition. Wrong passwords look identical for every
//! layer. Biometric/YubiKey unlocks keep working against whichever layer their
//! wrapped key belongs to.
//!
//! **Burn code**: a third, independent password (`bsalt`/`bwrap`, no Secret Key mix)
//! typed at the lock screen. It never opens anything; it silently re-fills BOTH
//! hidden slots with fresh filler (the decoy partition is untouched). The app reports
//! a burned attempt as an ordinary wrong password, so coercion cannot tell.
//!
//! Storage padding: every seal grows the plaintext to a fixed size bucket
//! ([`PAD_BUCKETS`]) so the vault file's size reveals a bucket, never the entry
//! count. Padded blobs carry a 4-byte big-endian real-length prefix; legacy
//! unpadded blobs (which start with `[`) are still read transparently.
//!
//! Field-level access: the plaintext entry list stays inside the core as an opaque
//! JSON array. The app reads `entriesMetaJson` (secret fields stripped, markers
//! `pwSet`/`totpSet`/`masked` left in their place) for its UI and asks the core for
//! one field at a time via `revealField` at the moment it is displayed. Bulk
//! writes go through `mergeEntriesJson`, which re-inherits every stripped secret
//! from the stored copy, so the app's metadata-only list can never erase values.
//!
//! UniFFI hands objects to the FFI as `Arc<T>` (no mutable deref), so all state lives
//! in a `Mutex<VaultInner>` and every exported method takes `&self`.

use serde_json::{json, Map, Value};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::crypto::{self, KEY_LEN, NONCE_LEN};
use crate::error::CoreError;
use crate::hardening::LockedBuf;
use crate::rng;

// Standard ("Maximum") Argon2id settings - identical to VaultCrypto.
pub const ARGON_MEM_KIB: u32 = 65536;
pub const ARGON_ITER: u32 = 3;
pub const ARGON_PAR: u32 = 1;
pub const MAX_MEM_KIB: u32 = 131072;
pub const MAX_ITER: u32 = 4;
pub const MAX_PAR: u32 = 1;

const BIO_AAD_PREFIX: &[u8] = b"ironvault:v2:bio:";

/// Number of hidden-capable slots in the v5 layout (slot 1 = legacy `h*` fields,
/// slot 2 = `h2*` fields). The decoy layer lives outside the slots (legacy `salt`/
/// `wrap`/`data` fields), so a v5 vault always carries 1 + [`SLOT_COUNT`] decryption
/// layers in total - the count is part of the format and reveals nothing.
const SLOT_COUNT: usize = 2;

/// The plaintext the burn-tag wrap decrypts to. Compared with `subtle`'s
/// constant-time equality (item: never give timing hints on secret-derived bytes).
const BURN_MARKER: &[u8] = b"IRONVAULT:BURN:1";

/// Field name of hidden slot `slot` for base field `base`. Slot 1 keeps the legacy
/// v4 names (`hsalt`, `hwrap`, ...) so existing files and the committed fixtures keep
/// working; slot 2 uses the numbered `h2*` names.
fn slot_field(slot: usize, base: &str) -> String {
    if slot == 1 {
        format!("h{base}")
    } else {
        format!("h{slot}{base}")
    }
}

/// Fixed plaintext sizes the sealed entry list is padded up to. The vault file's
/// size can therefore only reveal which bucket was used, never how many entries
/// (or how long their text) it holds.
const PAD_BUCKETS: [usize; 6] = [
    16 * 1024,
    64 * 1024,
    256 * 1024,
    1024 * 1024,
    4 * 1024 * 1024,
    16 * 1024 * 1024,
];

/// Smallest storage bucket that fits `plain_len` plus the 4-byte length prefix and
/// at least 16 bytes of random filler.
fn padded_len(plain_len: usize) -> usize {
    let total = plain_len + 4 + 16;
    for b in PAD_BUCKETS.iter() {
        if total <= *b {
            return *b;
        }
    }
    let unit = PAD_BUCKETS[PAD_BUCKETS.len() - 1];
    total.div_ceil(unit) * unit
}

/// Splits the 4-byte real-length prefix off a padded plaintext. Legacy blobs are a
/// raw JSON array starting with `[` and are returned unchanged.
fn strip_padding(plain: &[u8]) -> Result<&[u8], LoadFail> {
    if plain.first() == Some(&b'[') {
        return Ok(plain);
    }
    if plain.len() < 4 + 2 {
        return Err(LoadFail::Auth);
    }
    let n = u32::from_be_bytes([plain[0], plain[1], plain[2], plain[3]]) as usize;
    if n < 2 || 4 + n > plain.len() {
        return Err(LoadFail::Auth);
    }
    Ok(&plain[4..4 + n])
}

/// Which decryption layer is currently open. Single-layer vaults are always `Decoy`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Partition {
    Decoy,
    Slot(usize),
}

// ---------------- field-level read / secret-merge helpers ----------------

/// Replaces an entry's secret values with markers so the app can hold the METADATA
/// copy without ever holding the secrets:
///   - `password` -> "" + `pwSet: true`
///   - `totpSecret` -> "" + `totpSet: true`
///   - `passkey.privateKeyPkcs8` -> "" (the public metadata stays)
///   - every hidden custom field's `value` -> "" + `masked: true`
///   - the same stripping inside every `history` item
///
/// Notes, attachments and all other fields stay in the metadata copy (notes are
/// searchable and displayed without a reveal step; attachments are opaque blobs).
fn strip_entry_secrets(e: &Value) -> Value {
    let mut out = e.clone();
    let Some(obj) = out.as_object_mut() else {
        return out;
    };
    if !obj
        .get("password")
        .and_then(Value::as_str)
        .unwrap_or("")
        .is_empty()
    {
        obj.insert("password".into(), Value::String(String::new()));
        obj.insert("pwSet".into(), Value::Bool(true));
    }
    if !obj
        .get("totpSecret")
        .and_then(Value::as_str)
        .unwrap_or("")
        .is_empty()
    {
        obj.insert("totpSecret".into(), Value::String(String::new()));
        obj.insert("totpSet".into(), Value::Bool(true));
    }
    if let Some(pk) = obj.get_mut("passkey").and_then(Value::as_object_mut) {
        if !pk
            .get("privateKeyPkcs8")
            .and_then(Value::as_str)
            .unwrap_or("")
            .is_empty()
        {
            pk.insert("privateKeyPkcs8".into(), Value::String(String::new()));
        }
    }
    if let Some(cfs) = obj.get_mut("cfields").and_then(Value::as_array_mut) {
        for f in cfs.iter_mut() {
            let Some(fo) = f.as_object_mut() else {
                continue;
            };
            if fo.get("hidden").and_then(Value::as_bool) == Some(true)
                && !fo
                    .get("value")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .is_empty()
            {
                fo.insert("value".into(), Value::String(String::new()));
                fo.insert("masked".into(), Value::Bool(true));
            }
        }
    }
    if let Some(hist) = obj.get_mut("history").and_then(Value::as_array_mut) {
        for h in hist.iter_mut() {
            *h = strip_entry_secrets(h);
        }
    }
    out
}

/// Merges an app-provided (possibly metadata-only) copy over the stored entry:
/// marker fields (`pwSet`/`totpSet`/`masked`) mean "this value was stripped for the
/// UI - inherit the stored secret"; everything the app sends unmarked is taken as
/// authoritative (so the editor, which fetches the full entry first, can also
/// CLEAR a secret). History items are matched by `time` and merged the same way.
fn merge_entry_secrets(stored: &Value, incoming: &Value) -> Value {
    let mut out = incoming.clone();
    let Some(obj) = out.as_object_mut() else {
        return out;
    };
    let Some(sobj) = stored.as_object() else {
        return out;
    };

    if obj.get("pwSet").and_then(Value::as_bool) == Some(true) {
        obj.remove("pwSet");
        if obj
            .get("password")
            .and_then(Value::as_str)
            .unwrap_or("")
            .is_empty()
        {
            if let Some(p) = sobj.get("password").and_then(Value::as_str) {
                if !p.is_empty() {
                    obj.insert("password".into(), Value::String(p.to_string()));
                }
            }
        }
    }
    if obj.get("totpSet").and_then(Value::as_bool) == Some(true) {
        obj.remove("totpSet");
        if obj
            .get("totpSecret")
            .and_then(Value::as_str)
            .unwrap_or("")
            .is_empty()
        {
            if let Some(p) = sobj.get("totpSecret").and_then(Value::as_str) {
                if !p.is_empty() {
                    obj.insert("totpSecret".into(), Value::String(p.to_string()));
                }
            }
        }
    }
    if let Some(pk) = obj.get_mut("passkey").and_then(Value::as_object_mut) {
        let stripped = pk
            .get("privateKeyPkcs8")
            .and_then(Value::as_str)
            .unwrap_or("")
            .is_empty();
        if stripped {
            if let Some(spk) = sobj.get("passkey").and_then(Value::as_object) {
                let old = spk
                    .get("privateKeyPkcs8")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if !old.is_empty() {
                    pk.insert("privateKeyPkcs8".into(), Value::String(old.to_string()));
                }
            }
        }
    }
    if let Some(cfs) = obj.get_mut("cfields").and_then(Value::as_array_mut) {
        let stored_cfs = sobj.get("cfields").and_then(Value::as_array);
        for f in cfs.iter_mut() {
            let Some(fo) = f.as_object_mut() else {
                continue;
            };
            if fo.get("masked").and_then(Value::as_bool) != Some(true) {
                continue;
            }
            fo.remove("masked");
            let empty = fo
                .get("value")
                .and_then(Value::as_str)
                .unwrap_or("")
                .is_empty();
            if !empty {
                continue;
            }
            let Some(id) = fo.get("id").and_then(Value::as_str) else {
                continue;
            };
            if let Some(sarr) = stored_cfs {
                for sf in sarr {
                    let Some(sfo) = sf.as_object() else { continue };
                    if sfo.get("id").and_then(Value::as_str) == Some(id) {
                        let sv = sfo.get("value").and_then(Value::as_str).unwrap_or("");
                        if !sv.is_empty() {
                            fo.insert("value".into(), Value::String(sv.to_string()));
                        }
                        break;
                    }
                }
            }
        }
    }
    if let Some(hist) = obj.get_mut("history").and_then(Value::as_array_mut) {
        let stored_hist = sobj.get("history").and_then(Value::as_array);
        if let Some(sarr) = stored_hist {
            for h in hist.iter_mut() {
                let t = h.get("time").and_then(Value::as_i64);
                if let Some(st) = sarr
                    .iter()
                    .find(|s| s.get("time").and_then(Value::as_i64) == t)
                {
                    // history items carry the same field names, so the same rules apply
                    *h = merge_entry_secrets(st, h);
                }
            }
        }
    }
    out
}

/// A `HistoryItem.of(entry, time)` equivalent: the JSON snapshot of an entry's
/// user-visible fields (mirrors the Kotlin `HistoryItem.toJson`).
fn history_item_of(e: &Value, time: i64) -> Value {
    let mut h = Map::new();
    h.insert("time".into(), json!(time));
    for k in [
        "kind",
        "title",
        "username",
        "password",
        "url",
        "notes",
        "totpSecret",
        "totpDigits",
        "totpPeriod",
        "totpAlgo",
        "pwUpdated",
        "urls",
        "apps",
        "tags",
        "folder",
        "fav",
        "cfields",
        "gen",
        "passkey",
    ] {
        if let Some(v) = e.get(k) {
            if !v.is_null() {
                h.insert(k.into(), v.clone());
            }
        }
    }
    Value::Object(h)
}

/// Applies a stored history snapshot back onto an entry (mirrors the Kotlin
/// `restoreHistory` copy: every snapshot field wins, absent fields fall back to
/// their defaults). `id`, `trashedAt` and `attachments` are NOT restored.
fn apply_history_item(entry: &mut Value, item: &Value) {
    let Some(eo) = entry.as_object_mut() else {
        return;
    };
    let Some(io) = item.as_object() else { return };
    let defaults: &[(&str, Value)] = &[
        ("kind", json!("login")),
        ("title", Value::String(String::new())),
        ("username", Value::String(String::new())),
        ("password", Value::String(String::new())),
        ("url", Value::String(String::new())),
        ("notes", Value::String(String::new())),
        ("totpSecret", Value::String(String::new())),
        ("totpDigits", json!(6)),
        ("totpPeriod", json!(30)),
        ("totpAlgo", json!("SHA1")),
        ("pwUpdated", json!(0i64)),
        ("urls", Value::Array(Vec::new())),
        ("apps", Value::Array(Vec::new())),
        ("tags", Value::Array(Vec::new())),
        ("cfields", Value::Array(Vec::new())),
        ("folder", Value::String(String::new())),
        ("fav", Value::Bool(false)),
    ];
    for (k, dv) in defaults {
        let v = io.get(*k).cloned().unwrap_or_else(|| dv.clone());
        eo.insert((*k).into(), v);
    }
    // optional objects: absent in the snapshot means there was none
    match io.get("gen") {
        Some(v) => {
            eo.insert("gen".into(), v.clone());
        }
        None => {
            eo.remove("gen");
        }
    }
    match io.get("passkey") {
        Some(v) if !v.is_null() => {
            eo.insert("passkey".into(), v.clone());
        }
        _ => {
            eo.remove("passkey");
        }
    }
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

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
    /// The ACTIVE partition's vault key, mlock'ed so it cannot be swapped out.
    dek: Option<LockedBuf>,
    data: Option<Zeroizing<String>>,
    partition: Partition,
    /// Slots this process has claimed with `create_hidden_partition` (in-memory
    /// only - never stored in the file). Seed: a v4 `pv:1` file carries a REAL hidden
    /// layer in slot 1, so the first claim must go to slot 2. A v5 file's slots are
    /// indistinguishable, so the session starts with no assumptions and the app's
    /// dialog warns that adding a hidden partition may replace an existing one.
    claims: Vec<usize>,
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

    /// Same ranges as `VaultStore.readParams`, for a hidden slot's KDF fields.
    fn slot_params(&self, slot: usize) -> Result<(u32, u32, u32), CoreError> {
        let m = Self::req_int(&self.header, &slot_field(slot, "m"))?;
        let t = Self::req_int(&self.header, &slot_field(slot, "t"))?;
        let p = Self::req_int(&self.header, &slot_field(slot, "p"))?;
        if !(8192..=262_144).contains(&m) || !(1..=10).contains(&t) || !(1..=8).contains(&p) {
            return Err(CoreError::UnsupportedParams(format!(
                "unsupported hidden partition parameters m={m} t={t} p={p}"
            )));
        }
        Ok((m as u32, t as u32, p as u32))
    }

    /// GCM context of the decoy entry-list blob (dv-aware, mirrors `VaultStore.loadData`).
    fn aad_decoy_data(&self) -> Result<Vec<u8>, CoreError> {
        if Self::opt_int(&self.header, "dv", 1) >= 3 {
            let vid = self.vault_id_or_empty()?;
            let rev = Self::opt_int(&self.header, "rev", 0);
            Ok(aad_data_v3(&vid, rev))
        } else {
            Ok(aad_data_legacy())
        }
    }

    /// GCM context of a hidden slot's entry-list blob (revision of the slot's last
    /// write; same string the v4 hidden layer used).
    fn aad_slot_data(&self, slot: usize) -> Result<Vec<u8>, CoreError> {
        let vid = self.vault_id_or_empty()?;
        let rev = Self::opt_int(&self.header, &slot_field(slot, "rev"), 0);
        Ok(format!("ironvault:v4:hdata:{vid}:{rev}").into_bytes())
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

    /// Decrypts one entry-list blob (`data` or `hdata`) with the given vault key and
    /// strips storage padding. Returns the plaintext JSON array text.
    fn open_data_blob(&self, dek: &[u8], field: &str, aad: &[u8]) -> Result<String, LoadFail> {
        let Some(data_b64) = self.header.get(field).and_then(Value::as_str) else {
            return Ok("[]".to_string());
        };
        // Kotlin would crash on corrupt base64 here; we report a damaged file instead.
        let blob = b64d(data_b64).map_err(|_| LoadFail::Auth)?;
        let plain = crypto::aead_open(dek, &blob, aad).map_err(|_| LoadFail::Auth)?;
        let json = strip_padding(&plain).map_err(|_| LoadFail::Auth)?;
        let text = String::from_utf8(json.to_vec())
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

    /// Derives the decoy KEK and unwraps the vault key. `None` = wrong password/Secret Key.
    fn check_decoy_wrap(
        &self,
        password: &str,
        secret_key: Option<&[u8]>,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, CoreError> {
        let (m, t, p) = self.params()?;
        let use_sk = self.header.get("sk").and_then(Value::as_i64).unwrap_or(0) == 1;
        if use_sk && secret_key.is_none() {
            return Ok(None);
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
        Ok(crypto::aead_open(&kek[..], &wrap, &aad)
            .ok()
            .map(|d| Zeroizing::new(d.to_vec())))
    }

    /// True when the header carries the slot's key material (real or filler).
    fn slot_exists(&self, slot: usize) -> bool {
        self.header.contains_key(&slot_field(slot, "wrap"))
    }

    /// Derives a hidden slot's KEK and unwraps the slot's vault key. `None` = wrong
    /// password or the slot does not exist (which a wrong password cannot tell
    /// apart). A slot shares the header's `sk` flag: the same Secret Key is mixed
    /// with EACH partition's own password.
    fn check_slot_wrap(
        &self,
        slot: usize,
        password: &str,
        secret_key: Option<&[u8]>,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, CoreError> {
        if !self.slot_exists(slot) {
            return Ok(None);
        }
        let use_sk = self.header.get("sk").and_then(Value::as_i64).unwrap_or(0) == 1;
        if use_sk && secret_key.is_none() {
            return Ok(None);
        }
        let (m, t, p) = self.slot_params(slot)?;
        let salt = b64d(Self::req_str(&self.header, &slot_field(slot, "salt"))?)?;
        let wrap = b64d(Self::req_str(&self.header, &slot_field(slot, "wrap"))?)?;
        let kek = Self::derive_kek(
            password,
            &salt,
            m,
            t,
            p,
            if use_sk { secret_key } else { None },
        )?;
        let vid = self.vault_id_or_empty()?;
        let aad = aad_wrap_v3(m, t, p, &vid);
        Ok(crypto::aead_open(&kek[..], &wrap, &aad)
            .ok()
            .map(|d| Zeroizing::new(d.to_vec())))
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
        // Dropping the LockedBuf munlocks the pages and wipes the key bytes.
        self.dek = None;
        self.data = None;
        self.partition = Partition::Decoy;
        // claims survive lock/unlock: they describe THIS file for this session
    }

    /// Opens a hidden slot with an already-unwrapped key.
    fn open_slot(&mut self, slot: usize, dek: Zeroizing<Vec<u8>>) -> Result<bool, CoreError> {
        let aad = self.aad_slot_data(slot)?;
        match self.open_data_blob(&dek, &slot_field(slot, "data"), &aad) {
            Ok(s) => {
                self.data = Some(Zeroizing::new(s));
                self.dek = Some(LockedBuf::from_vec(dek.to_vec()));
                self.partition = Partition::Slot(slot);
                Ok(true)
            }
            Err(LoadFail::Auth) => Ok(false),
            Err(LoadFail::Json(msg)) => Err(CoreError::Json(msg)),
        }
    }

    /// Unlocks ONE layer: the decoy partition first, then - for multi-layer vaults -
    /// the hidden slots in order. Wrong passwords return false for every layer
    /// identically (a filler slot fails exactly like a real one).
    fn unlock(&mut self, password: &str, secret_key: Option<&[u8]>) -> Result<bool, CoreError> {
        self.partition = Partition::Decoy;
        let dek = match self.check_decoy_wrap(password, secret_key)? {
            Some(d) => d,
            None => {
                // decoy refused the password: try the hidden slots in order
                for slot in 1..=SLOT_COUNT {
                    if let Some(hdek) = self.check_slot_wrap(slot, password, secret_key)? {
                        if self.open_slot(slot, hdek)? {
                            return Ok(true);
                        }
                    }
                }
                return Ok(false);
            }
        };
        let aad = match self.aad_decoy_data() {
            Ok(a) => a,
            // dv3 blob without a vault id: the Kotlin loadData reports this as a
            // refused unlock, not as an error - keep that behaviour
            Err(_) => return Ok(false),
        };
        match self.open_data_blob(&dek, "data", &aad) {
            Ok(s) => {
                self.data = Some(Zeroizing::new(s));
                self.dek = Some(LockedBuf::from_vec(dek.to_vec()));
                Ok(true)
            }
            Err(LoadFail::Auth) => Ok(false),
            Err(LoadFail::Json(msg)) => Err(CoreError::Json(msg)),
        }
    }

    /// Verifies a master password WITHOUT unlocking. While the vault is open this
    /// checks the ACTIVE partition's password; locked, it accepts any layer.
    fn verify_password(
        &self,
        password: &str,
        secret_key: Option<&[u8]>,
    ) -> Result<bool, CoreError> {
        if self.dek.is_some() {
            if let Partition::Slot(slot) = self.partition {
                return self
                    .check_slot_wrap(slot, password, secret_key)
                    .map(|o| o.is_some());
            }
        }
        if self.check_decoy_wrap(password, secret_key)?.is_some() {
            return Ok(true);
        }
        if self.dek.is_none() {
            for slot in 1..=SLOT_COUNT {
                if self.check_slot_wrap(slot, password, secret_key)?.is_some() {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    /// Unlocks with the raw vault key (biometric / YubiKey flows). Tries the decoy
    /// blob first, then each slot's blob - whichever the key belongs to opens.
    fn unlock_with_dek(&mut self, dek: &[u8]) -> Result<bool, CoreError> {
        if dek.len() != KEY_LEN {
            return Err(CoreError::InvalidInput(format!(
                "vault key must be {KEY_LEN} bytes"
            )));
        }
        self.partition = Partition::Decoy;
        let aad = match self.aad_decoy_data() {
            Ok(a) => a,
            Err(_) => return Ok(false), // same refusal semantics as the Kotlin path
        };
        match self.open_data_blob(dek, "data", &aad) {
            Ok(entries) => {
                self.data = Some(Zeroizing::new(entries));
                self.dek = Some(LockedBuf::from_vec(dek.to_vec()));
                return Ok(true);
            }
            Err(LoadFail::Auth) => {}
            Err(LoadFail::Json(msg)) => return Err(CoreError::Json(msg)),
        }
        for slot in 1..=SLOT_COUNT {
            if self.slot_exists(slot) {
                let zdek = Zeroizing::new(dek.to_vec());
                if self.open_slot(slot, zdek)? {
                    return Ok(true);
                }
            }
        }
        Ok(false)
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
            .map(|d| d.as_slice().to_vec())
            .ok_or_else(|| CoreError::Locked("vault is locked".to_string()))
    }

    /// Fills a hidden slot with FILLER: a random key wrap plus a random data blob,
    /// both sealed under a throwaway key that is destroyed immediately. The fields
    /// (salt, params, wrap, data, dv, rev) are structurally identical to a real
    /// slot's, and no password ever opens it - the file therefore cannot reveal
    /// whether a slot is filler or a real hidden partition.
    fn fill_slot(&mut self, slot: usize) -> Result<(), CoreError> {
        let vid = self.ensure_vault_id()?;
        let salt = self.random_salt()?;
        // mimic the decoy's current Argon2 settings: params in the file look uniform
        let (m, t, p) = self.params()?;
        let mut throwaway = vec![0u8; KEY_LEN];
        self.fill_random(&mut throwaway)?;
        let mut dek_b = vec![0u8; KEY_LEN];
        self.fill_random(&mut dek_b)?;
        let throwaway = Zeroizing::new(throwaway);
        let dek_b = Zeroizing::new(dek_b);
        let nonce = self.random_nonce()?;
        let wrap = crypto::aead_seal(
            &throwaway[..],
            &nonce,
            &dek_b[..],
            &aad_wrap_v3(m, t, p, &vid),
        )?;
        // the slot's rev mimics the decoy's (a filler written at creation time);
        // a burned slot keeps its own history of writes, which is equally normal
        let rev = Self::opt_int(&self.header, "rev", 0);
        self.header
            .insert(slot_field(slot, "salt"), Value::String(b64(&salt)));
        self.header.insert(slot_field(slot, "m"), json!(m));
        self.header.insert(slot_field(slot, "t"), json!(t));
        self.header.insert(slot_field(slot, "p"), json!(p));
        self.header
            .insert(slot_field(slot, "wrap"), Value::String(b64(&wrap)));
        self.header.insert(slot_field(slot, "dv"), json!(4));
        self.header.insert(slot_field(slot, "rev"), json!(rev));
        // random blob the size of an empty entry list ("[]" + its 16 KiB bucket),
        // sealed under the throwaway key: no password ever opens it
        let body = if self.test_rng.is_some() {
            16usize
        } else {
            padded_len(2)
        };
        let mut plain = vec![0u8; body];
        self.fill_random(&mut plain)?;
        let nonce2 = self.random_nonce()?;
        let data = crypto::aead_seal(&throwaway[..], &nonce2, &plain, &self.aad_slot_data(slot)?)?;
        plain.zeroize();
        self.header
            .insert(slot_field(slot, "data"), Value::String(b64(&data)));
        Ok(())
    }

    /// Brings the header to the v5 slot layout: both slots present, `pv` = 2.
    /// Old files upgrade here, on their next save: a v4 single-layer vault gains two
    /// filler slots, a v4 `pv:1` vault (real hidden layer in slot 1) gains one filler
    /// in slot 2. Fillers are indistinguishable from real slots, so after the first
    /// save no file reveals whether a hidden partition exists.
    fn ensure_slots(&mut self) -> Result<(), CoreError> {
        if Self::opt_int(&self.header, "pv", 0) >= 2 {
            for slot in 1..=SLOT_COUNT {
                if !self.slot_exists(slot) {
                    self.fill_slot(slot)?;
                }
            }
            return Ok(());
        }
        if self.header.contains_key("hwrap") {
            // v4 multi-layer: the legacy hidden layer IS slot 1
            self.claims = vec![1];
        }
        for slot in 1..=SLOT_COUNT {
            if !self.slot_exists(slot) {
                self.fill_slot(slot)?;
            }
        }
        self.header.insert("pv".into(), json!(2));
        Ok(())
    }

    /// Re-encrypts the ACTIVE partition's entry list under its key and returns the
    /// new file text. The decoy layer bumps `rev` and re-seals `data`; a hidden slot
    /// bumps its own rev and re-seals its data (leaving the decoy blob, which only
    /// the decoy key can re-seal, untouched). Every save also brings the header to
    /// the v5 slot layout (see `ensure_slots`). Both plaintexts are padded to a fixed
    /// size bucket first. Test-DRBG builds keep the historical unpadded format: the
    /// committed cross fixture pins those exact bytes.
    fn seal_file(&mut self) -> Result<String, CoreError> {
        self.ensure_vault_id()?;
        self.ensure_slots()?;
        let active_slot = match self.partition {
            Partition::Slot(i) if self.slot_exists(i) => Some(i),
            _ => None,
        };
        if let Some(slot) = active_slot {
            let rev = Self::opt_int(&self.header, &slot_field(slot, "rev"), 0) + 1;
            self.header.insert(slot_field(slot, "rev"), json!(rev));
            self.header.insert(slot_field(slot, "dv"), json!(4));
        } else {
            let rev = Self::opt_int(&self.header, "rev", 0) + 1;
            self.header.insert("rev".into(), json!(rev));
            self.header.insert("dv".into(), json!(3));
        }
        let (field, aad) = match active_slot {
            Some(slot) => (slot_field(slot, "data"), self.aad_slot_data(slot)?),
            None => ("data".to_string(), self.aad_decoy_data()?),
        };
        // Random material is drawn BEFORE the key/data borrows so the mutable RNG
        // access never overlaps them.
        let nonce = self.random_nonce()?;
        let plain_len = self
            .data
            .as_ref()
            .ok_or_else(|| CoreError::Locked("no loaded data".to_string()))?
            .len();
        let mut noise = Vec::new();
        if self.test_rng.is_none() {
            noise = vec![0u8; padded_len(plain_len) - plain_len - 4];
            self.fill_random(&mut noise)?;
        }
        let dek = self
            .dek
            .as_ref()
            .ok_or_else(|| CoreError::Locked("vault is locked".to_string()))?;
        let plain = self
            .data
            .as_ref()
            .ok_or_else(|| CoreError::Locked("no loaded data".to_string()))?;
        let blob = if noise.is_empty() {
            crypto::aead_seal(dek.as_slice(), &nonce, plain.as_bytes(), &aad)?
        } else {
            let mut padded = Vec::with_capacity(4 + plain.len() + noise.len());
            padded.extend_from_slice(&(plain.len() as u32).to_be_bytes());
            padded.extend_from_slice(plain.as_bytes());
            padded.extend_from_slice(&noise);
            crypto::aead_seal(dek.as_slice(), &nonce, &padded, &aad)?
        };
        self.header.insert(field, Value::String(b64(&blob)));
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
        let mut new_dek_bytes = vec![0u8; KEY_LEN];
        self.fill_random(&mut new_dek_bytes)?;
        let new_dek = LockedBuf::from_vec(new_dek_bytes);
        let nonce = self.random_nonce()?;
        let active_slot = match self.partition {
            Partition::Slot(i) if self.header.contains_key(&slot_field(i, "wrap")) => Some(i),
            _ => None,
        };
        let wrap = crypto::aead_seal(
            &kek[..],
            &nonce,
            new_dek.as_slice(),
            &aad_wrap_v3(m, t, p, &vid),
        )?;
        if let Some(slot) = active_slot {
            // rotate the HIDDEN slot's key and password
            self.header
                .insert(slot_field(slot, "salt"), Value::String(b64(&salt)));
            self.header.insert(slot_field(slot, "m"), json!(m));
            self.header.insert(slot_field(slot, "t"), json!(t));
            self.header.insert(slot_field(slot, "p"), json!(p));
            self.header
                .insert(slot_field(slot, "wrap"), Value::String(b64(&wrap)));
        } else {
            // rotate the DECOY partition's key and password (Secret Key mode, v3 wrap)
            self.header.insert("v".into(), json!(2));
            self.header.insert("sk".into(), json!(1));
            self.header.insert("wv".into(), json!(3));
            self.header.insert("salt".into(), Value::String(b64(&salt)));
            self.header.insert("m".into(), json!(m));
            self.header.insert("t".into(), json!(t));
            self.header.insert("p".into(), json!(p));
            self.header.insert("wrap".into(), Value::String(b64(&wrap)));
            drop_bio_fields(&mut self.header);
        }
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
        let active_slot = match self.partition {
            Partition::Slot(i) if self.header.contains_key(&slot_field(i, "wrap")) => Some(i),
            _ => None,
        };
        if let Some(slot) = active_slot {
            // re-wrap the hidden slot's vault key under the new Argon2 settings
            let use_sk = self.header.get("sk").and_then(Value::as_i64).unwrap_or(0) == 1;
            if use_sk && secret_key.is_none() {
                return Ok(None);
            }
            let sk = if use_sk { secret_key } else { None };
            let (m0, t0, p0) = self.slot_params(slot)?;
            let salt0 = b64d(Self::req_str(&self.header, &slot_field(slot, "salt"))?)?;
            let wrap0 = b64d(Self::req_str(&self.header, &slot_field(slot, "wrap"))?)?;
            let kek0 = Self::derive_kek(password, &salt0, m0, t0, p0, sk)?;
            let vid0 = self.vault_id_or_empty()?;
            if crypto::aead_open(&kek0[..], &wrap0, &aad_wrap_v3(m0, t0, p0, &vid0)).is_err() {
                return Ok(None);
            }
            let salt = self.random_salt()?;
            let (m, t, p) = Self::params_for(maximum);
            let vid = self.ensure_vault_id()?;
            let kek = Self::derive_kek(password, &salt, m, t, p, sk)?;
            let nonce = self.random_nonce()?;
            let dek = self
                .dek
                .as_ref()
                .ok_or_else(|| CoreError::Locked("vault is locked".to_string()))?;
            let wrap = crypto::aead_seal(
                &kek[..],
                &nonce,
                dek.as_slice(),
                &aad_wrap_v3(m, t, p, &vid),
            )?;
            self.header
                .insert(slot_field(slot, "salt"), Value::String(b64(&salt)));
            self.header.insert(slot_field(slot, "m"), json!(m));
            self.header.insert(slot_field(slot, "t"), json!(t));
            self.header.insert(slot_field(slot, "p"), json!(p));
            self.header
                .insert(slot_field(slot, "wrap"), Value::String(b64(&wrap)));
            return Ok(Some(Value::Object(self.header.clone()).to_string()));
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
        let wrap = crypto::aead_seal(
            &kek[..],
            &nonce,
            dek.as_slice(),
            &aad_wrap_v3(m, t, p, &vid),
        )?;
        self.header.insert("wv".into(), json!(3));
        self.header.insert("salt".into(), Value::String(b64(&salt)));
        self.header.insert("m".into(), json!(m));
        self.header.insert("t".into(), json!(t));
        self.header.insert("p".into(), json!(p));
        self.header.insert("wrap".into(), Value::String(b64(&wrap)));
        Ok(Some(Value::Object(self.header.clone()).to_string()))
    }

    /// Creates a hidden partition: claims the next free hidden slot (slot 1, then
    /// slot 2 - what this session has already claimed it remembers in memory) and
    /// replaces its filler with real, independent key material: a SECOND key wrap
    /// plus an empty hidden entry list. Needs the vault unlocked on the DECOY
    /// partition - the decoy blob is re-sealed (rev bump + padding) in the same
    /// write. The dialog MUST warn that a hidden partition the user has created in
    /// an earlier session cannot be detected here and would be replaced by this
    /// claim (the file is built so that even the app cannot tell filler from a real
    /// slot - that is the whole point).
    fn create_hidden_partition(
        &mut self,
        password: &str,
        secret_key: &[u8],
        maximum: bool,
    ) -> Result<String, CoreError> {
        if self.dek.is_none() {
            return Err(CoreError::Locked("vault is locked".to_string()));
        }
        if self.partition != Partition::Decoy {
            return Err(CoreError::InvalidInput(
                "unlock the standard partition first".to_string(),
            ));
        }
        // bring the file to the v5 slot layout first (fills missing slots)
        self.ensure_slots()?;
        let slot = (1..=SLOT_COUNT)
            .find(|s| !self.claims.contains(s))
            .ok_or_else(|| {
                CoreError::InvalidInput(
                    "all hidden slots are already in use in this session".to_string(),
                )
            })?;
        let (m, t, p) = Self::params_for(maximum);
        let salt = self.random_salt()?;
        let vid = self.ensure_vault_id()?;
        let kek = Self::derive_kek(password, &salt, m, t, p, Some(secret_key))?;
        let mut dek_b_bytes = vec![0u8; KEY_LEN];
        self.fill_random(&mut dek_b_bytes)?;
        let dek_b = LockedBuf::from_vec(dek_b_bytes);
        let nonce = self.random_nonce()?;
        let slot_wrap = crypto::aead_seal(
            &kek[..],
            &nonce,
            dek_b.as_slice(),
            &aad_wrap_v3(m, t, p, &vid),
        )?;
        let rev = Self::opt_int(&self.header, "rev", 0);
        self.header
            .insert(slot_field(slot, "salt"), Value::String(b64(&salt)));
        self.header.insert(slot_field(slot, "m"), json!(m));
        self.header.insert(slot_field(slot, "t"), json!(t));
        self.header.insert(slot_field(slot, "p"), json!(p));
        self.header
            .insert(slot_field(slot, "wrap"), Value::String(b64(&slot_wrap)));
        self.header.insert(slot_field(slot, "dv"), json!(4));
        self.header.insert(slot_field(slot, "rev"), json!(rev));
        let aad = format!("ironvault:v4:hdata:{vid}:{rev}").into_bytes();
        let nonce2 = self.random_nonce()?;
        // pad the fresh, empty hidden list like every later hidden save
        let empty_len = 2usize; // "[]"
        let mut noise = vec![0u8; padded_len(empty_len) - empty_len - 4];
        self.fill_random(&mut noise)?;
        let mut padded = Vec::with_capacity(4 + empty_len + noise.len());
        padded.extend_from_slice(&(empty_len as u32).to_be_bytes());
        padded.extend_from_slice(b"[]");
        padded.extend_from_slice(&noise);
        let slot_data = crypto::aead_seal(dek_b.as_slice(), &nonce2, &padded, &aad)?;
        self.header
            .insert(slot_field(slot, "data"), Value::String(b64(&slot_data)));
        self.header.insert("pv".into(), json!(2));
        self.claims.push(slot);
        // re-seal the decoy partition in the same write (bumps rev, adds padding)
        self.seal_file()
    }

    /// Removes a hidden partition.
    ///  - From a DECOY session on a legacy `pv:1` file: the v4 behavior - the whole
    ///    hidden layer (and its key material) is dropped, leaving a single-layer vault.
    ///  - From a DECOY session on a v5 `pv:2` file: refused. The file deliberately
    ///    does not reveal which slots are real, so the decoy session cannot know what
    ///    it would be destroying.
    ///  - From a HIDDEN session: replaces THIS session's own slot with fresh filler
    ///    (indistinguishable from a never-used slot), locks the vault and returns the
    ///    header text. The decoy partition and its entries are untouched.
    fn remove_hidden_partition(&mut self) -> Result<String, CoreError> {
        match self.partition {
            Partition::Slot(slot) => {
                if !self.header.contains_key(&slot_field(slot, "wrap")) {
                    return Err(CoreError::InvalidInput("no hidden partition".to_string()));
                }
                // refill THIS slot with filler; the active key no longer opens it
                self.fill_slot(slot)?;
                self.claims.retain(|&s| s != slot);
                self.lock();
                Ok(Value::Object(self.header.clone()).to_string())
            }
            Partition::Decoy => {
                if !self.header.contains_key("hwrap") {
                    return Err(CoreError::InvalidInput("no hidden partition".to_string()));
                }
                if Self::opt_int(&self.header, "pv", 0) >= 2 {
                    return Err(CoreError::InvalidInput(
                        "open the hidden partition and remove it from there".to_string(),
                    ));
                }
                for k in [
                    "pv", "hsalt", "hm", "ht", "hp", "hwrap", "hdata", "hdv", "hrev",
                ] {
                    self.header.remove(k);
                }
                self.claims.clear();
                self.partition = Partition::Decoy;
                Ok(Value::Object(self.header.clone()).to_string())
            }
        }
    }

    // ---- burn code (coercion-resistant destruction of the hidden layers) ----

    /// Sets (or replaces) the burn code. Needs the vault unlocked on the DECOY
    /// partition. The burn code is independent of the Secret Key, must NOT match any
    /// existing password, and never opens anything: typed at the lock screen it
    /// silently re-fills both hidden slots with fresh filler and reports an ordinary
    /// wrong password.
    fn set_burn_code(
        &mut self,
        password: &str,
        secret_key: Option<&[u8]>,
    ) -> Result<String, CoreError> {
        if self.dek.is_none() {
            return Err(CoreError::Locked("vault is locked".to_string()));
        }
        if self.partition != Partition::Decoy {
            return Err(CoreError::InvalidInput(
                "unlock the standard partition first".to_string(),
            ));
        }
        // the burn code must not match the master password or any slot password;
        // the caller passes the SAME Secret Key it unlocks with, so Secret-Key-mode
        // layers can be tested too (the tag itself stays Secret-Key free)
        let opens = self.check_decoy_wrap(password, secret_key)?.is_some()
            || (1..=SLOT_COUNT).any(|s| {
                self.check_slot_wrap(s, password, secret_key)
                    .ok()
                    .flatten()
                    .is_some()
            });
        if opens {
            return Err(CoreError::InvalidInput(
                "the burn code must differ from every existing password".to_string(),
            ));
        }
        let (m, t, p) = self.params()?;
        let salt = self.random_salt()?;
        let vid = self.ensure_vault_id()?;
        let kek = Self::derive_kek(password, &salt, m, t, p, None)?;
        let nonce = self.random_nonce()?;
        let tag = crypto::aead_seal(&kek[..], &nonce, BURN_MARKER, &aad_wrap_v3(m, t, p, &vid))?;
        self.header
            .insert("bsalt".into(), Value::String(b64(&salt)));
        self.header.insert("bm".into(), json!(m));
        self.header.insert("bt".into(), json!(t));
        self.header.insert("bp".into(), json!(p));
        self.header.insert("bwrap".into(), Value::String(b64(&tag)));
        Ok(Value::Object(self.header.clone()).to_string())
    }

    /// Removes the burn code. Needs the vault unlocked on the DECOY partition.
    fn remove_burn_code(&mut self) -> Result<String, CoreError> {
        if self.dek.is_none() {
            return Err(CoreError::Locked("vault is locked".to_string()));
        }
        for k in ["bsalt", "bm", "bt", "bp", "bwrap"] {
            self.header.remove(k);
        }
        Ok(Value::Object(self.header.clone()).to_string())
    }

    /// Attempts the burn from the LOCKED state (the app calls this after a failed
    /// unlock). Returns one of:
    ///   - "opens_layer": the password DOES open the vault - the caller unlocks
    ///     normally instead; never burn on a master-password typo.
    ///   - "burned": the burn code matched; both hidden slots were re-filled with
    ///     fresh filler, the decoy partition is untouched. The caller persists
    ///     `header_json()` and reports an ordinary wrong password.
    ///   - "no_match": neither an unlock password nor the burn code - the caller
    ///     reports an ordinary wrong password. The three results are not
    ///     distinguishable from the outside of the app.
    fn burn_from_locked(
        &mut self,
        password: &str,
        secret_key: Option<&[u8]>,
    ) -> Result<String, CoreError> {
        if self.dek.is_some() {
            return Err(CoreError::InvalidInput(
                "lock the vault before attempting a burn".to_string(),
            ));
        }
        // never burn a password that actually opens something. The caller passes the
        // Secret Key it tried to unlock with, so Secret-Key-mode layers can be tested
        // here; WITHOUT a Secret Key this check is best-effort only (the app skips
        // the burn attempt entirely in that situation).
        if self.check_decoy_wrap(password, secret_key)?.is_some() {
            return Ok("opens_layer".to_string());
        }
        for slot in 1..=SLOT_COUNT {
            if self.check_slot_wrap(slot, password, secret_key)?.is_some() {
                return Ok("opens_layer".to_string());
            }
        }
        let Some(tag_b64) = self.header.get("bwrap").and_then(Value::as_str) else {
            return Ok("no_match".to_string());
        };
        let (m, t, p) = match (
            Self::opt_int(&self.header, "bm", 0),
            Self::opt_int(&self.header, "bt", 0),
            Self::opt_int(&self.header, "bp", 0),
        ) {
            (m, t, p) if m > 0 && t > 0 && p > 0 => (m as u32, t as u32, p as u32),
            _ => return Ok("no_match".to_string()),
        };
        let salt = b64d(Self::req_str(&self.header, "bsalt")?)?;
        let tag = b64d(tag_b64)?;
        let kek = Self::derive_kek(password, &salt, m, t, p, None)?;
        let vid = self.vault_id_or_empty()?;
        let plain = match crypto::aead_open(&kek[..], &tag, &aad_wrap_v3(m, t, p, &vid)) {
            Ok(p) => p,
            Err(_) => return Ok("no_match".to_string()),
        };
        // constant-time marker comparison (subtle) - never give timing hints on
        // secret-derived bytes
        let matched = bool::from(plain.as_slice().ct_eq(BURN_MARKER));
        if !matched {
            return Ok("no_match".to_string());
        }
        // BURN: fresh filler into every hidden slot; decoy entries, password and
        // the burn code itself stay. The write looks like any other save.
        self.ensure_slots()?;
        for slot in 1..=SLOT_COUNT {
            self.fill_slot(slot)?;
        }
        self.claims.clear();
        Ok("burned".to_string())
    }

    // ---- field-level access (passwords never leave the core in bulk) ----

    /// Parses the decrypted entry list held in this instance.
    fn parsed_entries(&self) -> Result<Value, CoreError> {
        let text = self
            .data
            .as_ref()
            .ok_or_else(|| CoreError::Locked("vault is locked".to_string()))?;
        let v: Value = serde_json::from_str(text)
            .map_err(|e| CoreError::Json(format!("entries are not valid JSON: {e}")))?;
        if !v.is_array() {
            return Err(CoreError::Json("entries are not a JSON array".to_string()));
        }
        Ok(v)
    }

    /// The entry list with every secret value stripped to markers - the safe
    /// metadata copy the app holds in memory for its lists and searches.
    fn entries_meta_json(&self) -> Result<String, CoreError> {
        let v = self.parsed_entries()?;
        let arr = v.as_array().expect("checked array");
        let out: Vec<Value> = arr.iter().map(strip_entry_secrets).collect();
        Ok(Value::Array(out).to_string())
    }

    /// ONE full entry (all fields, secrets included) for the editor / export.
    fn entry_full_json(&self, id: &str) -> Result<String, CoreError> {
        let v = self.parsed_entries()?;
        let arr = v.as_array().expect("checked array");
        match arr
            .iter()
            .find(|e| e.get("id").and_then(Value::as_str) == Some(id))
        {
            Some(e) => Ok(e.to_string()),
            None => Err(CoreError::InvalidInput(format!("no entry '{id}'"))),
        }
    }

    /// Decrypts exactly ONE field of ONE entry, at the moment the UI displays it.
    /// `field` is one of "password", "totpSecret", "notes", "passkeyPkcs8",
    /// "cf:<customFieldId>" or "attachment:<attachmentId>".
    fn reveal_field(&self, id: &str, field: &str) -> Result<Option<String>, CoreError> {
        let v = self.parsed_entries()?;
        let arr = v.as_array().expect("checked array");
        let Some(e) = arr
            .iter()
            .find(|e| e.get("id").and_then(Value::as_str) == Some(id))
        else {
            return Ok(None);
        };
        if matches!(field, "password" | "totpSecret" | "notes") {
            return Ok(e.get(field).and_then(Value::as_str).map(str::to_owned));
        }
        if field == "passkeyPkcs8" {
            return Ok(e
                .get("passkey")
                .and_then(|p| p.get("privateKeyPkcs8"))
                .and_then(Value::as_str)
                .map(str::to_owned));
        }
        if let Some(rest) = field.strip_prefix("cf:") {
            if let Some(cfs) = e.get("cfields").and_then(Value::as_array) {
                for f in cfs {
                    if f.get("id").and_then(Value::as_str) == Some(rest) {
                        return Ok(f.get("value").and_then(Value::as_str).map(str::to_owned));
                    }
                }
            }
            return Ok(None);
        }
        if let Some(rest) = field.strip_prefix("attachment:") {
            if let Some(atts) = e.get("attachments").and_then(Value::as_array) {
                for a in atts {
                    if a.get("id").and_then(Value::as_str) == Some(rest) {
                        return Ok(a.get("data").and_then(Value::as_str).map(str::to_owned));
                    }
                }
            }
            return Ok(None);
        }
        Err(CoreError::InvalidInput(format!("unknown field '{field}'")))
    }

    /// Bulk write with secret inheritance: entries the app knows keep their
    /// metadata, stripped secret fields are re-inherited from the stored copies,
    /// and entries missing from the incoming list are deleted (same semantics as
    /// the old wholesale `set_entries_json`, minus the secret loss).
    fn merge_entries_json(&mut self, json: String) -> Result<(), CoreError> {
        let incoming: Value = serde_json::from_str(&json)
            .map_err(|e| CoreError::InvalidInput(format!("entries are not valid JSON: {e}")))?;
        let Some(in_arr) = incoming.as_array() else {
            return Err(CoreError::InvalidInput(
                "entries must be a JSON array".to_string(),
            ));
        };
        let stored = self.parsed_entries()?;
        let s_arr = stored.as_array().expect("checked array");
        let mut out: Vec<Value> = Vec::with_capacity(in_arr.len());
        for inc in in_arr {
            let merged = match inc.get("id").and_then(Value::as_str) {
                Some(id) => match s_arr
                    .iter()
                    .find(|s| s.get("id").and_then(Value::as_str) == Some(id))
                {
                    Some(st) => merge_entry_secrets(st, inc),
                    None => inc.clone(),
                },
                None => inc.clone(),
            };
            out.push(merged);
        }
        self.data = Some(Zeroizing::new(Value::Array(out).to_string()));
        Ok(())
    }

    /// Wholesale replacement of ONE entry (the editor path, which fetched the full
    /// entry first and may therefore also clear secrets).
    fn upsert_entry_full(&mut self, json: String) -> Result<(), CoreError> {
        let e: Value = serde_json::from_str(&json)
            .map_err(|e| CoreError::InvalidInput(format!("entry is not valid JSON: {e}")))?;
        if !e.is_object() {
            return Err(CoreError::InvalidInput(
                "entry must be a JSON object".to_string(),
            ));
        }
        let Some(id) = e.get("id").and_then(Value::as_str).map(str::to_owned) else {
            return Err(CoreError::InvalidInput("entry has no id".to_string()));
        };
        let mut v = self.parsed_entries()?;
        let arr = v.as_array_mut().expect("checked array");
        match arr
            .iter()
            .position(|x| x.get("id").and_then(Value::as_str) == Some(id.as_str()))
        {
            Some(i) => arr[i] = e,
            None => arr.push(e),
        }
        self.data = Some(Zeroizing::new(v.to_string()));
        Ok(())
    }

    /// Core-side history restore: the stored history keeps the OLD secret values,
    /// which the metadata-only app copy must never see in bulk.
    fn restore_history(&mut self, id: &str, time: i64) -> Result<bool, CoreError> {
        let mut v = self.parsed_entries()?;
        {
            let arr = v.as_array_mut().expect("checked array");
            let Some(e) = arr
                .iter_mut()
                .find(|e| e.get("id").and_then(Value::as_str) == Some(id))
            else {
                return Ok(false);
            };
            let Some(hist) = e.get("history").and_then(Value::as_array).cloned() else {
                return Ok(false);
            };
            let Some(item) = hist
                .iter()
                .find(|h| h.get("time").and_then(Value::as_i64) == Some(time))
                .cloned()
            else {
                return Ok(false);
            };
            // snapshot the current version first (same as the Kotlin flow)
            let snapshot = history_item_of(e, now_ms());
            apply_history_item(e, &item);
            let mut new_hist = vec![snapshot];
            new_hist.extend(
                hist.into_iter()
                    .filter(|h| h.get("time").and_then(Value::as_i64) != Some(time)),
            );
            new_hist.truncate(10); // VaultStore.HISTORY_PER_ENTRY
            if let Some(eo) = e.as_object_mut() {
                eo.insert("history".into(), Value::Array(new_hist));
            }
        }
        self.data = Some(Zeroizing::new(v.to_string()));
        Ok(true)
    }

    /// Core-side history clear.
    fn clear_history(&mut self, id: &str) -> Result<bool, CoreError> {
        let mut v = self.parsed_entries()?;
        let mut found = false;
        {
            let arr = v.as_array_mut().expect("checked array");
            if let Some(e) = arr
                .iter_mut()
                .find(|e| e.get("id").and_then(Value::as_str) == Some(id))
            {
                found = true;
                if let Some(eo) = e.as_object_mut() {
                    eo.insert("history".into(), Value::Array(Vec::new()));
                }
            }
        }
        if found {
            self.data = Some(Zeroizing::new(v.to_string()));
        }
        Ok(found)
    }

    /// `{ entryId: totpSecret }` for the active partition - the one narrow bulk
    /// read the authenticator UI/widget needs while the vault is open.
    fn totp_secrets_json(&self) -> Result<String, CoreError> {
        let v = self.parsed_entries()?;
        let arr = v.as_array().expect("checked array");
        let mut m = Map::new();
        for e in arr {
            if let (Some(id), Some(sec)) = (
                e.get("id").and_then(Value::as_str),
                e.get("totpSecret").and_then(Value::as_str),
            ) {
                if !sec.is_empty() {
                    m.insert(id.to_string(), json!(sec));
                }
            }
        }
        Ok(Value::Object(m).to_string())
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
        self.claims.clear();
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
                partition: Partition::Decoy,
                claims: Vec::new(),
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

    /// Creates a brand-new vault with EVERYTHING in native code: the Argon2id KEK
    /// derivation, the random vault key and its wrap never cross the FFI, so the
    /// master password and the key material exist only inside this process's Rust
    /// memory (the key is mlock'ed, see hardening.rs). Call `sealFile` right after
    /// and persist the returned header.
    #[uniffi::constructor]
    pub fn create_new(
        password: String,
        secret_key: Vec<u8>,
        maximum: bool,
    ) -> Result<Self, CoreError> {
        let password = Zeroizing::new(password);
        let secret_key = Zeroizing::new(secret_key);
        let (m, t, p) = VaultInner::params_for(maximum);
        let mut salt = [0u8; 16];
        rng::fill(&mut salt)?;
        let mut dek_bytes = vec![0u8; KEY_LEN];
        rng::fill(&mut dek_bytes)?;
        let mut vid_bytes = [0u8; 16];
        rng::fill(&mut vid_bytes)?;
        let vid = b64(&vid_bytes);
        let kek = VaultInner::derive_kek(&password, &salt, m, t, p, Some(secret_key.as_slice()))?;
        let mut nonce = [0u8; NONCE_LEN];
        rng::fill(&mut nonce)?;
        let wrap = crypto::aead_seal(&kek[..], &nonce, &dek_bytes, &aad_wrap_v3(m, t, p, &vid))?;
        let mut header = Map::new();
        header.insert("v".into(), json!(2));
        header.insert("sk".into(), json!(1));
        header.insert("vid".into(), Value::String(vid));
        header.insert("wv".into(), json!(3));
        header.insert("rev".into(), json!(0));
        header.insert("salt".into(), Value::String(b64(&salt)));
        header.insert("m".into(), json!(m));
        header.insert("t".into(), json!(t));
        header.insert("p".into(), json!(p));
        header.insert("wrap".into(), Value::String(b64(&wrap)));
        let vault = Self {
            inner: Mutex::new(VaultInner {
                header,
                dek: Some(LockedBuf::from_vec(dek_bytes)),
                data: Some(Zeroizing::new("[]".to_string())),
                partition: Partition::Decoy,
                claims: Vec::new(),
                test_rng: None,
            }),
        };
        // v5 slot layout from birth: both hidden slots exist as filler from the first
        // seal, so a fresh vault file never reveals that it has no hidden partition.
        vault.with(|i| i.ensure_slots())?;
        Ok(vault)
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

    // ---- multi-layer (decoy + hidden slots) partitions ----

    /// The decryption layer currently open: "decoy" or "hidden". A vault without a
    /// hidden partition reports "decoy" (and also does while locked).
    pub fn active_partition(&self) -> String {
        self.with_plain(|i| match i.partition {
            Partition::Decoy => "decoy".to_string(),
            Partition::Slot(_) => "hidden".to_string(),
        })
    }

    /// Which hidden slot is currently open: -1 = decoy, otherwise 1 or 2. Lets the
    /// app manage a slot ("remove THIS hidden partition") without the file ever
    /// storing which slots are real.
    pub fn active_slot_index(&self) -> i64 {
        self.with_plain(|i| match i.partition {
            Partition::Decoy => -1,
            Partition::Slot(slot) => slot as i64,
        })
    }

    /// True when this vault file carries hidden-slot key material (`hwrap` / `h2wrap`
    /// present). Since v5 vaults ALWAYS carry both slots (fillers included), this is
    /// about the format, not about whether a real hidden partition exists - the file
    /// deliberately cannot answer that question.
    pub fn has_hidden_partition(&self) -> bool {
        self.with_plain(|i| i.header.contains_key("hwrap") || i.header.contains_key("h2wrap"))
    }

    /// The slot-layout version of this file: 0 = single-layer v4 (no hidden slots),
    /// 1 = legacy v4 multi-layer (ONE hidden layer in the `h*` fields), 2 = the v5
    /// slot layout (both slots always present, fillers included). Lets the app's
    /// settings UI offer the right management actions for the file it actually has.
    pub fn slots_version(&self) -> i64 {
        self.with_plain(|i| VaultInner::opt_int(&i.header, "pv", 0))
    }

    /// True when the file carries a burn code (the caller also needs it for the
    /// lock-screen flow).
    pub fn has_burn_code(&self) -> bool {
        self.with_plain(|i| i.header.contains_key("bwrap"))
    }

    /// Sets (or replaces) the burn code; needs the vault unlocked on the decoy
    /// partition, with the SAME Secret Key the unlock uses (so the "must differ from
    /// every existing password" check can see Secret-Key-mode layers). Returns the
    /// header text the app must persist.
    pub fn set_burn_code(
        &self,
        password: String,
        secret_key: Option<Vec<u8>>,
    ) -> Result<String, CoreError> {
        let password = Zeroizing::new(password);
        let secret_key = secret_key.map(Zeroizing::new);
        self.with(|i| i.set_burn_code(&password, secret_key.as_ref().map(|z| z.as_slice())))
    }

    /// Removes the burn code. Returns the header text the app must persist.
    pub fn remove_burn_code(&self) -> Result<String, CoreError> {
        self.with(|i| i.remove_burn_code())
    }

    /// Attempts the burn from the LOCKED state (the app calls this after a failed
    /// unlock, passing the SAME Secret Key it tried): "burned" (persist header_json,
    /// report an ordinary wrong password), "opens_layer" (the password unlocks
    /// normally), or "no_match" (ordinary wrong password).
    pub fn burn_from_locked(
        &self,
        password: String,
        secret_key: Option<Vec<u8>>,
    ) -> Result<String, CoreError> {
        let password = Zeroizing::new(password);
        let secret_key = secret_key.map(Zeroizing::new);
        self.with(|i| i.burn_from_locked(&password, secret_key.as_ref().map(|z| z.as_slice())))
    }

    /// Creates the hidden partition (see the module docs). Needs the vault unlocked
    /// on the decoy partition; returns the header text the app must persist.
    pub fn create_hidden_partition(
        &self,
        password: String,
        secret_key: Vec<u8>,
        maximum: bool,
    ) -> Result<String, CoreError> {
        let password = Zeroizing::new(password);
        let secret_key = Zeroizing::new(secret_key);
        self.with(|i| i.create_hidden_partition(&password, &secret_key, maximum))
    }

    /// Removes the hidden partition again. Needs the vault unlocked on the decoy
    /// partition; returns the header text the app must persist.
    pub fn remove_hidden_partition(&self) -> Result<String, CoreError> {
        self.with(|i| i.remove_hidden_partition())
    }

    // ---- field-level reads (never load every entry as text) ----

    /// The active partition's entry list with every secret value stripped to
    /// markers (`pwSet` / `totpSet` / masked custom fields). The app parses THIS
    /// into its UI objects - passwords, TOTP seeds, passkey private keys and hidden
    /// custom-field values never sit on the JVM heap in bulk.
    pub fn entries_meta_json(&self) -> Result<String, CoreError> {
        self.with(|i| i.entries_meta_json())
    }

    /// ONE full entry (all secrets included) for the editor or an explicit export.
    pub fn entry_full_json(&self, id: String) -> Result<String, CoreError> {
        self.with(|i| i.entry_full_json(&id))
    }

    /// ONE secret field of ONE entry, decrypted at the moment the UI reveals it:
    /// "password", "totpSecret", "notes", "passkeyPkcs8", "cf:<customFieldId>" or
    /// "attachment:<attachmentId>". Null when the entry (or field) is absent.
    pub fn reveal_field(&self, id: String, field: String) -> Result<Option<String>, CoreError> {
        self.with(|i| i.reveal_field(&id, &field))
    }

    /// Bulk write with secret inheritance (the metadata-only save path). Entries
    /// missing from the incoming list are deleted, exactly like the old wholesale
    /// setEntriesJson - but stripped secrets are re-inherited from the stored copy
    /// instead of being wiped.
    pub fn merge_entries_json(&self, json: String) -> Result<(), CoreError> {
        self.with(|i| i.merge_entries_json(json))
    }

    /// Wholesale replacement of ONE entry (editor save, which fetched the full
    /// entry first and may therefore also clear secrets).
    pub fn upsert_entry_full(&self, json: String) -> Result<(), CoreError> {
        self.with(|i| i.upsert_entry_full(json))
    }

    /// Restores an entry from its stored history (core-side, so the old secret
    /// values never pass through the app). Returns false when the entry or the
    /// snapshot is gone. The caller must persist via `sealFile`.
    pub fn restore_history(&self, id: String, time: i64) -> Result<bool, CoreError> {
        self.with(|i| i.restore_history(&id, time))
    }

    /// Clears an entry's stored history. Returns false when the entry is gone.
    /// The caller must persist via `sealFile`.
    pub fn clear_history(&self, id: String) -> Result<bool, CoreError> {
        self.with(|i| i.clear_history(&id))
    }

    /// `{ entryId: totpSecret }` for the active partition - the one narrow bulk
    /// read the authenticator rows and the home-screen widget need while the
    /// vault is open. Never includes passwords or other secrets.
    pub fn totp_secrets_json(&self) -> Result<String, CoreError> {
        self.with(|i| i.totp_secrets_json())
    }
}
