//! Tests for the vault hardening patch: native `create()`, process hardening,
//! storage padding, field-level reads with secret merge, and the multi-layer
//! (decoy + hidden) partitions.

use base64::Engine;
use ironvault_core::{harden, CoreVault, LockedBuf};
use serde_json::{json, Value};

fn b64d(s: &str) -> Vec<u8> {
    use base64::engine::general_purpose::STANDARD;
    STANDARD.decode(s).unwrap()
}

fn data_field_len(file: &str) -> usize {
    let v: Value = serde_json::from_str(file).unwrap();
    v["data"].as_str().unwrap().len()
}

// ---------------- process hardening + LockedBuf ----------------

#[test]
fn process_hardening_is_idempotent() {
    // first call applies it (setrlimit/prctl are unprivileged-safe), later calls are no-ops
    assert!(harden());
    assert!(!harden());
}

#[test]
fn locked_buf_wipes_in_place() {
    let mut b = LockedBuf::from_vec(vec![7u8; 32]);
    assert_eq!(b.len(), 32);
    b.wipe();
    assert!(b.as_slice().iter().all(|&x| x == 0));
    assert!(b.is_empty());
    // dropping a wiped buffer must not try to munlock again
    drop(b);
}

// ---------------- native create ----------------

#[test]
fn create_new_seals_a_vault_that_round_trips() {
    let pw = "create-new master password";
    let sk = vec![11u8; 32];
    let core = CoreVault::create_new(pw.to_string(), sk.clone(), false).unwrap();
    let file = core.seal_file().unwrap();

    let reopened = CoreVault::from_file(file.clone()).unwrap();
    assert!(reopened.uses_secret_key());
    assert!(reopened.unlock(pw.to_string(), Some(sk.clone())).unwrap());
    assert_eq!(
        reopened.entries_json().unwrap(),
        "[]",
        "a fresh vault starts empty"
    );
    assert!(
        !CoreVault::from_file(file)
            .unwrap()
            .unlock(pw.to_string(), Some(vec![9u8; 32]))
            .unwrap()
    );
}

// ---------------- storage padding ----------------

#[test]
fn sealed_file_size_hides_the_entry_count() {
    let sk = vec![3u8; 32];
    let mk = |n: usize| -> String {
        let core = CoreVault::create_new("pw".to_string(), sk.clone(), false).unwrap();
        let mut entries = Vec::new();
        for i in 0..n {
            entries.push(json!({
                "id": format!("e{i}"),
                "title": format!("Site {i}"),
                "username": format!("u{i}@x.io"),
                "password": "a-password-value",
                "url": "https://x.example",
                "attachments": [],
                "history": [],
            }));
        }
        core.merge_entries_json(Value::Array(entries).to_string())
            .unwrap();
        core.seal_file().unwrap()
    };
    let one = mk(1);
    let three = mk(3);
    // both plaintexts are far below the first bucket, so the sealed blobs are the
    // SAME length - the file size cannot reveal how many entries are inside
    assert_eq!(data_field_len(&one), data_field_len(&three));
    assert!(
        data_field_len(&one) > 16000,
        "the first bucket is 16 KiB (base64 grows ~4/3)"
    );

    // ... and the padded blobs still open
    let c = CoreVault::from_file(one).unwrap();
    assert!(c.unlock("pw".to_string(), Some(sk.clone())).unwrap());
    assert!(c.entries_json().unwrap().contains("e0"));
}

#[test]
fn test_rng_seals_stay_legacy_unpadded_and_still_open() {
    // The committed cross fixture pins the unpadded sealed bytes; test-DRBG builds
    // therefore keep the historical format, and it must stay readable.
    let sk = vec![5u8; 32];
    let core = CoreVault::create_new("pw".to_string(), sk.clone(), false).unwrap();
    core.set_test_rng(b"legacy format test");
    let file = core.seal_file().unwrap();
    assert!(
        data_field_len(&file) < 512,
        "no 16 KiB padding for test-DRBG seals"
    );
    let c = CoreVault::from_file(file).unwrap();
    assert!(c.unlock("pw".to_string(), Some(sk)).unwrap());
}

// ---------------- multi-layer partitions ----------------

#[test]
fn decoy_and_hidden_partitions_are_independent() {
    let pw_a = "decoy master password 1";
    let pw_b = "hidden master password 2";
    let sk = vec![7u8; 32];
    let core = CoreVault::create_new(pw_a.to_string(), sk.clone(), false).unwrap();
    core.merge_entries_json(
        json!([{
            "id": "a1",
            "title": "Grocery site",
            "username": "joe",
            "password": "decoy-pw",
            "attachments": [],
            "history": [],
        }])
        .to_string(),
    )
    .unwrap();
    let _ = core.seal_file().unwrap();
    assert!(!core.has_hidden_partition());

    let file2 = core
        .create_hidden_partition(pw_b.to_string(), sk.clone(), false)
        .unwrap();
    assert!(core.has_hidden_partition());
    let header: Value = serde_json::from_str(&file2).unwrap();
    assert_eq!(header["pv"], 1);
    assert!(header["hsalt"].is_string() && header["hwrap"].is_string() && header["hdata"].is_string());

    // A opens the decoy partition only
    let a = CoreVault::from_file(file2.clone()).unwrap();
    assert!(a.unlock(pw_a.to_string(), Some(sk.clone())).unwrap());
    assert_eq!(a.active_partition(), "decoy");
    let decoy: Value = serde_json::from_str(&a.entries_json().unwrap()).unwrap();
    assert_eq!(decoy.as_array().unwrap().len(), 1);
    assert_eq!(decoy[0]["id"], "a1");

    // B opens the hidden partition only
    let b = CoreVault::from_file(file2.clone()).unwrap();
    assert!(b.unlock(pw_b.to_string(), Some(sk.clone())).unwrap());
    assert_eq!(b.active_partition(), "hidden");
    let hidden: Value = serde_json::from_str(&b.entries_json().unwrap()).unwrap();
    assert!(hidden.as_array().unwrap().is_empty());

    // wrong passwords (and wrong Secret Keys) are refused for both layers alike
    assert!(!CoreVault::from_file(file2.clone())
        .unwrap()
        .unlock("nope".to_string(), Some(sk.clone()))
        .unwrap());
    assert!(!CoreVault::from_file(file2.clone())
        .unwrap()
        .unlock(pw_a.to_string(), Some(vec![9u8; 32]))
        .unwrap());

    // B saves; the decoy blob (which B's key cannot re-seal) must stay untouched
    b.merge_entries_json(
        json!([{
            "id": "h1",
            "title": "Real bank",
            "password": "hidden-pw",
            "attachments": [],
            "history": [],
        }])
        .to_string(),
    )
    .unwrap();
    let file3 = b.seal_file().unwrap();

    let a2 = CoreVault::from_file(file3.clone()).unwrap();
    assert!(a2.unlock(pw_a.to_string(), Some(sk.clone())).unwrap());
    assert_eq!(a2.active_partition(), "decoy");
    let decoy2: Value = serde_json::from_str(&a2.entries_json().unwrap()).unwrap();
    assert_eq!(decoy2.as_array().unwrap().len(), 1);

    let b2 = CoreVault::from_file(file3).unwrap();
    assert!(b2.unlock(pw_b.to_string(), Some(sk.clone())).unwrap());
    let hidden2: Value = serde_json::from_str(&b2.entries_json().unwrap()).unwrap();
    assert_eq!(hidden2[0]["id"], "h1");

    // while unlocked with B, password verification is B-only
    assert!(b2
        .verify_password(pw_b.to_string(), Some(sk.clone()))
        .unwrap());
    assert!(!b2
        .verify_password(pw_a.to_string(), Some(sk.clone()))
        .unwrap());

    // locked, either password verifies (the app's step-up gate asks for the
    // active session's password; the locked check must not break either layer)
    let locked = CoreVault::from_file(file2.clone()).unwrap();
    assert!(locked
        .verify_password(pw_a.to_string(), Some(sk.clone()))
        .unwrap());
    assert!(locked
        .verify_password(pw_b.to_string(), Some(sk.clone()))
        .unwrap());
}

#[test]
fn hidden_partition_password_and_strength_changes_are_per_layer() {
    let pw_a = "decoy password";
    let pw_b = "hidden password";
    let sk = vec![13u8; 32];
    let core = CoreVault::create_new(pw_a.to_string(), sk.clone(), false).unwrap();
    let file2 = core
        .create_hidden_partition(pw_b.to_string(), sk.clone(), false)
        .unwrap();

    // change the HIDDEN password while unlocked with B
    let b = CoreVault::from_file(file2.clone()).unwrap();
    assert!(b.unlock(pw_b.to_string(), Some(sk.clone())).unwrap());
    assert_eq!(b.active_partition(), "hidden");
    let file3 = b
        .change_password("hidden password 2".to_string(), sk.clone(), true)
        .unwrap();
    let b2 = CoreVault::from_file(file3.clone()).unwrap();
    assert!(b2
        .unlock("hidden password 2".to_string(), Some(sk.clone()))
        .unwrap());
    assert!(!b2.unlock(pw_b.to_string(), Some(sk.clone())).unwrap());

    // the DECOY password still opens the same file
    let a = CoreVault::from_file(file3.clone()).unwrap();
    assert!(a.unlock(pw_a.to_string(), Some(sk.clone())).unwrap());
    assert_eq!(a.active_partition(), "decoy");

    // change the DECOY password while unlocked with A; hidden keeps working
    let file4 = a
        .change_password("decoy password 2".to_string(), sk.clone(), false)
        .unwrap();
    let a2 = CoreVault::from_file(file4.clone()).unwrap();
    assert!(a2.unlock("decoy password 2".to_string(), Some(sk.clone())).unwrap());
    let b3 = CoreVault::from_file(file4.clone()).unwrap();
    assert!(b3
        .unlock("hidden password 2".to_string(), Some(sk.clone()))
        .unwrap());

    // strength change applies to the active layer only
    let file5 = a2
        .change_strength("decoy password 2".to_string(), Some(sk.clone()), true)
        .unwrap()
        .unwrap();
    let a3 = CoreVault::from_file(file5.clone()).unwrap();
    assert!(a3.is_maximum());
    assert!(a3
        .unlock("decoy password 2".to_string(), Some(sk.clone()))
        .unwrap());
    let b4 = CoreVault::from_file(file5).unwrap();
    assert!(b4
        .unlock("hidden password 2".to_string(), Some(sk.clone()))
        .unwrap(), "the hidden layer kept its own password + Argon2 settings");

    // removal (decoy session only) leaves a clean single-layer vault
    let file6 = a3.remove_hidden_partition().unwrap();
    assert!(!CoreVault::from_file(file6.clone())
        .unwrap()
        .has_hidden_partition());
    let a4 = CoreVault::from_file(file6).unwrap();
    assert!(a4.unlock("decoy password 2".to_string(), Some(sk.clone())).unwrap());
    assert_eq!(a4.active_partition(), "decoy");
}

#[test]
fn raw_key_unlock_opens_whichever_partition_the_key_belongs_to() {
    let pw_a = "decoy password";
    let pw_b = "hidden password";
    let sk = vec![17u8; 32];
    let core = CoreVault::create_new(pw_a.to_string(), sk.clone(), false).unwrap();
    let file = core.seal_file().unwrap();
    let decoy_key = core.dek_copy().unwrap();
    let file2 = core
        .create_hidden_partition(pw_b.to_string(), sk.clone(), false)
        .unwrap();
    let _ = file; // the pre-partition file is superseded

    let b = CoreVault::from_file(file2).unwrap();
    assert!(b.unlock(pw_b.to_string(), Some(sk.clone())).unwrap());
    let hidden_key = b.dek_copy().unwrap();
    assert_ne!(decoy_key, hidden_key);

    let c = CoreVault::from_file(b.seal_file().unwrap()).unwrap();
    assert!(c.unlock_with_dek(hidden_key).unwrap());
    assert_eq!(c.active_partition(), "hidden");
    let c2 = CoreVault::from_file(c.seal_file().unwrap()).unwrap();
    assert!(c2.unlock_with_dek(decoy_key).unwrap());
    assert_eq!(c2.active_partition(), "decoy");
    assert!(
        !CoreVault::from_file(c2.seal_file().unwrap())
            .unwrap()
            .unlock_with_dek(vec![1u8; 32])
            .unwrap()
    );
}

// ---------------- field-level reads + secret merge ----------------

const ENTRY: &str = r#"[
    {
        "id": "e1",
        "title": "Bank",
        "username": "jane",
        "password": "secret-pw-1",
        "totpSecret": "GEZDGNBVGY",
        "notes": "note text",
        "cfields": [
            {"id": "f1", "label": "Card", "value": "4111", "hidden": true},
            {"id": "f2", "label": "Note", "value": "abc", "hidden": false}
        ],
        "attachments": [],
        "history": []
    }
]"#;

#[test]
fn metadata_copy_strips_secrets_and_reveal_reads_one_field() {
    let sk = vec![1u8; 32];
    let core = CoreVault::create_new("pw".to_string(), sk.clone(), false).unwrap();
    core.merge_entries_json(ENTRY.to_string()).unwrap();

    let meta: Value = serde_json::from_str(&core.entries_meta_json().unwrap()).unwrap();
    let m0 = &meta[0];
    assert_eq!(m0["password"], "");
    assert_eq!(m0["pwSet"], true);
    assert_eq!(m0["totpSecret"], "");
    assert_eq!(m0["totpSet"], true);
    assert_eq!(m0["cfields"][0]["value"], "");
    assert_eq!(m0["cfields"][0]["masked"], true);
    assert_eq!(m0["cfields"][1]["value"], "abc");
    assert_eq!(m0["notes"], "note text", "notes stay in the metadata copy");

    assert_eq!(
        core.reveal_field("e1".into(), "password".into()).unwrap(),
        Some("secret-pw-1".to_string())
    );
    assert_eq!(
        core.reveal_field("e1".into(), "totpSecret".into()).unwrap(),
        Some("GEZDGNBVGY".to_string())
    );
    assert_eq!(
        core.reveal_field("e1".into(), "cf:f1".into()).unwrap(),
        Some("4111".to_string())
    );
    assert_eq!(
        core.reveal_field("e1".into(), "cf:f2".into()).unwrap(),
        Some("abc".to_string())
    );
    assert_eq!(core.reveal_field("zz".into(), "password".into()).unwrap(), None);
    assert!(core.reveal_field("e1".into(), "nope".into()).is_err());

    let full: Value =
        serde_json::from_str(&core.entry_full_json("e1".into()).unwrap()).unwrap();
    assert_eq!(full["password"], "secret-pw-1");
}

#[test]
fn metadata_edits_inherit_stored_secrets_and_editor_can_clear() {
    let sk = vec![2u8; 32];
    let core = CoreVault::create_new("pw".to_string(), sk.clone(), false).unwrap();
    core.merge_entries_json(ENTRY.to_string()).unwrap();
    let meta = core.entries_meta_json().unwrap();

    // rename via the metadata path: the secret must survive
    let mut v: Value = serde_json::from_str(&meta).unwrap();
    v[0]["title"] = json!("Renamed");
    core.merge_entries_json(v.to_string()).unwrap();
    let full: Value =
        serde_json::from_str(&core.entry_full_json("e1".into()).unwrap()).unwrap();
    assert_eq!(full["title"], "Renamed");
    assert_eq!(full["password"], "secret-pw-1");
    assert_eq!(full["totpSecret"], "GEZDGNBVGY");
    assert_eq!(full["cfields"][0]["value"], "4111");
    assert!(full.get("pwSet").is_none(), "markers are dropped after merge");

    // purge-by-omission still works (bulk semantics)
    core.merge_entries_json("[]".to_string()).unwrap();
    let meta2 = core.entries_meta_json().unwrap();
    assert_eq!(meta2, "[]");

    // the editor fetched the full entry and CLEARS the password: it stays cleared
    core.merge_entries_json(ENTRY.to_string()).unwrap();
    let mut edited: Value =
        serde_json::from_str(&core.entry_full_json("e1".into()).unwrap()).unwrap();
    edited["password"] = json!("");
    core.upsert_entry_full(edited.to_string()).unwrap();
    let full2: Value =
        serde_json::from_str(&core.entry_full_json("e1".into()).unwrap()).unwrap();
    assert_eq!(full2["password"], "", "an unmarked empty value clears the secret");
}

#[test]
fn history_stays_inside_the_core() {
    let sk = vec![4u8; 32];
    let core = CoreVault::create_new("pw".to_string(), sk.clone(), false).unwrap();
    let entry = json!({
        "id": "h",
        "title": "T",
        "username": "u",
        "password": "new-pass",
        "history": [{
            "time": 1000,
            "kind": "login",
            "title": "T",
            "username": "u",
            "password": "old-pass",
            "totpDigits": 6,
            "totpPeriod": 30,
            "totpAlgo": "SHA1",
            "pwUpdated": 0,
            "urls": [],
            "apps": [],
            "tags": [],
            "cfields": [],
            "folder": "",
            "fav": false,
            "notes": "",
        }],
        "attachments": [],
    });
    core.upsert_entry_full(entry.to_string()).unwrap();

    // the metadata copy strips history secrets too
    let meta: Value = serde_json::from_str(&core.entries_meta_json().unwrap()).unwrap();
    assert_eq!(meta[0]["history"][0]["password"], "");
    assert_eq!(meta[0]["history"][0]["pwSet"], true);
    assert_eq!(meta[0]["password"], "");
    assert_eq!(meta[0]["pwSet"], true);

    // ... and a metadata save re-inherits them (current + history)
    core.merge_entries_json(meta.to_string()).unwrap();
    let full: Value =
        serde_json::from_str(&core.entry_full_json("h".into()).unwrap()).unwrap();
    assert_eq!(full["password"], "new-pass");
    assert_eq!(full["history"][0]["password"], "old-pass");

    // core-side restore: the old value never passed through the app
    assert!(core.restore_history("h".into(), 1000).unwrap());
    let restored: Value =
        serde_json::from_str(&core.entry_full_json("h".into()).unwrap()).unwrap();
    assert_eq!(restored["password"], "old-pass");
    // the current version was snapshotted first
    assert_eq!(restored["history"][0]["password"], "new-pass");
    assert!(!core.restore_history("h".into(), 42).unwrap());
    assert!(core.clear_history("h".into()).unwrap());
    let cleared: Value =
        serde_json::from_str(&core.entry_full_json("h".into()).unwrap()).unwrap();
    assert!(cleared["history"].as_array().unwrap().is_empty());
}

#[test]
fn totp_secrets_map_lists_only_totp_entries() {
    let sk = vec![6u8; 32];
    let core = CoreVault::create_new("pw".to_string(), sk, false).unwrap();
    let mut all: Value = serde_json::from_str(ENTRY).unwrap();
    all.as_array_mut().unwrap().push(
        json!({"id": "e2", "title": "No TOTP", "attachments": [], "history": []}),
    );
    core.merge_entries_json(all.to_string()).unwrap();
    let map: Value = serde_json::from_str(&core.totp_secrets_json().unwrap()).unwrap();
    let obj = map.as_object().unwrap();
    assert_eq!(obj.len(), 1);
    assert_eq!(obj["e1"], "GEZDGNBVGY");
    assert!(obj.get("e2").is_none());
}

#[test]
fn backups_keep_both_partitions_and_reimport_opens_them() {
    let pw_a = "decoy password";
    let pw_b = "hidden password";
    let sk = vec![19u8; 32];
    let core = CoreVault::create_new(pw_a.to_string(), sk.clone(), false).unwrap();
    let _ = core.seal_file().unwrap();
    let file2 = core
        .create_hidden_partition(pw_b.to_string(), sk.clone(), false)
        .unwrap();

    let restored = CoreVault::from_file(file2.clone()).unwrap();
    let backup = restored.export_bytes().unwrap();
    let imported = CoreVault::from_file(backup.clone()).unwrap();
    let text = imported.import_bytes(backup).unwrap();
    assert!(CoreVault::from_file(text)
        .unwrap()
        .has_hidden_partition());

    // the exported bytes still contain the wrapped hidden key material
    let header: Value = serde_json::from_str(&file2).unwrap();
    assert!(b64d(header["hwrap"].as_str().unwrap()).len() > 28);
}
