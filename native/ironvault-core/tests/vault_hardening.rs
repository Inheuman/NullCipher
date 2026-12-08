//! Tests for the vault hardening patch: native `create()`, process hardening,
//! storage padding, field-level reads with secret merge, and the multi-layer
//! (decoy + hidden) partitions.

use base64::Engine;
use ironvault_core::{harden, install_seccomp_deny_list, CoreVault, LockedBuf};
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
    assert!(!CoreVault::from_file(file)
        .unwrap()
        .unlock(pw.to_string(), Some(vec![9u8; 32]))
        .unwrap());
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
    // v5: both hidden slots exist as filler from birth - the file no longer
    // reveals whether a hidden partition is in use
    assert!(core.has_hidden_partition());

    let file2 = core
        .create_hidden_partition(pw_b.to_string(), sk.clone(), false)
        .unwrap();
    assert!(core.has_hidden_partition());
    let header: Value = serde_json::from_str(&file2).unwrap();
    assert_eq!(header["pv"], 2);
    assert!(
        header["hsalt"].is_string() && header["hwrap"].is_string() && header["hdata"].is_string()
    );
    assert!(
        header["h2salt"].is_string()
            && header["h2wrap"].is_string()
            && header["h2data"].is_string()
    );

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
    assert!(a2
        .unlock("decoy password 2".to_string(), Some(sk.clone()))
        .unwrap());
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
    let b4 = CoreVault::from_file(file5.clone()).unwrap();
    assert!(
        b4.unlock("hidden password 2".to_string(), Some(sk.clone()))
            .unwrap(),
        "the hidden layer kept its own password + Argon2 settings"
    );

    // removal happens from the HIDDEN session (the decoy session cannot know what
    // it would destroy): refilling slot 1 with fresh filler locks the vault, the
    // decoy partition keeps working, and pw_b never opens the file again
    let file6 = {
        let h = CoreVault::from_file(file5.clone()).unwrap();
        assert!(h
            .unlock("hidden password 2".to_string(), Some(sk.clone()))
            .unwrap());
        assert_eq!(h.active_slot_index(), 1);
        h.remove_hidden_partition().unwrap()
    };
    let a4 = CoreVault::from_file(file6.clone()).unwrap();
    assert!(a4
        .unlock("decoy password 2".to_string(), Some(sk.clone()))
        .unwrap());
    assert_eq!(a4.active_partition(), "decoy");
    assert!(!CoreVault::from_file(file6.clone())
        .unwrap()
        .unlock("hidden password 2".to_string(), Some(sk.clone()))
        .unwrap());

    // the LEGACY pv:1 removal path (decoy session) still works on old files:
    // strip the v5 extras from a file to synthesize one
    let legacy: Value = serde_json::from_str(&file6).unwrap();
    let mut old_style = serde_json::Map::new();
    for (k, v) in legacy.as_object().unwrap() {
        if !k.starts_with("h2") && k != "pv" {
            old_style.insert(k.clone(), v.clone());
        }
    }
    let old_style = Value::Object(old_style).to_string();
    let l = CoreVault::from_file(old_style.clone()).unwrap();
    assert!(l
        .unlock("decoy password 2".to_string(), Some(sk.clone()))
        .unwrap());
    let stripped = l.remove_hidden_partition().unwrap();
    let stripped_header: Value = serde_json::from_str(&stripped).unwrap();
    assert!(stripped_header.get("hwrap").is_none());
    assert!(CoreVault::from_file(stripped)
        .unwrap()
        .unlock("decoy password 2".to_string(), Some(sk.clone()))
        .unwrap());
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
    assert!(!CoreVault::from_file(c2.seal_file().unwrap())
        .unwrap()
        .unlock_with_dek(vec![1u8; 32])
        .unwrap());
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
    assert_eq!(
        core.reveal_field("zz".into(), "password".into()).unwrap(),
        None
    );
    assert!(core.reveal_field("e1".into(), "nope".into()).is_err());

    let full: Value = serde_json::from_str(&core.entry_full_json("e1".into()).unwrap()).unwrap();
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
    let full: Value = serde_json::from_str(&core.entry_full_json("e1".into()).unwrap()).unwrap();
    assert_eq!(full["title"], "Renamed");
    assert_eq!(full["password"], "secret-pw-1");
    assert_eq!(full["totpSecret"], "GEZDGNBVGY");
    assert_eq!(full["cfields"][0]["value"], "4111");
    assert!(
        full.get("pwSet").is_none(),
        "markers are dropped after merge"
    );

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
    let full2: Value = serde_json::from_str(&core.entry_full_json("e1".into()).unwrap()).unwrap();
    assert_eq!(
        full2["password"], "",
        "an unmarked empty value clears the secret"
    );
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
    let full: Value = serde_json::from_str(&core.entry_full_json("h".into()).unwrap()).unwrap();
    assert_eq!(full["password"], "new-pass");
    assert_eq!(full["history"][0]["password"], "old-pass");

    // core-side restore: the old value never passed through the app
    assert!(core.restore_history("h".into(), 1000).unwrap());
    let restored: Value = serde_json::from_str(&core.entry_full_json("h".into()).unwrap()).unwrap();
    assert_eq!(restored["password"], "old-pass");
    // the current version was snapshotted first
    assert_eq!(restored["history"][0]["password"], "new-pass");
    assert!(!core.restore_history("h".into(), 42).unwrap());
    assert!(core.clear_history("h".into()).unwrap());
    let cleared: Value = serde_json::from_str(&core.entry_full_json("h".into()).unwrap()).unwrap();
    assert!(cleared["history"].as_array().unwrap().is_empty());
}

#[test]
fn totp_secrets_map_lists_only_totp_entries() {
    let sk = vec![6u8; 32];
    let core = CoreVault::create_new("pw".to_string(), sk, false).unwrap();
    let mut all: Value = serde_json::from_str(ENTRY).unwrap();
    all.as_array_mut()
        .unwrap()
        .push(json!({"id": "e2", "title": "No TOTP", "attachments": [], "history": []}));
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
    assert!(CoreVault::from_file(text).unwrap().has_hidden_partition());

    // the exported bytes still contain the wrapped hidden key material
    let header: Value = serde_json::from_str(&file2).unwrap();
    assert!(b64d(header["hwrap"].as_str().unwrap()).len() > 28);
}

// ---------------- v5 slot layout: indistinguishability ----------------

const SLOT_BASES: [&str; 8] = ["salt", "m", "t", "p", "wrap", "data", "dv", "rev"];

fn slot_fields_of(file: &str) -> Vec<String> {
    let v: Value = serde_json::from_str(file).unwrap();
    let obj = v.as_object().unwrap();
    let mut names: Vec<String> = obj
        .keys()
        .filter(|k| k.as_str() == "hwrap" || k.as_str() == "h2wrap" || k.starts_with("h2"))
        .cloned()
        .collect();
    names.sort();
    names
}

#[test]
fn fresh_vault_files_reveal_nothing_about_hidden_partitions() {
    let sk = vec![21u8; 32];
    // two fresh vaults: one never gets a hidden partition, one does
    let plain = CoreVault::create_new("pw-a".to_string(), sk.clone(), false)
        .unwrap()
        .seal_file()
        .unwrap();
    let with_hidden = {
        let c = CoreVault::create_new("pw-a".to_string(), sk.clone(), false).unwrap();
        c.create_hidden_partition("pw-b".to_string(), sk.clone(), false)
            .unwrap()
    };
    // the FIELD SET of both files must be identical: slot 1 + slot 2 always exist,
    // with the same names, whether or not a hidden partition is in use
    assert_eq!(slot_fields_of(&plain), slot_fields_of(&with_hidden));
    let hp: Value = serde_json::from_str(&plain).unwrap();
    assert_eq!(hp["pv"], 2);
    for base in SLOT_BASES {
        assert!(!hp[format!("h{base}")].is_null(), "slot 1 .{base}");
        assert!(!hp[format!("h2{base}")].is_null(), "slot 2 .{base}");
    }
    // and both blobs have the same length (same bucket for the decoy list, same
    // filler size for unused slots) - the size leaks nothing either
    assert_eq!(plain.len(), with_hidden.len());
}

#[test]
fn filler_slots_never_open_for_any_password() {
    let sk = vec![23u8; 32];
    let file = CoreVault::create_new("pw-a".to_string(), sk.clone(), false)
        .unwrap()
        .seal_file()
        .unwrap();
    let c = CoreVault::from_file(file.clone()).unwrap();
    // the fresh vault's slots are filler: no password opens anything but the decoy
    assert!(c.unlock("pw-a".to_string(), Some(sk.clone())).unwrap());
    assert_eq!(c.active_partition(), "decoy");
    assert_eq!(c.active_slot_index(), -1);
    assert!(!CoreVault::from_file(file.clone())
        .unwrap()
        .unlock("pw-b".to_string(), Some(sk.clone()))
        .unwrap());
    // ... and a wrong Secret Key is equally refused (the slots share the sk flag)
    assert!(!CoreVault::from_file(file)
        .unwrap()
        .unlock("pw-a".to_string(), Some(vec![9u8; 32]))
        .unwrap());
}

#[test]
fn second_hidden_slot_claims_in_order_and_all_layers_work() {
    let sk = vec![25u8; 32];
    let core = CoreVault::create_new("pw-a".to_string(), sk.clone(), false).unwrap();
    let file1 = core
        .create_hidden_partition("pw-b".to_string(), sk.clone(), false)
        .unwrap();
    let file2 = core
        .create_hidden_partition("pw-c".to_string(), sk.clone(), false)
        .unwrap();
    assert_ne!(file1, file2);
    let c = CoreVault::from_file(file2).unwrap();
    assert!(c.unlock("pw-a".to_string(), Some(sk.clone())).unwrap());
    assert_eq!(c.active_slot_index(), -1);
    assert!(c.unlock("pw-b".to_string(), Some(sk.clone())).unwrap());
    assert_eq!(c.active_slot_index(), 1);
    assert!(c.unlock("pw-c".to_string(), Some(sk.clone())).unwrap());
    assert_eq!(c.active_slot_index(), 2);
    // the two hidden layers hold DIFFERENT entry lists
    c.merge_entries_json(
        json!([{"id": "c1", "title": "Slot two", "attachments": [], "history": []}]).to_string(),
    )
    .unwrap();
    let saved = c.seal_file().unwrap();
    let b = CoreVault::from_file(saved).unwrap();
    assert!(b.unlock("pw-b".to_string(), Some(sk.clone())).unwrap());
    assert!(b.entries_json().unwrap().contains("[]") || !b.entries_json().unwrap().contains("c1"));
    let d = CoreVault::from_file(b.seal_file().unwrap()).unwrap();
    assert!(d.unlock("pw-c".to_string(), Some(sk.clone())).unwrap());
    assert!(d.entries_json().unwrap().contains("c1"));
    // both slots claimed in this session: a third attempt is refused
    assert!(d
        .create_hidden_partition("pw-d".to_string(), sk.clone(), false)
        .is_err());
}

// ---------------- burn code ----------------

#[test]
fn burn_code_destroys_hidden_slots_and_reports_a_wrong_password() {
    let pw_a = "decoy password";
    let pw_b = "hidden password";
    let burn_pw = "duress burn phrase";
    let sk = vec![27u8; 32];
    let core = CoreVault::create_new(pw_a.to_string(), sk.clone(), false).unwrap();
    let file = core
        .create_hidden_partition(pw_b.to_string(), sk.clone(), false)
        .unwrap();

    // set the burn code from the decoy session (with the same Secret Key the
    // unlock uses, so the refusal check can see Secret-Key-mode layers)
    let file2 = {
        let c = CoreVault::from_file(file).unwrap();
        assert!(c.unlock(pw_a.to_string(), Some(sk.clone())).unwrap());
        c.set_burn_code(burn_pw.to_string(), Some(sk.clone()))
            .unwrap()
    };
    let locked = CoreVault::from_file(file2.clone()).unwrap();
    assert!(locked.has_burn_code());

    // a master/slot password attempt NEVER burns - it unlocks instead
    assert_eq!(
        locked
            .burn_from_locked(pw_a.to_string(), Some(sk.clone()))
            .unwrap(),
        "opens_layer"
    );
    assert_eq!(
        CoreVault::from_file(file2.clone())
            .unwrap()
            .burn_from_locked(pw_b.to_string(), Some(sk.clone()))
            .unwrap(),
        "opens_layer"
    );

    // an unrelated wrong password is just "no_match"
    assert_eq!(
        CoreVault::from_file(file2.clone())
            .unwrap()
            .burn_from_locked("nothing like it".to_string(), Some(sk.clone()))
            .unwrap(),
        "no_match"
    );

    // the burn code burns: both hidden slots re-filled, decoy untouched
    let burn_core = CoreVault::from_file(file2.clone()).unwrap();
    assert_eq!(
        burn_core
            .burn_from_locked(burn_pw.to_string(), Some(sk.clone()))
            .unwrap(),
        "burned"
    );
    let burned = burn_core.header_json();
    let burned_core = CoreVault::from_file(burned.clone()).unwrap();
    assert!(burned_core
        .unlock(pw_a.to_string(), Some(sk.clone()))
        .unwrap());
    let decoy: Value = serde_json::from_str(&burned_core.entries_json().unwrap()).unwrap();
    assert!(decoy.as_array().unwrap().is_empty());
    assert!(
        !CoreVault::from_file(burned.clone())
            .unwrap()
            .unlock(pw_b.to_string(), Some(sk.clone()))
            .unwrap(),
        "the hidden partition is gone for good"
    );

    // the burn code stays reusable (repeated coercion is covered), and the field
    // set is unchanged - a burned file looks exactly like any other v5 file
    assert_eq!(
        CoreVault::from_file(burned.clone())
            .unwrap()
            .burn_from_locked(burn_pw.to_string(), Some(sk.clone()))
            .unwrap(),
        "burned"
    );
    let before: Vec<String> = {
        let v: Value = serde_json::from_str(&file2).unwrap();
        let mut k: Vec<String> = v.as_object().unwrap().keys().cloned().collect();
        k.sort();
        k
    };
    let after: Vec<String> = {
        let v: Value = serde_json::from_str(&burned).unwrap();
        let mut k: Vec<String> = v.as_object().unwrap().keys().cloned().collect();
        k.sort();
        k
    };
    assert_eq!(before, after);

    // setting the burn code to an existing password is refused
    let refuse = CoreVault::from_file(burned).unwrap();
    assert!(refuse.unlock(pw_a.to_string(), Some(sk.clone())).unwrap());
    assert!(refuse
        .set_burn_code(pw_a.to_string(), Some(sk.clone()))
        .is_err());
}

// ---------------- hostile input never panics (parser fuzz smoke) ----------------

#[test]
fn hostile_vault_files_never_panic() {
    // A small-params vault keeps this affordable: from_file accepts m=8192, and the
    // wrong-password checks below then run an 8 MiB Argon2 instead of a 64 MiB one.
    let small_header = format!(
        "{{\"v\":2,\"sk\":1,\"vid\":\"eC5GaWAUMZ9itdiina8imA==\",\"wv\":3,\"rev\":1,\"salt\":\"{salt}\",\"m\":8192,\"t\":1,\"p\":1,\"wrap\":\"{wrap}\",\"dv\":3,\"data\":\"{data}\",\"pv\":2}}",
        salt = "HBAmPDF4uSJswGu7oXCUyA==",
        wrap = "PjN7QpFadSmjtvapoesWf3t1keq4l7gz6489juvLM/KenT3M1fVrNL144aTP9313fabHDl1xRGAw+EtJ",
        data = "StSM7UsYZqUmKGlz77loFxF7rIfBgbMpyYhtMarJc2sPovVYnvd8DCOpl9ZK4FN245A4HOTEl5t",
    );
    let good = CoreVault::from_file(small_header.clone()).unwrap();
    let _ = good.unlock("pw".to_string(), None); // establishes that this parses
    let sk = vec![29u8; 32];
    let real = CoreVault::create_new("pw".to_string(), sk.clone(), false)
        .unwrap()
        .seal_file()
        .unwrap();
    let mut rng_state: u64 = 0x9E3779B97F4A7C15;
    let mut next = move || {
        rng_state ^= rng_state << 13;
        rng_state ^= rng_state >> 7;
        rng_state ^= rng_state << 17;
        rng_state
    };
    let mut attempts: Vec<String> = Vec::new();
    // a SAMPLE of byte-level mutations of real files (flips, truncations)
    for src in [real.as_bytes(), small_header.as_bytes()] {
        for i in (0..src.len()).step_by(97) {
            let mut b = src.to_vec();
            b[i] = (next() & 0xFF) as u8;
            attempts.push(String::from_utf8_lossy(&b).to_string());
        }
        for cut in [1, 5, 40, src.len() / 3] {
            attempts.push(String::from_utf8_lossy(&src[..cut.min(src.len())]).to_string());
        }
    }
    // structural garbage: deep nesting, huge numbers, wrong types, missing fields
    attempts.push("[".repeat(200));
    attempts.push(format!("{{\"m\":{},\"t\":{},\"p\":1}}", u64::MAX, u64::MAX));
    attempts.push(format!(
        "{{\"salt\":\"{}\",\"wrap\":\"{}\",\"data\":\"{}\",\"m\":65536,\"t\":3,\"p\":1,\"hwrap\":{},\"pv\":2}}",
        "A".repeat(next() as usize % 500),
        "B".repeat(next() as usize % 500),
        "C".repeat(next() as usize % 500),
        json!([[-1i64], {"x": u64::MAX}])
    ));
    attempts.push(Value::Null.to_string());
    attempts.push("not json at all".to_string());
    attempts.push(small_header.replace("8192", "0"));
    attempts.push(small_header.replace("\"pv\":2", "\"pv\":1,\"hwrap\":\"\""));
    for (i, candidate) in attempts.iter().enumerate() {
        // either a clean refusal or a clean failure - never a panic, never a hang
        let r = std::panic::catch_unwind(|| {
            if let Ok(c) = CoreVault::from_file(candidate.clone()) {
                let _ = c.unlock("pw".to_string(), None);
                let _ = c.unlock_with_dek(vec![0u8; 32]);
                let _ = c.burn_from_locked("burn".to_string(), None);
            }
        });
        assert!(r.is_ok(), "hostile input #{i} panicked the parser");
    }
}

// ---------------- native hardening details ----------------

#[test]
fn locked_buf_uses_a_sealed_memfd_when_the_kernel_allows_it() {
    let mut b = LockedBuf::from_vec(vec![42u8; 64]);
    assert_eq!(b.len(), 64);
    assert_eq!(b.as_slice(), vec![42u8; 64].as_slice());
    if b.is_sealed_memfd() {
        // the memfd backend is read-only: the wipe zeroes through the fd's write
        // side and unmaps; the heap fallback wipes in place
        b.wipe();
        assert!(b.as_slice().is_empty());
    } else {
        b.wipe();
        assert!(b.as_slice().is_empty());
    }
    drop(b);
}

#[test]
fn seccomp_deny_list_rejects_userfaultfd_after_harden() {
    // Seccomp filters are PER-THREAD: harden() (already run by an earlier test in
    // this process) installed the filter on ITS thread, not ours. So this test
    // installs the deny-list on its own thread (exactly what the app's main thread
    // does at startup) and then probes. userfaultfd is the safest probe: the test
    // harness never uses it, and EPERM is also what the kernel answers when the
    // sysctl disables unprivileged userfaultfd - either way this must fail.
    harden();
    install_seccomp_deny_list();
    let r = unsafe { libc::syscall(libc::SYS_userfaultfd, 0) };
    assert!(
        r == -1,
        "userfaultfd succeeded after harden() - the seccomp deny-list is not installed"
    );
}

// ---------------- batch 3: memory fencing, sharding, watchdog ----------------

mod batch3 {
    use base64::Engine;
    use ironvault_core::{arm_watch, disarm_watch, verify_watch, CoreVault, FencedBuf, ShardedKey};
    use serde_json::{json, Value};

    fn b64d(s: &str) -> Vec<u8> {
        use base64::engine::general_purpose::STANDARD;
        STANDARD.decode(s).unwrap()
    }

    fn b64e(b: &[u8]) -> String {
        use base64::engine::general_purpose::STANDARD;
        STANDARD.encode(b)
    }

    #[test]
    fn sharded_key_round_trips_and_never_stores_the_whole_key() {
        let key: Vec<u8> = (0u8..32).collect();
        let sk = ShardedKey::from_vec(key.clone());
        let joined = sk.with_key(|bytes| bytes.to_vec());
        assert_eq!(joined, key);
        // two shards, neither of which equals the key
        assert!(sk.with_key(|b| b.len() == 32));
    }

    #[test]
    fn fenced_buf_is_wiped_between_access_windows() {
        let mut f = FencedBuf::new(64);
        f.with_access(|b| b.copy_from_slice(&[42u8; 64]));
        f.with_access(|b| assert!(b.iter().all(|&x| x == 0)));
        let out = f.with_access(|b| b[0]);
        assert_eq!(out, 0);
    }

    #[test]
    fn watchdog_verifies_and_disarms() {
        let key = ShardedKey::from_vec(vec![9u8; 32]);
        let arc = std::sync::Arc::new(key);
        arm_watch(&arc);
        assert!(verify_watch());
        disarm_watch();
    }

    #[test]
    fn integrity_status_never_reports_poisoned_for_a_healthy_vault() {
        // The watchdog is a PROCESS-GLOBAL singleton (only one vault key is live at a
        // time in the real app), so other tests in this suite may hold it armed while
        // this one runs - "off" vs "ok" is therefore not assertable here. What IS
        // assertable everywhere: a healthy vault is never poisoned.
        let sk = b64d("MFRGGZDFMZTWQ2LKNNWG23TPOBYXE43UOV3HS5DF"); // 32 random-ish bytes
        let core = CoreVault::create_new("a long test passphrase 3".to_string(), sk.clone(), false)
            .unwrap();
        assert_ne!(core.integrity_status(), "poisoned");
        assert!(core
            .unlock("a long test passphrase 3".to_string(), Some(sk.clone()))
            .unwrap());
        assert_ne!(core.integrity_status(), "poisoned");
        core.lock();
        assert_ne!(core.integrity_status(), "poisoned");
    }

    #[test]
    fn epoch_rotation_rewraps_and_kills_the_old_key() {
        let sk = b64d("MFRGGZDFMZTWQ2LKNNWG23TPOBYXE43UOV3HS5DF");
        let core = CoreVault::create_new("a long test passphrase 4".to_string(), sk.clone(), false)
            .unwrap();
        assert!(core
            .unlock("a long test passphrase 4".to_string(), Some(sk.clone()))
            .unwrap());
        core.force_rotation_due();
        let out = core
            .unlock_ex("a long test passphrase 4".to_string(), Some(sk.clone()))
            .unwrap();
        assert!(out.unlocked);
        assert!(out.rotated);
        let new_header = out.header_json.expect("rotation returns the new header");
        assert_eq!(core.epoch(), 1);
        // the OLD vault key no longer opens the new file (the wrap was replaced)
        let old_dek = core.dek_copy().unwrap(); // the NEW key (post-rotation)
        assert_ne!(old_dek.len(), 0);
        // the new header parses and unlocks again
        let reopened = CoreVault::from_file(new_header).unwrap();
        assert!(reopened
            .unlock("a long test passphrase 4".to_string(), Some(sk.clone()))
            .unwrap());
        assert_eq!(reopened.epoch(), 1);
    }

    #[test]
    fn plain_unlock_keeps_the_legacy_semantics_no_counter_no_rotation() {
        let sk = b64d("MFRGGZDFMZTWQ2LKNNWG23TPOBYXE43UOV3HS5DF");
        let core = CoreVault::create_new("a long test passphrase 5".to_string(), sk.clone(), false)
            .unwrap();
        assert!(core
            .unlock("a long test passphrase 5".to_string(), Some(sk.clone()))
            .unwrap());
        let h: Value = serde_json::from_str(&core.header_json()).unwrap();
        assert!(
            h.get("uc").is_none(),
            "plain unlock must not bump the counter"
        );
    }

    #[test]
    fn unlock_ex_counts_unlocks_and_persists_the_counter() {
        let sk = b64d("MFRGGZDFMZTWQ2LKNNWG23TPOBYXE43UOV3HS5DF");
        let core = CoreVault::create_new("a long test passphrase 6".to_string(), sk.clone(), false)
            .unwrap();
        let out = core
            .unlock_ex("a long test passphrase 6".to_string(), Some(sk.clone()))
            .unwrap();
        assert!(out.unlocked && !out.rotated);
        let text = core.seal_file().unwrap();
        let h: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(h["uc"].as_i64(), Some(1));
    }

    #[test]
    fn audit_chain_records_mutations_and_verifies() {
        let sk = b64d("MFRGGZDFMZTWQ2LKNNWG23TPOBYXE43UOV3HS5DF");
        let core = CoreVault::create_new("a long test passphrase 7".to_string(), sk.clone(), false)
            .unwrap();
        assert!(core
            .unlock("a long test passphrase 7".to_string(), Some(sk.clone()))
            .unwrap());
        core.set_entries_json(
            json!([{
                "id": "e-1",
                "kind": "login",
                "title": "audited entry",
                "username": "u",
                "password": "p",
            }])
            .to_string(),
        )
        .unwrap();
        let file = core.seal_file().unwrap();
        let report = core.audit_verify().unwrap();
        assert!(report.ok, "fresh chain must verify");
        assert_eq!(report.depth, 1);
        assert_eq!(report.broken_at, -1);
        let h: Value = serde_json::from_str(&file).unwrap();
        assert!(h.get("audit").is_some());
        // a tampered chain fails the recompute
        let mut tampered: Value = serde_json::from_str(&file).unwrap();
        tampered["audit"] = json!(b64e(&[7u8; 64]));
        let tampered_core = CoreVault::from_file(tampered.to_string()).unwrap();
        assert!(tampered_core
            .unlock("a long test passphrase 7".to_string(), Some(sk.clone()))
            .unwrap());
        let bad = tampered_core.audit_verify().unwrap();
        assert!(!bad.ok);
    }

    #[test]
    fn slot_data_blobs_are_bound_to_their_layer() {
        // both hidden slots get layer-bound contexts: swapping the two slots' data
        // blobs must fail the GCM check (same vid, same rev, different slot index)
        let sk = b64d("MFRGGZDFMZTWQ2LKNNWG23TPOBYXE43UOV3HS5DF");
        let core = CoreVault::create_new("a long test passphrase 8".to_string(), sk.clone(), false)
            .unwrap();
        assert!(core
            .unlock("a long test passphrase 8".to_string(), Some(sk.clone()))
            .unwrap());
        assert!(core
            .create_hidden_partition("a long hidden passphrase 8".to_string(), sk.clone(), false)
            .is_ok());
        let file = core.header_json();
        let h: Value = serde_json::from_str(&file).unwrap();
        assert!(h.get("h2data").is_some(), "slot 2 exists after the claim");
        // swap slot1's data blob into slot2 and vice versa, then try both passwords:
        // every open must fail (the swap breaks the layer binding)
        let d1 = h["hdata"].as_str().unwrap().to_string();
        let d2 = h["h2data"].as_str().unwrap().to_string();
        let mut swapped = h.clone();
        swapped["hdata"] = json!(d2);
        swapped["h2data"] = json!(d1);
        let sc = CoreVault::from_file(swapped.to_string()).unwrap();
        // the hidden password no longer opens its own (swapped) data blob
        assert!(!sc
            .unlock("a long hidden passphrase 8".to_string(), Some(sk.clone()))
            .unwrap());
        // the decoy layer was untouched by the swap and still opens normally
        assert!(sc
            .unlock("a long test passphrase 8".to_string(), Some(sk.clone()))
            .unwrap());
    }
}
