//! Golden-vector tests. Every expected value in `vectors/golden.json` was produced by
//! the Kotlin reference implementation (VaultCrypto / VaultStore / KitCrypto / Totp /
//! AutofillMatch). If any test here fails, the Rust core has broken byte-compatibility.

use base64::Engine;
use ironvault_core::{
    aead_open, aead_seal, app_package_of, base32_decode, base32_encode, base_domain,
    clean_web_domain, code_b32, code_raw, derive_key, entry_matches, host_of, kit_is_kit_file,
    kit_open, mix_keys, parse_uri, CoreError, CoreVault,
};
use serde_json::{json, Value};

fn vectors() -> Value {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("vectors/golden.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).expect("vectors/golden.json")
}

fn b64d(s: &str) -> Vec<u8> {
    use base64::engine::general_purpose::STANDARD;
    STANDARD.decode(s).unwrap()
}

fn b64e(b: &[u8]) -> String {
    use base64::engine::general_purpose::STANDARD;
    STANDARD.encode(b)
}

/// Structural JSON equality: objects compared order-independently, arrays in order.
fn json_eq(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Object(x), Value::Object(y)) => {
            x.len() == y.len()
                && x.iter()
                    .all(|(k, v)| y.get(k).is_some_and(|w| json_eq(v, w)))
        }
        (Value::Array(x), Value::Array(y)) => {
            x.len() == y.len() && x.iter().zip(y.iter()).all(|(u, v)| json_eq(u, v))
        }
        _ => a == b,
    }
}

fn opt_str(v: &Value, key: &str) -> Option<String> {
    match &v[key] {
        Value::Null => None,
        s => Some(s.as_str().unwrap().to_string()),
    }
}

#[test]
fn argon2_matches_the_kotlin_implementation() {
    for v in vectors()["argon2"].as_array().unwrap() {
        let out = derive_key(
            v["password"].as_str().unwrap().as_bytes(),
            &b64d(v["salt"].as_str().unwrap()),
            v["m"].as_i64().unwrap() as u32,
            v["t"].as_i64().unwrap() as u32,
            v["p"].as_i64().unwrap() as u32,
        )
        .unwrap();
        assert_eq!(
            out.to_vec(),
            b64d(v["out"].as_str().unwrap()),
            "argon2 vector for {:?}",
            v["password"]
        );
    }
}

#[test]
fn secret_key_mix_matches_the_kotlin_implementation() {
    for v in vectors()["mix"].as_array().unwrap() {
        let out = mix_keys(
            &b64d(v["password_key"].as_str().unwrap()),
            &b64d(v["secret_key"].as_str().unwrap()),
        )
        .unwrap();
        assert_eq!(out.to_vec(), b64d(v["out"].as_str().unwrap()));
    }
}

#[test]
fn aead_matches_the_kotlin_implementation() {
    for v in vectors()["aead"].as_array().unwrap() {
        let key = b64d(v["key"].as_str().unwrap());
        let nonce = b64d(v["nonce"].as_str().unwrap());
        let aad = b64d(v["aad"].as_str().unwrap());
        let plain = b64d(v["plaintext"].as_str().unwrap());
        let vector_blob = b64d(v["blob"].as_str().unwrap());

        // sealing with the vector's fixed nonce must reproduce the Kotlin bytes exactly
        let blob = aead_seal(&key, &nonce, &plain, &aad).unwrap();
        assert_eq!(blob, vector_blob, "seal = nonce || ct");
        assert_eq!(
            &blob[ironvault_core::NONCE_LEN..],
            b64d(v["ciphertext"].as_str().unwrap()).as_slice(),
            "ciphertext part"
        );
        // and the Kotlin-sealed blob must open
        let opened = aead_open(&key, &vector_blob, &aad).unwrap();
        assert_eq!(opened.to_vec(), plain, "decrypt");
        // wrong context must fail the GCM check
        assert!(
            aead_open(&key, &vector_blob, b"other context").is_err(),
            "wrong aad"
        );
    }
}

#[test]
fn totp_codes_match_the_kotlin_implementation() {
    for v in vectors()["totp"]["code"].as_array().unwrap() {
        let secret = b64d(v["secret"].as_str().unwrap());
        let got = code_raw(
            &secret,
            v["time_ms"].as_i64().unwrap(),
            v["period"].as_i64().unwrap() as i32,
            v["digits"].as_i64().unwrap() as i32,
            v["algo"].as_str().unwrap(),
        )
        .unwrap();
        assert_eq!(
            got,
            v["code"].as_str().unwrap(),
            "{} at {}",
            v["algo"],
            v["time_ms"]
        );
    }
}

#[test]
fn totp_base32_path_matches_code_raw() {
    let d = vectors();
    let v = &d["totp"]["code"][0];
    let secret = b64d(v["secret"].as_str().unwrap());
    let b32 = base32_encode(&secret);
    assert_eq!(
        code_b32(
            &b32,
            v["time_ms"].as_i64().unwrap(),
            30,
            8,
            v["algo"].as_str().unwrap()
        ),
        Some(v["code"].as_str().unwrap().to_string())
    );
    // invalid and empty base32 keys behave like the Kotlin codeFor (null)
    assert_eq!(code_b32("not base32 !!!", 59_000, 30, 6, "SHA1"), None);
    assert_eq!(code_b32("", 59_000, 30, 6, "SHA1"), None);
}

#[test]
fn base32_matches_the_kotlin_implementation() {
    let d = vectors();
    for v in d["totp"]["base32_decode"].as_array().unwrap() {
        let got = base32_decode(v["in"].as_str().unwrap()).map(|b| b64e(&b));
        match &v["out"] {
            Value::Null => assert!(got.is_none(), "decode {:?} must fail", v["in"]),
            s => assert_eq!(got.unwrap(), s.as_str().unwrap(), "decode {:?}", v["in"]),
        }
    }
    for v in d["totp"]["base32_encode"].as_array().unwrap() {
        assert_eq!(
            base32_encode(&b64d(v["in"].as_str().unwrap())),
            v["out"].as_str().unwrap()
        );
    }
}

#[test]
fn otpauth_parsing_matches_the_kotlin_implementation() {
    for v in vectors()["totp"]["parse_uri"].as_array().unwrap() {
        let got = parse_uri(v["uri"].as_str().unwrap());
        if v["ok"].as_bool().unwrap() {
            let p = got.unwrap_or_else(|| panic!("must parse {:?}", v["uri"]));
            assert_eq!(p.title, v["title"].as_str().unwrap(), "{:?}", v["uri"]);
            assert_eq!(p.account, v["account"].as_str().unwrap());
            assert_eq!(p.secret, v["secret"].as_str().unwrap());
            assert_eq!(p.digits, v["digits"].as_i64().unwrap() as i32);
            assert_eq!(p.period, v["period"].as_i64().unwrap() as i32);
            assert_eq!(p.algo, v["algo"].as_str().unwrap());
        } else {
            assert!(got.is_none(), "must reject {:?}", v["uri"]);
        }
    }
}

#[test]
fn autofill_matching_matches_the_kotlin_implementation() {
    let d = vectors();
    for v in d["autofill"]["host_of"].as_array().unwrap() {
        assert_eq!(
            host_of(v["in"].as_str().unwrap()),
            opt_str(v, "out"),
            "host_of {:?}",
            v["in"]
        );
    }
    for v in d["autofill"]["base_domain"].as_array().unwrap() {
        assert_eq!(
            base_domain(v["in"].as_str().unwrap()),
            opt_str(v, "out"),
            "base_domain {:?}",
            v["in"]
        );
    }
    for v in d["autofill"]["app_package_of"].as_array().unwrap() {
        assert_eq!(
            app_package_of(v["in"].as_str().unwrap()),
            opt_str(v, "out"),
            "app_package_of {:?}",
            v["in"]
        );
    }
    for v in d["autofill"]["clean_web_domain"].as_array().unwrap() {
        assert_eq!(
            clean_web_domain(Some(v["in"].as_str().unwrap())),
            opt_str(v, "out"),
            "clean_web_domain {:?}",
            v["in"]
        );
    }
    for v in d["autofill"]["entry_matches"].as_array().unwrap() {
        assert_eq!(
            entry_matches(
                v["url"].as_str().unwrap(),
                opt_str(v, "web_domain").as_deref(),
                opt_str(v, "app_package").as_deref(),
            ),
            v["match"].as_bool().unwrap(),
            "entry_matches url={:?} web={:?} app={:?}",
            v["url"],
            v["web_domain"],
            v["app_package"]
        );
    }
}

#[test]
fn vaults_open_exactly_like_the_kotlin_store() {
    let d = vectors();
    for v in d["vault"].as_array().unwrap() {
        let file = v["file"].as_str().unwrap();
        let pw = v["password"].as_str().unwrap().to_string();
        let sk = b64d(v["secret_key"].as_str().unwrap());
        let expected: Value = serde_json::from_str(v["entries_json"].as_str().unwrap()).unwrap();

        let core = CoreVault::from_file(file.to_string()).unwrap();
        assert!(core.uses_secret_key(), "sk flag");
        assert!(core.vault_id().is_some(), "vid present");
        assert_eq!(
            core.is_maximum(),
            v["maximum"].as_bool().unwrap(),
            "maximum flag"
        );

        assert!(
            core.unlock(pw.clone(), Some(sk.clone())).unwrap(),
            "unlock {}",
            v["name"]
        );
        let got: Value = serde_json::from_str(&core.entries_json().unwrap()).unwrap();
        assert!(json_eq(&got, &expected), "entries {}", v["name"]);
        assert!(
            core.verify_password(pw.clone(), Some(sk.clone())).unwrap(),
            "verify"
        );
        assert!(core.dek_copy().unwrap().len() == 32);

        // header sanity for the maximum vector
        let hv: Value = serde_json::from_str(file).unwrap();
        if v["maximum"].as_bool().unwrap() {
            assert_eq!(hv["m"].as_i64().unwrap(), 131_072);
            assert_eq!(hv["t"].as_i64().unwrap(), 4);
        }

        // wrong password / wrong Secret Key / missing Secret Key
        let c = CoreVault::from_file(file.to_string()).unwrap();
        assert!(!c
            .unlock("not the password".to_string(), Some(sk.clone()))
            .unwrap());
        let c = CoreVault::from_file(file.to_string()).unwrap();
        assert!(!c.unlock(pw.clone(), Some(vec![9u8; 20])).unwrap());
        let c = CoreVault::from_file(file.to_string()).unwrap();
        assert!(!c.unlock(pw.clone(), None).unwrap());

        // a flipped byte anywhere in the wrap or the data must be rejected
        let mut h: Value = hv.clone();
        let mut wrap = b64d(h["wrap"].as_str().unwrap());
        let idx = wrap.len() / 2;
        wrap[idx] ^= 0x55;
        h["wrap"] = Value::String(b64e(&wrap));
        let c = CoreVault::from_file(h.to_string()).unwrap();
        assert!(
            !c.unlock(pw.clone(), Some(sk.clone())).unwrap(),
            "tampered wrap {}",
            v["name"]
        );

        let mut h: Value = hv.clone();
        let mut data = b64d(h["data"].as_str().unwrap());
        let idx = data.len() / 2;
        data[idx] ^= 0x55;
        h["data"] = Value::String(b64e(&data));
        let c = CoreVault::from_file(h.to_string()).unwrap();
        assert!(
            !c.unlock(pw.clone(), Some(sk.clone())).unwrap(),
            "tampered data {}",
            v["name"]
        );

        // absurd KDF settings are refused, not applied
        let mut h: Value = hv.clone();
        h["m"] = json!(999_999_999);
        assert!(matches!(
            CoreVault::from_file(h.to_string()),
            Err(CoreError::UnsupportedParams(_))
        ));

        // locked semantics
        let c = CoreVault::from_file(file.to_string()).unwrap();
        assert!(matches!(c.entries_json(), Err(CoreError::Locked(_))));
        assert!(matches!(c.seal_file(), Err(CoreError::Locked(_))));
        assert!(matches!(c.dek_copy(), Err(CoreError::Locked(_))));
        core.lock();
        assert!(matches!(core.entries_json(), Err(CoreError::Locked(_))));
    }
}

#[test]
fn vault_key_unlock_and_seal_round_trip() {
    let d = vectors();
    let v = d["vault"][0].clone(); // standard vault
    let pw = v["password"].as_str().unwrap().to_string();
    let sk = b64d(v["secret_key"].as_str().unwrap());
    let expected: Value = serde_json::from_str(v["entries_json"].as_str().unwrap()).unwrap();

    let core = CoreVault::from_file(v["file"].as_str().unwrap().to_string()).unwrap();
    assert!(core.unlock(pw.clone(), Some(sk.clone())).unwrap());
    let dek = core.dek_copy().unwrap();

    // biometric-style unlock with the raw vault key
    let c = CoreVault::from_file(v["file"].as_str().unwrap().to_string()).unwrap();
    assert!(c.unlock_with_dek(dek.clone()).unwrap());
    assert!(json_eq(
        &serde_json::from_str::<Value>(&c.entries_json().unwrap()).unwrap(),
        &expected
    ));
    assert!(
        !CoreVault::from_file(v["file"].as_str().unwrap().to_string())
            .unwrap()
            .unlock_with_dek(vec![1u8; 32])
            .unwrap()
    );

    // sealing bumps the revision and the result stays openable
    let rev0 = core.revision();
    let out = core.seal_file().unwrap();
    assert_eq!(core.revision(), rev0 + 1);
    let c = CoreVault::from_file(out).unwrap();
    assert!(c.unlock(pw.clone(), Some(sk.clone())).unwrap());
    assert!(json_eq(
        &serde_json::from_str::<Value>(&c.entries_json().unwrap()).unwrap(),
        &expected
    ));
}

#[test]
fn change_password_rotates_the_key_like_the_kotlin_store() {
    let d = vectors();
    let v = &d["vault"][0];
    let pw = v["password"].as_str().unwrap().to_string();
    let sk = b64d(v["secret_key"].as_str().unwrap());
    let expected: Value = serde_json::from_str(v["entries_json"].as_str().unwrap()).unwrap();

    let core = CoreVault::from_file(v["file"].as_str().unwrap().to_string()).unwrap();
    assert!(core.unlock(pw.clone(), Some(sk.clone())).unwrap());
    core.set_bio(vec![1, 2, 3], vec![4, 5]).unwrap();
    assert!(core.has_bio());
    let old_dek = core.dek_copy().unwrap();

    let new_file = core
        .change_password(
            "a totally different passphrase".to_string(),
            sk.clone(),
            false,
        )
        .unwrap();
    assert!(!core.has_bio(), "biometric wrap must be dropped");
    assert_ne!(core.dek_copy().unwrap(), old_dek, "vault key must rotate");

    let c = CoreVault::from_file(new_file.clone()).unwrap();
    assert!(
        !c.unlock(pw.clone(), Some(sk.clone())).unwrap(),
        "old access must be gone"
    );
    let c = CoreVault::from_file(new_file.clone()).unwrap();
    assert!(c
        .unlock(
            "a totally different passphrase".to_string(),
            Some(sk.clone())
        )
        .unwrap());
    assert!(json_eq(
        &serde_json::from_str::<Value>(&c.entries_json().unwrap()).unwrap(),
        &expected
    ));
}

#[test]
fn change_strength_keeps_the_key_and_bio_wrap() {
    let d = vectors();
    let v = &d["vault"][0];
    let pw = v["password"].as_str().unwrap().to_string();
    let sk = b64d(v["secret_key"].as_str().unwrap());

    let core = CoreVault::from_file(v["file"].as_str().unwrap().to_string()).unwrap();
    assert!(core.unlock(pw.clone(), Some(sk.clone())).unwrap());
    core.set_bio(vec![1], vec![2]).unwrap();
    let dek = core.dek_copy().unwrap();
    let aad = core.bio_aad_for_unwrap().unwrap().clone();

    // wrong password changes nothing
    let before = core.header_json();
    assert_eq!(
        core.change_strength("wrong password".to_string(), Some(sk.clone()), false)
            .unwrap(),
        None
    );
    assert_eq!(core.header_json(), before, "file must be untouched");

    assert!(core
        .change_strength(pw.clone(), Some(sk.clone()), true)
        .unwrap()
        .is_some());
    assert!(core.is_maximum());
    assert_eq!(core.dek_copy().unwrap(), dek, "vault key must stay");
    assert!(core.has_bio());
    assert_eq!(
        core.bio_aad_for_unwrap().unwrap().clone(),
        aad,
        "bio context must stay"
    );

    // and the re-wrapped file still opens
    let c = CoreVault::from_file(core.header_json()).unwrap();
    assert!(c.unlock(pw.clone(), Some(sk.clone())).unwrap());
}

#[test]
fn export_import_round_trip_drops_the_bio_part() {
    let d = vectors();
    let v = &d["vault"][0];
    let pw = v["password"].as_str().unwrap().to_string();
    let sk = b64d(v["secret_key"].as_str().unwrap());

    let core = CoreVault::from_file(v["file"].as_str().unwrap().to_string()).unwrap();
    assert!(core.unlock(pw.clone(), Some(sk.clone())).unwrap());
    core.set_bio(vec![1, 2, 3], vec![4, 5]).unwrap();
    let exported = core.export_bytes().unwrap();
    assert!(
        !exported.contains("\"bio\""),
        "export drops the biometric part"
    );

    let restored = CoreVault::from_file(v["file"].as_str().unwrap().to_string()).unwrap();
    let header = restored.import_bytes(exported).unwrap();
    assert!(!header.contains("\"bio\""));
    assert!(restored.entries_json().is_err(), "import locks the vault");
    assert!(restored.unlock(pw.clone(), Some(sk.clone())).unwrap());
    assert!(json_eq(
        &serde_json::from_str::<Value>(&restored.entries_json().unwrap()).unwrap(),
        &serde_json::from_str::<Value>(v["entries_json"].as_str().unwrap()).unwrap()
    ));
    assert!(
        !CoreVault::from_file(header)
            .unwrap()
            .unlock(pw.clone(), None)
            .unwrap(),
        "restoring needs the Secret Key too"
    );
}

#[test]
fn kit_files_match_the_kotlin_implementation() {
    let d = vectors();
    for v in d["kit"].as_array().unwrap() {
        let file = v["file"].as_str().unwrap();
        let pass = v["passphrase"].as_str().unwrap().to_string();
        assert_eq!(
            kit_open(file.to_string(), pass.clone()),
            Some(v["expected_text"].as_str().unwrap().to_string())
        );
        assert!(kit_is_kit_file(file.to_string()));
        assert_eq!(
            kit_open(file.to_string(), "wrong passphrase entirely".to_string()),
            None
        );

        // tampering breaks the GCM tag
        let mut h: Value = serde_json::from_str(file).unwrap();
        let mut ct = b64d(h["ct"].as_str().unwrap());
        let idx = ct.len() / 2;
        ct[idx] ^= 0x55;
        h["ct"] = Value::String(b64e(&ct));
        assert_eq!(kit_open(h.to_string(), pass.clone()), None);

        // garbage is not a kit
        assert!(!kit_is_kit_file("hello world".to_string()));
        assert_eq!(kit_open("hello world".to_string(), pass.clone()), None);
        assert_eq!(
            kit_open(json!({"fmt": "other"}).to_string(), pass.clone()),
            None
        );
    }
}
