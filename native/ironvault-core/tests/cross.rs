//! The cross fixture: the Rust core seals a vault and a kit file; the Kotlin
//! GoldenVectorTest must open them with the app's own classes, and this test must
//! reproduce the committed bytes byte-for-byte (deterministic DRBG).
//!
//! Regenerate with:  IRONVAULT_UPDATE_VECTORS=1 cargo test -p ironvault-core --test cross

use base64::Engine;
use ironvault_core::{kit_open, kit_seal_with_rng, kit_text_for, CoreVault, TestDrbg};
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

/// Structural JSON equality (objects order-independent, arrays in order).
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

fn build_fixture() -> Value {
    let d = vectors();
    let v = d["vault"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["name"].as_str() == Some("standard"))
        .expect("standard vault vector");
    let file = v["file"].as_str().unwrap();
    let pw = v["password"].as_str().unwrap().to_string();
    let sk = b64d(v["secret_key"].as_str().unwrap());

    // 1) open the Kotlin-sealed vault and add an entry, exactly like the app would
    let core = CoreVault::from_file(file.to_string()).unwrap();
    assert!(core.unlock(pw.clone(), Some(sk.clone())).unwrap());
    let mut entries: Value = serde_json::from_str(&core.entries_json().unwrap()).unwrap();
    entries.as_array_mut().unwrap().push(json!({
        "id": "e-rust",
        "kind": "login",
        "title": "Added by the Rust core",
        "username": "rust@ironvault.example",
        "password": "rUstC0re-Pass!",
        "url": "https://core.ironvault.example",
        "notes": "written natively, sealed natively",
        "totpSecret": "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
        "totpDigits": 6,
        "totpPeriod": 30,
        "totpAlgo": "SHA1",
        "pwUpdated": 1_700_000_000_000i64,
        "attachments": [],
        "history": [],
    }));
    core.set_entries_json(entries.to_string()).unwrap();
    core.set_test_rng(b"ironvault rust cross fixture");
    let vault_file = core.seal_file().unwrap();

    // 2) seal a kit file the same way
    let sk_text = "RUST CORE CROSS TEST SECRET KEY 1234";
    let kit_pass = "kit passphrase for the cross fixture";
    let kit_file = kit_seal_with_rng(
        sk_text,
        kit_pass,
        &mut TestDrbg::new(b"ironvault kit cross fixture"),
    )
    .unwrap();

    json!({
        "generator": "ironvault-core (Rust) cross fixture",
        "vault_file": vault_file,
        "password": pw,
        "secret_key": b64e(&sk),
        "entries_json": entries.to_string(),
        "kit_file": kit_file,
        "kit_passphrase": kit_pass,
        "kit_expected_text": kit_text_for(sk_text),
    })
}

#[test]
fn rust_sealed_fixture_matches_the_committed_bytes() {
    let fresh = build_fixture().to_string();
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("vectors/rust_sealed.json");
    if std::env::var("IRONVAULT_UPDATE_VECTORS").is_ok() {
        std::fs::write(&path, &fresh).unwrap();
        println!("wrote {}", path.display());
        return;
    }
    let committed = std::fs::read_to_string(&path).expect(
        "vectors/rust_sealed.json is missing - run `IRONVAULT_UPDATE_VECTORS=1 cargo test --test cross` once and commit the file",
    );
    assert_eq!(
        fresh, committed,
        "the Rust core no longer produces the committed fixture - if this change is intended, regenerate the file and re-commit"
    );
}

#[test]
fn rust_sealed_fixture_round_trips() {
    let f = build_fixture();
    let core = CoreVault::from_file(f["vault_file"].as_str().unwrap().to_string()).unwrap();
    assert!(core
        .unlock(
            f["password"].as_str().unwrap().to_string(),
            Some(b64d(f["secret_key"].as_str().unwrap()))
        )
        .unwrap());
    assert!(json_eq(
        &serde_json::from_str::<Value>(&core.entries_json().unwrap()).unwrap(),
        &serde_json::from_str::<Value>(f["entries_json"].as_str().unwrap()).unwrap()
    ));
    assert_eq!(
        kit_open(
            f["kit_file"].as_str().unwrap().to_string(),
            f["kit_passphrase"].as_str().unwrap().to_string()
        ),
        Some(f["kit_expected_text"].as_str().unwrap().to_string())
    );
}
