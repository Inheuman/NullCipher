# Wiring ironvault-core into the Android app

The crate and its UniFFI bindings exist and are proven (golden vectors +
host-JVM smoke test). This document is the exact order of work to make the app
run on it. Nothing in the app has been switched over yet - the Kotlin
implementation remains the reference until each step below is done and tested.

## 1. Get the native library onto the device

Build the `.so` for the four Android ABIs (do this in CI and cache the artifacts):

```bash
rustup target add aarch64-linux-android armv7-linux-androideabi \
                 x86_64-linux-android i686-linux-android
cargo install cargo-ndk --locked
cd native/ironvault-core
cargo ndk -t arm64-v8a -t armeabi-v7a -t x86_64 -t x86 --platform 30 \
    build --release
# -> target/<abi>/release/libironvault_core.so  (each ~1-2 MB)
```

`minSdk = 30` matches the app (`--platform 30`). Put the four `.so` files under
`app/src/main/jniLibs/<abi>/libironvault_core.so`.

## 2. Add the bindings to the app

The generated Kotlin is committed at `native/ironvault-core/bindings/kotlin/`.

```kotlin
// app/build.gradle.kts
dependencies {
    implementation("net.java.dev.jna:jna:5.14.0@aar")
    // existing dependencies unchanged
}
```

Copy the bindings into the app's source tree (or wire the folder in as a source
set): `app/src/main/java/com/ironvault/core/` = contents of
`bindings/kotlin/com/ironvault/core/`. The package is `com.ironvault.core`
(`uniffi.toml`), the cdylib name is `ironvault_core`.

R8/ProGuard: keep JNA and the bindings:

```
-keep class com.sun.jna.** { *; }
-keep class com.ironvault.core.** { *; }
-dontwarn com.sun.jna.**
```

## 3. First switchover: leaf features (low risk, immediate value)

These don't touch the envelope yet:

1. **TOTP**: replace `Totp.code(...)` call sites with `totpCode(...)` /
   `totpCodeB32(...)` from the bindings. The unit tests already prove parity.
2. **Autofill matching**: replace `AutofillMatch` calls with the
   `autofillEntryMatches(...)` / `autofillHostOf(...)` family.
3. **Kit files**: `KitCrypto` -> `kitSeal` / `kitOpen`.

Each has golden vectors + JVM tests behind it; do them one PR at a time.

## 4. The vault envelope

Replace `VaultStore`'s internals with a `CoreVault` instance, keeping the public
Kotlin surface (`unlock()`, `entries`, `upsert()`, `save()`, history...) intact:

- `VaultStore(file)` -> `CoreVault.fromFile(file.readText())`; persist the text
  returned by `sealFile()` / `headerJson()` with the SAME atomic-write code
  (`FileOutputStream` + `fd.sync()` + `Files.move(ATOMIC_MOVE)`).
- `unlock` / `verifyPassword` / `unlockWithDek` / `lock` map 1:1. `lock()` on the
  native side zeroizes the DEK and the decrypted entries - the Kotlin `entries`
  list becomes the only remaining JVM copy, and the long-term goal is to move
  read-only UI rendering to query the core instead (see step 6).
- `save()`: update the entry JSON with `setEntriesJson(JSONArray(...).toString())`,
  then `sealFile()`. The `afterSave` hook (anti-rollback bookkeeping) keeps
  working - call it after writing the file, exactly as today.
- `changePassword` / `changeStrength` return the new file text; write it and keep
  the biometric cleanup order the same.

The `GoldenVectorTest` stays in place as the regression gate: after the
switchover it must STILL pass (it drives `VaultStore`), and a new sibling test
must drive the wrapped `CoreVault` path with the same vectors.

## 5. Biometric unlock

The Keystore part stays Kotlin (device key, `setUserAuthenticationRequired`,
biometric prompt). Only the bookkeeping moves:

- `setBio`: encrypt the DEK with the Keystore key (unchanged), then
  `core.setBio(ct, iv)` -> persist returned header text.
- `bioAadForWrap()` / `bioAadForUnwrap()` come from the core (vault-id binding,
  `bioV` versioning - identical bytes to the Kotlin ones).
- Unlock: Keystore-decrypt the wrap -> `unlockWithDek(dek)`.

## 6. Later: keep secrets native

The current FFI still copies the decrypted entry list to the JVM once per
`entriesJson()` call (the UI needs it). The next step, in a second phase, is to
add core-side entry accessors (e.g. `entryField(id, field)`, `entryList()`
returning only non-secret metadata) so passwords/notes/TOTP secrets never cross
the boundary in bulk - only per-reveal, short-lived strings. The crate layout
already anticipates this (`data` is an opaque string inside `VaultInner`).

## Testing rules

- Never merge with a failing `cargo test` (it is the compatibility gate).
- `vectors/rust_sealed.json` changes only via
  `IRONVAULT_UPDATE_VECTORS=1 cargo test --test cross` + review of the diff.
- Keep the bindings in sync with the crate: `tools/run_bindings_smoke.sh`
  regenerates + re-verifies; run it whenever the crate's exported API changes.
- On-device checklist after step 4: unlock cold/warm, save under low storage,
  biometric enroll/remove cycles, app kill during `sealFile` (atomic write),
  wrong-password delay counter still ticking across reboot.
