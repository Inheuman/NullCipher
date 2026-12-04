# IronVault

Offline password manager + TOTP authenticator for Android.

- AES-256-GCM vault, key from your master password + a random Secret Key via Argon2id
- Changing the master password rotates the vault key
- Biometric unlock (hardware Keystore), master password required periodically and after restarts
- **Sensitive actions (export, Secret Key, disabling biometrics, changing the master password,
  restoring a backup, erasing, revealing 2FA codes) always ask for the CURRENT master password first**
- **Biometric window uses the boot-stable elapsed-time clock, so a rolled-back phone clock
  cannot extend it**
- **Real password strength meter (offline zxcvbn-style: common-password list, l33t detection,
  sequences/repeats/keyboard patterns) - weak master passwords are rejected**
- **Inactivity timeout: optional lock after 1 / 5 / 15 minutes without touching the app**
- **Growing delays after wrong password attempts (reboot-safe), optional auto-erase after N failures**
- **Emergency kit files are always encrypted with a separate kit passphrase (14+ characters) -
  never plain text**
- **Encrypted data is bound to the vault's ID + revision counter; a restored older vault file is
  detected and warned about**
- **Keystore keys require the device to be unlocked; Settings warns when a key is not in
  secure hardware**
- QR scanning (camera or gallery) for 2FA setup, fully on-device
- Optional "Maximum" Argon2id mode (128 MiB, 4 passes) - slower unlock, costlier guessing
- Private keyboard mode, autofill/overlay/accessibility screen-leak protection
- **Password health check: reused, weak and stale passwords (offline)**
- **Secure notes, encrypted file attachments (max 2 MB each, 5 MB per entry), entry history
  with restore and a clear-history option**
- **Android Autofill service (opt-in): fills other apps' logins after an in-app unlock — and only
  entries whose Website field matches the asking app or web domain, so a fake page can't ask for
  another site's password; offers to save new logins; passkeys (WebAuthn) are not supported yet**
- Fingerprint unlock only releases a hardware key that opens the AES-GCM-encrypted vault key (bound to this vault)
- No INTERNET permission, screenshots blocked, locks when you leave the app

## One-time setup: signing secrets
Add these 4 repository secrets (Settings > Secrets and variables > Actions):
KEYSTORE_BASE64, KEYSTORE_PASSWORD, KEY_ALIAS, KEY_PASSWORD

Create the keystore once and KEEP A COPY somewhere safe:

    keytool -genkeypair -v -keystore release.jks -keyalg RSA -keysize 4096 -validity 10000 -alias ironvault

Use the same password for the store and the key. Then turn it into text for KEYSTORE_BASE64:

    base64 -w0 release.jks

(Windows PowerShell: `[Convert]::ToBase64String([IO.File]::ReadAllBytes("release.jks"))`)

## Building
Every push to `main` runs the unit tests, Android Lint and the Rust-core checks first and, if
they pass, builds the signed APK. Download it from the run's Artifacts
("IronVault-release-apk"). If the tests fail, download the "test-report" artifact and open
index.html to see which one. Lint problems show up in the "lint-report" artifact.

Pull requests only run the tests (no secrets needed).

## Supply-chain integrity

Every artifact Gradle downloads is checksum-verified against
`gradle/verification-metadata.xml` (sha256, committed in the repository). After changing
dependencies, regenerate it with `gradle --write-verification-metadata sha256` and review the
diff before committing it. Android Lint runs in CI as a gate too.

## Native core (Rust)

`native/ironvault-core/` is the crypto layer (vault envelope, TOTP, kit files, autofill
matching) ported to Rust with UniFFI bindings — the model 1Password, Bitwarden and Signal
use. It ships with a proof, not just a port: the Kotlin side generates shared test vectors,
the Rust tests must reproduce them exactly, a Rust-sealed vault file is opened (and kept
editable) by the Kotlin tests, and the generated bindings are smoke-tested against the
compiled native library on every change. See `native/ironvault-core/README.md` and
`docs/ANDROID_INTEGRATION.md`; the app's behavior itself is unchanged.

The core IS wired in now (steps 1-3 of the integration plan): the bindings compile into the
app, CI builds `libironvault_core.so` for all four ABIs into the APK, and TOTP, kit files and
autofill matching run through Rust with a transparent fallback to the identical Kotlin
implementation whenever the native library is not present.

## Running the tests yourself
    gradle testDebugUnitTest            # app unit tests (incl. Kotlin<->Rust golden vectors)
    cd native/ironvault-core && cargo test    # Rust core + the same vectors + determinism
    native/ironvault-core/tools/run_bindings_smoke.sh   # FFI smoke test (needs kotlinc + JNA)

What the tests cover: RFC 6238 TOTP test vectors (SHA-1/256/512), Base32, otpauth:// parsing,
AES-GCM + Argon2id behaviour (tampering, wrong key, wrong context), Secret Key format,
password generator, offline password-strength scoring (weak patterns rejected, strong
passphrases accepted), encrypted emergency kit (round trip, wrong passphrase, tampering),
password health (reused / weak / stale), entry history and restore, clearing history,
attachments round trip, the autofill app/domain matching rule (no cross-site or cross-app
filling), and the whole vault file: wrong password / Secret Key, tampering, no plaintext on
disk, key rotation, upgrading older vaults, backup export/import, vault-ID + revision binding
(transplanted or rolled-back data blobs are rejected).

See SECURITY-NOTES.md for how each protection works and what its limits are.
