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
  entries whose Website field (primary or additional) matches the asking app or web domain, or
  entries manually linked to that app, so a fake page can't ask for another site's password;
  offers to save new logins**
- **Passkeys (WebAuthn/FIDO2) via Android Credential Manager (Android 14+): IronVault is a
  credential provider — registration and assertion are signed locally with ES256, the private
  key lives encrypted inside the vault, attestation is "none"**
- **Passphrase generator (EFF large wordlist), look-alike character exclusion and per-site
  generator rules that travel with the site**
- **Entry types: logins, secure notes, cards, identities, Wi-Fi and SSH keys — plus custom
  fields (masked when hidden), multiple URLs per entry, tags, folders, favourites**
- **Trash / recycle bin with restore, auto-purge after a configurable number of days, and a
  duplicate finder that merges entries without losing any field**
- **Search with type / tag / folder / favourites filters and five sort orders**
- **2FA home-screen widget: shows your authenticator codes while the vault is open, a locked
  hint otherwise**
- **Optional YubiKey second factor (NFC challenge-response, no external SDK): one tap on the
  lock screen unlocks, possession factor wraps a second copy of the vault key on this device**
- **The vault itself lives in the Rust core: the vault key and the decrypted entries are held
  in native memory (zeroized on lock/drop), not on the JVM heap**
- Fingerprint unlock only releases a hardware key that opens the AES-GCM-encrypted vault key (bound to this vault)
- No INTERNET permission, screenshots blocked, locks when you leave the app

## Version 1.7 — what's new

- **Vault in the Rust core**: when the native library is present, unlock/verify/save/password
  change all run through `CoreVault` (UniFFI); the vault key and entry list live in Rust memory
  and are zeroized on lock. The pure-Kotlin path stays as the golden-vector-tested reference
  and is used automatically when the .so is missing (unit tests, no-Rust builds).
- **Passkeys**: `PasskeyProviderService` answers the Credential Manager "begin" phase, and
  `PasskeyActivity` (after the in-app unlock) creates ES256 keys and signs challenges. Strict
  rpId matching happens after unlock, in the app. Enable IronVault as your credential provider
  in system settings (Android 14+).
- **Trash**: deleting an entry moves it to the trash (badge on the home screen). Auto-purge
  after 7/30/90 days or never (Settings). "Delete forever" purges immediately.
- **Entry types & fields**: cards, identities, Wi-Fi and SSH-key entries; custom fields
  (hidden = masked in the UI); multiple websites per entry; manual "link this app" packages;
  tags, folders, favourites.
- **Duplicate detection & merge**: groups by name+username, username+site and same password;
  merge keeps the newest password and unions every list field.
- **Generator upgrades**: passphrase mode (7775-word EFF list, ~13 bits/word), separator and
  capitalization options, optional 2-digit number, look-alike exclusion (I l 1 | O 0 o B 8 S 5
  Z 2 G 6 q 9 g) and per-site rules saved on the entry and re-applied on the same registrable
  domain or app package.
- **Search & sort**: filter by type, tag, folder, favourites; sort A-Z/Z-A, recent, weakest
  first, oldest passwords first.
- **2FA widget**: RemoteViews widget mirroring the unlocked authenticator codes, refreshed on
  vault changes and timed to the next code expiry; shows a locked state otherwise.
- **YubiKey unlock**: optional NFC challenge-response (slot 1, HMAC-SHA1) — setup from
  Settings while the vault is open; on the lock screen, one tap unlocks. The wrap file
  (yubi.bin) is device-local and never exported with backups.
- **Instrumented tests + CI emulator**: Compose E2E flow (create → unlock → edit → trash →
  restore), Keystore/DeviceSecret round trips, manifest wiring checks for autofill, the
  passkey provider and the widget; a new `instrumented` CI job runs them on an API 34
  emulator and the release build waits for it.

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
