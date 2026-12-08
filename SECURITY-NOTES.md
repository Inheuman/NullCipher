# SECURITY-NOTES — version 2.0

This document maps every finding from the security review to what was implemented, and states
the remaining limits honestly. File references are relative to `app/src/main/java/com/ironvault/app/`.

## Version 1.6 addendum (second review round)

### 1.6.1 Autofill now matches entries to the app / web site asking
`AutofillMatch.kt` (new), `AutofillParser.kt`, `VaultAutofillService.kt`, `AutofillActivities.kt`.

The 1.5 autofill could offer ANY entry to ANY app or page — a fake login page could have
received a bank password. Fixed with a strict matching rule:

- The service (which never holds plaintext and cannot see entries while locked) no longer
  decides anything; it only forwards WHO is asking: the requesting app's package and, for
  browsers on Android 14+, the web domain (`FillContext.getWebDomain()`, looked up
  defensively). On older Android versions, a URL-bar text node is trusted ONLY for a fixed
  list of known browser packages — a random app cannot claim to be a web page.
- `AutofillAuthActivity`, after you unlock, offers ONLY entries where
  `AutofillMatch.entryMatches(entry, webDomain, appPackage)` is true:
  - **Browser context** (web domain known): the entry's Website field must resolve to the SAME
    registrable domain (`accounts.example.com` matches `example.com`, including multi-part
    suffixes like `co.uk`; `badguy-mybank.com` does not match `mybank.example.com`).
  - **App context** (no web domain): the entry's Website field must be an explicit
    `androidapp://com.example.app` link naming that exact package.
  - Entries without a Website field are never offered. If nothing matches, NOTHING is filled
    and the activity explains why instead of failing silently.
- The match is re-checked in the activity after unlock, so a locked (and potentially
  manipulated) service can never introduce a wrong offer.
- `AutofillSaveActivity` prefills the Website field with `https://<domain>` or
  `androidapp://<package>` so newly saved logins are matchable.
- Covered by `AutofillMatchTest` (16 cases: cross-domain, look-alike domains, multi-part TLDs,
  app links, refusal rules).

**Test on a real phone.** This sandbox has no device. Two things need interactive verification:
(a) browser autofill on Android < 14 (the URL-bar fallback path), and (b) the save flow —
Android restricts starting activities from a background service, so `onSaveRequest` first tries
a direct start and, if the system refuses, falls back to a high-priority notification the user
taps; if notifications are disabled it reports `onFailure`. Verify both paths before relying
on the save feature.

### 1.6.2 Reboot-safe wrong-password delay
`VaultController.kt` (`remainingLockSeconds`, `wrongAttempt`, `attemptsCleared`).

`elapsedRealtime()` restarts near zero after a reboot, but the saved `delay_until` did not —
an unlucky reboot could leave the user waiting for the whole uptime of the previous boot. The
delay is now stored together with the boot counter (`delay_boot`); `remainingLockSeconds()`
returns 0 when the boot counter differs. After a reboot the WAIT is dropped, but the FAILURE
COUNT stays, so erase-after-N still works.

### 1.6.3 Decrypted attachment copies are cleaned up
`VaultController.kt` (`clearAttachmentCache`, called in `init`).

"Open attachment" writes a decrypted temp file into the app-private cache; these copies were
never deleted. They are now wiped when the controller is created (i.e. when the process starts
or an activity using it is opened). It is deliberately NOT wiped on `lock()` — the app locks
when it goes to the background, which would delete a file an external viewer is about to read.

### 1.6.4 Kit passphrase minimum raised to 14 characters
`App.kt` (`KitScreen` save dialog). The kit file is meant to be synced to the cloud, so its
passphrase is its only protection; 8 characters was too short for that job.

### 1.6.5 Smaller fixes
- **Clear history** (`VaultStore.clearHistory`, `VaultController.clearHistory`, button on the
  entry detail page with a confirm dialog): deletes all stored previous versions of an entry —
  including their old passwords and TOTP secrets — without snapshotting the current one.
- **Attachment size cap**: per entry, total attachments are limited to 5 MB (and 2 MB per
  file), so a few dozen attachments can't slow down every save and unlock.
- **Rollback tracking is kept in sync on every save**: `VaultStore.afterSave` updates the
  app's private vid+rev bookkeeping immediately, not just at lock/unlock.
- **CSV import/export is wired into the UI** (1.6.7): Settings > "Move data between password
  managers". Export is gated behind the master password AND an explicit plain-text warning;
  import merges only NEW logins (title + username + password + url identical = duplicate) and
  resets the TOTP lock (2FA seeds may arrive in the file).
- **1.6.7 — cryptographic anti-rollback**: the pre-1.6.7 prefs copy of (vid, rev) is now
  protected by a device-bound HMAC (`RollbackGuard`): an AndroidKeyStore HMAC-SHA256 key
  (non-exportable, excluded from backups) tags `"ironvault:rollback:v1:<vid>:<rev>"`, and the
  tag is re-verified against the file at every unlock. A rolled-back file (same vault id,
  lower revision), a swapped-in different vault, or a rewritten prefs file now fails the tag
  check instead of only a value comparison. No tag recorded yet (first run, upgrade, app-data
  restore without prefs) is treated as FRESH, never as an alarm; the same warn + biometric
  reset behavior as before applies on TAMPERED.

### 1.6.6 Repository hygiene
- GitHub Actions are pinned to commit SHAs (latest of the same major version):
  `actions/checkout@11d5960…` (v4.4.0), `actions/setup-java@cf277c60…` (v4.9.1),
  `gradle/actions/setup-gradle@748248dd…` (v4.4.4), `actions/upload-artifact@ea165f8d…` (v4.6.2),
  `github/codeql-action@915412ff…` (v4.39.5). Dependabot (`weekly`, `gradle` +
  `github-actions`) keeps them and the library versions current; it updates SHAs together with
  the version comment.
- New `codeql.yml` workflow: java-kotlin analysis on pushes/PRs and weekly.
- Libraries bumped (late-2024 releases): Compose BOM 2024.12.01, core-ktx 1.15.0,
  CameraX 1.4.1, BouncyCastle 1.79. AGP 8.7.3 / Kotlin 2.0.21 were already current.
  **These bumps are not compile-verified in this sandbox** — CI's build is the first check.
- **Gradle dependency verification** could NOT be generated here (needs a full Gradle+SDK
  environment). To enable it, run once with network access:
  `gradle --write-verification-metadata sha256 help` (or `gradle/gradle/verification-metadata.xml`
  via the dependency-verification plugin), review the generated
  `gradle/verification-metadata.xml`, commit it, and add `org.gradle.dependency.verification=strict`
  to `gradle.properties`.
- **CodeQL/lint**: CodeQL is wired up; Android lint is not added as a CI gate yet
  (`gradle lint` can be added to the test job when the team is ready for its findings).

### 1.6.8 Inline keyboard suggestions (GPM-style chips)
`VaultAutofillService.kt`, `AutofillMatch.kt`, `autofill_service_config.xml`, new dependency
`androidx.autofill:autofill:1.3.0`.

On Android 12+, inline-capable keyboards (Gboard and friends) now show an unlock chip directly
in the keyboard's suggestion bar — the same entry-point UX as Google Password Manager:

- The service declares `android:supportsInlineSuggestions="true"` and builds the chip from the
  IME's `InlineSuggestionsRequest` only when the keyboard advertises the v1 UI template
  (`UiVersions.INLINE_UI_VERSION_1`); anything else falls back to the classic dataset picker.
- **The chip carries no credential data.** The service never holds plaintext and the vault is
  always locked while another app is on screen, so the slice contains only the app icon, the
  app name, and the fill target (web domain or app label) — the same information the old
  picker dataset already showed. Ranked credential matching still happens exclusively in
  `AutofillAuthActivity` after unlock (`AutofillMatch.ranked`), re-checked there.
- Long-press attribution opens IronVault itself (`MainActivity`), not any fill-capable surface.
- The dataset keeps its `RemoteViews` fallback presentation and its authentication
  `IntentSender`, so if the keyboard drops the inline UI the dropdown picker still renders it.
- Android 11 (`minSdk 30`) devices keep the dataset-picker flow: the dataset overload that
  pairs an inline presentation with a RemoteViews fallback exists from API 31 only.
- `androidx.autofill:autofill:1.3.0` is pinned in `gradle/verification-metadata.xml` by
  sha256 (aar, pom, and Gradle module metadata, taken from Google Maven).
- `AutofillMatchTest` covers the chip text. The slice-building path needs interactive
  verification on a real phone with Gboard — this sandbox cannot render keyboard UI.

## A. Real holes that were fixed

### 1. Sensitive actions now require the current master password
`VaultController.kt` (`GateAction`, `requestGate`, `submitGate`) + `App.kt` (`PasswordGateDialog`).

These operations verify the CURRENT master password via `VaultStore.verifyPassword` before they
run, exactly like "Maximum protection" always did:

- Change master password / enable the Secret Key (`CHANGE_PASSWORD`)
- Export an encrypted backup (`EXPORT_BACKUP`)
- View the Secret Key / open the emergency kit (`SHOW_KIT`)
- Turn off biometric unlock (`DISABLE_BIO`)
- Restore a backup (import) (`IMPORT_BACKUP`)
- Erase everything (`ERASE_ALL`)
- Reveal/copy authenticator codes when the TOTP lock is on (`TOTP_REVEAL`)

A wrong password in the gate counts as a wrong vault attempt (same delays, same optional erase).
The gate verifies against the vault's actual key-wrap blob, not a stored hash.

### 2. The emergency kit is never written as plain text any more
`KitCrypto.kt`, `VaultController.kt` (`startKitExport` / `finishKit`), `App.kt` (`KitScreen`).

The old "Save as file" button (plain-text `.txt` with the Secret Key) is gone. The kit file is
now AES-256-GCM encrypted with a SEPARATE kit passphrase (Argon2id, 64 MiB / 3 passes), so it is
safe to sync to Google Drive or Dropbox. Format (JSON): `{"fmt":"ironvault-kit","v":1,"salt","m","t","p","ct"}`
where `ct` = 12-byte nonce + ciphertext + tag, plaintext = the human-readable kit text.
The on-screen view and 30-second clipboard copy remain the primary ways to store the key.

### 3. The "every N days" check uses the elapsed-time clock
`VaultController.kt` (`markPasswordUnlock`, `bioAllowed`).

The biometric window is now measured with `SystemClock.elapsedRealtime()` plus the boot counter.
Setting the wall clock back or forward cannot stretch the window any more. `elapsedRealtime()`
resets on reboot and the boot counter invalidates the window on reboot, so the combination is safe.

### 4. Real password strength check
`PasswordStrength.kt` (offline, no dependencies).

A compact zxcvbn-style estimator: ~500-entry common-password list, ~900-word English dictionary,
l33t-speak normalisation (symbols + digits between letters, e.g. `dr4g0n` → `dragon`), and
pattern penalties for keyboard runs, alphabet/digit sequences, repeats, repeated blocks and
word+year tails. Master passwords must be at least 12 characters AND reach score 3 (~10^8
guesses); `Password1234!`, `P@ssw0rd123`, `qwerty...`, `dragon1987`-style passwords are all
rejected with a reason shown to the user. A live strength label is shown while typing on the
setup screen and in the change-password dialog.

Honest limits: this is NOT real zxcvbn; the dictionaries are much smaller, so some weak but
unusual passwords can slip through and some strong ones can be flagged. It is a pragmatic
offline filter, not a guarantee.

### 5. Inactivity timeout
`VaultController.kt` (`onUserInteraction`, `checkInactivity`, ticker) + `MainActivity.kt`
(`onUserInteraction`).

Optional setting: Off / 1 / 5 / 15 minutes (default 5). Every touch or key press in the app
refreshes the timer; a 15-second ticker (and `onResume`) locks the vault when the time is
exceeded — you no longer have to leave the app for it to lock. Leaving the app still locks
immediately as before. System file pickers suspend the check while open.

### 6. Delays after wrong passwords, optional erase-after-N
`VaultController.kt` (`wrongAttempt`, `remainingLockSeconds`), `App.kt` (`LockedScreen` countdown).

After 3 consecutive failures the app enforces a growing wait (5 s, 10 s, 20 s, 40 s, then capped
at 60 s) before the next attempt is accepted — enforced with `elapsedRealtime`, so rebooting
does not skip it, and the counter survives the app being killed (it lives in prefs). An optional
setting erases the whole vault after 5 or 10 failures (default: never). The unlock button is
disabled and shows a live countdown while a wait is active.

### 7. Backup import confirms replacement
`VaultController.kt` (`startImport`), `App.kt` (`PasswordGateDialog`, `IMPORT_BACKUP` text).

Restoring a backup when a vault exists first shows the password gate with a red warning:
"This will REPLACE the vault currently on this device — its entries, its Secret Key and its
settings." On a fresh install (no vault) it goes straight to the picker.

### 8. Clipboard is cleared only if it still holds what was copied
`VaultController.kt` (`copy`, `clearClip`).

Before `clearPrimaryClip()` the app compares the current primary clip against the text it
copied; if the user copied something else in the meantime (from any app), that content is left
alone. Passwords revealed on the detail screen still auto-hide after 15 seconds.

### 9. Passwords as Kotlin Strings
Not fully fixable in Kotlin/Compose (UI state is String-based), so the practical mitigations
stay and were kept tight: revealed passwords hide after 15 s; clipboard copies are marked
sensitive and cleared after 30 s (only if untouched); crypto code keeps passwords as
`CharArray` and wipes them (`createVault`, `unlock`, `changePassword`, `changeStrength`,
`verifyPassword`); the Secret Key lives in a `ByteArray` that is zeroed on lock.

## B. Hardening

### 10. `setUnlockedDeviceRequired(true)`
`BioKeys.kt` and `DeviceSecret.kt`. Both Keystore keys (biometric wrap key and Secret Key wrap
key) refuse to work while the device is locked (e.g. right after boot, before first unlock).

### 11. Hardware-backed check with a Settings warning
`BioKeys.hardwareBacked()` / `DeviceSecret.hardwareBacked()` (via `SecretKeyFactory` +
`KeyInfo.isInsideSecureHardware`), shown in `App.kt` `SettingsScreen`. When a key is reported as
NOT inside secure hardware, Settings shows a red warning recommending a longer master password.
`null` (unknown / key not created yet) shows nothing rather than a false alarm.

### 12. Data is bound to the vault ID + revision counter
`VaultStore.kt` (`aadDataV3`, `aadWrapV3`, `wrapAad`, `ensureVaultId`, `save`, `loadData`).

- Every vault has a random 16-byte `vid` in the header. From this version, the encrypted data
  blob is sealed with the context `ironvault:v3:data:<vid>:<rev>` and the key wrap with
  `ironvault:v3:wrap:<m>:<t>:<p>:sk:<vid>`, where `rev` is a counter incremented on every save.
- A data blob can therefore not be transplanted from another vault, nor rolled back to an older
  revision without also rewriting the header — both fail the GCM integrity check.
- The app ALSO remembers `vid` + `rev` in its (private) preferences, outside the vault file. If
  the file on disk is a different vault or an older revision at unlock time, the app warns loudly
  and resets biometric unlock (`vaultSwapDetected` / `warnAboutSwappedVault`).
- Old vaults keep opening with their legacy contexts; they are upgraded lazily: the next save
  moves the data blob to the v3 binding, and a password/strength change moves the wrap too.

### 13. Backup import replacement warning
See item 7.

## C. Features

### 14. Offline password health check
`HealthCheck.kt` + `App.kt` `HealthScreen` (Settings > Password health). Finds:
- **Reused**: the same non-blank password on two or more entries.
- **Weak**: passwords the offline strength meter scores very low.
- **Stale**: passwords unchanged for over a year (entries record `pwUpdated` from now on;
  entries created by older versions have no date and are not flagged).
Everything runs on the device; nothing leaves the phone.

### 15. Android Autofill (opt-in) — passkeys NOT supported
`VaultAutofillService.kt`, `AutofillParser.kt`, `AutofillActivities.kt`, `res/xml/autofill_service_config.xml`.

- The service is declared in the manifest but inert until the user switches it on in Settings
  AND selects IronVault as the system autofill service (a button deep-links there).
- The service only detects text fields with explicit username/email/password hints or ids in
  OTHER apps (never our own), and because the vault is always locked while another app is on
  screen (lock-on-leave), filling always routes through `AutofillAuthActivity`: you unlock with
  master password or biometrics, then the real values are handed to the system. The service
  itself never sees plaintext.
- `onSaveRequest` offers to store credentials typed in another app via `AutofillSaveActivity`
  (unlock first, confirm the fields, then it is encrypted into the vault).
- Our own windows keep `IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS`, so other autofill
  services still cannot read our fields.
- **Passkeys (WebAuthn/FIDO2) are NOT implemented.** Real passkey support needs the Credential
  Manager API, CTAP transport handling and a WebAuthn implementation; shipping a half-working
  version of that without on-device testing would be worse than not shipping it. Storage of
  recovery codes as secure notes works today.

### 16. Secure notes
`Models.kt` (`Entry.KIND_NOTE`), `App.kt` (`EditScreen` type toggle, `DetailScreen` note view).
A note entry stores only a title and encrypted text — no username/password/TOTP fields. The
entry type can be switched while editing; converting a login to a note keeps the old version in
history.

### 17. File attachments
`Models.kt` (`Attachment`), `VaultController.kt` (`addAttachment`, `openAttachment`,
`removeAttachment`), `App.kt` (`DetailScreen`), `res/xml/file_paths.xml` + manifest provider.
Attachments (any file type, max 2 MB each) are stored Base64-INSIDE the encrypted vault blob —
no separate plaintext file on disk. "Open" writes a temp file in the app-private cache and
hands it to a viewer via FileProvider (read-only grant). History snapshots deliberately do not
store attachment contents (size limits); the live entry keeps them.

### 18. Entry history (undo bad edits)
`Models.kt` (`HistoryItem`), `VaultStore.kt` (`upsert` snapshots the previous version, capped at
10 per entry; `restoreHistory`), `App.kt` (`DetailScreen` history list with Restore).
Every save of an existing entry keeps the previous version. Restoring an old version stores the
current one in history too, so a restore is itself undoable. History is part of the encrypted
vault file.

### 19. Separate lock for TOTP codes
`App.kt` (`EntryRow`, `DetailScreen`, `SettingsScreen`), `VaultController.kt` (`totpLockOn`,
`totpUnlocked`, `GateAction.TOTP_REVEAL`).
Optional setting (default off). When on, authenticator codes are hidden everywhere (home list
shows "Locked") and revealing/copying them for the current unlock session requires the master
password. The session flag resets on lock, erase and import. One stolen unlocked vault no longer
means passwords and 2FA together.

## D. Known remaining limits

- **Kotlin Strings** hold passwords while shown/edited (see A9). A CharArray-based UI would be
  needed to do better.
- **The strength meter** is a lite estimator (see A4).
- **Autofill** widens attack surface (as the review noted); it is opt-in, matches by
  app/web-domain only (see 1.6.1), and its dataset presentation is deliberately minimal.
  Still not implemented: passkeys (WebAuthn/FIDO2) — see item 15.
- **Rollback detection (B12) is now cryptographically anchored (1.6.7).** The encryption
  catches a transplanted data blob and a data blob that doesn't match the header's revision,
  and `RollbackGuard` closes the remaining hole: a device-bound MAC of (vid, rev) lives
  outside the file (AndroidKeyStore HMAC key, non-exportable, not included in app backups),
  so a WHOLE older file - or file + prefs rewritten together - no longer verifies at the
  next unlock. What still defeats it: an attacker who can use the app itself to re-record
  (i.e. root + unlocked device, which already defeats bigger controls), or a device where
  the Keystore is unavailable - the guard then degrades to FRESH (plain bookkeeping) rather
  than raising false alarms.
- **Autofill save flow on real devices** needs interactive verification (background-activity
  restrictions; notification fallback) — see 1.6.1.
- **Attachments** are limited to 2 MB each and 5 MB per entry to keep the vault file and
  unlock fast.
- The unit-test suite (118 tests) runs on the JVM; the Android-only layers (Compose UI,
  Keystore, autofill service) are exercised by CI's build but need a real device for
  interactive verification.

## E. Native Rust core (wired into the app since 1.6.7)

`native/ironvault-core/` is the crypto layer ported to Rust and exposed through UniFFI,
following the 1Password/Bitwarden/Signal model (native core, platform UI). It exists so the
secret-handling hot path can move out of the JVM heap: the vault key (DEK), the KEK and the
decrypted entry list live in native memory and are zeroized on `lock()` and on drop; the
master password crosses the FFI once per unlock and is zeroized right after the KDF. The
primitives are RustCrypto `argon2` / `aes-gcm` / `hmac`+`sha1`+`sha2` / `zeroize`, pinned to
the widely-audited `digest 0.10` family, with `Cargo.lock` committed, Dependabot on it and
`cargo audit` in CI.

What makes it safe to build on is the equivalence harness:

- **Kotlin → Rust**: `vectors/golden.json` is generated from THIS app's code
  (`vectors/gen/run.sh`). The Rust tests must reproduce every value — Argon2id outputs, the
  HMAC Secret-Key mix, fixed-nonce AES-GCM ciphertexts, full vault files (open / verify /
  tamper / key rotation / re-wrap), kit files, RFC 6238 codes, base32, otpauth URIs and every
  autofill rule.
- **Rust → Kotlin**: `vectors/rust_sealed.json` is sealed by the Rust core with a test-only
  deterministic DRBG. `cargo test` reproduces those bytes byte-for-byte on every commit, and
  the app's `GoldenVectorTest` opens the file with the app's own classes and keeps writing on
  top of it (the revision counter continues across the language boundary).
- **FFI**: the generated Kotlin bindings are compiled and driven against the real
  `libironvault_core.so` on the host JVM (`tools/run_bindings_smoke.sh`, 22 checks).
- 16 cargo tests + 11 golden-vector JVM tests; `cargo fmt` / `clippy -D warnings` /
  `cargo test --locked` run in CI as a separate job before any APK is built.

The app is wired to the core (1.6.7):

- `CoreGateway` loads `libironvault_core.so` once and probes it (the probe also runs UniFFI's
  API checksum verification, so a stale .so reads as "not available", never as a crash).
- The emergency-kit encryption (`KitCrypto.seal` / `open`) and TOTP code generation
  (`Totp.code`) use the FFI path when the library is present and fall back to the pure-Kotlin
  implementations otherwise (unit tests always run on the Kotlin path; on devices the CI-built
  APK ships the native core).
- The Gradle task `buildIronvaultCoreNative` (app module) builds the .so for all four ABIs
  with `cargo-ndk --platform 30` and packages them via a generated jniLibs folder; it skips
  itself with a log message (never an error) when cargo / cargo-ndk / rustup / the NDK are
  absent. CI's release job installs the toolchain, so CI release APKs always carry the native
  core. The Settings screen shows which crypto core is active.
- The UniFFI Kotlin bindings are compiled into the app from
  `app/src/main/java/com/ironvault/core/ironvault_core.kt` (copied from
  `native/ironvault-core/bindings/kotlin`; regenerate with
  `native/ironvault-core/tools/run_bindings_smoke.sh` when the crate API changes). R8 keeps
  JNA and the bindings (`app/proguard-rules.pro`).
- Still on the pure-Kotlin path by design: the vault envelope (`VaultStore`) and the autofill
  matcher (which now ranks best matches and has no Rust counterpart for the ranking). The
  switchover plan for the envelope remains in `native/ironvault-core/docs/ANDROID_INTEGRATION.md`
  (leaf features first, envelope next, then moving bulk secret reads off the JVM). While both
  implementations exist, the golden vectors are the contract: any change that makes either
  side fail them is a compatibility break and does not ship.


## Version 1.8 security notes

### The last JVM key touch is gone: creation happens in Rust
`CoreVault.createNew(password, secretKey, maximum)` (new UniFFI constructor) derives the
Argon2id KEK, generates the vault key and wraps it entirely inside Rust; the app-side
`VaultStore.create` no longer builds a DEK on the JVM at all (it never existed there).
`SECURITY-NOTES` 1.7 listed that creation gap as a remaining limit — this closes it.

### Process-level memory hardening (native/ironvault-core/src/hardening.rs)
`hardenProcess()` is called by `CoreGateway` as soon as the native library loads, before
any key material exists:
- `setrlimit(RLIMIT_CORE, 0)` — a crash can never write the key or decrypted entries to a
  core file on disk.
- `prctl(PR_SET_DUMPABLE, 0)` — the process is marked non-dumpable; ptrace attach by other
  (same-user) processes is refused, `/proc/self/mem` becomes root-only (the same call
  Chromium makes on Android).
- The vault key now lives in a `LockedBuf`: its pages are pinned with `mlock(2)` so the
  kernel can never swap them out or push them into a compressed swap image (zRAM); the
  buffer is zeroized and unlocked on `lock()`/drop. If `RLIMIT_MEMLOCK` is too small on a
  given device the mlock fails gracefully — the key is still native-only and zeroized, just
  without swap protection.

### Field-level reads: passwords are never loaded in bulk
The app's UI list is now built from `entriesMetaJson` — the core returns every entry with
`password`, `totpSecret`, passkey private keys and hidden custom-field values REPLACED by
markers (`pwSet` / `totpSet` / `masked`). The JVM holds metadata only. At the moment a
value is revealed the UI asks the core for exactly ONE field (`revealField(id, field)`) —
and the detail screen shows it only while the finger is held down (press-and-hold reveal;
release clears it). The editor fetches one full entry (`entryFullJson`); CSV export, the
health report and the duplicate finder materialize the full list only while that explicit,
password-gated screen is open. Writes: bulk saves go through `mergeEntriesJson`, which
re-inherits every stripped secret from the core's stored copy, so a metadata write can
never erase a value; the editor's full-save can (it fetched the full entry first, so it is
authoritative). History restores happen inside the core (`restoreHistory`), so old secret
values never pass through the app.

### Storage padding: the file size reveals a bucket, not a count
Every sealed blob (decoy AND hidden) is padded to a fixed size bucket
(16 KiB / 64 KiB / 256 KiB / 1 MiB / 4 MiB / 16 MiB) before encryption: a 4-byte
big-endian real-length prefix, the JSON entry list, then random filler to the bucket.
An attacker with the vault file sees only which bucket the vault uses — the entry count
and the length of every secret are hidden inside the ciphertext. Legacy unpadded blobs
are still read transparently by both the Rust core and the Kotlin reference reader.

### Multi-layer vault: decoy partition + hidden partition
`createHiddenPartition(secondPassword)` adds a second, fully independent decryption layer
to the same vault file: its own random key (`hwrap`, wrapped like the decoy key with the
same Secret-Key mix), its own Argon2id salt/params (`hsalt`/`hm`/`ht`/`hp`) and its own
sealed entry list (`hdata`, AAD `ironvault:v4:hdata:$vid:$hrev`).
- The STANDARD password keeps opening the decoy partition (your everyday accounts); the
  second password opens the hidden one; wrong passwords return `false` identically for
  both layers, and password changes / strength changes apply per active layer only.
- A hidden save re-seals ONLY `hdata` and bumps `hrev` — the decoy blob (which only the
  decoy key can re-seal) stays valid, and vice versa.
- Biometric/YubiKey unlock opens whichever partition's key was wrapped when that second
  factor was set up; removal of the hidden partition is only possible from a decoy
  session, so a hidden list can never be re-sealed over the decoy blob by mistake.
- Honest limits: the header field NAMES are not secret, so someone who reads this
  open-source code and the file can see a hidden partition EXISTS; what stays protected
  is every byte of its content, behind Argon2id + the second password. The decoy content
  must be believable — the app starts the hidden partition empty and the decoy partition
  is whatever you already keep there.

## Version 1.7 security notes

### The vault moved into the Rust core
When `libironvault_core.so` is packaged, `VaultStore` delegates the whole envelope to
`CoreVault` over UniFFI: unlock, verify, seal, password change, strength change, export,
import and the biometric-wrap bookkeeping. The vault key (DEK) and the decrypted entry
list live in native memory behind a `Mutex<VaultInner>` and are zeroized on lock/drop —
they no longer sit on the JVM heap where a heap dump (or a malicious same-user process
pattern) could reach them. The password and Secret Key cross the FFI once per operation
and are zeroized on the Rust side immediately after use.

Two inherent limits remain, both documented in `native/ironvault-core/src/vault.rs`:
entry JSON crosses the FFI as text when the UI reads or writes entries (UniFFI string
marshalling), and vault CREATION briefly touches a fresh DEK on the JVM (the Rust core
has no `create()`; the envelope is built with the Kotlin reference code and the key is
handed over and wiped in the same breath). The pure-Kotlin path remains byte-for-byte
the reference implementation and is what the JVM test suite and golden vectors cover.

### Passkeys (WebAuthn)
- ES256 keys are generated in software and stored in the encrypted vault (like Bitwarden's
  vault-stored passkeys). No attestation ("none"), so sites learn nothing about the device.
- The provider service never decrypts anything; it answers the begin-phase with an entry
  that opens `PasskeyActivity`. rpId matching is re-checked AFTER unlock inside the app:
  only entries whose stored passkey has the same rpId (or whose website is on the same
  registrable domain) can serve a request, so a malicious relying party cannot pull
  another site's credential.
- User verification is the fresh vault unlock (password/biometrics), so the UV flag is
  only set on an actually-verified session. Signature counters are stored per credential
  and incremented on every assertion.

### YubiKey second factor
- Model: possession factor, exactly like biometric unlock. It wraps a SECOND copy of the
  vault key under HKDF(tap-response, salt=vault-id) and stores that wrap in `yubi.bin`
  NEXT to the vault — never inside backups (export drops it; import requires re-setup).
- The master password path is untouched: removing yubi.bin (or losing the key) leaves the
  normal unlock fully functional. A stolen vault file without the phone and the key is
  still unusable; a stolen PHONE without the key gets the locked vault.
- The challenge is random 32 bytes generated at setup and stored IN the wrap file: it is
  not secret, the security rests on the key holding the HMAC secret. Slot 1 must be
  configured for HMAC-SHA1 challenge-response before setup (`ykman otp chalresp slot1 --generate`).

### Trash semantics
Trash is recoverability, not extra encryption: trashed entries stay inside the same
encrypted vault until purged (manually, or automatically after 7/30/90 days). "Delete
forever" and "Empty trash" remove entries AND their history in the same atomic save.

### Instrumented tests
The new CI `instrumented` job boots an API 34 emulator and runs connectedDebugAndroidTest:
the full UI flow (create → unlock → edit → trash → restore), AndroidKeystore round trips
(DeviceSecret, BioKeys key creation) and manifest wiring checks (autofill service binding,
passkey provider permission + meta-data, widget provider, and the no-INTERNET guarantee).


## Version 1.9 addendum (the "psychopath tier" hardening round)

Everything below is on top of 1.8. New Rust work lives in `native/ironvault-core/src/`
(`hardening.rs`, `vault.rs`); new app code in `EnvWatch.kt`, `MainActivity.kt`,
`VaultController.kt`, `App.kt` and `VaultStore.kt`.

### 9.1 Sealed, immutable key memory (memfd + MADV_DONTDUMP)

`LockedBuf` (hardening.rs) no longer trusts the heap: where the kernel supports it, the
DEK's pages now live in an anonymous `memfd_create` file sealed with
`F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_FUTURE_WRITE` and mapped `PROT_READ`. Even a
process hijacked through a memory-corruption bug can no longer grow, shrink or RE-WRITE
the key region - the kernel refuses; `mmap(PROT_WRITE)` fails and `write(2)` on the fd
still works ONLY for the wipe path, which zeroes the contents through the file-descriptor
side and unmaps. Falls back to the old zeroizing heap buffer where `memfd_create` or
sealing is unavailable (older kernels, some sandboxes). Every mapping (and the heap
fallback) is additionally marked `MADV_DONTDUMP`, so even a crash-dump path that ignores
`RLIMIT_CORE` skips the secret pages. `mlock` semantics and the zeroize-on-drop/wipe
contract are unchanged (tested: `locked_buf_uses_a_sealed_memfd_when_the_kernel_allows_it`).

### 9.2 Seccomp deny-list for the exploit-class syscalls

`harden()` (FFI `hardenProcess`, called on the main thread at startup, `CoreGateway`)
now also installs a classic-BPF `SECCOMP_MODE_FILTER` under `PR_SET_NO_NEW_PRIVS`:
`ptrace`, `process_vm_readv`, `process_vm_writev`, `perf_event_open`, `bpf` and
`userfaultfd` return `EPERM` for the rest of the process life (tested:
`seccomp_deny_list_rejects_userfaultfd_after_harden`). This is a DENY-list on purpose -
an ART app process makes far too many syscalls to enumerate safely, and every denied
call is useless to a legitimate app but is the standard toolkit of local-kernel exploits.
Honest limits: filters (and NO_NEW_PRIVS) are PER-THREAD in Linux; threads created after
the startup call inherit them, anything already running does not - the app calls
`hardenProcess` before any worker thread exists. The filter is best-effort: a kernel or
container policy that refuses it costs us the defence, never the app.

### 9.3 The file no longer reveals whether a hidden partition exists (v5 slot layout)

The 1.8 honest limit - "the header field NAMES are not secret, so someone who reads this
open-source code can see a hidden partition EXISTS" - is gone. Vault format v5
(`pv` = 2): every vault file carries TWO hidden slots (`h*` = slot 1, legacy names for
compatibility; `h2*` = slot 2) ALL THE TIME. Unused slots are filler: a random key wrap
plus a random blob, both sealed under a throwaway key destroyed immediately after use.
No password ever opens a filler slot; a wrong password fails a filler exactly like it
fails a real slot; the field names, field count and blob sizes are identical for every
v5 vault. Old files upgrade silently on their next save (a single-layer v4 vault gains
two fillers, a legacy `pv:1` vault keeps its real hidden layer in slot 1 and gains one
filler in slot 2). Consequences, all deliberate:

- The file cannot answer "is there a hidden partition? how many?" - not to a forensic
  examiner, not even to THIS app. Only the slot passwords know.
- `createHiddenPartition` (decoy session) claims slot 1, then slot 2; the create dialog
  warns that a hidden partition created in an EARLIER session cannot be detected and
  would be replaced (the indistinguishability cuts both ways).
- `removeHiddenPartition` now works from the HIDDEN session (refills only its own slot
  with fresh filler and locks the vault). From a decoy session on a v5 file it is
  REFUSED - the decoy session cannot know what it would destroy. The legacy v4 removal
  path (whole hidden layer dropped) is kept for `pv:1` files.
- Unlock tries decoy, then slot 1, then slot 2 (one Argon2id run each) - wrong passwords
  cost three KDF runs, right passwords stop at the layer that opens.
- The committed cross fixture was regenerated (`IRONVAULT_UPDATE_VECTORS=1 cargo test
  --test cross`); the Kotlin reader opens both v4 and v5 files.

### 9.4 Third (and Nth) hidden partitions

Slot 2 is real the same way slot 1 is: `createHiddenPartition` twice gives three
independent decryption layers (decoy + two hidden), each with its own Argon2id salt,
params, key wrap, padded blob and revision counter. Biometric/YubiKey wraps keep
working against whichever layer their key was wrapped for (`unlockWithDek` tries every
layer). Password change / strength change apply per active layer.

### 9.5 Burn code (coercion-resistant destruction)

A third, independent password (`bsalt`/`bwrap`, deliberately Secret-Key free so it
works even if the Secret Key is lost). Typed at the LOCK screen, after a failed unlock:

- if the password opens ANY layer, the burn is refused and the app unlocks normally
  ("opens_layer") - a master-password typo can never burn;
- if it matches the burn tag (checked with `subtle`'s constant-time equality - no
  timing hints on secret-derived bytes), BOTH hidden slots are re-filled with fresh
  filler and the app persists the header - "burned";
- anything else is "no_match".

The app reports a burned attempt exactly like a wrong password, INCLUDING the
lockout/erase-after-N bookkeeping: a coerced unlock reveals nothing, not even that a
burn happened. The burn code survives burns (reusable against repeated coercion) and
is set/changed/removed from the decoy session in Settings, refused for every existing
password the core can test (with the session's Secret Key, so Secret-Key-mode layers
are covered; the UI additionally refuses the gate-verified master password via a
SHA-256 hash - the master password itself is never stored). Honest limits: Secret-Key
vaults unlock only WITH the Secret Key; if the key is not on the device, the opens-layer
pre-check cannot see those layers, so the app skips the burn attempt entirely in that
situation (better no burn than a burn on a hidden-password typo).

### 9.6 Panic gesture + screen-capture lock-down

- **Shake to panic** (Settings toggle, default on, MainActivity): two hard
  acceleration spikes within 600 ms wipe the clipboard, lock the vault (keys zeroized
  in the core) and close the app. Nothing is deleted - the vault reopens normally.
- `window.setRecentsScreenshotEnabled(false)` (Android 12+) removes the task-switcher
  screenshot machinery; `addOnScreenCaptureCallback` (Android 14+) locks the vault if
  anything starts capturing the screen anyway. FLAG_SECURE (since 1.5) stays.

### 9.7 Hostile-environment watch (EnvWatch)

`EnvWatch.kt` probes what Android exposes WITHOUT permissions: USB debugging
(`Settings.Global.ADB_ENABLED`), developer options, accessibility services with
`CAPABILITY_CAN_RETRIEVE_WINDOW_CONTENT` (the standard exfiltration channel), and
whether the active keyboard is a third-party app (a keyboard sees every keystroke).
The decision logic is pure and unit-tested (`EnvWatchTest`); the warnings are shown in
a banner on the lock screen, the vault home and Settings - before any secret is
revealed. New **paranoid mode** (Settings): with it on, `revealField` refuses to hand
out ANY secret while a screen-reading accessibility service is enabled (TalkBack users
should leave it off). Password fields also set `autoCorrect = false` +
`capitalization = None` (no IME learning/sync/suggestions).

### 9.8 Revealed secrets are drawn on a Canvas

The press-and-hold reveal (password, hidden custom fields) now renders through
`SecretCanvasText`: the value is drawn on a Canvas instead of a `Text` composable, so
it is not in the accessibility tree (no screen reader can read it - trusted or not),
cannot be selected, copied, autofilled, shared or searched, and never enters an IME or
clipboard buffer. Copying stays an explicit button that goes through the field-level
read.

### 9.9 Build + supply-chain posture (Rust core)

- `[profile.release]`: `overflow-checks = true` (integer overflow in envelope code must
  panic, not wrap), `codegen-units = 1`, `lto = "thin"`. Panic strategy stays `unwind`
  ON PURPOSE: unwinding runs the zeroize `Drop`s; `panic = "abort"` would skip them.
- `#![deny(unsafe_code)]` crate-wide; the audited syscall layer (`hardening.rs`) opts
  back in explicitly - the unsafe surface is exactly one file.
- `deny.toml` + a `cargo deny check` CI step next to cargo-audit (licenses, advisories,
  yanked crates, unknown registries denied).
- New hostile-input test (`hostile_vault_files_never_panic`): byte mutations,
  truncations, deep nesting, huge numbers and garbage headers must produce clean
  refusals, never panics - a fuzz-smoke gate for the parser.

### Remaining honest limits of 1.9

- A ROOTED device (or any attacker who can read process memory as root) still defeats
  everything in 9.1-9.2: seccomp is per-process deny, not a sandbox, and memfd contents
  are readable via root's `/proc/pid/mem`. These defences raise the bar for
  non-root attackers and for post-mortem forensics.
- The v5 file hides WHETHER a hidden partition exists from everyone - including the
  app's own decoy session. That is the feature, but it makes slot management
  deliberately conservative (create warns, decoy-session removal is refused).
- The burn destroys hidden slots; the DECOY partition and the burn code itself survive.
  If you are coerced into giving the decoy password AFTER a burn, the decoy vault is
  what an attacker sees - the decoy's believability is still your responsibility.
- `EnvWatch` reads only what unprivileged Android exposes; an attacker who disables
  the probes (root) is out of scope by definition.

## Version 2.0 addendum (batch 3: "beyond the memory wall")

Batch 1 (1.8) put the vault key in sealed, mlocked, non-dumpable memory. Batch 2 (1.9)
took away the attacker's syscalls. Batch 3 assumes those walls can be climbed and makes
the key *unusable* and the tampering *visible*; it also hardens the input path, the
filesystem surface, the supply chain, and the app's own self-image. Rust work: `hardening.rs`
(`FencedBuf`, `ShardedKey`, `IntegrityWatch`, `mlockall`, `mincore`), `vault.rs` (layer-bound
contexts, commitment tags, unlock cadence, audit chain, panic-safe scrub). App work:
`RuntimeIntegrity.kt`, `Posture.kt`, `AirGap.kt`, `SignaturePin.kt`, `HardenedPrefs.kt`,
`SecureKeyboard.kt` (new); `VaultStore.kt`, `VaultController.kt`, `App.kt`, `MainActivity.kt`,
`VaultCrypto.kt`, `AndroidManifest.xml` (changed). A dedicated CI gate now regenerates the
UniFFI Kotlin bindings and fails on drift.

### 10.1 mprotect read-fencing (`FencedBuf`)

The recombination buffer for the key is a `PROT_NONE`-by-default anonymous mapping.
`with_access` flips it to readable for exactly one closure, wipes the pages inside the
window, and flips it back. Outside the window, a stray read of that memory is a SIGSEGV,
not a key. Honest limit: a ROOT attacker can simply `mprotect` the range again - the fence
targets everyone else (injected code that does not expect the fault, exploit chains
without a syscall-free fast path).

### 10.2 XOR key sharding (`ShardedKey`)

The DEK is stored as two independent XOR shards in separate `LockedBuf`s; no single memory
object holds the whole key at rest, and the assembled key exists only inside the fenced
window while a crypto call runs. A single out-of-bounds read anywhere can no longer
reconstruct the key. Shards are read-only after construction, so the watchdog can verify
them concurrently with vault operations.

### 10.3 `mlockall(MCL_CURRENT | MCL_FUTURE)` + `mincore(2)` swap audit

`harden()` now pins the whole address space best-effort (Android's RLIMIT_MEMLOCK caps
how much actually sticks; the per-buffer mlocks remain the guarantee). `LockedBuf::is_resident`
asks the kernel via `mincore` whether every page of a key buffer is still in RAM - a locked
page that left RAM is tampering, not bad luck, and the watchdog treats it as such.

### 10.4 Key-tamper watchdog (`IntegrityWatch`)

A background thread re-derives an HMAC-SHA256 tag over the assembled key every 3 seconds
with a one-time random MAC key of its own (held in a `LockedBuf`, only a `Weak` reference
to the key), compares it constant-time against the tag computed at arm time, and runs the
`mincore` residency audit. Any mismatch poisons the process: the next vault operation
wipes the key and the decrypted entries and refuses (`with()` poison gate, exported as
`integrityStatus` - the app polls it every 15 s and locks + warns on "poisoned"). Honest
limit: the watchdog detects CORRUPTION and mutation of the key in RAM; an attacker who can
read the key without touching it (root + `/proc/pid/mem`) is not detected by this - the
sharding and fencing reduce what a single read yields.

### 10.5 Panic-safe unwind

Every exported vault operation runs through `with()` / `with_plain()`, which catch unwinds,
SCRUB the key and decrypted entries while the mutex is still held, and only then resume the
panic. Panic strategy stays `unwind` ON PURPOSE (abort would skip the zeroize Drop impls).

### 10.6 Vault-file IO hardening (Kotlin side - the core does no file IO)

`VaultStore.writeText` now (1) refuses to write over a symlink, a hard-linked file
(`unix:nlink > 1`) or a non-regular file, (2) fsyncs the DIRECTORY after the atomic rename
so the rename itself survives a power cut, and (3) reads the file back and verifies
byte-for-byte before declaring a save successful. The init path runs the same checks before
reading. Best-effort on filesystems without unix attributes.

### 10.7 Layer-bound crypto contexts + key-commitment tags

Two format changes, both invisible in the file (AADs are never stored) and uniform across
real slots and filler slots:

- **Layer-bound wrap and slot-data contexts.** New seals use
  `ironvault:v5:wrap:$m:$t:$p:$sk:$vid:$layer` (layer = decoy | h1 | h2) and
  `ironvault:v5:hdata:$vid:$slot:$rev`. The historical shared contexts let a decoy wrap be
  swapped with a hidden-slot wrap (and slot 1's data blob with slot 2's - identical AAD,
  identical vid, only rev had to match). Readers try the new contexts first and fall back to
  v3/v4/v2/v1 for blobs written by older versions.
- **Key-commitment tags for the decoy layer** (`wtag`, `ctag`). AES-GCM does not commit to
  its KEY; `ctag = HMAC(HMAC(dek, "commit:data"), aad || blob)` is verified constant-time
  BEFORE the GCM open, so a transplanted blob or key-substitution attempt fails the tag
  check instead of "decrypting" something under the wrong key. The tag is written by every
  decoy save (Rust and the Kotlin reference path alike) and verified on open when present.
  Hidden slots deliberately carry no tag: filler/real indistinguishability is load-bearing,
  and their protection comes from the layer-bound contexts above.

### 10.8 Epoch rotation (unlock cadence)

`unlockEx` (used by the app; plain `unlock` keeps its legacy semantics for tests) bumps an
in-file unlock counter (`uc`) and, every 25 unlocks (or via the test hook), rotates the
active layer's vault key: a fresh random DEK wrapped under the SAME KEK (the re-wrap needs
the KEK, which is never stored, so rotation happens inside the password moment), entries
re-encrypted, `ep` bumped, biometric wrap dropped. The app persists the returned header
immediately, clears the biometric/YubiKey wraps and asks the user to re-register them.
Honest limits: this caps the lifetime of one DEK across ciphertexts, forces blobs onto the
newest context scheme on a natural cadence and kills old biometric wraps - but it is NOT
forward secrecy against the master password (old file copies still open with the password;
that requires a password change, which already rotates everything). The unlock counter is
header metadata of the same class as `rev` (which already revealed save counts).

### 10.9 Tamper-evident audit chain

Every decoy save folds bounded mutation records (adds/removes/changes, ids capped) into an
append-only SHA-256 hash chain that lives INSIDE the encrypted header field `audit`, sealed
under `HMAC(dek, "audit-key")` with the current rev in its AAD. `auditVerify` recomputes the
chain; the app surfaces a broken chain after unlock. Honest limits: the chain is advisory
evidence protected by the same key as everything else - it adds sequence integrity and
visibility, NOT external notarization; a root attacker running the app's own code can
recompute it. It covers the decoy layer only (a hidden session holds only its own key). A
Kotlin-reference-mode save drops the (un-updatable) chain instead of leaving a stale one.

### 10.10 Anti-instrumentation tripwire (`RuntimeIntegrity`)

`/proc/self/status` TracerPid and a `/proc/self/maps` scan for Frida / Substrate /
(X)posed / SandHook markers. Findings always go to the banner; paranoid mode refuses to
unlock. This is the detection layer the seccomp deny-list cannot provide (a debugger
attached BEFORE startup, or syscall-free injection frameworks).

### 10.11 Root / debug / SELinux posture (`Posture`) + overlay-weapon count

su/Magisk/KernelSU artifacts, debuggable/test-key builds, permissive SELinux, and a count
of installed apps holding SYSTEM_ALERT_WINDOW (via the new manifest `<queries>` block) all
feed the hostile-environment banner. Detection, not defense - honest by design.

### 10.12 Self-enforced air gap (`AirGap`)

At every unlock the app asserts its own installed manifest declares no INTERNET (or any
network) permission. A future build that grows one refuses to unlock with a loud message -
the zero-network claim becomes a runtime invariant, not a README line.

### 10.13 Runtime APK signature pin (`SignaturePin`)

The signing-certificate SHA-256 is pinned at first run (inside the MAC-protected prefs) and
re-checked on every unlock. A re-signed/tampered rebuild warns loudly; paranoid mode
refuses to unlock. Honest limit: the pin is first-run - a tampered build installed BEFORE
first use becomes the pinned original; a legitimate re-sign by the owner triggers the same
warning (paranoid users turn it off knowingly).

### 10.14 MAC-protected security preferences (`HardenedPrefs`)

The settings a coercion/root attacker would flip (paranoid mode, panic shake, inactivity
timeout, erase-after-N, autofill, TOTP lock, secure keyboard, screen-off lock, signature
pin) are mirrored into a file carrying an AndroidKeyStore HMAC tag - the same trust anchor
as RollbackGuard. On startup the protected values are restored FROM the store (plain-prefs
edits made outside the app are reverted); a broken tag wipes the store and warns.

### 10.15 In-app secure keyboard (`SecureKeyboard.kt`)

Master passwords (lock screen + gate dialogs) are typed into a self-drawn key grid backed
by a char buffer: no third-party IME receives a keystroke, there is no suggestion history,
no clipboard path and no accessibility tree text; the display shows dot-count only via
Canvas. Keys shuffle once per session in paranoid mode. The buffer is zeroized on submit.
Honest limit: the final handoff to the unlock API is still a `String` (see limit A9 in
section D - the full String-free path stays future work); the keyboard removes the IME and
clipboard channels, which are the ones third-party code can reach.

### 10.16 Cold-boot defence + process-death scrub

A `SCREEN_OFF` receiver locks the vault (keys wiped from RAM) the moment the screen goes
off - configurable, on by default. `onTrimMemory(TRIM_MEMORY_COMPLETE)` locks before the
system kills the process. Combined with 1.8's field-level reads, the window in which a
decrypted key exists in RAM shrinks to "app on screen and in use".

### 10.17 Supply chain (build reproducibility posture)

`rust-toolchain.toml` pins the toolchain channel (pin an exact version for reproducible
releases); `[profile.release]` strips symbols and debug info from the shipped core; Gradle
`dependencyLocking` is enabled (generate the lockfile once with
`gradle dependencies --write-locks` and commit it next to verification-metadata.xml); CI
now regenerates the UniFFI bindings and fails on drift. Honest limits: cargo-vet policies,
cargo-miri on the syscall layer (it does not emulate mlock/memfd), `-Zrandomize-layout`
fuzz builds and a CycloneDX SBOM remain open follow-ups; `cargo auditable` requires
switching the release build invocation to `cargo auditable build` inside cargo-ndk.

### 10.18 The ceilings, stated plainly

Batch 3 moves the line but does not move the wall:

- **Root with /proc/pid/mem** still wins eventually: sharding and fencing raise the cost
  per read, the watchdog catches clumsy tampering, but a patient root attacker reading
  memory is beyond any in-app defense. The honest posture is detection + warning.
- **Old file copies** still open with the master password after rotation (no forward
  secrecy); a password change remains the real reset button.
- **First-run windows**: the signature pin and the hardened prefs cannot retroactively
  protect a device compromised before first launch.
- **The audit chain** is evidence, not a ledger - it proves sequence integrity, not
  external truth.
