# IronVault

Offline password manager + TOTP authenticator for Android.

- AES-256-GCM vault, key from your master password + a random Secret Key via Argon2id
- Changing the master password rotates the vault key
- Biometric unlock (hardware Keystore), master password required periodically and after restarts
- QR scanning (camera or gallery) for 2FA setup, fully on-device
- Optional "Maximum" Argon2id mode (128 MiB, 4 passes) - slower unlock, costlier guessing
- Private keyboard mode, autofill/overlay/accessibility screen-leak protection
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
Every push to `main` runs the unit tests first and, if they pass, builds the signed APK.
Download it from the run's Artifacts ("IronVault-release-apk"). If the tests fail, download
the "test-report" artifact and open index.html to see which one.

Pull requests only run the tests (no secrets needed).

## Running the tests yourself
    gradle testDebugUnitTest

What the tests cover: RFC 6238 TOTP test vectors (SHA-1/256/512), Base32, otpauth:// parsing,
AES-GCM + Argon2id behaviour (tampering, wrong key, wrong context), Secret Key format,
password generator, and the whole vault file: wrong password / Secret Key, tampering,
no plaintext on disk, key rotation, upgrading older vaults, backup export/import.
