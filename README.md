# IronVault

Offline password manager + TOTP authenticator for Android.

## Signing secrets (needed once)
Add these 4 repository secrets (Settings > Secrets and variables > Actions):
KEYSTORE_BASE64, KEYSTORE_PASSWORD, KEY_ALIAS, KEY_PASSWORD

Create the keystore once and KEEP A COPY somewhere safe:
    keytool -genkeypair -v -keystore release.jks -keyalg RSA -keysize 4096 -validity 10000 -alias ironvault
Use the same password for the store and the key.
