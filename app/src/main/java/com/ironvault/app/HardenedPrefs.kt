package com.ironvault.app

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import org.json.JSONObject
import java.io.File
import java.security.KeyStore
import javax.crypto.KeyGenerator
import javax.crypto.Mac
import javax.crypto.SecretKey

/**
 * MAC-protected security preferences (batch 3): the settings an attacker would most
 * like to flip from outside the app - paranoid mode OFF, auto-lock minutes to 9999,
 * erase-after-N to 0, panic shake OFF - now carry a device-bound HMAC tag.
 *
 * The blob is one file: `{"p": {prefs}, "m": <hmac>}` where the HMAC key is a
 * non-exportable AndroidKeyStore key (same trust anchor as RollbackGuard, which
 * already protects the vault's revision counter this way). Rewriting the prefs
 * without the TEE breaks the tag; the app then reverts to DEFAULTS and surfaces a
 * tamper notice - fail-closed for security posture, never destroying vault data.
 *
 * Plain SharedPreferences stay the write-through cache for UI state; the hardened
 * copy is the source of truth for the security-relevant subset.
 */
object HardenedPrefs {

    private const val ALIAS = "ironvault_prefs_mac"
    private const val FILE = "hardened_prefs.mac"
    private const val CONTEXT = "ironvault:hardened-prefs:v1"

    /** The keys this store protects (everything a coercion/root attacker would flip). */
    val PROTECTED_KEYS = listOf(
        "paranoid_env", "panic_shake", "inactivity_min", "erase_after",
        "pw_days", "private_kb", "totp_lock", "autofill_enabled",
        "trash_days", "secure_kb", "lock_screen_off", "apk_sig_pin",
    )

    // ---- pure decision logic (unit-tested; no Android dependencies) ----

    /** True when the tag over the stored JSON verifies with the given MAC function. */
    fun verify(blobJson: String, mac: (String) -> String?): Boolean {
        return try {
            val o = JSONObject(blobJson)
            val stored = o.optString("m", "")
            if (stored.isEmpty()) return false
            val payload = o.optJSONObject("p")?.toString() ?: return false
            val expected = mac(payload) ?: return false
            java.security.MessageDigest.isEqual(
                stored.toByteArray(Charsets.UTF_8),
                expected.toByteArray(Charsets.UTF_8)
            )
        } catch (e: Exception) {
            false
        }
    }

    /** Builds the blob (prefs JSON + tag). Pure. The MAC function may fail
     *  (Keystore unavailable) - callers treat a null tag as "skip persisting". */
    fun build(prefsJson: String, mac: (String) -> String?): String {
        val tag = mac(prefsJson) ?: throw IllegalStateException("MAC unavailable - hardened copy skipped")
        return JSONObject()
            .put("p", JSONObject(prefsJson))
            .put("m", tag)
            .toString()
    }

    // ---- Keystore MAC key ----

    private fun keyStore(): KeyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    private fun macKey(): SecretKey? {
        val ks = keyStore()
        if (!ks.containsAlias(ALIAS)) {
            return try {
                val spec = KeyGenParameterSpec.Builder(
                    ALIAS,
                    KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY
                )
                    .setDigests(KeyProperties.DIGEST_SHA256)
                    .setKeySize(256)
                    .build()
                val kg = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_HMAC_SHA256, "AndroidKeyStore")
                kg.init(spec)
                kg.generateKey()
            } catch (e: Exception) {
                return null // Keystore unavailable: the store degrades to plain prefs
            }
        }
        return ks.getKey(ALIAS, null) as? SecretKey
    }

    private fun macFor(payload: String): String? = try {
        val key = macKey() ?: return null
        val m = Mac.getInstance("HmacSHA256")
        m.init(key)
        val tag = m.doFinal("$CONTEXT:$payload".toByteArray(Charsets.UTF_8))
        java.util.Base64.getEncoder().encodeToString(tag)
    } catch (e: Exception) {
        null
    }

    // ---- file IO ----

    private fun file(ctx: Context): File = File(ctx.filesDir, FILE)

    /**
     * Loads the protected prefs. Returns:
     *  - the stored JSONObject when the tag verifies,
     *  - null when there is no store yet (first run) or the Keystore is unavailable
     *    (caller falls back to plain prefs),
     *  - and sets [tampered] on the returned holder when the tag FAILED (the caller
     *    must warn and treat the values as attacker-controlled).
     */
    class Loaded(val json: JSONObject?, val tampered: Boolean)

    fun load(ctx: Context): Loaded {
        val f = file(ctx)
        if (!f.exists()) return Loaded(null, false)
        return try {
            val blob = f.readText()
            if (verify(blob, ::macFor)) {
                Loaded(JSONObject(blob).optJSONObject("p") ?: JSONObject(), false)
            } else {
                Loaded(null, true)
            }
        } catch (e: Exception) {
            Loaded(null, false) // unreadable file: start fresh rather than false-alarm
        }
    }

    /** Persists the protected subset from the given plain prefs. Best-effort. */
    fun save(ctx: Context, prefs: android.content.SharedPreferences) {
        try {
            val key = macKey() ?: return
            val o = JSONObject()
            for (k in PROTECTED_KEYS) {
                when (val v = prefs.all[k]) {
                    is Boolean -> o.put(k, v)
                    is Int -> o.put(k, v)
                    is Long -> o.put(k, v)
                    is String -> o.put(k, v)
                    else -> {}
                }
            }
            val blob = build(o.toString(), ::macFor)
            val f = file(ctx)
            val tmp = File(f.path + ".tmp")
            tmp.writeText(blob)
            java.nio.file.Files.move(
                tmp.toPath(), f.toPath(),
                java.nio.file.StandardCopyOption.ATOMIC_MOVE,
                java.nio.file.StandardCopyOption.REPLACE_EXISTING
            )
        } catch (e: Exception) {
            // best-effort: the plain prefs keep working, the MAC copy just lags
        }
    }

    /** Removes the store (vault erase). */
    fun wipe(ctx: Context) {
        try {
            file(ctx).delete()
            File(file(ctx).path + ".tmp").delete()
        } catch (e: Exception) {
            // ignore
        }
        try {
            val ks = keyStore()
            if (ks.containsAlias(ALIAS)) ks.deleteEntry(ALIAS)
        } catch (e: Exception) {
            // ignore
        }
    }
}
