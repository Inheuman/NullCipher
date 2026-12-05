package com.ironvault.app

import android.content.SharedPreferences
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.security.KeyStore
import javax.crypto.KeyGenerator
import javax.crypto.Mac
import javax.crypto.SecretKey

/**
 * Cryptographic anti-rollback / anti-swap protection for the vault file.
 *
 * The vault file itself is already bound to a vault ID and a revision counter with
 * AES-GCM associated data (see VaultStore), but that binding lives INSIDE the file -
 * a whole older file (header + data rolled back together) is internally consistent.
 * The guard closes that hole:
 *
 *  - on every save (and unlock / lock / import), the app records (vid, rev) and a
 *    HMAC-SHA256 tag over them in SharedPreferences;
 *  - the MAC key is a non-exportable AndroidKeyStore key, so the tag cannot be
 *    forged without the device - and it is invalid after app data restore, because
 *    the Keystore is not included in backups;
 *  - at the next unlock, the recorded state is re-verified: a rolled-back file (same
 *    vid, lower rev) or a different vault file (different vid) no longer matches,
 *    and rewriting BOTH the file and the prefs fails, because the tag in the prefs
 *    would no longer verify.
 *
 * What this cannot defend against (same threat class as before, documented in
 * SECURITY-NOTES.md): root-level attackers who can also use the app's own code path
 * (they could re-record via the app), or users who legitimately restored an older
 * backup on purpose - which is exactly why detection only WARNS and resets the
 * biometric shortcut instead of destroying data.
 */
object RollbackGuard {

    private const val ALIAS = "ironvault_rollback_mac"
    private const val KEY_VID = "vault_vid"
    private const val KEY_REV = "vault_rev"
    private const val KEY_MAC = "vault_mac"
    private const val CONTEXT = "ironvault:rollback:v1"

    enum class Verdict {
        /** The file is at least as new as the last recorded save, and the tag verifies. */
        OK,
        /** Recorded state and file disagree (rolled back / swapped) or the tag doesn't verify. */
        TAMPERED,
        /** Nothing recorded yet (first run, app-data restore, cleared prefs, upgrade). */
        FRESH,
    }

    // ---- pure decision logic (unit-tested; no Android dependencies) ----

    /**
     * Compares the previously recorded state (vid, rev, mac) against the vault file on
     * disk. `mac` must be the same MAC function used when the state was recorded.
     * The comparison is not constant-time on purpose: the tag is not a secret, the key
     * is (and an attacker who can read prefs can read the tag anyway).
     */
    fun decide(
        savedVid: String?,
        savedRev: Int,
        savedMac: String?,
        vid: String,
        rev: Int,
        mac: (vid: String, rev: Int) -> String?,
    ): Verdict {
        if (savedVid == null || savedMac == null) return Verdict.FRESH
        if (savedMac != mac(savedVid, savedRev)) return Verdict.TAMPERED // prefs were rewritten
        if (savedVid != vid) return Verdict.TAMPERED                     // a different vault file
        if (rev < savedRev) return Verdict.TAMPERED                      // same vault, older revision
        return Verdict.OK
    }

    // ---- device-bound MAC ----

    private fun keyStore(): KeyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    private fun macKey(): SecretKey {
        val ks = keyStore()
        if (!ks.containsAlias(ALIAS)) {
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
        }
        return ks.getKey(ALIAS, null) as SecretKey
    }

    /** HMAC-SHA256 over (context, vid, rev) with the non-exportable Keystore key. Null on Keystore failure. */
    fun macFor(vid: String, rev: Int): String? = try {
        val m = Mac.getInstance("HmacSHA256")
        m.init(macKey())
        val tag = m.doFinal("$CONTEXT:$vid:$rev".toByteArray(Charsets.UTF_8))
        java.util.Base64.getEncoder().encodeToString(tag)
    } catch (e: Exception) {
        null
    }

    // ---- bookkeeping ----

    /**
     * Records the current (vid, rev) together with its MAC. If the Keystore key is not
     * available, only the plain values are stored (decide() then reports FRESH - the
     * guard degrades to the pre-1.6 behavior instead of producing false alarms).
     */
    fun record(prefs: SharedPreferences, vid: String, rev: Int) {
        val tag = macFor(vid, rev)
        prefs.edit()
            .putString(KEY_VID, vid)
            .putInt(KEY_REV, rev)
            .putString(KEY_MAC, tag)
            .apply()
    }

    /** Verifies the vault file state (vid, rev) against the recorded, MAC-protected state. */
    fun verdict(prefs: SharedPreferences, vid: String, rev: Int): Verdict =
        decide(
            prefs.getString(KEY_VID, null),
            prefs.getInt(KEY_REV, -1),
            prefs.getString(KEY_MAC, null),
            vid,
            rev,
            ::macFor,
        )

    /** Removes the recorded state (used when the vault is erased). */
    fun clear(prefs: SharedPreferences) {
        prefs.edit().remove(KEY_VID).remove(KEY_REV).remove(KEY_MAC).apply()
    }
}
