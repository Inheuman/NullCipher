package com.ironvault.app

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * A tiny, Keystore-encrypted list of the sites (rpIds) that have a passkey in the standard
 * vault. It exists for ONE reason: the credential-provider service runs while the vault is
 * locked and must not decrypt anything, yet it has to know whether to offer an
 * "IronVault passkey" row at all. Without this the system showed that row for EVERY login
 * and the user only learned "no passkey saved" after tapping it.
 *
 * Properties:
 *  - Only site names are stored - no usernames, keys or credential ids - and the file is
 *    AES-256-GCM encrypted under a non-exportable AndroidKeyStore key, so reading the file
 *    off the device (backup, root-less forensics) reveals nothing.
 *  - Written ONLY from the standard (decoy) partition. A hidden-partition session never
 *    touches it, so the file cannot reveal that a hidden partition exists.
 *  - Absent / unreadable index = "unknown" -> the provider falls back to the old behaviour
 *    (offer the row). This keeps existing users with passkeys working right after an
 *    update, until they unlock once and the index gets built.
 */
object PasskeyIndex {

    private const val ALIAS = "ironvault_passkey_index"
    private const val FILE = "passkey_index.bin"

    /** What the provider learned: null = unknown (fail open), otherwise the site list. */
    fun load(ctx: Context): Set<String>? = try {
        val f = File(ctx.filesDir, FILE)
        if (!f.exists()) {
            null
        } else {
            val raw = f.readBytes()
            if (raw.size < 13) {
                null
            } else {
                val iv = raw.copyOfRange(0, 12)
                val cipher = Cipher.getInstance("AES/GCM/NoPadding")
                cipher.init(Cipher.DECRYPT_MODE, key() ?: return null, GCMParameterSpec(128, iv))
                val json = JSONObject(String(cipher.doFinal(raw, 12, raw.size - 12), Charsets.UTF_8))
                val arr = json.getJSONArray("rp")
                (0 until arr.length()).map { arr.getString(it).lowercase() }.toSet()
            }
        }
    } catch (e: Exception) {
        null
    }

    /** Rebuilds the index from the standard partition's entries. */
    fun update(ctx: Context, entries: List<Entry>) {
        try {
            val sites = sitesOf(entries)
            val arr = JSONArray()
            sites.forEach { arr.put(it) }
            val plain = JSONObject().put("rp", arr).toString().toByteArray(Charsets.UTF_8)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, key() ?: return)
            val out = cipher.iv + cipher.doFinal(plain)
            val f = File(ctx.filesDir, FILE)
            val tmp = File(ctx.filesDir, "$FILE.tmp")
            tmp.writeBytes(out)
            if (!tmp.renameTo(f)) {
                f.writeBytes(out)
                tmp.delete()
            }
        } catch (e: Exception) {
            // best effort: an unreadable index only means the provider offers the row as before
        }
    }

    fun clear(ctx: Context) {
        try {
            File(ctx.filesDir, FILE).delete()
        } catch (e: Exception) {
            // ignore
        }
    }

    /** The rpIds of every live (not trashed) passkey entry. Pure - unit-tested. */
    fun sitesOf(entries: List<Entry>): Set<String> = entries
        .filter { !it.isTrashed && it.passkey != null }
        .mapNotNull { e ->
            val rp = e.passkey?.rpId?.trim()?.lowercase().orEmpty()
            if (rp.isNotEmpty()) rp else AutofillMatch.hostOf(e.url)?.lowercase()
        }
        .toSet()

    /**
     * True when [rpId] (a request) is served by a site in [sites]: same host, or the same
     * registrable domain (a passkey saved for example.com also serves login.example.com
     * requests and vice-versa, mirroring [PasskeyActivity.passkeyMatches]).
     */
    fun serves(sites: Set<String>, rpId: String): Boolean {
        val rp = rpId.trim().lowercase()
        if (rp.isEmpty()) return false
        if (rp in sites) return true
        val base = AutofillMatch.baseDomain(rp) ?: return false
        return sites.any { AutofillMatch.baseDomain(it) == base }
    }

    private fun key(): SecretKey? = try {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        if (!ks.containsAlias(ALIAS)) {
            val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
            gen.init(
                KeyGenParameterSpec.Builder(
                    ALIAS,
                    KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
                )
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .setKeySize(256)
                    .build()
            )
            gen.generateKey()
        }
        ks.getKey(ALIAS, null) as? SecretKey
    } catch (e: Exception) {
        null
    }
}
