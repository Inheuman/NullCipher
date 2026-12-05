package com.ironvault.app

import org.json.JSONObject
import java.nio.charset.StandardCharsets
import java.security.GeneralSecurityException
import java.util.Base64

/**
 * Emergency kit files are NEVER written as plain text any more.
 * They are AES-256-GCM files encrypted with a separate "kit passphrase" (Argon2id), so a kit
 * that syncs to Google Drive / Dropbox is useless without that passphrase.
 *
 * File format (JSON):
 *   {"fmt":"ironvault-kit","v":1,"salt":"b64","m":65536,"t":3,"p":1,"ct":"b64(nonce+ciphertext)"}
 * The plaintext is exactly the human-readable kit text (the formatted Secret Key inside).
 */
object KitCrypto {
    const val FORMAT = "ironvault-kit"
    const val VERSION = 1

    // same KDF cost as the standard vault settings
    private const val MEM_KIB = VaultCrypto.ARGON_MEM_KIB
    private const val ITER = VaultCrypto.ARGON_ITER
    private const val PAR = VaultCrypto.ARGON_PAR

    private const val AAD = "ironvault:v1:kit"

    fun kitText(secretKeyText: String): String =
        "IRONVAULT EMERGENCY KIT (encrypted)\n\n" +
            "Secret Key: $secretKeyText\n\n" +
            "You need this Secret Key AND your master password to open an IronVault backup on a new phone.\n" +
            "This file is encrypted with your kit passphrase, so syncing it is acceptable.\n" +
            "Never share it.\n"

    /** Seals the kit text with a separate passphrase. Returns the file content as text (JSON).
     *
     *  Uses the native Rust core when it is loaded (see [CoreGateway]) - the Rust and Kotlin
     *  implementations produce byte-identical files (proven by the shared golden vectors) -
     *  and falls back to the pure-Kotlin path otherwise. The passphrase crosses the FFI as
     *  a string because UniFFI marshals CharBuffer; the native side zeroizes its copy after
     *  the KDF.
     */
    fun seal(secretKeyText: String, kitPassphrase: CharArray): String {
        require(secretKeyText.isNotBlank()) { "empty kit" }
        if (CoreGateway.available) {
            return try {
                com.ironvault.core.kitSeal(secretKeyText, String(kitPassphrase))
            } catch (e: com.ironvault.core.CoreException) {
                throw IllegalArgumentException(e.message)
            }
        }
        val salt = VaultCrypto.randomBytes(16)
        val key = VaultCrypto.deriveKey(kitPassphrase, salt, MEM_KIB, ITER, PAR)
        try {
            val ct = VaultCrypto.seal(key, kitText(secretKeyText).toByteArray(StandardCharsets.UTF_8), AAD.toByteArray())
            return JSONObject()
                .put("fmt", FORMAT)
                .put("v", VERSION)
                .put("salt", Base64.getEncoder().encodeToString(salt))
                .put("m", MEM_KIB)
                .put("t", ITER)
                .put("p", PAR)
                .put("ct", Base64.getEncoder().encodeToString(ct))
                .toString()
        } finally {
            key.fill(0)
        }
    }

    /** Opens a kit file with its passphrase. Returns the kit text, or null for a wrong passphrase / bad file.
     *  Uses the native Rust core when it is loaded (byte-identical format), Kotlin otherwise.
     */
    fun open(text: String, kitPassphrase: CharArray): String? {
        if (CoreGateway.available) {
            return try {
                com.ironvault.core.kitOpen(text, String(kitPassphrase))
            } catch (e: Exception) {
                null
            }
        }
        return try {
            val h = JSONObject(text)
            if (h.optString("fmt") != FORMAT) return null
            val m = h.getInt("m")
            val t = h.getInt("t")
            val p = h.getInt("p")
            if (m !in 8192..262144 || t !in 1..10 || p !in 1..8) return null
            val salt = Base64.getDecoder().decode(h.getString("salt"))
            val ct = Base64.getDecoder().decode(h.getString("ct"))
            val key = VaultCrypto.deriveKey(kitPassphrase, salt, m, t, p)
            try {
                val plain = VaultCrypto.open(key, ct, AAD.toByteArray())
                String(plain, StandardCharsets.UTF_8)
            } finally {
                key.fill(0)
            }
        } catch (e: GeneralSecurityException) {
            null
        } catch (e: Exception) {
            null
        }
    }

    /** True when the text looks like one of our encrypted kit files. */
    fun isKitFile(text: String): Boolean = try {
        JSONObject(text).optString("fmt") == FORMAT
    } catch (e: Exception) {
        false
    }
}
