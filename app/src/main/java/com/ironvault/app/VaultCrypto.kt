package com.ironvault.app

import org.bouncycastle.crypto.generators.Argon2BytesGenerator
import org.bouncycastle.crypto.params.Argon2Parameters
import java.nio.CharBuffer
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/** All cryptography lives here: Argon2id key derivation + AES-256-GCM. */
object VaultCrypto {
    private val rng = SecureRandom()

    const val NONCE_LEN = 12
    const val TAG_BITS = 128

    // Argon2id: 64 MiB memory, 3 passes, 1 lane
    const val ARGON_MEM_KIB = 65536
    const val ARGON_ITER = 3
    const val ARGON_PAR = 1

    // "Maximum" mode: 128 MiB memory, 4 passes, 1 lane
    const val MAX_MEM_KIB = 131072
    const val MAX_ITER = 4
    const val MAX_PAR = 1

    fun randomBytes(n: Int): ByteArray = ByteArray(n).also { rng.nextBytes(it) }

    fun deriveKey(password: CharArray, salt: ByteArray, memKib: Int, iter: Int, par: Int): ByteArray {
        val params = Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
            .withVersion(Argon2Parameters.ARGON2_VERSION_13)
            .withSalt(salt)
            .withMemoryAsKB(memKib)
            .withIterations(iter)
            .withParallelism(par)
            .build()
        val gen = Argon2BytesGenerator()
        gen.init(params)
        val bb = Charsets.UTF_8.encode(CharBuffer.wrap(password))
        val pw = ByteArray(bb.remaining())
        bb.get(pw)
        val out = ByteArray(32)
        try {
            gen.generateBytes(pw, out, 0, out.size)
        } finally {
            pw.fill(0)
        }
        return out
    }

    /** Mixes the password-derived key with the Secret Key. You need BOTH to get the result. */
    fun mix(passwordKey: ByteArray, secretKey: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(passwordKey, "HmacSHA256"))
        mac.update("ironvault:v2:secret-key".toByteArray())
        return mac.doFinal(secretKey)
    }

    /** Returns nonce (12 bytes) + ciphertext + tag. */
    fun seal(key: ByteArray, plaintext: ByteArray, aad: ByteArray): ByteArray {
        val nonce = randomBytes(NONCE_LEN)
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(TAG_BITS, nonce))
        c.updateAAD(aad)
        return nonce + c.doFinal(plaintext)
    }

    /** Throws a GeneralSecurityException if the key is wrong or the data was tampered with. */
    fun open(key: ByteArray, blob: ByteArray, aad: ByteArray): ByteArray {
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(TAG_BITS, blob, 0, NONCE_LEN))
        c.updateAAD(aad)
        return c.doFinal(blob, NONCE_LEN, blob.size - NONCE_LEN)
    }

    // ---- key-commitment tag (batch 3) ----
    // AES-GCM does not commit to its KEY; the decoy layer additionally stores an
    // HMAC commitment tag (verified BEFORE the GCM open) so a transplanted blob or a
    // key-substitution attempt fails fast. Byte-for-byte identical to the Rust core:
    //   k_c   = HMAC-SHA256(key, "ironvault:v3:commit:data")
    //   ctag  = HMAC-SHA256(k_c, aad || nonce || ciphertext+tag)

    private const val COMMIT_DATA_CTX = "ironvault:v3:commit:data"

    private fun hmac(key: ByteArray, msg: ByteArray): ByteArray {
        val m = Mac.getInstance("HmacSHA256")
        m.init(SecretKeySpec(key, "HmacSHA256"))
        return m.doFinal(msg)
    }

    /** The commitment tag the Kotlin reference path writes next to a decoy data blob. */
    fun commitTag(key: ByteArray, aad: ByteArray, blob: ByteArray): ByteArray {
        val kC = hmac(key, COMMIT_DATA_CTX.toByteArray(Charsets.UTF_8))
        val msg = aad + blob
        return hmac(kC, msg)
    }

    /** Constant-time commitment-tag comparison (subtle-equivalent). */
    fun commitTagMatches(key: ByteArray, aad: ByteArray, blob: ByteArray, tag: ByteArray): Boolean {
        if (tag.size != 32) return false
        val expected = commitTag(key, aad, blob)
        var diff = 0
        for (i in 0 until 32) diff = diff or (expected[i].toInt() xor tag[i].toInt())
        return diff == 0
    }
}
