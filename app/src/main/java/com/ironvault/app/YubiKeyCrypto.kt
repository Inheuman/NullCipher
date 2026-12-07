package com.ironvault.app

import org.json.JSONObject
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * YubiKey second-factor unlock, cryptography + protocol side (no Android dependencies
 * here - the NFC/IsoDep transport lives in YubiKeyActivity).
 *
 * Protocol (verified against Yubico's documented CCID/NFC interface, forum post by Yubico
 * staff and libykcore): after SELECTing the OTP application AID A0000005272001, an
 * HMAC-SHA1 challenge-response slot is invoked with `00 <INS=0x01> <slot> 00 <Lc> <chal>`
 * where slot is 0x30 (slot 1) or 0x31 (slot 2), the challenge is 0..64 bytes, and the
 * response is `<len> <digest> <SW 0x9000>` with a 20-byte digest.
 *
 * Unlock model (mirrors the biometric wrap, possession factor): while the vault is open
 * the DEK is wrapped once more with a key derived from the YubiKey response (HKDF-SHA256,
 * salted with the vault id) and stored in a small `yubi.bin` file NEXT to the vault (the
 * wrap must never travel inside exported backups). Unlocking with the key requires both
 * a successful tap (possession) and the vault file; the master password path is never
 * weakened.
 */
object YubiKeyCrypto {

    /** YubiKey OTP application AID (ISO 7816 SELECT BY NAME). */
    const val OTP_AID = "A0000005272001"

    const val SLOT_CHAL_HMAC1 = 0x30
    const val SLOT_CHAL_HMAC2 = 0x31

    const val MAX_CHALLENGE = 64
    const val DIGEST_LEN = 20

    private const val SW_OK = 0x9000
    private const val YUBI_INS = 0x01

    /** SELECT the OTP application. */
    fun selectApdu(): ByteArray = byteArrayOf(
        0x00, 0xA4.toByte(), 0x04, 0x00, 0x07,
        0xA0.toByte(), 0x00, 0x00, 0x05, 0x27, 0x20, 0x01,
    )

    /** The challenge-response command APDU. Challenge must be 1..64 bytes. */
    fun challengeApdu(slot: Int, challenge: ByteArray): ByteArray {
        require(slot == SLOT_CHAL_HMAC1 || slot == SLOT_CHAL_HMAC2) { "bad slot" }
        require(challenge.isNotEmpty() && challenge.size <= MAX_CHALLENGE) {
            "challenge must be 1..$MAX_CHALLENGE bytes"
        }
        return byteArrayOf(0x00, YUBI_INS.toByte(), slot.toByte(), 0x00, challenge.size.toByte()) + challenge
    }

    /**
     * Parses a YubiKey response APDU: strips the status word and, when present, the
     * leading length byte (the YK2 framing quirk). Returns null unless SW = 9000.
     */
    fun parseResponse(rsp: ByteArray): ByteArray? {
        if (rsp.size < 2) return null
        val sw = ((rsp[rsp.size - 2].toInt() and 0xFF) shl 8) or (rsp[rsp.size - 1].toInt() and 0xFF)
        if (sw != SW_OK) return null
        var data = rsp.copyOfRange(0, rsp.size - 2)
        if (data.isNotEmpty() && (data[0].toInt() and 0xFF) == data.size - 1) {
            data = data.copyOfRange(1, data.size)
        }
        if (data.size != DIGEST_LEN) return null
        return data
    }

    // ---- HKDF-SHA256 (RFC 5869) ----

    fun hkdfSha256(ikm: ByteArray, salt: ByteArray, info: ByteArray, outLen: Int): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(if (salt.isEmpty()) ByteArray(32) else salt, "HmacSHA256"))
        val prk = mac.doFinal(ikm)
        val out = ByteArray(outLen)
        var t = ByteArray(0)
        var pos = 0
        var counter = 1
        while (pos < outLen) {
            mac.init(SecretKeySpec(prk, "HmacSHA256"))
            mac.update(t)
            mac.update(info)
            mac.update(counter.toByte())
            t = mac.doFinal()
            val n = minOf(t.size, outLen - pos)
            System.arraycopy(t, 0, out, pos, n)
            pos += n
            counter++
        }
        return out
    }

    /** The wrap key for THIS vault: HKDF(tap response, salt = vault id bytes, info = context). */
    fun deriveUnlockKey(response: ByteArray, vidB64: String): ByteArray {
        val vid = java.util.Base64.getDecoder().decode(vidB64)
        return hkdfSha256(response, vid, "ironvault:yubi:v1".toByteArray(), 32)
    }

    // ---- the wrap file (yubi.bin, next to the vault) ----

    const val YUBI_AAD_PREFIX = "ironvault:v2:yubi:"

    data class YubiWrap(
        val vid: String,
        val challenge: ByteArray, // the static challenge to re-send on every unlock tap
        val blob: ByteArray,     // AES-256-GCM(nonce || ciphertext) of the vault key
        val v: Int = 2,
    ) {
        fun toJson(): String = JSONObject()
            .put("vid", vid)
            .put("challenge", java.util.Base64.getEncoder().encodeToString(challenge))
            .put("blob", java.util.Base64.getEncoder().encodeToString(blob))
            .put("v", v)
            .toString()

        companion object {
            fun fromJson(text: String): YubiWrap? = try {
                val o = JSONObject(text)
                val vid = o.optString("vid", "")
                val challenge = java.util.Base64.getDecoder().decode(o.optString("challenge", ""))
                val blob = java.util.Base64.getDecoder().decode(o.optString("blob", ""))
                if (vid.isEmpty() || blob.isEmpty() || challenge.isEmpty()) null
                else YubiWrap(vid, challenge, blob, o.optInt("v", 2))
            } catch (e: Exception) {
                null
            }
        }
    }

    /** Wraps the vault key under a fresh tap. Call while the vault is open. */
    fun createWrap(dek: ByteArray, response: ByteArray, vidB64: String, challenge: ByteArray): YubiWrap {
        val key = deriveUnlockKey(response, vidB64)
        try {
            val blob = VaultCrypto.seal(key, dek, aad(vidB64))
            return YubiWrap(vidB64, challenge.copyOf(), blob)
        } finally {
            key.fill(0)
        }
    }

    /** Opens a wrap with a tap. Returns the vault key, or null for a wrong key / tamper. */
    fun openWrap(wrap: YubiWrap, response: ByteArray): ByteArray? = try {
        if (wrap.vid.isEmpty()) null
        else VaultCrypto.open(deriveUnlockKey(response, wrap.vid), wrap.blob, aad(wrap.vid))
    } catch (e: java.security.GeneralSecurityException) {
        null
    }

    private fun aad(vidB64: String): ByteArray = (YUBI_AAD_PREFIX + vidB64).toByteArray()
}
