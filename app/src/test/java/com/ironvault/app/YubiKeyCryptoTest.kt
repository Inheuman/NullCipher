package com.ironvault.app

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Base64

/** YubiKey challenge-response protocol, HKDF and the DEK wrap file. */
class YubiKeyCryptoTest {

    // ---- APDUs ----

    @Test
    fun selectApduMatchesTheDocumentedBytes() {
        assertArrayEquals(
            byteArrayOf(0, 0xA4.toByte(), 4, 0, 7, 0xA0.toByte(), 0, 0, 5, 0x27, 0x20, 1),
            YubiKeyCrypto.selectApdu(),
        )
    }

    @Test
    fun challengeApduMatchesTheDocumentedExample() {
        // documented example: 00 01 30 00 09 "Sample #2"
        val apdu = YubiKeyCrypto.challengeApdu(YubiKeyCrypto.SLOT_CHAL_HMAC1, "Sample #2".toByteArray())
        assertArrayEquals(
            byteArrayOf(0, 1, 0x30, 0, 9) + "Sample #2".toByteArray(),
            apdu,
        )
        val slot2 = YubiKeyCrypto.challengeApdu(YubiKeyCrypto.SLOT_CHAL_HMAC2, "x".toByteArray())
        assertEquals(0x31.toByte(), slot2[2])
    }

    @Test
    fun challengeMustBeShortEnough() {
        try {
            YubiKeyCrypto.challengeApdu(YubiKeyCrypto.SLOT_CHAL_HMAC1, ByteArray(65))
            throw AssertionError("expected IllegalArgumentException")
        } catch (e: IllegalArgumentException) {
            // expected
        }
        YubiKeyCrypto.challengeApdu(YubiKeyCrypto.SLOT_CHAL_HMAC1, ByteArray(64)) // ok
    }

    @Test
    fun parseResponseHandlesBothFramings() {
        val digest = ByteArray(20) { (it * 3).toByte() }
        // plain: <digest> <90 00>
        assertArrayEquals(digest, YubiKeyCrypto.parseResponse(digest + byteArrayOf(0x90.toByte(), 0x00)))
        // YK2 framing: <len=20> <digest> <90 00>
        assertArrayEquals(
            digest,
            YubiKeyCrypto.parseResponse(byteArrayOf(20) + digest + byteArrayOf(0x90.toByte(), 0x00)),
        )
        // error status words are rejected
        assertNull(YubiKeyCrypto.parseResponse(digest + byteArrayOf(0x6A.toByte(), 0x80.toByte())))
        assertNull(YubiKeyCrypto.parseResponse(byteArrayOf(0x90.toByte(), 0x00)))
    }

    // ---- HKDF (RFC 5869 test case 1) ----

    @Test
    fun hkdfMatchesRfcVector() {
        val ikm = ByteArray(22) { 0x0b }
        val salt = byteArrayOf(0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c)
        val info = byteArrayOf(0xf0.toByte(), 0xf1.toByte(), 0xf2.toByte(), 0xf3.toByte(), 0xf4.toByte(),
            0xf5.toByte(), 0xf6.toByte(), 0xf7.toByte(), 0xf8.toByte(), 0xf9.toByte())
        val okm = YubiKeyCrypto.hkdfSha256(ikm, salt, info, 42)
        val expected = "3cb25f25faacd57a90434f64d0362f2a" +
            "2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        assertEquals(expected, okm.joinToString("") { "%02x".format(it) })
    }

    // ---- wrap lifecycle ----

    @Test
    fun wrapRoundTripWithTheSameTap() {
        val dek = ByteArray(32) { 11 }
        val vid = Base64.getEncoder().encodeToString(ByteArray(16) { 1 })
        val response = ByteArray(20) { 42 }
        val challenge = ByteArray(32) { 5 }
        val wrap = YubiKeyCrypto.createWrap(dek, response, vid, challenge)
        assertArrayEquals(challenge, wrap.challenge)
        val json = wrap.toJson()
        val parsed = YubiKeyCrypto.YubiWrap.fromJson(json)
        assertNotNull(parsed)
        val opened = YubiKeyCrypto.openWrap(parsed!!, response)
        assertArrayEquals(dek, opened)
    }

    @Test
    fun aDifferentTapCannotOpenTheWrap() {
        val dek = ByteArray(32) { 11 }
        val vid = Base64.getEncoder().encodeToString(ByteArray(16) { 2 })
        val wrap = YubiKeyCrypto.createWrap(dek, ByteArray(20) { 42 }, vid, ByteArray(32) { 1 })
        assertNull(YubiKeyCrypto.openWrap(wrap, ByteArray(20) { 43 }))
        assertNull(YubiKeyCrypto.YubiWrap.fromJson("not json"))
        assertNull(YubiKeyCrypto.YubiWrap.fromJson("{}"))
    }

    @Test
    fun wrapsAreBoundToTheirVault() {
        val dek = ByteArray(32) { 7 }
        val vidA = Base64.getEncoder().encodeToString(ByteArray(16) { 1 })
        val vidB = Base64.getEncoder().encodeToString(ByteArray(16) { 2 })
        val response = ByteArray(20) { 9 }
        val wrapA = YubiKeyCrypto.createWrap(dek, response, vidA, ByteArray(32) { 7 })
        // the wrap carries the vid it was made for
        assertEquals(vidA, wrapA.vid)
        // opening with a wrap whose AAD names another vault fails (swap defense)
        val swapped = wrapA.copy(vid = vidB)
        assertNull(YubiKeyCrypto.openWrap(swapped, response))
    }

    @Test
    fun wrapFileJsonIsCompactAndParses() {
        val wrap = YubiKeyCrypto.createWrap(ByteArray(32) { 5 }, ByteArray(20) { 6 },
            Base64.getEncoder().encodeToString(ByteArray(16) { 3 }), ByteArray(32) { 9 })
        val back = YubiKeyCrypto.YubiWrap.fromJson(wrap.toJson())
        assertTrue(back != null)
        assertEquals(wrap.vid, back!!.vid)
        assertArrayEquals(wrap.challenge, back.challenge)
        assertArrayEquals(wrap.blob, back.blob)
        assertEquals(wrap.v, back.v)
    }
}
