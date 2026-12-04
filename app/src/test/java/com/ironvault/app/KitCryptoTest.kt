package com.ironvault.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class KitCryptoTest {

    private val sk = SecretKeys.format(ByteArray(20) { (it * 7 + 3).toByte() })
    private val pass = "kit passphrase 4 words long".toCharArray()

    @Test
    fun sealThenOpenRoundTrips() {
        val file = KitCrypto.seal(sk, pass)
        assertTrue(KitCrypto.isKitFile(file))
        assertEquals(KitCrypto.kitText(sk), KitCrypto.open(file, pass))
    }

    @Test
    fun theFileNeverContainsTheSecretKeyInClearText() {
        val file = KitCrypto.seal(sk, pass)
        assertFalse("kit leaks the key", file.contains(sk))
        assertFalse("kit leaks a key group", file.contains(sk.substring(0, 4)))
    }

    @Test
    fun wrongPassphraseFails() {
        val file = KitCrypto.seal(sk, pass)
        assertNull(KitCrypto.open(file, "wrong passphrase entirely".toCharArray()))
    }

    @Test
    fun tamperingFails() {
        val file = KitCrypto.seal(sk, pass)
        val j = org.json.JSONObject(file)
        val ct = java.util.Base64.getDecoder().decode(j.getString("ct"))
        ct[ct.size / 2] = (ct[ct.size / 2].toInt() xor 1).toByte()
        j.put("ct", java.util.Base64.getEncoder().encodeToString(ct))
        assertNull(KitCrypto.open(j.toString(), pass))
    }

    @Test
    fun garbageIsNotAKitFile() {
        assertFalse(KitCrypto.isKitFile("hello world"))
        assertNull(KitCrypto.open("hello world", pass))
        assertNull(KitCrypto.open(org.json.JSONObject().put("fmt", "other").toString(), pass))
    }

    @Test
    fun theKitTextContainsTheFormattedKeyAndTheMasterPasswordNote() {
        val text = KitCrypto.kitText(sk)
        assertNotNull(text)
        assertTrue(text.contains("Secret Key:"))
        assertTrue(text.contains("master password"))
        assertTrue(text.contains(sk))
    }
}
