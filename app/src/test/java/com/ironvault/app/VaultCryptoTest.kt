package com.ironvault.app

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertThrows
import org.junit.Test
import java.security.GeneralSecurityException

class VaultCryptoTest {
    private val key = ByteArray(32) { it.toByte() }
    private val aad = "aad".toByteArray()

    @Test
    fun sealThenOpenGivesBackTheOriginal() {
        val plain = "hello vault".toByteArray()
        val blob = VaultCrypto.seal(key, plain, aad)
        assertArrayEquals(plain, VaultCrypto.open(key, blob, aad))
    }

    @Test
    fun sealedDataDoesNotContainThePlaintext() {
        val plain = ByteArray(64) { 7 }
        val blob = VaultCrypto.seal(key, plain, aad)
        assertEquals(12 + 64 + 16, blob.size)
        assertNotEquals(plain.toList(), blob.drop(12).take(64))
    }

    @Test
    fun everySealUsesAFreshNonce() {
        val nonces = (1..200).map { VaultCrypto.seal(key, ByteArray(1), aad).copyOfRange(0, 12).toList() }.toSet()
        assertEquals(200, nonces.size)
    }

    @Test
    fun wrongKeyFails() {
        val blob = VaultCrypto.seal(key, "x".toByteArray(), aad)
        val other = ByteArray(32) { 5 }
        assertThrows(GeneralSecurityException::class.java) { VaultCrypto.open(other, blob, aad) }
    }

    @Test
    fun tamperedCiphertextFails() {
        val blob = VaultCrypto.seal(key, "secret".toByteArray(), aad)
        blob[blob.size - 1] = (blob[blob.size - 1].toInt() xor 1).toByte()
        assertThrows(GeneralSecurityException::class.java) { VaultCrypto.open(key, blob, aad) }
    }

    @Test
    fun tamperedNonceFails() {
        val blob = VaultCrypto.seal(key, "secret".toByteArray(), aad)
        blob[0] = (blob[0].toInt() xor 1).toByte()
        assertThrows(GeneralSecurityException::class.java) { VaultCrypto.open(key, blob, aad) }
    }

    @Test
    fun wrongContextFails() {
        val blob = VaultCrypto.seal(key, "secret".toByteArray(), aad)
        assertThrows(GeneralSecurityException::class.java) {
            VaultCrypto.open(key, blob, "other".toByteArray())
        }
    }

    @Test
    fun argon2IsDeterministicAndSensitiveToEveryInput() {
        val salt = ByteArray(16) { 1 }
        val a = VaultCrypto.deriveKey("password".toCharArray(), salt, 1024, 1, 1)
        val again = VaultCrypto.deriveKey("password".toCharArray(), salt, 1024, 1, 1)
        val otherPw = VaultCrypto.deriveKey("Password".toCharArray(), salt, 1024, 1, 1)
        val otherSalt = VaultCrypto.deriveKey("password".toCharArray(), ByteArray(16) { 2 }, 1024, 1, 1)
        val otherCost = VaultCrypto.deriveKey("password".toCharArray(), salt, 1024, 2, 1)
        assertEquals(32, a.size)
        assertArrayEquals(a, again)
        assertFalse(a.contentEquals(otherPw))
        assertFalse(a.contentEquals(otherSalt))
        assertFalse(a.contentEquals(otherCost))
    }

    @Test
    fun secretKeyMixingNeedsBothInputs() {
        val base1 = ByteArray(32) { 1 }
        val base2 = ByteArray(32) { 2 }
        val sk1 = ByteArray(20) { 3 }
        val sk2 = ByteArray(20) { 4 }
        val m = VaultCrypto.mix(base1, sk1)
        assertEquals(32, m.size)
        assertArrayEquals(m, VaultCrypto.mix(base1, sk1))
        assertFalse(m.contentEquals(VaultCrypto.mix(base1, sk2)))
        assertFalse(m.contentEquals(VaultCrypto.mix(base2, sk1)))
    }
}
