package com.ironvault.app

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test

class TotpTest {
    // Official test keys from RFC 6238, Appendix B
    private val sha1Key = "12345678901234567890".toByteArray(Charsets.US_ASCII)
    private val sha256Key = "12345678901234567890123456789012".toByteArray(Charsets.US_ASCII)
    private val sha512Key =
        "1234567890123456789012345678901234567890123456789012345678901234".toByteArray(Charsets.US_ASCII)

    private data class Vector(val t: Long, val sha1: String, val sha256: String, val sha512: String)

    private val vectors = listOf(
        Vector(59L, "94287082", "46119246", "90693936"),
        Vector(1111111109L, "07081804", "68084774", "25091201"),
        Vector(1111111111L, "14050471", "67062674", "99943326"),
        Vector(1234567890L, "89005924", "91819424", "93441116"),
        Vector(2000000000L, "69279037", "90698825", "38618901"),
        Vector(20000000000L, "65353130", "77737706", "47863826"),
    )

    @Test
    fun rfc6238_sha1() {
        for (v in vectors) {
            assertEquals("SHA1 at t=${v.t}", v.sha1, Totp.code(sha1Key, v.t * 1000, 30, 8, "SHA1"))
        }
    }

    @Test
    fun rfc6238_sha256() {
        for (v in vectors) {
            assertEquals("SHA256 at t=${v.t}", v.sha256, Totp.code(sha256Key, v.t * 1000, 30, 8, "SHA256"))
        }
    }

    @Test
    fun rfc6238_sha512() {
        for (v in vectors) {
            assertEquals("SHA512 at t=${v.t}", v.sha512, Totp.code(sha512Key, v.t * 1000, 30, 8, "SHA512"))
        }
    }

    @Test
    fun sixDigitCodeIsTheEndOfTheEightDigitCode() {
        assertEquals("287082", Totp.code(sha1Key, 59_000, 30, 6, "SHA1"))
    }

    @Test
    fun leadingZerosAreKept() {
        val code = Totp.code(sha1Key, 1111111109L * 1000, 30, 8, "SHA1")
        assertEquals("07081804", code)
        assertEquals(8, code.length)
    }

    @Test
    fun codeChangesOnlyAtThirtySecondBoundaries() {
        val a = Totp.code(sha1Key, 30_000, 30, 6, "SHA1")
        val b = Totp.code(sha1Key, 59_999, 30, 6, "SHA1")
        val c = Totp.code(sha1Key, 60_000, 30, 6, "SHA1")
        assertEquals(a, b)
        assertNotEquals(b, c)
    }

    @Test
    fun codeForUsesTheEntrySettings() {
        val e = Entry(totpSecret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")
        assertEquals("287082", Totp.codeFor(e, 59_000))
    }

    @Test
    fun codeForReturnsNullForBadOrEmptyKeys() {
        assertNull(Totp.codeFor(Entry(totpSecret = "not base32 !!!"), 59_000))
        assertNull(Totp.codeFor(Entry(totpSecret = ""), 59_000))
    }

    // ---------- Base32 ----------

    @Test
    fun base32DecodesTheRfcKey() {
        assertArrayEquals(sha1Key, Totp.decodeBase32("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"))
    }

    @Test
    fun base32KnownValueFromRfc4648() {
        assertArrayEquals("foo".toByteArray(), Totp.decodeBase32("MZXW6==="))
        assertEquals("MZXW6", Totp.encodeBase32("foo".toByteArray()))
    }

    @Test
    fun base32IsForgiving() {
        assertArrayEquals(
            sha1Key,
            Totp.decodeBase32("gezd gnbv-gy3t qojq GEZDGNBVGY3TQOJQ")
        )
    }

    @Test
    fun base32RejectsInvalidCharacters() {
        assertNull(Totp.decodeBase32("ABC1"))
        assertNull(Totp.decodeBase32("ABC0"))
        assertNull(Totp.decodeBase32("hello!"))
    }

    @Test
    fun base32RoundTripsForManyLengths() {
        val rnd = java.util.Random(42)
        for (len in 0..64) {
            val data = ByteArray(len).also { rnd.nextBytes(it) }
            assertArrayEquals("length $len", data, Totp.decodeBase32(Totp.encodeBase32(data)))
        }
    }

    // ---------- otpauth:// links ----------

    @Test
    fun parsesAStandardLink() {
        val p = Totp.parseUri("otpauth://totp/Example:alice@google.com?secret=JBSWY3DPEHPK3PXP&issuer=Example")
        assertNotNull(p)
        p!!
        assertEquals("Example", p.title)
        assertEquals("alice@google.com", p.account)
        assertEquals("JBSWY3DPEHPK3PXP", p.secret)
        assertEquals(6, p.digits)
        assertEquals(30, p.period)
        assertEquals("SHA1", p.algo)
    }

    @Test
    fun parsesOptionalSettings() {
        val p = Totp.parseUri(
            "otpauth://totp/Corp:bob?secret=JBSWY3DPEHPK3PXP&algorithm=SHA256&digits=8&period=60"
        )!!
        assertEquals("SHA256", p.algo)
        assertEquals(8, p.digits)
        assertEquals(60, p.period)
    }

    @Test
    fun parsesEncodedLabelsAndIssuers() {
        val p = Totp.parseUri(
            "otpauth://totp/ACME%20Co:john.doe%40email.com?secret=HXDMVJECJJWSRB3HWIZR4IFUGFTMXBOZ&issuer=ACME%20Co"
        )!!
        assertEquals("ACME Co", p.title)
        assertEquals("john.doe@email.com", p.account)
    }

    @Test
    fun labelWithoutIssuerUsesTheAccountAsTitle() {
        val p = Totp.parseUri("otpauth://totp/alice?secret=JBSWY3DPEHPK3PXP")!!
        assertEquals("alice", p.title)
        assertEquals("alice", p.account)
    }

    @Test
    fun outOfRangeSettingsFallBackToDefaults() {
        val p = Totp.parseUri("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=12&period=5&algorithm=MD5")!!
        assertEquals(6, p.digits)
        assertEquals(30, p.period)
        assertEquals("SHA1", p.algo)
    }

    @Test
    fun rejectsLinksThatAreNotUsableTotp() {
        assertNull(Totp.parseUri("otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP&counter=1"))
        assertNull(Totp.parseUri("otpauth://totp/x"))
        assertNull(Totp.parseUri("otpauth://totp/x?secret="))
        assertNull(Totp.parseUri("otpauth://totp/x?secret=not-base32-1!"))
        assertNull(Totp.parseUri("https://example.com"))
        assertNull(Totp.parseUri("otpauth-migration://offline?data=abc"))
        assertNull(Totp.parseUri(""))
    }
}
