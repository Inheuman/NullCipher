package com.ironvault.app

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class SecretKeysTest {
    @Test
    fun generatesTwentyRandomBytes() {
        val a = SecretKeys.generate()
        val b = SecretKeys.generate()
        assertEquals(20, a.size)
        assertNotEquals(a.toList(), b.toList())
    }

    @Test
    fun formatsAsEightGroupsOfFour() {
        val s = SecretKeys.format(ByteArray(20) { it.toByte() })
        assertEquals(39, s.length)
        assertTrue(s, Regex("^([A-Z2-7]{4}-){7}[A-Z2-7]{4}$").matches(s))
    }

    @Test
    fun formatThenParseGivesTheSameKey() {
        repeat(50) {
            val k = SecretKeys.generate()
            assertArrayEquals(k, SecretKeys.parse(SecretKeys.format(k)))
        }
    }

    @Test
    fun parseIgnoresCaseSpacesAndDashes() {
        val k = SecretKeys.generate()
        val sloppy = "  " + SecretKeys.format(k).lowercase().replace("-", " ") + "  "
        assertArrayEquals(k, SecretKeys.parse(sloppy))
    }

    @Test
    fun parseRejectsWrongLengthAndBadCharacters() {
        val text = SecretKeys.format(SecretKeys.generate())
        assertNull(SecretKeys.parse(""))
        assertNull(SecretKeys.parse("ABCD-EFGH"))
        assertNull(SecretKeys.parse(text + "A"))
        assertNull(SecretKeys.parse(text.replaceFirst(text[0], '1')))
    }
}
