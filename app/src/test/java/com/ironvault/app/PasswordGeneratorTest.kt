package com.ironvault.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class PasswordGeneratorTest {
    @Test
    fun respectsTheRequestedLength() {
        for (len in listOf(8, 20, 64)) {
            assertEquals(len, PasswordGenerator.generate(len, true, true, true, true).length)
        }
    }

    @Test
    fun alwaysContainsEverySelectedGroup() {
        repeat(300) {
            val p = PasswordGenerator.generate(8, true, true, true, true)
            assertTrue(p, p.any { it.isLowerCase() })
            assertTrue(p, p.any { it.isUpperCase() })
            assertTrue(p, p.any { it.isDigit() })
            assertTrue(p, p.any { !it.isLetterOrDigit() })
        }
    }

    @Test
    fun onlyUsesTheSelectedGroups() {
        repeat(100) {
            val p = PasswordGenerator.generate(32, false, false, true, false)
            assertTrue(p, p.all { it in '0'..'9' })
        }
    }

    @Test
    fun fallsBackToSomethingUsefulWhenNothingIsSelected() {
        val p = PasswordGenerator.generate(16, false, false, false, false)
        assertEquals(16, p.length)
    }

    @Test
    fun lengthIsNeverShorterThanTheNumberOfGroups() {
        assertEquals(4, PasswordGenerator.generate(2, true, true, true, true).length)
    }

    @Test
    fun everyPasswordIsDifferent() {
        val all = (1..50).map { PasswordGenerator.generate(24, true, true, true, true) }.toSet()
        assertEquals(50, all.size)
    }
}
