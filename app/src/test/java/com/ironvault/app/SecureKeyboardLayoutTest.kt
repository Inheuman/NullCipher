package com.ironvault.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Test

class SecureKeyboardLayoutTest {

    @Test
    fun shiftTypesCapitalsButLeavesDigitsAndSymbolsAlone() {
        assertEquals('A', SecureKeyboardLayout.typed('a', true))
        assertEquals('a', SecureKeyboardLayout.typed('a', false))
        assertEquals('7', SecureKeyboardLayout.typed('7', true))
        assertEquals('!', SecureKeyboardLayout.typed('!', true))
    }

    @Test
    fun qwertyRowsContainEveryLetterOnce() {
        val rows = SecureKeyboardLayout.letterRows(false, 1L)
        assertEquals(listOf(10, 9, 7), rows.map { it.size })
        assertEquals(('a'..'z').toList(), rows.flatten().sorted())
    }

    @Test
    fun shuffledRowsKeepSizesAndLetters() {
        val rows = SecureKeyboardLayout.letterRows(true, 42L)
        assertEquals(listOf(10, 9, 7), rows.map { it.size })
        assertEquals(('a'..'z').toList(), rows.flatten().sorted())
        assertNotEquals(SecureKeyboardLayout.letterRows(false, 42L), rows)
    }

    @Test
    fun numberRowHasTenDigits() {
        assertEquals("0123456789".toList(), SecureKeyboardLayout.numberRow(true, 9L).sorted())
    }

    @Test
    fun secureStateStoresMixedCase() {
        val st = SecureTextState()
        "Ab1".forEach { st.append(it) }
        assertEquals("Ab1", String(st.chars()))
        st.backspace()
        assertEquals("Ab", String(st.chars()))
    }
}
