package com.ironvault.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

class PasswordStrengthTest {

    private fun score(pw: String) = PasswordStrength.evaluate(pw).score

    @Test
    fun theKnownWeakOnesAreRejected() {
        // the exact case from the security review
        assertEquals(0, PasswordStrength.evaluate("Password1234!").score)
        assertFalse(PasswordStrength.evaluate("Password1234!").strongEnough)
        for (pw in listOf(
            "Password1234!", "password1234", "P@ssw0rd123", "Qwerty123456!", "Letmein12345!",
            "iloveyou1234", "123456abcdef", "Aaaaaaa12345!", "Trustno1abcd",
        )) {
            assertFalse("$pw must not pass", PasswordStrength.evaluate(pw).strongEnough)
        }
    }

    @Test
    fun l33tAndDecorationsDoNotSaveACommonPassword() {
        assertFalse(PasswordStrength.evaluate("p@ssw0rd12345").strongEnough)
        assertFalse(PasswordStrength.evaluate("Passw0rd!1234").strongEnough)
        assertFalse(PasswordStrength.evaluate("dr4g0n123456").strongEnough)
    }

    @Test
    fun shortPasswordsAreRejected() {
        assertFalse(PasswordStrength.evaluate("Ab1!").strongEnough)
        assertFalse(PasswordStrength.evaluate("Abcdef12345").strongEnough) // exactly 11
    }

    @Test
    fun randomLongPasswordsAndPassphrasesPass() {
        assertTrue(PasswordStrength.evaluate("mKx92!vQpL7#atWb").strongEnough)
        assertTrue(PasswordStrength.evaluate("correct horse battery staple").strongEnough)
        assertTrue(PasswordStrength.evaluate("marble lantern echo dolphin").strongEnough)
        assertTrue(PasswordStrength.evaluate("7hKp2!qZm4@wR8sT").strongEnough)    }

    @Test
    fun sequencesAndRepeatsArePenalised() {
        assertFalse(PasswordStrength.evaluate("abcdefgh123456!").strongEnough)
        assertFalse(PasswordStrength.evaluate("aaaaaaaaaaaaaa").strongEnough)
        assertFalse(PasswordStrength.evaluate("abcabcabcabc123").strongEnough)
        assertFalse(PasswordStrength.evaluate("qwertyuiopasd12").strongEnough)
    }

    @Test
    fun aDictionaryWordWithATailIsNotEnough() {
        assertFalse(PasswordStrength.evaluate("dragon198756!").strongEnough)
        assertFalse(PasswordStrength.evaluate("letmein!!!!!12").strongEnough)
    }

    @Test
    fun scoreMonotonicForStrongerInputs() {
        val weak = score("password123456")
        val mid = score("marble lantern echo dolphin")
        val strong = score("uY3!kP9#vQ2\$mW7xZr5@")
        assertTrue("$weak < $mid", weak < mid)
        assertTrue("$mid <= $strong", mid <= strong)
    }

    @Test
    fun rejectionReasonExplainsItself() {
        assertNotNull(PasswordStrength.rejectionReason("Password1234!"))
        assertEquals(null, PasswordStrength.rejectionReason("correct horse battery staple"))
    }
}
