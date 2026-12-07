package com.ironvault.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** The upgraded generator: passphrase mode, look-alike exclusion, per-site rules. */
class GeneratorTest {

    // ---- passphrase mode ----

    @Test
    fun passphraseHasTheRightShape() {
        val p = PasswordGenerator.generatePassphrase(6, "-", capitalize = true, addNumber = false)
        val words = p.split("-")
        assertEquals(6, words.size)
        words.forEach { w ->
            assertTrue(w.isNotBlank())
            assertTrue("word not from list: $w", WordList.all().contains(w.lowercase()))
            assertTrue("word should be capitalized", w[0].isUpperCase())
        }
    }

    @Test
    fun passphraseWordCountAndSeparators() {
        assertEquals(3, PasswordGenerator.generatePassphrase(3, ".", false, false).split(".").size)
        assertEquals(12, PasswordGenerator.generatePassphrase(99, "_", false, false).split("_").size)
        assertEquals(3, PasswordGenerator.generatePassphrase(0, "-", false, false).split("-").size)
        val custom = PasswordGenerator.generatePassphrase(4, "()", false, false)
        assertEquals(4, custom.split("(").size)
        assertFalse(custom.contains("-"))
    }

    @Test
    fun passphraseOptionalNumber() {
        val withNum = PasswordGenerator.generatePassphrase(6, "-", true, true)
        val parts = withNum.split("-")
        assertEquals(7, parts.size)
        assertTrue(parts.last().matches(Regex("\\d{2}")))
    }

    @Test
    fun passphraseIsRandomAndStrong() {
        // six words from a 7775-word list = ~77 bits; also just check it varies
        val a = PasswordGenerator.generatePassphrase(6, "-", true, false)
        val b = PasswordGenerator.generatePassphrase(6, "-", true, false)
        assertNotEquals(a, b)
    }

    // ---- look-alike exclusion ----

    @Test
    fun lookalikeExclusionRemovesConfusables() {
        repeat(50) {
            val p = PasswordGenerator.generate(24, true, true, true, true, noLookalike = true)
            PasswordGenerator.LOOKALIKES.forEach { c ->
                assertFalse("found confusable '$c' in $p", p.contains(c))
            }
        }
    }

    @Test
    fun lookalikeExclusionKeepsEveryRequestedGroup() {
        // with digits+symbols selected, at least one digit and one symbol must survive
        repeat(50) {
            val p = PasswordGenerator.generate(20, true, true, true, true, noLookalike = true)
            assertTrue(p.any { it.isDigit() })
            assertTrue(p.any { it in "!@#$%^&*()-_=+[]{};:,.?/" })
        }
    }

    @Test
    fun allGroupsFilteredOutStillGenerates() {
        // lowercase + digits excluded via lookalike would wipe digits entirely; the
        // generator must still return something of the right length
        val p = PasswordGenerator.generate(20, false, false, true, false, noLookalike = true)
        assertEquals(20, p.length)
    }

    // ---- GenRule dispatch ----

    @Test
    fun genRuleDispatchesOnMode() {
        val words = PasswordGenerator.generate(GenRule(mode = GenRule.MODE_WORDS, words = 5))
        assertEquals(5, words.split("-").size)
        val chars = PasswordGenerator.generate(
            GenRule(mode = GenRule.MODE_CHARS, length = 16, symbols = false, digits = false, upper = false)
        )
        assertEquals(16, chars.length)
        assertTrue(chars.all { it.isLowerCase() })
    }

    // ---- per-site rules ----

    @Test
    fun ruleAppliesAcrossTheSameRegistrableDomain() {
        val entries = listOf(
            Entry(url = "https://shop.example.com/x", pwUpdated = 10, gen = GenRule(length = 12, symbols = false)),
            Entry(url = "https://other.org", pwUpdated = 20, gen = GenRule(mode = GenRule.MODE_WORDS, words = 4)),
        )
        assertEquals(12, GeneratorRules.ruleFor(entries, websites = listOf("https://checkout.example.com/y"))!!.length)
        assertFalse(GeneratorRules.ruleFor(entries, websites = listOf("checkout.example.com"))!!.symbols)
        assertEquals(4, GeneratorRules.ruleFor(entries, websites = listOf("other.org"))!!.words)
        assertNull(GeneratorRules.ruleFor(entries, websites = listOf("unrelated.net")))
        assertNull(GeneratorRules.ruleFor(entries))
    }

    @Test
    fun ruleAppliesToAppPackages() {
        val entries = listOf(
            Entry(url = "androidapp://com.bank.app", pwUpdated = 5, gen = GenRule(length = 10)),
        )
        assertEquals(10, GeneratorRules.ruleFor(entries, packages = listOf("com.bank.app"))!!.length)
        assertNull(GeneratorRules.ruleFor(entries, packages = listOf("com.other.app")))
    }

    @Test
    fun newestRuleWins() {
        val entries = listOf(
            Entry(url = "https://site.org", pwUpdated = 1, gen = GenRule(length = 10)),
            Entry(url = "https://site.org", pwUpdated = 2, gen = GenRule(length = 22)),
        )
        assertEquals(22, GeneratorRules.ruleFor(entries, websites = listOf("site.org"))!!.length)
    }

    @Test
    fun trashedEntriesDoNotContributeRules() {
        val entries = listOf(
            Entry(url = "https://site.org", pwUpdated = 3, gen = GenRule(length = 10), trashedAt = 9L),
        )
        assertNull(GeneratorRules.ruleFor(entries, websites = listOf("site.org")))
    }
}
