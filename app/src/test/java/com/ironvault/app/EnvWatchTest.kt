package com.ironvault.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The pure half of the hostile-environment watch ([EnvWatch]): the decision logic
 * that turns probe results into warnings. The Android probes themselves (settings,
 * AccessibilityManager, PackageManager) need a device and are exercised by the
 * instrumented flow.
 */
class EnvWatchTest {

    @Test
    fun cleanEnvironmentProducesNoWarnings() {
        val r = EnvWatch.Report()
        assertTrue(r.warnings(paranoid = false).isEmpty())
        assertTrue(r.warnings(paranoid = true).isEmpty())
        assertFalse(r.blocksReveal(paranoid = true))
    }

    @Test
    fun adbComesFirstAndMentionsPairing() {
        val r = EnvWatch.Report(adbEnabled = true)
        val w = r.warnings(paranoid = false)
        assertEquals(1, w.size)
        assertTrue(w[0].contains("ADB"))
        assertTrue(w[0].contains("paired computer"))
    }

    @Test
    fun screenReaderWarningEscalatesUnderParanoidMode() {
        val r = EnvWatch.Report(screenReaders = listOf("TalkBack"))
        val normal = r.warnings(paranoid = false)
        assertTrue(normal.any { it.contains("TalkBack") && !it.contains("blocked") })

        val paranoid = r.warnings(paranoid = true)
        assertTrue(paranoid.any { it.contains("blocked") })

        // and paranoid mode + a screen reader actually BLOCKS reveals
        assertTrue(r.blocksReveal(paranoid = true))
        assertFalse(r.blocksReveal(paranoid = false))
    }

    @Test
    fun paranoidAloneDoesNotBlock() {
        val r = EnvWatch.Report()
        assertFalse(r.blocksReveal(paranoid = true))
    }

    @Test
    fun thirdPartyKeyboardAndDeveloperOptionsWarn() {
        val r = EnvWatch.Report(developerOptions = true, thirdPartyKeyboard = true)
        val w = r.warnings(paranoid = false)
        assertEquals(2, w.size)
        assertTrue(w.any { it.contains("keyboard") })
        assertTrue(w.any { it.contains("Developer options") })
    }

    @Test
    fun adbSuppressesTheDeveloperOptionsWarning() {
        // ADB on implies developer options - one precise warning beats two vague ones
        val r = EnvWatch.Report(adbEnabled = true, developerOptions = true)
        val w = r.warnings(paranoid = false)
        assertEquals(1, w.size)
        assertTrue(w[0].contains("ADB"))
    }
}
