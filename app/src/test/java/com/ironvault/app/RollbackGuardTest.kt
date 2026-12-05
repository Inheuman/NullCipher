package com.ironvault.app

import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * The pure decision logic of the anti-rollback guard: a MAC-protected copy of
 * (vault id, revision) lives outside the vault file, and a vault file that doesn't
 * match it (rolled back to an older save, or swapped for a different vault) is
 * flagged at the next unlock.
 */
class RollbackGuardTest {

    private val macs = HashMap<String, String>() // deterministic fake "Keystore"

    private fun macFor(vid: String, rev: Int): String? =
        macs.getOrPut("$vid|$rev") { "tag(${vid.hashCode()})-$rev" }

    private fun recorded(vid: String, rev: Int): RollbackGuard.Verdict {
        macs["$vid|$rev"] = "tag(${vid.hashCode()})-$rev"
        return RollbackGuard.decide(vid, rev, macFor(vid, rev), vid, rev, ::macFor)
    }

    @Test
    fun freshlyRecordedStateVerifiesOk() {
        assertEquals(RollbackGuard.Verdict.OK, recorded("vid-a", 1))
        assertEquals(RollbackGuard.Verdict.OK, recorded("vid-a", 2))
        assertEquals(RollbackGuard.Verdict.OK, recorded("vid-b", 7))
    }

    @Test
    fun anOlderRevisionOfTheSameVaultIsTampered() {
        macs["vid-a|3"] = "tag(vid-a)-3"
        assertEquals(
            RollbackGuard.Verdict.TAMPERED,
            RollbackGuard.decide("vid-a", 3, macFor("vid-a", 3), "vid-a", 2, ::macFor)
        )
    }

    @Test
    fun aDifferentVaultFileIsTampered() {
        macs["vid-a|1"] = "tag(vid-a)-1"
        macs["vid-b|1"] = "tag(vid-b)-1"
        assertEquals(
            RollbackGuard.Verdict.TAMPERED,
            RollbackGuard.decide("vid-a", 1, macFor("vid-a", 1), "vid-b", 1, ::macFor)
        )
    }

    @Test
    fun rewrittenPreferencesAreTampered() {
        // the attacker rewrote prefs (file AND prefs rolled back together): the stored
        // tag no longer matches the recorded (vid, rev) under the device's MAC key
        macs["vid-a|3"] = "tag(vid-a)-3"
        assertEquals(
            RollbackGuard.Verdict.TAMPERED,
            RollbackGuard.decide("vid-a", 3, "forged-tag", "vid-a", 3, ::macFor)
        )
        // a rev the device never recorded (and whose tag the attacker can't forge
        // consistently) also fails
        assertEquals(
            RollbackGuard.Verdict.TAMPERED,
            RollbackGuard.decide("vid-a", 9, "tag-9", "vid-a", 9, ::macFor)
        )
    }

    @Test
    fun nothingRecordedYetIsFreshNotTampered() {
        assertEquals(
            RollbackGuard.Verdict.FRESH,
            RollbackGuard.decide(null, -1, null, "vid-a", 1, ::macFor)
        )
        // upgrade path: plain vid/rev recorded before the guard existed, no tag
        assertEquals(
            RollbackGuard.Verdict.FRESH,
            RollbackGuard.decide("vid-a", 4, null, "vid-a", 4, ::macFor)
        )
    }

    @Test
    fun aNewerRevisionIsOkBecauseSaveAlwaysRecordsFirst() {
        // the guard is updated on every save, so rev > savedRev means "app wrote the
        // file again" - recorded() then re-verifies the new state as OK
        macs["vid-a|1"] = "tag(vid-a)-1"
        macs["vid-a|2"] = "tag(vid-a)-2"
        assertEquals(
            RollbackGuard.Verdict.OK,
            RollbackGuard.decide("vid-a", 1, macFor("vid-a", 1), "vid-a", 2, ::macFor)
        )
    }

    @Test
    fun sameRevisionStillVerifies() {
        // reopening without a save in between: rev unchanged, tag verifies -> OK
        assertEquals(RollbackGuard.Verdict.OK, recorded("vid-c", 5))
        assertEquals(RollbackGuard.Verdict.OK, recorded("vid-c", 5))
    }
}
