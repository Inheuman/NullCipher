package com.ironvault.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class HealthCheckTest {

    private val now = 1_800_000_000_000L // some fixed "today"
    private val year = 365L * 86_400_000L

    @Test
    fun reusedPasswordsAreFlaggedOnEveryAffectedEntry() {
        val a = Entry(id = "a", title = "Mail", password = "SamePassword123!")
        val b = Entry(id = "b", title = "Shop", password = "SamePassword123!")
        val c = Entry(id = "c", title = "Bank", password = "DifferentButStrong9#")
        val issues = HealthCheck.check(listOf(a, b, c), now)
        val reused = issues.filter { it.kind == HealthCheck.Kind.REUSED }
        assertEquals(setOf("a", "b"), reused.map { it.entryId }.toSet())
        assertTrue(reused.first().detail.contains("Mail"))
    }

    @Test
    fun weakPasswordsAreFlagged() {
        val a = Entry(id = "a", title = "Mail", password = "Password123!")
        val issues = HealthCheck.check(listOf(a), now)
        assertTrue(issues.any { it.entryId == "a" && it.kind == HealthCheck.Kind.WEAK })
    }

    @Test
    fun oldPasswordsAreFlaggedOnlyWhenTheDateIsKnownAndOld() {
        val oldKnown = Entry(id = "o", title = "Old", password = "xK3\$pW9!qL2@mZ4b", pwUpdated = now - year - 1)
        val recent = Entry(id = "r", title = "New", password = "xK3\$pW9!qL2@mZ5b", pwUpdated = now - 30L * 86_400_000L)
        val unknown = Entry(id = "u", title = "Unknown", password = "xK3\$pW9!qL2@mZ6b", pwUpdated = 0)
        val issues = HealthCheck.check(listOf(oldKnown, recent, unknown), now)
        val old = issues.filter { it.kind == HealthCheck.Kind.OLD }
        assertEquals(listOf("o"), old.map { it.entryId })
    }

    @Test
    fun notesAndEmptyPasswordsAreIgnored() {
        val note = Entry(id = "n", kind = Entry.KIND_NOTE, title = "Note", password = "Password123!")
        val empty = Entry(id = "e", title = "Empty", password = "")
        assertEquals(emptyList<HealthCheck.Issue>(), HealthCheck.check(listOf(note, empty), now))
    }

    @Test
    fun countsAddUp() {
        val a = Entry(id = "a", title = "Mail", password = "Password123!")
        val b = Entry(id = "b", title = "Shop", password = "Password123!")
        val issues = HealthCheck.check(listOf(a, b), now)
        val counts = HealthCheck.counts(issues)
        assertEquals(2, counts[HealthCheck.Kind.REUSED])
        assertEquals(2, counts[HealthCheck.Kind.WEAK])
    }
}
