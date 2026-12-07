package com.ironvault.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File

/**
 * The recycle bin: trash -> restore -> auto-purge, in BOTH store backends
 * (this suite runs against the Kotlin reference and against the native-core path).
 */
class TrashTest {

    @get:Rule
    val tmp = TemporaryFolder()

    private val pw = "correct horse battery staple"
    private val sk = SecretKeys.generate()

    private fun unlocked(): Pair<VaultStore, File> {
        val f = File(tmp.root, "v.json")
        val s = VaultStore(f)
        s.create(pw.toCharArray(), sk)
        return s to f
    }

    @Test
    fun trashRestorePurgeLifecycle() {
        val (s, f) = unlocked()
        s.upsert(Entry(id = "1", title = "Mail", password = "p1"))
        s.upsert(Entry(id = "2", title = "Bank", password = "p2"))

        assertTrue(s.trash("1"))
        assertTrue(s.entries.single { it.id == "1" }.isTrashed)
        assertEquals(1, VaultQuery.trashCount(s.entries))

        // the deleted entry survives a reopen (NOT lost like a plain remove())
        val again = VaultStore(f)
        assertTrue(again.unlock(pw.toCharArray(), sk))
        assertTrue(again.entries.single { it.id == "1" }.isTrashed)

        assertTrue(again.restoreFromTrash("1"))
        assertFalse(again.entries.single { it.id == "1" }.isTrashed)

        // permanent purge removes it for good
        assertEquals(1, again.purge(listOf("1")))
        assertTrue(again.entries.none { it.id == "1" })
        val third = VaultStore(f)
        assertTrue(third.unlock(pw.toCharArray(), sk))
        assertTrue(third.entries.none { it.id == "1" })
    }

    @Test
    fun emptyTrashPurgesEverythingTrashedOnly() {
        val (s, _) = unlocked()
        s.upsert(Entry(id = "1", title = "A"))
        s.upsert(Entry(id = "2", title = "B"))
        s.upsert(Entry(id = "3", title = "C"))
        s.trash("1")
        s.trash("3")
        assertEquals(2, s.emptyTrash())
        assertEquals(listOf("2"), s.entries.map { it.id })
        assertEquals(0, s.emptyTrash())
    }

    @Test
    fun autoPurgeHonorsTrashDays() {
        val (s, _) = unlocked()
        s.trashDays = 30
        s.upsert(Entry(id = "old", title = "Old"))
        s.upsert(Entry(id = "fresh", title = "Fresh"))
        // simulate an old trash timestamp
        val i = s.entries.indexOfFirst { it.id == "old" }
        s.entries[i] = s.entries[i].copy(trashedAt = System.currentTimeMillis() - 31L * 86_400_000L)
        // save directly through the store: upsert would snapshot into history
        s.save()

        assertEquals(1, s.autoPurgeTrash())
        assertTrue(s.entries.none { it.id == "old" })
        assertTrue(s.entries.any { it.id == "fresh" })

        // trashDays = 0 keeps everything until emptied manually
        s.trashDays = 0
        s.upsert(Entry(id = "x", title = "X"))
        s.trash("x")
        assertEquals(0, s.autoPurgeTrash())
        assertTrue(s.entries.any { it.id == "x" })
    }

    @Test
    fun trashingAnAlreadyTrashedEntryIsANoop() {
        val (s, _) = unlocked()
        s.upsert(Entry(id = "1", title = "A"))
        assertTrue(s.trash("1"))
        assertFalse(s.trash("1"))
        assertFalse(s.trash("missing"))
    }

    @Test
    fun historyRestoreDoesNotResurrectTrashTimestamp() {
        val (s, _) = unlocked()
        s.upsert(Entry(id = "1", title = "A", password = "p"))
        s.upsert(Entry(id = "1", title = "B", password = "p")) // creates a history snapshot
        s.trash("1")
        val entry = s.entries.single()
        val snap = entry.history.first()
        // a history restore must keep the entry out of the trash unless it was trashed before
        assertTrue(s.restoreHistory("1", snap.time))
        assertTrue(s.entries.single().isTrashed == entry.isTrashed)
    }
}
