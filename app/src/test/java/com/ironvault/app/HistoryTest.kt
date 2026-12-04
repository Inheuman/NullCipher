package com.ironvault.app

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File

class HistoryTest {
    @get:Rule
    val tmp = TemporaryFolder()

    private val pw = "correct horse battery staple".toCharArray()
    private val sk = ByteArray(20) { 5 }

    @Test
    fun editingAnEntryKeepsThePreviousVersion() {
        val s = VaultStore(File(tmp.root, "vault.json"))
        s.create(pw, sk)
        s.upsert(Entry(id = "1", title = "Mail", password = "first-password!1"))
        s.upsert(Entry(id = "1", title = "Mail", password = "second-password!2"))

        assertEquals(1, s.entries.single().history.size)
        assertEquals("first-password!1", s.entries.single().history[0].password)
        assertTrue(s.entries.single().history[0].time > 0)
    }

    @Test
    fun historyIsCapped() {
        val s = VaultStore(File(tmp.root, "vault.json"))
        s.create(pw, sk)
        repeat(30) { i ->
            s.upsert(Entry(id = "1", title = "Mail", password = "password-$i-aaaaaa"))
        }
        assertEquals(VaultStore(File(tmp.root, "vault.json")).historyPerEntry, s.entries.single().history.size)
        assertEquals("password-29-aaaaaa", s.entries.single().password)
    }

    @Test
    fun historySurvivesSaveAndReload() {
        val f = File(tmp.root, "vault.json")
        val s = VaultStore(f)
        s.create(pw, sk)
        s.upsert(Entry(id = "1", title = "Mail", password = "first-password!1"))
        s.upsert(Entry(id = "1", title = "Mail", password = "second-password!2"))

        val again = VaultStore(f)
        assertTrue(again.unlock(pw, sk))
        val e = again.entries.single()
        assertEquals("second-password!2", e.password)
        assertEquals("first-password!1", e.history[0].password)
    }

    @Test
    fun restorePutsBackTheOldVersionAndKeepsTheUndo() {
        val f = File(tmp.root, "vault.json")
        val s = VaultStore(f)
        s.create(pw, sk)
        s.upsert(Entry(id = "1", title = "Mail", password = "first-password!1", notes = "v1"))
        s.upsert(Entry(id = "1", title = "Mail", password = "second-password!2", notes = "v2"))
        val broken = s.entries.single()
        assertTrue(broken.password == "second-password!2" && broken.notes == "v2")

        assertTrue(s.restoreHistory("1", broken.history[0].time))
        val fixed = s.entries.single()
        assertEquals("first-password!1", fixed.password)
        assertEquals("v1", fixed.notes)
        // the bad edit is what's left in the history, so undoing the restore is possible
        assertEquals("second-password!2", fixed.history[0].password)
        assertEquals(1, fixed.history.size)

        val again = VaultStore(f)
        assertTrue(again.unlock(pw, sk))
        assertEquals("first-password!1", again.entries.single().password)
    }

    @Test
    fun restoreUnknownEntryOrTimeIsRefused() {
        val s = VaultStore(File(tmp.root, "vault.json"))
        s.create(pw, sk)
        s.upsert(Entry(id = "1", title = "Mail", password = "first-password!1"))
        assertFalse(s.restoreHistory("missing", 1))
        assertFalse(s.restoreHistory("1", 42))
    }

    @Test
    fun clearHistoryDeletesEveryStoredVersionButKeepsTheEntry() {
        val f = File(tmp.root, "vault.json")
        val s = VaultStore(f)
        s.create(pw, sk)
        s.upsert(Entry(id = "1", title = "Mail", password = "first-password!1"))
        s.upsert(Entry(id = "1", title = "Mail", password = "second-password!2"))
        s.upsert(Entry(id = "1", title = "Mail", password = "third-password!3"))
        assertEquals(2, s.entries.single().history.size)

        assertTrue(s.clearHistory("1"))
        val e = s.entries.single()
        assertEquals(0, e.history.size)
        // the live entry is untouched
        assertEquals("third-password!3", e.password)

        // clearing an already-empty history is fine, unknown ids are refused
        assertTrue(s.clearHistory("1"))
        assertFalse(s.clearHistory("missing"))

        // and it survives reload
        val again = VaultStore(f)
        assertTrue(again.unlock(pw, sk))
        assertTrue(again.entries.single().history.isEmpty())
        assertEquals("third-password!3", again.entries.single().password)
    }

    @Test
    fun attachmentsSurviveRoundTripAndHistorySkipsThem() {
        val f = File(tmp.root, "vault.json")
        val s = VaultStore(f)
        s.create(pw, sk)
        val att = Attachment(id = "att1", name = "note.txt", mime = "text/plain", size = 3, data = "aGVsbG8=")
        s.upsert(Entry(id = "1", title = "Mail", password = "first-password!1", attachments = listOf(att)))
        s.upsert(Entry(id = "1", title = "Mail", password = "second-password!2", attachments = listOf(att)))

        val again = VaultStore(f)
        assertTrue(again.unlock(pw, sk))
        val e = again.entries.single()
        assertEquals(listOf(att), e.attachments)
        // snapshots don't carry attachments (size limits), the live entry keeps them
        assertTrue(e.history[0].let { it.title == "Mail" && it.password == "first-password!1" })
    }

    @Test
    fun missingFieldsInOldEntriesStillLoad() {
        // an entry written by the older app version (no kind/pwUpdated/attachments/history keys)
        val old = Entry(id = "1", title = "Mail", password = "first-password!1").toJson()
        old.remove("kind"); old.remove("pwUpdated"); old.remove("attachments"); old.remove("history")
        val e = Entry.fromJson(old)
        assertFalse(e.isNote)
        assertEquals(0L, e.pwUpdated)
        assertTrue(e.attachments.isEmpty())
        assertTrue(e.history.isEmpty())
        assertEquals("Mail", e.title)
    }
}
