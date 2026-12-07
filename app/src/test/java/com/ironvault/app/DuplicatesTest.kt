package com.ironvault.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** Duplicate detection and merging. */
class DuplicatesTest {

    private fun e(
        id: String, title: String, username: String, password: String = "", url: String = "",
        urls: List<String> = emptyList(), tags: List<String> = emptyList(), folder: String = "",
        pwUpdated: Long = 0L,
    ) = Entry(
        id = id, title = title, username = username, password = password, url = url,
        urls = urls, tags = tags, folder = folder, pwUpdated = pwUpdated,
    )

    @Test
    fun detectsSameTitleAndUsername() {
        val groups = Duplicates.find(listOf(
            e("a", "Mail", "me@x.org"),
            e("b", "mail", "ME@X.ORG"),
            e("c", "Bank", "someone@y.org"),
        ))
        assertEquals(1, groups.size)
        assertEquals(setOf("a", "b"), groups[0].entries.map { it.id }.toSet())
    }

    @Test
    fun detectsSamePassword() {
        val groups = Duplicates.find(listOf(
            e("a", "Mail", "me@x.org", password = "same-pw"),
            e("b", "Bank", "you@y.org", password = "same-pw"),
        ))
        assertEquals(1, groups.size)
        assertEquals("Same password", groups[0].reasons[0])
    }

    @Test
    fun detectsSameSiteAndUsername() {
        val groups = Duplicates.find(listOf(
            e("a", "Mail", "me@x.org", url = "https://mail.x.org"),
            e("b", "Mailbox", "me@x.org", url = "https://webmail.x.org/login"),
        ))
        assertEquals(1, groups.size)
        assertEquals("Same username on the same site", groups[0].reasons[0])
    }

    @Test
    fun ignoresTrashedAndUniqueEntries() {
        assertEquals(0, Duplicates.find(listOf(e("a", "A", "u1"), e("b", "B", "u2"))).size)
        assertEquals(
            0,
            Duplicates.find(listOf(e("a", "Mail", "u"), e("b", "Mail", "u", folder = "f").copy(trashedAt = 5L))).size,
        )
    }

    @Test
    fun mergeUnionsListsAndKeepsNewestSecrets() {
        val old = e(
            "a", "Mail", "me@x.org", password = "oldpw", url = "https://mail.x.org",
            urls = listOf("https://m.x.org"), tags = listOf("old-tag"), folder = "A",
            pwUpdated = 100,
        ).copy(
            appLinks = listOf("com.mail.app"),
            customFields = listOf(CustomField(label = "recovery", value = "111")),
            totpSecret = "JBSWY3DPEHPK3PXP",
        )
        val new = e(
            "b", "Mail (new)", "me@x.org", password = "newpw", url = "https://www.mail.x.org",
            tags = listOf("new-tag"), pwUpdated = 200,
        ).copy(customFields = listOf(CustomField(label = "recovery", value = "")))

        val merged = Duplicates.merge(listOf(old, new), keepId = "a")!!
        assertEquals("a", merged.id) // the caller's pick survives
        assertEquals("newpw", merged.password)
        assertEquals(200L, merged.pwUpdated)
        assertTrue(merged.title.contains("Mail"))
        assertEquals("https://www.mail.x.org", merged.url) // longest non-blank
        assertEquals(setOf("https://m.x.org"), merged.urls.toSet())
        assertEquals(setOf("com.mail.app"), merged.appLinks.toSet())
        assertEquals(setOf("old-tag", "new-tag"), merged.tags.toSet())
        assertEquals("A", merged.folder)
        assertEquals("recovery", merged.customFields.single().label)
        assertEquals("111", merged.customFields.single().value) // non-empty wins
        assertEquals("JBSWY3DPEHPK3PXP", merged.totpSecret)
        assertTrue(merged.history.isEmpty())
    }

    @Test
    fun mergePicksNewestEntryWhenNoKeeperGiven() {
        val merged = Duplicates.merge(listOf(
            e("a", "A", "u", password = "p1", pwUpdated = 1),
            e("b", "B", "u", password = "p2", pwUpdated = 2),
        ))!!
        assertEquals("b", merged.id)
        assertEquals("p2", merged.password)
    }

    @Test
    fun mergeOfSingletonIsIdentity() {
        val one = e("a", "A", "u")
        assertEquals(one, Duplicates.merge(listOf(one)))
        assertNull(Duplicates.merge(emptyList()))
    }
}
