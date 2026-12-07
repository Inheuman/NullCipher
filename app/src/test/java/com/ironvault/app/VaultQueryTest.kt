package com.ironvault.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/** Search, filters, folders/tags and sorting. */
class VaultQueryTest {

    private val entries = listOf(
        Entry(id = "1", title = "Alpha Mail", username = "a@x.org", url = "https://mail.x.org",
            password = "Str0ng!Passphrase", tags = listOf("work"), folder = "Mail", favourite = true,
            pwUpdated = 300, kind = Entry.KIND_LOGIN),
        Entry(id = "2", title = "Beta Bank", username = "b@y.org", url = "https://bank.y.org",
            password = "weak", tags = listOf("finance"), folder = "Bank", pwUpdated = 100,
            kind = Entry.KIND_LOGIN),
        Entry(id = "3", title = "Gamma Wifi", username = "home", password = "wifi-pw",
            tags = listOf("home", "work"), kind = Entry.KIND_WIFI, pwUpdated = 200),
        Entry(id = "4", title = "Trashed", username = "t", trashedAt = 50),
        Entry(id = "5", title = "Delta", username = "d", favourite = true, password = "Str0ng!Passphrase",
            pwUpdated = 50),
    )

    @Test
    fun trashFilter() {
        assertEquals(setOf("4"), VaultQuery.apply(entries, VaultQuery.Filter(trash = true)).map { it.id }.toSet())
        assertEquals(
            setOf("1", "2", "3", "5"),
            VaultQuery.apply(entries, VaultQuery.Filter()).map { it.id }.toSet(),
        )
    }

    @Test
    fun textSearchCoversMultiUrlAndTags() {
        assertEquals(
            setOf("1"),
            VaultQuery.apply(entries, VaultQuery.Filter(query = "mail.x.org")).map { it.id }.toSet(),
        )
        assertEquals(
            setOf("1", "3"),
            VaultQuery.apply(entries, VaultQuery.Filter(query = "work")).map { it.id }.toSet(),
        )
        assertEquals(
            setOf("1"),
            VaultQuery.apply(entries, VaultQuery.Filter(query = "alpha")).map { it.id }.toSet(),
        )
    }

    @Test
    fun kindTagFolderFavouriteFilters() {
        assertEquals(setOf("3"), VaultQuery.apply(entries, VaultQuery.Filter(kind = Entry.KIND_WIFI)).map { it.id }.toSet())
        assertEquals(setOf("1", "2", "5"), VaultQuery.apply(entries, VaultQuery.Filter(kind = Entry.KIND_LOGIN)).map { it.id }.toSet())
        assertEquals(setOf("2"), VaultQuery.apply(entries, VaultQuery.Filter(tag = "finance")).map { it.id }.toSet())
        assertEquals(setOf("3"), VaultQuery.apply(entries, VaultQuery.Filter(tag = "work", query = "gamma")).map { it.id }.toSet())
        assertEquals(setOf("1", "5"), VaultQuery.apply(entries, VaultQuery.Filter(favouritesOnly = true)).map { it.id }.toSet())
        assertEquals(setOf("1"), VaultQuery.apply(entries, VaultQuery.Filter(folder = "Mail")).map { it.id }.toSet())
    }

    @Test
    fun sorting() {
        // titles: Alpha(1) < Beta(2) < Delta(5) < Gamma(3); trashed 4 never shows
        assertEquals(
            listOf("1", "2", "5", "3"),
            VaultQuery.apply(entries, VaultQuery.Filter()).map { it.id },
        )
        // strongest last; "weak" and "wifi-pw" both score 0, ties break alphabetically
        assertEquals(
            listOf("2", "3", "1", "5"),
            VaultQuery.apply(entries, VaultQuery.Filter(sort = VaultQuery.Sort.WEAKEST)).map { it.id },
        )
        // oldest password change first; entries with no password age last
        assertEquals(
            listOf("5", "2", "3", "1"),
            VaultQuery.apply(entries, VaultQuery.Filter(sort = VaultQuery.Sort.PASSWORD_AGE)).map { it.id },
        )
        assertEquals(
            listOf("3", "5", "2", "1"),
            VaultQuery.apply(entries, VaultQuery.Filter(sort = VaultQuery.Sort.TITLE_ZA)).map { it.id },
        )
    }

    @Test
    fun listsOfTagsFoldersAndTrashCount() {
        assertEquals(listOf("finance", "home", "work"), VaultQuery.allTags(entries))
        assertEquals(listOf("Bank", "Mail"), VaultQuery.allFolders(entries))
        assertEquals(1, VaultQuery.trashCount(entries))
    }

    @Test
    fun weakPasswordsSortFirst() {
        val sorted = VaultQuery.sort(listOf(
            Entry(title = "Strong", password = "xK9#mQ2\$vL8@pR4!"),
            Entry(title = "Blank"),
            Entry(title = "Weak", password = "abc"),
        ), VaultQuery.Sort.WEAKEST)
        assertEquals("Weak", sorted.first().title)      // score 0
        assertEquals("Blank", sorted.last().title)      // no password -> always last
    }
}
