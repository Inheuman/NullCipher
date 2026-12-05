package com.ironvault.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The CSV plumbing for moving logins between IronVault and other password
 * managers: RFC 4180 parsing/writing and the header-alias mapping
 * (Bitwarden, Chrome, LastPass, KeePass, Firefox).
 */
class CsvTest {

    // ---- RFC 4180 parser ----

    @Test
    fun parsesSimpleRowsAndStripsBom() {
        val rows = Csv.parse("\uFEFFa,b,c\r\nd,e,f\n")
        assertEquals(listOf(listOf("a", "b", "c"), listOf("d", "e", "f")), rows)
    }

    @Test
    fun parsesQuotedFieldsWithCommasQuotesAndNewlines() {
        val rows = Csv.parse("\"x,1\",\"say \"\"hi\"\"\",\"two\nlines\",plain\r\n")
        assertEquals(
            listOf(listOf("x,1", "say \"hi\"", "two\nlines", "plain")),
            rows
        )
    }

    @Test
    fun writeRoundTripsThroughParse() {
        val rows = listOf(
            listOf("title", "url", "username", "password", "notes", "totp"),
            listOf("Bank", "https://b.example.com", "u@x.com", "p\"w,1", "note\nwith lines", ""),
        )
        assertEquals(rows, Csv.parse(Csv.write(rows)))
    }

    @Test
    fun fullyEmptyRowsAreDropped() {
        assertEquals(emptyList<List<String>>(), Csv.parse("\r\n\r\n"))
        // only the fully-empty rows ("" and ",,") are dropped; "c,d" is real data
        assertEquals(
            listOf(listOf("a", "b"), listOf("c", "d")),
            Csv.parse("a,b\r\n\r\nc,d\r\n,,\r\n")
        )
    }

    @Test
    fun tableSplitsHeadersAndPadsShortRows() {
        val (headers, body) = Csv.table(Csv.parse("Name,Url\r\nX,https://a.com\r\nY,Z"))!!
        assertEquals(listOf("name", "url"), headers)
        // body values keep their original case (only headers are lowercased)
        assertEquals(listOf("X", "https://a.com"), body[0])
        assertEquals(listOf("Y", "Z"), body[1])
    }

    // ---- export ----

    @Test
    fun exportWritesHeaderPlusLoginsOnly() {
        val csv = Csv.write(
            VaultTransfer.exportRows(
                listOf(
                    Entry(id = "1", title = "Mail", username = "a@b.c", password = "p1"),
                    Entry(id = "2", kind = Entry.KIND_NOTE, title = "Secret note"),
                )
            )
        )
        val rows = Csv.parse(csv)
        assertEquals(VaultTransfer.EXPORT_HEADERS, rows[0])
        assertEquals(1, rows.size - 1)
        assertEquals(listOf("Mail", "", "a@b.c", "p1", "", ""), rows[1])
    }

    // ---- import mapping ----

    @Test
    fun importsBitwardenCsv() {
        val csv = listOf(
            "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp",
            ",,login,GitHub,my notes,,0,https://github.com,me@example.com,gh-pass,otpauth://totp/GitHub:me?secret=JBSWY3DPEHPK3PXP&issuer=GitHub",
        ).joinToString("\n")
        val (entries, skipped) = VaultTransfer.importEntries(csv)
        assertEquals(0, skipped)
        assertEquals(1, entries.size)
        val e = entries[0]
        assertEquals("GitHub", e.title)
        assertEquals("https://github.com", e.url)
        assertEquals("me@example.com", e.username)
        assertEquals("gh-pass", e.password)
        assertEquals("my notes", e.notes)
        assertEquals("JBSWY3DPEHPK3PXP", e.totpSecret)
        assertEquals(30, e.totpPeriod)
        assertEquals(6, e.totpDigits)
        assertEquals("SHA1", e.totpAlgo)
    }

    @Test
    fun importsChromeCsv() {
        val csv = "name,url,username,password\nMail,https://mail.example.com,me,p@55\n"
        val (entries, skipped) = VaultTransfer.importEntries(csv)
        assertEquals(0, skipped)
        assertEquals("Mail", entries[0].title)
        assertEquals("https://mail.example.com", entries[0].url)
        assertEquals("me", entries[0].username)
        assertEquals("p@55", entries[0].password)
    }

    @Test
    fun importsLastPassCsv() {
        val csv = "url,username,password,extra,name,grouping,fav\nhttps://s.example.com,u1,sec1,some extra,Site1,,0\n"
        val (entries, _) = VaultTransfer.importEntries(csv)
        assertEquals("Site1", entries[0].title)
        assertEquals("sec1", entries[0].password)
        assertEquals("some extra", entries[0].notes)
    }

    @Test
    fun bareBase32TotpSecretIsAcceptedButGarbageIsIgnored() {
        val csv = "name,url,username,password,totp\nA,,u,p,JBSWY3DPEHPK3PXP\nB,,u2,p2,not-base32!!\n"
        val (entries, _) = VaultTransfer.importEntries(csv)
        assertEquals("JBSWY3DPEHPK3PXP", entries[0].totpSecret)
        assertEquals("", entries[1].totpSecret)
    }

    @Test
    fun headerlessOrUnrelatedCsvImportsNothing() {
        val (entries, skipped) = VaultTransfer.importEntries("random,col1,col2\n1,2,3\n")
        assertTrue(entries.isEmpty())
        assertEquals(1, skipped)
        assertTrue(VaultTransfer.importEntries("not a csv at all\n").first.isEmpty())
    }

    @Test
    fun rowsWithoutAnythingUsefulAreSkipped() {
        // fully-empty rows vanish in the parser; a row with SOME text but no
        // title + username + password is counted as unreadable (only a text in
        // a non-credential column, here "notes")
        val csv = "name,username,password,notes\nReal,u,p,keep\n,,,junk\n"
        val (entries, skipped) = VaultTransfer.importEntries(csv)
        assertEquals(1, entries.size)
        assertEquals("keep", entries[0].notes)
        assertEquals(1, skipped)
    }

    @Test
    fun duplicateKeysAreStableAndCaseInsensitiveForTitles() {
        val a = Entry(title = "Bank", username = "User@X.com", password = "p", url = "https://bank.example.com")
        val b = Entry(title = "bank", username = "user@x.com", password = "p", url = "https://BANK.example.com")
        assertEquals(VaultTransfer.duplicateKey(a), VaultTransfer.duplicateKey(b))
    }

    @Test
    fun importedEntriesNeverReuseRowIdsAcrossFiles() {
        // every import creates fresh entries (new UUIDs), so re-importing after
        // deleting one entry cannot silently resurrect a link to a different row
        val csv = "name,username,password\nA,u,p\n"
        val first = VaultTransfer.importEntries(csv).first[0]
        val second = VaultTransfer.importEntries(csv).first[0]
        assertTrue(first.id != second.id)
    }

    // ---- import merge (what the vault keeps vs skips) ----

    @Test
    fun newEntriesAddsOnlyUnknownLogins() {
        val existing = listOf(
            Entry(id = "1", title = "Mail", username = "a@b.c", password = "p1"),
            Entry(id = "2", kind = Entry.KIND_NOTE, title = "a note", notes = "not a login"),
        )
        val imported = listOf(
            Entry(id = "n1", title = "Mail", username = "A@B.C", password = "p1"), // duplicate (case-insensitive)
            Entry(id = "n2", title = "Mail", username = "a@b.c", password = "other"), // different password: NEW
            Entry(id = "n3", title = "Other site", username = "x", password = "p3"), // new
            Entry(id = "n4", title = "Other site", username = "x", password = "p3"), // duplicate within the file
        )
        val (fresh, dup) = VaultTransfer.newEntries(existing, imported)
        assertEquals(2, fresh.size)
        assertEquals(listOf("Mail", "Other site"), fresh.map { it.title })
        assertEquals(2, dup)
    }

    @Test
    fun reimportingTheSameFileTwiceAddsNothing() {
        val (parsed, _) = VaultTransfer.importEntries("name,url,username,password\nSite,https://s.example.com,u,p\n")
        val (fresh1, dup1) = VaultTransfer.newEntries(emptyList(), parsed)
        assertEquals(1, fresh1.size)
        assertEquals(0, dup1)
        val (fresh2, dup2) = VaultTransfer.newEntries(fresh1, parsed)
        assertEquals(0, fresh2.size)
        assertEquals(1, dup2)
    }

    @Test
    fun notesInTheVaultDoNotShadowImportedLogins() {
        // a note entry has empty username/password/url, so it must not make an imported
        // login with empty credentials (but a real title) count as a duplicate
        val existing = listOf(Entry(id = "1", kind = Entry.KIND_NOTE, title = "some note"))
        val imported = listOf(Entry(id = "n1", title = "Some Note", username = "u", password = "p"))
        val (fresh, dup) = VaultTransfer.newEntries(existing, imported)
        assertEquals(1, fresh.size)
        assertEquals(0, dup)
    }
}
