package com.ironvault.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The autofill matching rule: entries may only be offered to the app or web site they belong
 * to. This is the fix for "autofill can hand your logins to the wrong app or site".
 */
class AutofillMatchTest {

    private fun entry(url: String) = Entry(id = "1", title = "Mail", username = "me", password = "p", url = url)

    // ---- host / domain parsing ----

    @Test
    fun hostOfHandlesFullUrlsBareDomainsAndPorts() {
        assertEquals("mail.example.com", AutofillMatch.hostOf("https://mail.example.com/login?next=/x"))
        assertEquals("example.com", AutofillMatch.hostOf("example.com"))
        assertEquals("example.com", AutofillMatch.hostOf("https://example.com:443/page"))
        assertEquals("example.com", AutofillMatch.hostOf("https://user:pass@example.com/x"))
        assertEquals("example.com", AutofillMatch.hostOf("HTTP://EXAMPLE.COM"))
        assertNull(AutofillMatch.hostOf("androidapp://com.example.app"))
        assertNull(AutofillMatch.hostOf(""))
        assertNull(AutofillMatch.hostOf("not a domain"))
    }

    @Test
    fun baseDomainStripsSubdomainsAndWww() {
        assertEquals("example.com", AutofillMatch.baseDomain("accounts.example.com"))
        assertEquals("example.com", AutofillMatch.baseDomain("www.example.com"))
        assertEquals("example.com", AutofillMatch.baseDomain("example.com"))
        assertEquals("example.co.uk", AutofillMatch.baseDomain("shop.example.co.uk"))
        assertEquals("bbc.co.uk", AutofillMatch.baseDomain("www.bbc.co.uk"))
        // a public suffix needs its own label to be the registrable domain
        assertEquals("user.github.io", AutofillMatch.baseDomain("user.github.io"))
        assertEquals("other.github.io", AutofillMatch.baseDomain("other.github.io"))
        assertNull(AutofillMatch.baseDomain("localhost"))
    }

    // ---- web matching: same registrable domain only ----

    @Test
    fun anEntryMatchesItsOwnSiteAndSubdomains() {
        val e = entry("https://example.com")
        assertTrue(AutofillMatch.entryMatches(e, "example.com", null))
        assertTrue(AutofillMatch.entryMatches(e, "accounts.example.com", null))
        assertTrue(AutofillMatch.entryMatches(e, "www.example.com", null))
    }

    @Test
    fun anEntryNeverMatchesAnotherDomain() {
        val e = entry("https://mybank.example.com")
        assertFalse("fake page must not get the bank's password",
            AutofillMatch.entryMatches(e, "evil.example.org", null))
        assertFalse(AutofillMatch.entryMatches(e, "mybank.example.org", null))
        assertFalse("badguy-mybank.com is a different registrable domain",
            AutofillMatch.entryMatches(e, "badguy-mybank.com", null))
    }

    @Test
    fun deepSubdomainsStillMatchOnTheRegistrableDomain() {
        val e = entry("https://mybank.example.com/login")
        assertTrue(AutofillMatch.entryMatches(e, "login.portal.example.com", null))
    }

    @Test
    fun multiPartTldsCompareThreeLabels() {
        val e = entry("https://www.bbc.co.uk/news")
        assertTrue(AutofillMatch.entryMatches(e, "news.bbc.co.uk", null))
        assertFalse(AutofillMatch.entryMatches(e, "fakebbc.co.uk", null))
    }

    // ---- app matching: explicit androidapp:// links only ----

    @Test
    fun appLinksMatchOnlyTheExactPackage() {
        val e = entry("androidapp://com.example.mobilebank")
        assertTrue(AutofillMatch.entryMatches(e, null, "com.example.mobilebank"))
        assertFalse(AutofillMatch.entryMatches(e, null, "com.example.mobilebank.evil"))
        assertFalse(AutofillMatch.entryMatches(e, null, "com.evil.app"))
        assertFalse(AutofillMatch.entryMatches(e, "example.com", "com.example.mobilebank"))
    }

    @Test
    fun appLinkPackagesMustLookLikePackages() {
        assertEquals("com.example.app", AutofillMatch.appPackageOf("androidapp://com.example.app"))
        assertEquals("com.example.app", AutofillMatch.appPackageOf("ANDROIDAPP://COM.EXAMPLE.APP"))
        assertNull(AutofillMatch.appPackageOf("androidapp://com.example.app/settings"))
        assertNull(AutofillMatch.appPackageOf("androidapp://hello"))
        assertNull(AutofillMatch.appPackageOf("https://example.com"))
    }

    // ---- refuse-to-guess rules ----

    @Test
    fun entriesWithoutAWebsiteAreNeverOffered() {
        assertFalse(AutofillMatch.entryMatches(entry(""), "example.com", "com.example.app"))
        assertFalse(AutofillMatch.entryMatches(entry("   "), "example.com", null))
    }

    @Test
    fun nothingCanBeVerifiedMeansNothingMatches() {
        // unknown web domain and unknown package: strictly no match
        assertFalse(AutofillMatch.entryMatches(entry("https://example.com"), null, null))
        assertFalse(AutofillMatch.entryMatches(entry("https://example.com"), null, "com.other.app"))
    }

    @Test
    fun bareDomainEntriesAreAccepted() {
        val e = entry("example.com")
        assertTrue(AutofillMatch.entryMatches(e, "example.com", null))
        assertTrue(AutofillMatch.entryMatches(e, "mail.example.com", null))
    }

    @Test
    fun notesAreJustEntriesToTheMatcher() {
        // the matcher is agnostic; the UI filters notes out before calling
        val note = Entry(id = "2", kind = Entry.KIND_NOTE, title = "Note", url = "https://example.com")
        assertTrue(AutofillMatch.entryMatches(note, "example.com", null))
    }

    @Test
    fun webDomainsAreCleaned() {
        assertEquals("example.com", AutofillMatch.cleanWebDomain("Example.com:443"))
        assertEquals("example.com", AutofillMatch.cleanWebDomain("www.example.com."))
        assertNull(AutofillMatch.cleanWebDomain(null))
        assertNull(AutofillMatch.cleanWebDomain("not a domain"))
        assertNull(AutofillMatch.cleanWebDomain(""))
    }

    @Test
    fun domainEqualityIsExactOnBaseDomain() {
        // trailing-dot and case variants still match
        val e = entry("https://EXAMPLE.com")
        assertTrue(AutofillMatch.entryMatches(e, "example.com.", null))
        assertEquals(
            AutofillMatch.baseDomain("example.com"),
            AutofillMatch.baseDomain("EXAMPLE.COM")
        )
    }
}
