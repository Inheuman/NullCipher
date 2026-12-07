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

    // ---- best-match ranking (exact site first, then same registrable domain) ----

    @Test
    fun exactHostIsRankedAboveSameRegistrableDomain() {
        val exact = entry("https://accounts.example.com")
        val other = entry("https://example.com")
        // browser is ON accounts.example.com: the exact entry wins
        assertEquals(0, AutofillMatch.matchRank(exact, "accounts.example.com", null))
        assertEquals(1, AutofillMatch.matchRank(other, "accounts.example.com", null))
        // and the reverse: browser on the bare domain, entry points at a subdomain
        assertEquals(1, AutofillMatch.matchRank(exact, "example.com", null))
        assertEquals(0, AutofillMatch.matchRank(other, "example.com", null))
    }

    @Test
    fun wwwIsFoldedForTheExactMatch() {
        val e = entry("https://www.example.com")
        assertEquals(0, AutofillMatch.matchRank(e, "example.com", null))
        assertEquals(0, AutofillMatch.matchRank(e, "WWW.example.com.", null))
    }

    @Test
    fun differentRegistrableDomainsNeverMatchEvenForRanking() {
        val e = entry("https://example.com")
        assertEquals(-1, AutofillMatch.matchRank(e, "notexample.com", null))
        assertEquals(-1, AutofillMatch.matchRank(e, "example.com.evil.io", null))
        assertEquals(-1, AutofillMatch.matchRank(e, "example.org", null))
    }

    @Test
    fun appLinksRankZeroOnlyOnExactPackage() {
        val e = entry("androidapp://com.example.app")
        assertEquals(0, AutofillMatch.matchRank(e, null, "com.example.app"))
        assertEquals(-1, AutofillMatch.matchRank(e, null, "com.example.app.evil"))
    }

    @Test
    fun rankedSortsBestFirstThenAlphabetically() {
        // distinct titles so the alphabetical tiebreak inside the rank-1 group is deterministic
        val bankExact = Entry(id = "1", title = "Bank", username = "me", password = "p", url = "https://www.mybank.com")   // rank 0
        val zetaPortal = entry("https://portal.mybank.com").copy(title = "Zeta")                                          // rank 1
        val alphaMail = entry("https://mail.mybank.com").copy(title = "Alpha")                                            // rank 1
        val unrelated = entry("https://other.example.org")                                                                // no match
        val entries = listOf(zetaPortal, unrelated, alphaMail, bankExact)
        val ranked = AutofillMatch.ranked(entries, "mybank.com", null)
        assertEquals(listOf(bankExact, alphaMail, zetaPortal), ranked)
    }

    @Test
    fun rankedIsEmptyWhenNothingMatches() {
        assertTrue(AutofillMatch.ranked(listOf(entry("https://a.com"), entry("")), "b.com", null).isEmpty())
        assertTrue(AutofillMatch.ranked(listOf(entry("https://a.com")), null, null).isEmpty())
    }

    @Test
    fun multiPartTldExactAndBaseRanks() {
        val e = entry("https://www.bbc.co.uk")
        assertEquals(0, AutofillMatch.matchRank(e, "bbc.co.uk", null))
        assertEquals(1, AutofillMatch.matchRank(e, "news.bbc.co.uk", null))
    }

    // ---- inline keyboard chip text (locked vault, Gboard suggestion bar) ----

    @Test
    fun inlineChipTextNamesTheVaultAndTheFillTarget() {
        assertEquals("IronVault", AutofillMatch.inlineChipTitle())
        assertEquals("Unlock to fill for example.com", AutofillMatch.inlineChipSubtitle("example.com"))
        assertEquals("Unlock to fill for SomeApp", AutofillMatch.inlineChipSubtitle("SomeApp"))
    }

    @Test
    fun inlineChipTextFallsBackWhenTargetMissing() {
        assertEquals("Unlock to fill login fields", AutofillMatch.inlineChipSubtitle(null))
        assertEquals("Unlock to fill login fields", AutofillMatch.inlineChipSubtitle(""))
        assertEquals("Unlock to fill login fields", AutofillMatch.inlineChipSubtitle("   "))
    }
}

// ---- multi-URL + manual app links + trash (v2 matching) ----

class AutofillMatchMultiUrlTest {

    private fun entry(url: String = "", urls: List<String> = emptyList(), apps: List<String> = emptyList()) =
        Entry(id = "e", title = "T", url = url, urls = urls, appLinks = apps)

    @Test
    fun additionalUrlsMatchWebDomains() {
        val e = entry(url = "https://shop.example.com", urls = listOf("https://support.example.com"))
        assertEquals(0, AutofillMatch.matchRank(e, "shop.example.com", null))
        assertEquals(0, AutofillMatch.matchRank(e, "support.example.com", null))
        assertEquals(1, AutofillMatch.matchRank(e, "accounts.example.com", null))
        assertEquals(-1, AutofillMatch.matchRank(e, "example.org", null))
        assertTrue(AutofillMatch.entryMatches(e, "support.example.com", null))
    }

    @Test
    fun manualAppLinksMatchPackages() {
        val e = entry(url = "https://example.com", apps = listOf("com.example.app"))
        assertEquals(0, AutofillMatch.matchRank(e, null, "com.example.app"))
        assertEquals(-1, AutofillMatch.matchRank(e, null, "com.other.app"))
        // explicit androidapp:// links still work (unchanged behavior)
        val link = entry(url = "androidapp://com.example.app")
        assertEquals(0, AutofillMatch.matchRank(link, null, "com.example.app"))
    }

    @Test
    fun appPackagesCollectsBothSources() {
        val e = entry(url = "androidapp://com.a.app", urls = listOf("androidapp://com.b.app"), apps = listOf("com.c.app", "com.a.app"))
        assertEquals(listOf("com.a.app", "com.b.app", "com.c.app"), AutofillMatch.appPackagesOf(e))
    }

    @Test
    fun websitesCollectPrimaryAndAdditional() {
        val e = entry(url = "https://a.org", urls = listOf("https://a.org", "https://b.org", ""))
        assertEquals(listOf("https://a.org", "https://b.org"), AutofillMatch.websitesOf(e))
        // distinct paths on the same host stay separate candidates (matching dedups by domain)
        assertEquals(listOf("https://a.org", "https://a.org/x"), AutofillMatch.websitesOf(entry(url = "https://a.org", urls = listOf("https://a.org/x"))))
    }

    @Test
    fun trashedEntriesNeverMatch() {
        val e = entry(url = "https://example.com").copy(trashedAt = 9L)
        assertEquals(-1, AutofillMatch.matchRank(e, "example.com", null))
        assertEquals(-1, AutofillMatch.matchRank(e, null, "com.example.app"))
        assertTrue(AutofillMatch.ranked(listOf(e), "example.com", null).isEmpty())
    }

    @Test
    fun webDomainNeverMatchesAppLinkEntry() {
        val e = entry(url = "androidapp://com.example.app")
        assertEquals(-1, AutofillMatch.matchRank(e, "example.com", null))
    }
}
