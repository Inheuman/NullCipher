package com.ironvault.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** The locked-state provider only offers a passkey row for sites that really have one. */
class PasskeyIndexTest {

    private fun pk(rp: String) = PasskeyCredential(rpId = rp, credentialId = "id-$rp")

    @Test
    fun onlyLivePasskeyEntriesAreIndexed() {
        val entries = listOf(
            Entry(title = "GitHub", url = "https://github.com", passkey = pk("github.com")),
            Entry(title = "Plain login", url = "https://example.org"),
            Entry(title = "Trashed", passkey = pk("old.com"), trashedAt = 5L),
        )
        assertEquals(setOf("github.com"), PasskeyIndex.sitesOf(entries))
    }

    @Test
    fun noPasskeysMeansNothingIsServed() {
        val sites = PasskeyIndex.sitesOf(listOf(Entry(title = "Plain", url = "https://a.com")))
        assertTrue(sites.isEmpty())
        assertFalse(PasskeyIndex.serves(sites, "a.com"))
    }

    @Test
    fun servesSameHostAndSameRegistrableDomainOnly() {
        val sites = setOf("github.com")
        assertTrue(PasskeyIndex.serves(sites, "github.com"))
        assertTrue(PasskeyIndex.serves(sites, "GitHub.com"))
        assertTrue(PasskeyIndex.serves(sites, "login.github.com"))
        assertFalse(PasskeyIndex.serves(sites, "github.com.evil.io"))
        assertFalse(PasskeyIndex.serves(sites, "gitlab.com"))
        assertFalse(PasskeyIndex.serves(sites, ""))
    }
}
