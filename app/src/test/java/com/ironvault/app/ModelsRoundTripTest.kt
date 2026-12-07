package com.ironvault.app

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** Round-trip + backward-compatibility tests for the extended Entry model. */
class ModelsRoundTripTest {

    @Test
    fun newFieldsRoundTrip() {
        val e = Entry(
            id = "e1",
            kind = Entry.KIND_CARD,
            title = "Bank card",
            username = "J. Doe",
            url = "https://bank.example.com/login",
            urls = listOf("https://www.bank.example.com", "site.org"),
            appLinks = listOf("com.bank.app"),
            customFields = listOf(
                CustomField(label = "Card number", value = "4024 0071 1234", hidden = true),
                CustomField(label = "Expiry", value = "12/29"),
            ),
            tags = listOf("finance", "important"),
            folder = "Banks",
            favourite = true,
            trashedAt = 12345L,
            notes = "note",
            gen = GenRule(mode = GenRule.MODE_WORDS, words = 8, separator = "."),
        )
        val back = Entry.fromJson(e.toJson())
        assertEquals(e, back)
    }

    @Test
    fun passkeyRoundTrips() {
        val e = Entry(
            title = "Site",
            url = "https://site.example.com",
            passkey = PasskeyCredential(
                rpId = "site.example.com",
                credentialId = "AAECAwQFBgcICQ",
                privateKeyPkcs8 = "aGVsbG8=",
                publicKeyCose = "aGVsbG8=",
                userHandle = "dXNlcg==",
                signCount = 5,
                createdAt = 999L,
            ),
        )
        val back = Entry.fromJson(e.toJson())
        assertEquals(e.passkey, back.passkey)
        assertNull(Entry.fromJson(JSONObject().put("title", "x")).passkey)
        assertNull(PasskeyCredential.fromJson(JSONObject().put("rpId", "x")))
    }

    @Test
    fun legacyEntryJsonStillParses() {
        // exactly what pre-2.0 vaults stored for a plain login
        val legacy = JSONObject()
            .put("id", "old")
            .put("kind", "login")
            .put("title", "Mail")
            .put("username", "me@x.org")
            .put("password", "pw")
            .put("url", "https://mail.x.org")
            .put("notes", "")
            .put("totpSecret", "")
            .put("totpDigits", 6)
            .put("totpPeriod", 30)
            .put("totpAlgo", "SHA1")
            .put("pwUpdated", 42L)
            .put("attachments", JSONArray())
            .put("history", JSONArray())
        val e = Entry.fromJson(legacy)
        assertEquals("Mail", e.title)
        assertEquals(Entry.KIND_LOGIN, e.kind)
        assertTrue(e.urls.isEmpty())
        assertTrue(e.appLinks.isEmpty())
        assertTrue(e.customFields.isEmpty())
        assertTrue(e.tags.isEmpty())
        assertEquals("", e.folder)
        assertFalse(e.favourite)
        assertFalse(e.isTrashed)
        assertNull(e.gen)
        assertNull(e.passkey)
    }

    @Test
    fun untouchedLegacyEntrySerializesWithoutNewFields() {
        // the golden-vector fixtures pin this: a legacy entry must round-trip
        // WITHOUT any of the new keys appearing in the JSON
        val legacy = JSONObject()
            .put("id", "old")
            .put("kind", "login")
            .put("title", "Mail")
            .put("username", "u")
            .put("password", "p")
            .put("url", "https://mail.x.org")
            .put("notes", "")
            .put("totpSecret", "")
            .put("totpDigits", 6)
            .put("totpPeriod", 30)
            .put("totpAlgo", "SHA1")
            .put("pwUpdated", 42L)
            .put("attachments", JSONArray())
            .put("history", JSONArray())
        val out = Entry.fromJson(legacy).toJson()
        assertEquals(legacy.toString(), out.toString())
        assertFalse(out.has("urls"))
        assertFalse(out.has("apps"))
        assertFalse(out.has("cfields"))
        assertFalse(out.has("tags"))
        assertFalse(out.has("folder"))
        assertFalse(out.has("fav"))
        assertFalse(out.has("trashedAt"))
        assertFalse(out.has("gen"))
        assertFalse(out.has("passkey"))
    }

    @Test
    fun unknownKindsDegradeToLogin() {
        val e = Entry.fromJson(JSONObject().put("kind", "brand-new-kind"))
        assertEquals(Entry.KIND_LOGIN, e.kind)
        assertEquals(Entry.KIND_CARD, Entry.fromJson(JSONObject().put("kind", "card")).kind)
        assertEquals(Entry.KIND_IDENTITY, Entry.fromJson(JSONObject().put("kind", "identity")).kind)
        assertEquals(Entry.KIND_WIFI, Entry.fromJson(JSONObject().put("kind", "wifi")).kind)
        assertEquals(Entry.KIND_SSHKEY, Entry.fromJson(JSONObject().put("kind", "sshkey")).kind)
    }

    @Test
    fun genRuleClampsBadValues() {
        val r = GenRule.fromJson(JSONObject().put("length", 999).put("words", 1).put("mode", "words"))
        assertEquals(64, r!!.length)
        assertEquals(3, r.words)
        assertEquals(GenRule.MODE_WORDS, r.mode)
        assertNull(GenRule.fromJson(null))
    }

    @Test
    fun historyCarriesTheNewFields() {
        val e = Entry(
            title = "t",
            urls = listOf("https://a.org"),
            tags = listOf("x"),
            folder = "f",
            favourite = true,
            gen = GenRule(),
        )
        val snap = HistoryItem.of(e, 77L)
        val back = HistoryItem.fromJson(snap.toJson())
        assertEquals(snap, back)
        assertEquals(listOf("https://a.org"), back.urls)
        assertEquals(listOf("x"), back.tags)
        assertEquals("f", back.folder)
        assertTrue(back.favourite)
    }
}
