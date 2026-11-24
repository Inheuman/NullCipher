package com.ironvault.app

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Test

class ModelsTest {
    @Test
    fun entrySurvivesJsonRoundTrip() {
        val e = Entry(
            id = "abc", title = "Mail", username = "me@example.com", password = "p@ss",
            url = "https://mail.example.com", notes = "line1\nline2 \"quoted\" \u00e9\u4e2d",
            totpSecret = "JBSWY3DPEHPK3PXP", totpDigits = 8, totpPeriod = 60, totpAlgo = "SHA256",
        )
        assertEquals(e, Entry.fromJson(JSONObject(e.toJson().toString())))
    }

    @Test
    fun missingFieldsGetSafeDefaults() {
        val e = Entry.fromJson(JSONObject("{}"))
        assertEquals("", e.title)
        assertEquals(6, e.totpDigits)
        assertEquals(30, e.totpPeriod)
        assertEquals("SHA1", e.totpAlgo)
    }
}
