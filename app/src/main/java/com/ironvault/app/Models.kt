package com.ironvault.app

import org.json.JSONObject
import java.util.UUID

data class Entry(
    val id: String = UUID.randomUUID().toString(),
    val title: String = "",
    val username: String = "",
    val password: String = "",
    val url: String = "",
    val notes: String = "",
    val totpSecret: String = "",
    val totpDigits: Int = 6,
    val totpPeriod: Int = 30,
    val totpAlgo: String = "SHA1",
) {
    fun toJson(): JSONObject = JSONObject()
        .put("id", id)
        .put("title", title)
        .put("username", username)
        .put("password", password)
        .put("url", url)
        .put("notes", notes)
        .put("totpSecret", totpSecret)
        .put("totpDigits", totpDigits)
        .put("totpPeriod", totpPeriod)
        .put("totpAlgo", totpAlgo)

    companion object {
        fun fromJson(o: JSONObject): Entry = Entry(
            id = o.optString("id", UUID.randomUUID().toString()),
            title = o.optString("title", ""),
            username = o.optString("username", ""),
            password = o.optString("password", ""),
            url = o.optString("url", ""),
            notes = o.optString("notes", ""),
            totpSecret = o.optString("totpSecret", ""),
            totpDigits = o.optInt("totpDigits", 6),
            totpPeriod = o.optInt("totpPeriod", 30),
            totpAlgo = o.optString("totpAlgo", "SHA1"),
        )
    }
}
