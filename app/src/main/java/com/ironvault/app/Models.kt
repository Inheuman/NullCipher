package com.ironvault.app

import org.json.JSONArray
import org.json.JSONObject
import java.util.UUID

/** A file attached to an entry. Stored Base64 INSIDE the encrypted vault (no separate file on disk). */
data class Attachment(
    val id: String = UUID.randomUUID().toString(),
    val name: String = "",
    val mime: String = "application/octet-stream",
    val size: Int = 0,
    val data: String = "", // Base64 of the raw bytes; the vault file itself is encrypted
)

/** A snapshot of an entry as it was BEFORE an edit, kept so a bad edit can be undone. */
data class HistoryItem(
    val time: Long = 0L, // when this version was replaced by a newer one
    val kind: String = Entry.KIND_LOGIN,
    val title: String = "",
    val username: String = "",
    val password: String = "",
    val url: String = "",
    val notes: String = "",
    val totpSecret: String = "",
    val totpDigits: Int = 6,
    val totpPeriod: Int = 30,
    val totpAlgo: String = "SHA1",
    val pwUpdated: Long = 0L,
) {
    fun toJson(): JSONObject = JSONObject()
        .put("time", time)
        .put("kind", kind)
        .put("title", title)
        .put("username", username)
        .put("password", password)
        .put("url", url)
        .put("notes", notes)
        .put("totpSecret", totpSecret)
        .put("totpDigits", totpDigits)
        .put("totpPeriod", totpPeriod)
        .put("totpAlgo", totpAlgo)
        .put("pwUpdated", pwUpdated)

    companion object {
        fun fromJson(o: JSONObject): HistoryItem = HistoryItem(
            time = o.optLong("time", 0L),
            kind = o.optString("kind", Entry.KIND_LOGIN),
            title = o.optString("title", ""),
            username = o.optString("username", ""),
            password = o.optString("password", ""),
            url = o.optString("url", ""),
            notes = o.optString("notes", ""),
            totpSecret = o.optString("totpSecret", ""),
            totpDigits = o.optInt("totpDigits", 6),
            totpPeriod = o.optInt("totpPeriod", 30),
            totpAlgo = o.optString("totpAlgo", "SHA1"),
            pwUpdated = o.optLong("pwUpdated", 0L),
        )

        /** Snapshot of a stored version; attachments are deliberately NOT kept (size limits). */
        fun of(e: Entry, replacedAt: Long): HistoryItem = HistoryItem(
            time = replacedAt,
            kind = e.kind,
            title = e.title,
            username = e.username,
            password = e.password,
            url = e.url,
            notes = e.notes,
            totpSecret = e.totpSecret,
            totpDigits = e.totpDigits,
            totpPeriod = e.totpPeriod,
            totpAlgo = e.totpAlgo,
            pwUpdated = e.pwUpdated,
        )
    }
}

data class Entry(
    val id: String = UUID.randomUUID().toString(),
    val kind: String = KIND_LOGIN, // KIND_LOGIN or KIND_NOTE
    val title: String = "",
    val username: String = "",
    val password: String = "",
    val url: String = "",
    val notes: String = "",
    val totpSecret: String = "",
    val totpDigits: Int = 6,
    val totpPeriod: Int = 30,
    val totpAlgo: String = "SHA1",
    /** When the password was last changed (epoch ms). 0 = unknown (entries made before this field existed). */
    val pwUpdated: Long = 0L,
    val attachments: List<Attachment> = emptyList(),
    /** Previous versions, newest first (capped by VaultStore). */
    val history: List<HistoryItem> = emptyList(),
) {
    companion object {
        const val KIND_LOGIN = "login"
        const val KIND_NOTE = "note"

        fun fromJson(o: JSONObject): Entry = Entry(
            id = o.optString("id", UUID.randomUUID().toString()),
            kind = if (o.optString("kind", KIND_LOGIN) == KIND_NOTE) KIND_NOTE else KIND_LOGIN,
            title = o.optString("title", ""),
            username = o.optString("username", ""),
            password = o.optString("password", ""),
            url = o.optString("url", ""),
            notes = o.optString("notes", ""),
            totpSecret = o.optString("totpSecret", ""),
            totpDigits = o.optInt("totpDigits", 6),
            totpPeriod = o.optInt("totpPeriod", 30),
            totpAlgo = o.optString("totpAlgo", "SHA1"),
            pwUpdated = o.optLong("pwUpdated", 0L),
            attachments = readAttachments(o.optJSONArray("attachments")),
            history = readHistory(o.optJSONArray("history")),
        )

        private fun readAttachments(a: JSONArray?): List<Attachment> {
            if (a == null) return emptyList()
            val out = mutableListOf<Attachment>()
            for (i in 0 until a.length()) {
                val o = a.optJSONObject(i) ?: continue
                out.add(
                    Attachment(
                        id = o.optString("id", UUID.randomUUID().toString()),
                        name = o.optString("name", ""),
                        mime = o.optString("mime", "application/octet-stream"),
                        size = o.optInt("size", 0),
                        data = o.optString("data", ""),
                    )
                )
            }
            return out
        }

        private fun readHistory(a: JSONArray?): List<HistoryItem> {
            if (a == null) return emptyList()
            val out = mutableListOf<HistoryItem>()
            for (i in 0 until a.length()) {
                val o = a.optJSONObject(i) ?: continue
                out.add(HistoryItem.fromJson(o))
            }
            return out
        }
    }

    val isNote: Boolean get() = kind == KIND_NOTE

    fun toJson(): JSONObject = JSONObject()
        .put("id", id)
        .put("kind", kind)
        .put("title", title)
        .put("username", username)
        .put("password", password)
        .put("url", url)
        .put("notes", notes)
        .put("totpSecret", totpSecret)
        .put("totpDigits", totpDigits)
        .put("totpPeriod", totpPeriod)
        .put("totpAlgo", totpAlgo)
        .put("pwUpdated", pwUpdated)
        .put("attachments", JSONArray().also { arr -> attachments.forEach { arr.put(it.toJson()) } })
        .put("history", JSONArray().also { arr -> history.forEach { arr.put(it.toJson()) } })
}

private fun Attachment.toJson(): JSONObject = JSONObject()
    .put("id", id)
    .put("name", name)
    .put("mime", mime)
    .put("size", size)
    .put("data", data)
