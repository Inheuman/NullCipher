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

/**
 * A user-defined extra field (card number, passport number, server host, recovery code...).
 * [hidden] fields are masked in the UI until revealed; they are always encrypted at rest.
 *
 * [masked] is a NATIVE-MODE marker only: the Rust core's metadata copies replace a hidden
 * field's value with "" and set `masked: true`, so the app can hold the entry list without
 * the secret. The marker never reaches a save - the core re-inherits the stored value on
 * merge and drops the flag (native/ironvault-core/src/vault.rs, merge_entry_secrets).
 */
data class CustomField(
    val id: String = UUID.randomUUID().toString(),
    val label: String = "",
    val value: String = "",
    val hidden: Boolean = false,
    val masked: Boolean = false,
) {
    fun toJson(): JSONObject = JSONObject()
        .put("id", id)
        .put("label", label)
        .put("value", value)
        .put("hidden", hidden)
        .putSparse("masked", masked)

    companion object {
        fun fromJson(o: JSONObject): CustomField = CustomField(
            id = o.optString("id", UUID.randomUUID().toString()),
            label = o.optString("label", ""),
            value = o.optString("value", ""),
            hidden = o.optBoolean("hidden", false),
            masked = o.optBoolean("masked", false),
        )
    }
}

/**
 * A per-site password-generator rule. Saved on the entry whose site it belongs to and
 * picked up for any other entry on the same registrable domain (or the same app package),
 * so a site that forbids symbols keeps forbidding them everywhere.
 */
data class GenRule(
    val mode: String = MODE_CHARS, // MODE_CHARS or MODE_WORDS
    val length: Int = 20,
    val lower: Boolean = true,
    val upper: Boolean = true,
    val digits: Boolean = true,
    val symbols: Boolean = true,
    /** Exclude look-alike characters (I l 1 O 0 o B 8 S 5 Z 2 G 6 q g ...) from character mode. */
    val noLookalike: Boolean = false,
    val words: Int = 6,
    val separator: String = "-",
    val capitalize: Boolean = true,
    val addNumber: Boolean = false,
) {
    fun toJson(): JSONObject = JSONObject()
        .put("mode", mode)
        .put("length", length)
        .put("lower", lower)
        .put("upper", upper)
        .put("digits", digits)
        .put("symbols", symbols)
        .put("noLookalike", noLookalike)
        .put("words", words)
        .put("separator", separator)
        .put("capitalize", capitalize)
        .put("addNumber", addNumber)

    companion object {
        const val MODE_CHARS = "chars"
        const val MODE_WORDS = "words"

        fun fromJson(o: JSONObject?): GenRule? {
            if (o == null) return null
            val m = if (o.optString("mode", MODE_CHARS) == MODE_WORDS) MODE_WORDS else MODE_CHARS
            return GenRule(
                mode = m,
                length = o.optInt("length", 20).coerceIn(8, 64),
                lower = o.optBoolean("lower", true),
                upper = o.optBoolean("upper", true),
                digits = o.optBoolean("digits", true),
                symbols = o.optBoolean("symbols", true),
                noLookalike = o.optBoolean("noLookalike", false),
                words = o.optInt("words", 6).coerceIn(3, 12),
                separator = o.optString("separator", "-").take(3),
                capitalize = o.optBoolean("capitalize", true),
                addNumber = o.optBoolean("addNumber", false),
            )
        }
    }
}

/**
 * A FIDO2/WebAuthn passkey bound to this entry. The ES256 private key is PKCS#8/DER
 * (Base64), the public key is a COSE_Key (Base64) - both live INSIDE the encrypted vault.
 */
data class PasskeyCredential(
    val rpId: String = "",
    val credentialId: String = "",    // Base64URL, 32 random bytes by default
    val privateKeyPkcs8: String = "", // Base64 PKCS#8 EC P-256 private key
    val publicKeyCose: String = "",   // Base64 COSE_Key (EC2, P-256, ES256)
    val userHandle: String = "",      // Base64URL user handle the RP knows us by
    val signCount: Int = 0,           // per-credential signature counter
    val createdAt: Long = 0L,
) {
    fun toJson(): JSONObject = JSONObject()
        .put("rpId", rpId)
        .put("credentialId", credentialId)
        .put("privateKeyPkcs8", privateKeyPkcs8)
        .put("publicKeyCose", publicKeyCose)
        .put("userHandle", userHandle)
        .put("signCount", signCount)
        .put("createdAt", createdAt)

    companion object {
        fun fromJson(o: JSONObject?): PasskeyCredential? {
            if (o == null) return null
            if (o.optString("credentialId", "").isEmpty()) return null
            return PasskeyCredential(
                rpId = o.optString("rpId", ""),
                credentialId = o.optString("credentialId", ""),
                privateKeyPkcs8 = o.optString("privateKeyPkcs8", ""),
                publicKeyCose = o.optString("publicKeyCose", ""),
                userHandle = o.optString("userHandle", ""),
                signCount = o.optInt("signCount", 0),
                createdAt = o.optLong("createdAt", 0L),
            )
        }
    }
}

/**
 * A snapshot of an entry as it was BEFORE an edit, kept so a bad edit can be undone.
 *
 * [pwSet] / [totpSet] are NATIVE-MODE markers: the core's metadata copies strip the secret
 * values and leave the flags behind, so history rows still show "had a password" without
 * the app holding the old secret itself. The core re-inherits the stored values on merge
 * and drops the flags (native/ironvault-core/src/vault.rs, merge_entry_secrets).
 */
data class HistoryItem(
    val time: Long = 0L, // when this version was replaced by a newer one
    val kind: String = Entry.KIND_LOGIN,
    val title: String = "",
    val username: String = "",
    val password: String = "",
    val url: String = "",
    val urls: List<String> = emptyList(),
    val appLinks: List<String> = emptyList(),
    val customFields: List<CustomField> = emptyList(),
    val tags: List<String> = emptyList(),
    val folder: String = "",
    val favourite: Boolean = false,
    val notes: String = "",
    val totpSecret: String = "",
    val totpDigits: Int = 6,
    val totpPeriod: Int = 30,
    val totpAlgo: String = "SHA1",
    val pwUpdated: Long = 0L,
    val gen: GenRule? = null,
    val passkey: PasskeyCredential? = null,
    val pwSet: Boolean = false,
    val totpSet: Boolean = false,
) {
    fun toJson(): JSONObject = JSONObject()
        .put("time", time)
        .put("kind", kind)
        .put("title", title)
        .put("username", username)
        .put("password", password)
        .put("url", url)
        .putSparse("urls", urls)
        .putSparse("apps", appLinks)
        .putSparseFields("cfields", customFields)
        .putSparse("tags", tags)
        .putSparse("folder", folder)
        .putSparse("fav", favourite)
        .put("notes", notes)
        .put("totpSecret", totpSecret)
        .put("totpDigits", totpDigits)
        .put("totpPeriod", totpPeriod)
        .put("totpAlgo", totpAlgo)
        .put("pwUpdated", pwUpdated)
        .putSparse("gen", gen?.toJson())
        .putSparse("passkey", passkey?.toJson())
        .putSparse("pwSet", pwSet)
        .putSparse("totpSet", totpSet)

    companion object {
        fun fromJson(o: JSONObject): HistoryItem = HistoryItem(
            time = o.optLong("time", 0L),
            kind = o.optString("kind", Entry.KIND_LOGIN),
            title = o.optString("title", ""),
            username = o.optString("username", ""),
            password = o.optString("password", ""),
            url = o.optString("url", ""),
            urls = readStringArray(o.optJSONArray("urls")),
            appLinks = readStringArray(o.optJSONArray("apps")),
            customFields = readCustomFields(o.optJSONArray("cfields")),
            tags = readStringArray(o.optJSONArray("tags")),
            folder = o.optString("folder", ""),
            favourite = o.optBoolean("fav", false),
            notes = o.optString("notes", ""),
            totpSecret = o.optString("totpSecret", ""),
            totpDigits = o.optInt("totpDigits", 6),
            totpPeriod = o.optInt("totpPeriod", 30),
            totpAlgo = o.optString("totpAlgo", "SHA1"),
            pwUpdated = o.optLong("pwUpdated", 0L),
            gen = GenRule.fromJson(o.optJSONObject("gen")),
            passkey = PasskeyCredential.fromJson(o.optJSONObject("passkey")),
            pwSet = o.optBoolean("pwSet", false),
            totpSet = o.optBoolean("totpSet", false),
        )

        /** Snapshot of a stored version; attachments are deliberately NOT kept (size limits). */
        fun of(e: Entry, replacedAt: Long): HistoryItem = HistoryItem(
            time = replacedAt,
            kind = e.kind,
            title = e.title,
            username = e.username,
            password = e.password,
            url = e.url,
            urls = e.urls,
            appLinks = e.appLinks,
            customFields = e.customFields,
            tags = e.tags,
            folder = e.folder,
            favourite = e.favourite,
            notes = e.notes,
            totpSecret = e.totpSecret,
            totpDigits = e.totpDigits,
            totpPeriod = e.totpPeriod,
            totpAlgo = e.totpAlgo,
            pwUpdated = e.pwUpdated,
            gen = e.gen,
            passkey = e.passkey,
        )
    }
}

data class Entry(
    val id: String = UUID.randomUUID().toString(),
    val kind: String = KIND_LOGIN,
    val title: String = "",
    val username: String = "",
    val password: String = "",
    val url: String = "",
    /** Additional websites for the same account (multi-URL matching). */
    val urls: List<String> = emptyList(),
    /** Manually linked Android app packages ("link this app to this entry"). */
    val appLinks: List<String> = emptyList(),
    val customFields: List<CustomField> = emptyList(),
    val tags: List<String> = emptyList(),
    val folder: String = "",
    val favourite: Boolean = false,
    /** When the entry was moved to the trash (0 = live). Auto-purged after VaultStore.trashDays. */
    val trashedAt: Long = 0L,
    val notes: String = "",
    val totpSecret: String = "",
    val totpDigits: Int = 6,
    val totpPeriod: Int = 30,
    val totpAlgo: String = "SHA1",
    /** When the password was last changed (epoch ms). 0 = unknown (entries made before this field existed). */
    val pwUpdated: Long = 0L,
    /** Per-site password generator rule (applies to this entry and its registrable domain). */
    val gen: GenRule? = null,
    /** FIDO2 passkey bound to this entry (null = none). */
    val passkey: PasskeyCredential? = null,
    val attachments: List<Attachment> = emptyList(),
    /** Previous versions, newest first (capped by VaultStore). */
    val history: List<HistoryItem> = emptyList(),
    /**
     * NATIVE-MODE markers: the core's metadata copies strip the password / authenticator
     * key and set these instead, so the UI still knows a value EXISTS without holding it.
     * The core re-inherits the stored values on merge and drops the flags.
     */
    val pwSet: Boolean = false,
    val totpSet: Boolean = false,
) {
    companion object {
        const val KIND_LOGIN = "login"
        const val KIND_NOTE = "note"
        const val KIND_CARD = "card"
        const val KIND_IDENTITY = "identity"
        const val KIND_WIFI = "wifi"
        const val KIND_SSHKEY = "sshkey"

        /** Human names for the entry kinds, in menu order. */
        val KINDS = listOf(
            KIND_LOGIN to "Login",
            KIND_CARD to "Card",
            KIND_IDENTITY to "Identity",
            KIND_WIFI to "Wi-Fi",
            KIND_SSHKEY to "SSH key",
            KIND_NOTE to "Secure note",
        )

        fun fromJson(o: JSONObject): Entry = Entry(
            id = o.optString("id", UUID.randomUUID().toString()),
            kind = normalizeKind(o.optString("kind", KIND_LOGIN)),
            title = o.optString("title", ""),
            username = o.optString("username", ""),
            password = o.optString("password", ""),
            url = o.optString("url", ""),
            urls = readStringArray(o.optJSONArray("urls")),
            appLinks = readStringArray(o.optJSONArray("apps")),
            customFields = readCustomFields(o.optJSONArray("cfields")),
            tags = readStringArray(o.optJSONArray("tags")),
            folder = o.optString("folder", ""),
            favourite = o.optBoolean("fav", false),
            trashedAt = o.optLong("trashedAt", 0L),
            notes = o.optString("notes", ""),
            totpSecret = o.optString("totpSecret", ""),
            totpDigits = o.optInt("totpDigits", 6),
            totpPeriod = o.optInt("totpPeriod", 30),
            totpAlgo = o.optString("totpAlgo", "SHA1"),
            pwUpdated = o.optLong("pwUpdated", 0L),
            gen = GenRule.fromJson(o.optJSONObject("gen")),
            passkey = PasskeyCredential.fromJson(o.optJSONObject("passkey")),
            attachments = readAttachments(o.optJSONArray("attachments")),
            history = readHistory(o.optJSONArray("history")),
            pwSet = o.optBoolean("pwSet", false),
            totpSet = o.optBoolean("totpSet", false),
        )

        /** Unknown kinds from a newer version degrade to login, never crash. */
        private fun normalizeKind(k: String): String =
            KINDS.firstOrNull { it.first == k }?.first ?: KIND_LOGIN

        /** Kind-specific username-row label, usable without an Entry instance (the editor). */
        fun usernameLabel(kind: String): String = when (kind) {
            KIND_WIFI -> "Network (SSID)"
            KIND_IDENTITY -> "Full name"
            else -> "Username / email"
        }

        /** Kind-specific password-row label, usable without an Entry instance (the editor). */
        fun passwordLabel(kind: String): String = when (kind) {
            KIND_WIFI -> "Wi-Fi password"
            KIND_SSHKEY -> "Passphrase"
            else -> "Password"
        }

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

    /**
     * True when a password exists - either materialized here or (native metadata mode)
     * kept in the core behind the pwSet marker.
     */
    val hasPassword: Boolean get() = password.isNotBlank() || pwSet

    /** Same idea as hasPassword, for the authenticator key. */
    val hasTotp: Boolean get() = totpSecret.isNotBlank() || totpSet

    /** True when the entry was deleted and is waiting in the trash. */
    val isTrashed: Boolean get() = trashedAt > 0L

    /** Kind-specific labels for the username/password rows in the UI. */
    val usernameLabel: String
        get() = Entry.usernameLabel(kind)

    val passwordLabel: String
        get() = Entry.passwordLabel(kind)

    fun toJson(): JSONObject = JSONObject()
        .put("id", id)
        .put("kind", kind)
        .put("title", title)
        .put("username", username)
        .put("password", password)
        .put("url", url)
        .putSparse("urls", urls)
        .putSparse("apps", appLinks)
        .putSparseFields("cfields", customFields)
        .putSparse("tags", tags)
        .putSparse("folder", folder)
        .putSparse("fav", favourite)
        .putSparse("trashedAt", trashedAt)
        .put("notes", notes)
        .put("totpSecret", totpSecret)
        .put("totpDigits", totpDigits)
        .put("totpPeriod", totpPeriod)
        .put("totpAlgo", totpAlgo)
        .put("pwUpdated", pwUpdated)
        .putSparse("gen", gen?.toJson())
        .putSparse("passkey", passkey?.toJson())
        .putSparse("pwSet", pwSet)
        .putSparse("totpSet", totpSet)
        .put("attachments", JSONArray().also { arr -> attachments.forEach { arr.put(it.toJson()) } })
        .put("history", JSONArray().also { arr -> history.forEach { arr.put(it.toJson()) } })
}

/**
 * Sparse serialization helpers: fields that are absent on old entries / default values are
 * left OUT of the JSON entirely, so an untouched legacy entry round-trips byte-stable
 * (the golden-vector fixtures pin this) and the sealed blob stays small.
 * All of them return the receiver so they keep working inside the fluent toJson() chains.
 */
private fun JSONObject.putSparse(key: String, list: List<String>): JSONObject {
    if (list.isNotEmpty()) put(key, stringArray(list))
    return this
}

private fun JSONObject.putSparse(key: String, value: JSONObject?): JSONObject {
    if (value != null) put(key, value)
    return this
}

private fun JSONObject.putSparse(key: String, value: String): JSONObject {
    if (value.isNotEmpty()) put(key, value)
    return this
}

private fun JSONObject.putSparse(key: String, value: Boolean): JSONObject {
    if (value) put(key, true)
    return this
}

private fun JSONObject.putSparse(key: String, value: Long): JSONObject {
    if (value > 0L) put(key, value)
    return this
}

private fun JSONObject.putSparseFields(key: String, fields: List<CustomField>): JSONObject {
    if (fields.isNotEmpty()) {
        put(key, JSONArray().also { a -> fields.forEach { a.put(it.toJson()) } })
    }
    return this
}

private fun stringArray(list: List<String>): JSONArray =
    JSONArray().also { a -> list.forEach { a.put(it) } }

private fun readStringArray(a: JSONArray?): List<String> {
    if (a == null) return emptyList()
    val out = mutableListOf<String>()
    for (i in 0 until a.length()) a.optString(i, "").takeIf { it.isNotEmpty() }?.let { out.add(it) }
    return out
}

private fun readCustomFields(a: JSONArray?): List<CustomField> {
    if (a == null) return emptyList()
    val out = mutableListOf<CustomField>()
    for (i in 0 until a.length()) {
        val o = a.optJSONObject(i) ?: continue
        out.add(CustomField.fromJson(o))
    }
    return out
}

private fun Attachment.toJson(): JSONObject = JSONObject()
    .put("id", id)
    .put("name", name)
    .put("mime", mime)
    .put("size", size)
    .put("data", data)
