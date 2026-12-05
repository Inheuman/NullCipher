package com.ironvault.app

import org.json.JSONObject

/**
 * Minimal RFC 4180 CSV reader/writer plus the mapping between CSV rows and vault
 * entries, so passwords can be moved between IronVault and other password
 * managers (Bitwarden, Chrome, LastPass, KeePass, Firefox, ...).
 *
 * SECURITY: a CSV export is UNPROTECTED plain text. Exporting is gated behind the
 * master-password gate and the UI warns loudly; the file should be deleted as
 * soon as it has been imported elsewhere.
 */
object Csv {

    /** Parses CSV text into rows of fields. Tolerates CRLF, LF, BOM and quoted fields. */
    fun parse(text: String): List<List<String>> {
        val t = text.removePrefix("\uFEFF")
        val rows = mutableListOf<List<String>>()
        val field = StringBuilder()
        val row = mutableListOf<String>()
        var inQuotes = false
        var i = 0
        while (i < t.length) {
            val ch = t[i]
            when {
                inQuotes -> when {
                    ch == '"' -> {
                        if (i + 1 < t.length && t[i + 1] == '"') {
                            field.append('"')
                            i++
                        } else {
                            inQuotes = false
                        }
                    }
                    else -> field.append(ch)
                }
                ch == '"' -> inQuotes = true
                ch == ',' -> {
                    row.add(field.toString())
                    field.setLength(0)
                }
                ch == '\r' -> {
                    if (i + 1 < t.length && t[i + 1] == '\n') i++
                    row.add(field.toString())
                    field.setLength(0)
                    rows.add(row.toList())
                    row.clear()
                }
                ch == '\n' -> {
                    row.add(field.toString())
                    field.setLength(0)
                    rows.add(row.toList())
                    row.clear()
                }
                else -> field.append(ch)
            }
            i++
        }
        if (field.isNotEmpty() || row.isNotEmpty()) {
            row.add(field.toString())
            rows.add(row.toList())
        }
        return rows.filter { r -> r.any { it.isNotBlank() } }
    }

    /** Writes rows as RFC 4180 CSV (every field quoted, CRLF line endings). */
    fun write(rows: List<List<String>>): String =
        rows.joinToString("\r\n") { r ->
            r.joinToString(",") { f -> "\"" + f.replace("\"", "\"\"") + "\"" }
        } + "\r\n"

    /** First row as lowercase trimmed headers, remaining rows as rows of the same length. */
    fun table(rows: List<List<String>>): Pair<List<String>, List<List<String>>>? {
        if (rows.isEmpty()) return null
        val headers = rows.first().map { it.trim().lowercase() }
        val body = rows.drop(1).map { r ->
            if (r.size < headers.size) r + List(headers.size - r.size) { "" } else r
        }
        return headers to body
    }
}

/**
 * Maps between vault entries and the column names other password managers use.
 * Only logins are transferred; notes-kind entries and attachments are not.
 */
object VaultTransfer {

    const val EXPORT_NAME = "ironvault-passwords-UNPROTECTED.csv"

    val EXPORT_HEADERS = listOf("title", "url", "username", "password", "notes", "totp")

    // column aliases seen in Bitwarden / Chrome / LastPass / KeePass / Firefox exports
    private val TITLE = listOf("title", "name", "account", "entry")
    private val USERNAME = listOf("username", "login", "login_username", "user", "email", "login name")
    private val PASSWORD = listOf("password", "login_password", "pass", "password1")
    private val URL = listOf("url", "login_uri", "website", "web site", "uri", "site", "hostname")
    private val NOTES = listOf("notes", "note", "extra", "comments", "comment")
    private val TOTP = listOf("totp", "login_totp", "otp", "totp_secret", "totp secret", "authenticator")

    private fun headerIndex(headers: List<String>, names: List<String>): Int =
        headers.indexOfFirst { it in names }

    /** Exports logins as CSV rows (header row included). */
    fun exportRows(entries: List<Entry>): List<List<String>> {
        val out = mutableListOf(EXPORT_HEADERS)
        entries.filter { !it.isNote }.forEach { e ->
            out.add(listOf(e.title, e.url, e.username, e.password, e.notes, e.totpSecret))
        }
        return out
    }

    /**
     * Parses imported CSV text into entries. Rows that clearly belong to another
     * manager's bookkeeping (empty title + username + password) are skipped;
     * returns the parsed entries plus a count of skipped rows.
     */
    fun importEntries(text: String): Pair<List<Entry>, Int> {
        val rows = Csv.parse(text)
        val (headers, body) = Csv.table(rows) ?: return Pair(emptyList(), 0)
        val iT = headerIndex(headers, TITLE)
        val iU = headerIndex(headers, USERNAME)
        val iP = headerIndex(headers, PASSWORD)
        val iUrl = headerIndex(headers, URL)
        val iN = headerIndex(headers, NOTES)
        val iOtp = headerIndex(headers, TOTP)
        if (iT < 0 && iU < 0 && iP < 0) return Pair(emptyList(), body.size)

        val entries = mutableListOf<Entry>()
        var skipped = 0
        for (r in body) {
            fun col(idx: Int): String = if (idx in r.indices) r[idx].trim() else ""
            val title = col(iT)
            val username = if (iU >= 0) col(iU) else ""
            val password = if (iP >= 0) col(iP) else ""
            val url = if (iUrl >= 0) col(iUrl) else ""
            val notes = if (iN >= 0) col(iN) else ""
            val otpRaw = if (iOtp >= 0) col(iOtp) else ""
            if (title.isEmpty() && username.isEmpty() && password.isEmpty()) {
                skipped++
                continue
            }
            var e = Entry(
                title = title.ifBlank { "(no name)" },
                username = username,
                password = password,
                url = url,
                notes = notes,
                pwUpdated = if (password.isNotEmpty()) System.currentTimeMillis() else 0L,
            )
            // TOTP column: either an otpauth:// URI or a bare base32 secret
            if (otpRaw.isNotEmpty()) {
                val uri = Totp.parseUri(otpRaw)
                if (uri != null) {
                    e = e.copy(
                        totpSecret = uri.secret,
                        totpDigits = uri.digits,
                        totpPeriod = uri.period,
                        totpAlgo = uri.algo,
                    )
                } else {
                    val cleaned = otpRaw.uppercase().replace(" ", "")
                    if (Totp.decodeBase32(cleaned) != null) {
                        e = e.copy(totpSecret = cleaned)
                    }
                }
            }
            entries.add(e)
        }
        return Pair(entries, skipped)
    }

    /** Identity key used to skip rows that are already in the vault (idempotent re-imports). */
    fun duplicateKey(e: Entry): String = JSONObject()
        .put("t", e.title.lowercase())
        .put("u", e.username.lowercase())
        .put("p", e.password)
        .put("w", e.url.lowercase())
        .toString()

    /**
     * Splits imported entries into the ones that are NEW (not yet in the vault, and not
     * duplicated within the import file itself) and how many were skipped as duplicates.
     * Duplicates mean title + username + password + url identical (case-insensitive where
     * that doesn't change the secret), so re-importing the same file twice adds nothing
     * the second time.
     */
    fun newEntries(
        current: List<Entry>,
        imported: List<Entry>,
    ): Pair<List<Entry>, Int> {
        val known = current.filter { !it.isNote }.map { duplicateKey(it) }.toHashSet()
        val fresh = mutableListOf<Entry>()
        val seen = HashSet<String>()
        var duplicates = 0
        for (e in imported) {
            val key = duplicateKey(e)
            when {
                key in known || key in seen -> duplicates++
                else -> {
                    seen.add(key)
                    fresh.add(e)
                }
            }
        }
        return Pair(fresh, duplicates)
    }
}
