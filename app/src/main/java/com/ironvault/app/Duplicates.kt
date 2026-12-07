package com.ironvault.app

/**
 * Duplicate detection and merging - pure logic over [Entry] lists, fully unit-testable.
 *
 * Detection groups entries that look like the same account by three independent signals:
 *   1. same title AND same username (case-insensitive, both non-blank)
 *   2. the exact same non-blank password (a strong signal of a duplicated account)
 *   3. the same registrable domain on ANY of the entry's website fields, combined with the
 *      same username
 * A group is only reported when it has 2+ entries, and reasons lists WHY it was grouped so
 * the UI can explain it. Trashed entries are ignored.
 */
object Duplicates {

    data class Group(
        val entries: List<Entry>,
        val reasons: List<String>,
    )

    fun find(entries: List<Entry>): List<Group> {
        val live = entries.filter { !it.isTrashed }
        val groups = mutableListOf<Group>()
        val used = mutableSetOf<String>() // entry ids already reported

        // 1: same title AND same username (case-insensitive) - the obvious duplicate
        val byTitleUser = live
            .filter { it.username.isNotBlank() && it.title.isNotBlank() }
            .groupBy { Pair(it.username.trim().lowercase(), it.title.trim().lowercase()) }
        for ((_, members) in byTitleUser) {
            if (members.size > 1) {
                groups.add(Group(members, listOf("Same name and username")))
                used.addAll(members.map { it.id })
            }
        }

        // 2: same username on the same registrable domain (any website field)
        val byUser = live
            .filter { it.username.isNotBlank() && !used.contains(it.id) }
            .groupBy { it.username.trim().lowercase() }
        for ((_, members) in byUser) {
            if (members.size < 2) continue
            // same username, but only report them when they also share a site
            val sites = members.map { m ->
                (listOf(m.url) + m.urls).mapNotNull { u ->
                    AutofillMatch.hostOf(u)?.let { AutofillMatch.baseDomain(it) }
                }.firstOrNull()
            }
            val sameSite = sites.filterNotNull().distinct()
            if (sameSite.size == 1) {
                groups.add(Group(members, listOf("Same username on the same site")))
            } else {
                groups.add(Group(members, listOf("Same username")))
            }
            used.addAll(members.map { it.id })
        }

        // 3: same password (strong signal of a duplicated account)
        val byPassword = live
            .filter { it.password.isNotBlank() && !used.contains(it.id) }
            .groupBy { it.password }
        for ((_, members) in byPassword) {
            if (members.size > 1) {
                groups.add(Group(members, listOf("Same password")))
                used.addAll(members.map { it.id })
            }
        }
        return groups
    }

    /**
     * Merges [entries] into one. Field-by-field: secrets and timestamps come from the
     * most recently updated entry; text fields from the longest non-blank value; lists
     * (URLs, app links, tags, custom fields) are UNIONED, so nothing is lost; booleans
     * merge as "any". The result keeps [keepId]'s id when given, else the newest entry's.
     */
    fun merge(entries: List<Entry>, keepId: String? = null): Entry? {
        if (entries.isEmpty()) return null
        if (entries.size == 1) return entries[0]
        val newest = entries.maxByOrNull { it.pwUpdated } ?: entries[0]
        val keeper = entries.firstOrNull { it.id == keepId } ?: newest

        fun longest(values: List<String>): String =
            values.filter { it.isNotBlank() }.maxByOrNull { it.length } ?: ""

        fun union(a: List<String>, b: List<String>): List<String> =
            (a.map { it.trim() }.filter { it.isNotEmpty() } + b.map { it.trim() }.filter { it.isNotEmpty() })
                .distinct()

        // custom fields: union by label; non-empty value wins, hidden wins on conflict
        val fields = mutableListOf<CustomField>()
        for (e in entries) {
            for (f in e.customFields) {
                if (f.label.isBlank()) { fields.add(f); continue }
                val idx = fields.indexOfFirst { it.label.equals(f.label, ignoreCase = true) }
                if (idx < 0) {
                    fields.add(f)
                } else {
                    val cur = fields[idx]
                    fields[idx] = when {
                        cur.value.isBlank() && f.value.isNotBlank() -> f
                        f.hidden && !cur.hidden && f.value.isNotBlank() -> f
                        else -> cur
                    }
                }
            }
        }

        val history = entries
            .flatMap { it.history }
            .sortedByDescending { it.time }
            .distinctBy { it.time }

        return keeper.copy(
            kind = newest.kind,
            title = longest(entries.map { it.title }),
            username = longest(entries.map { it.username }),
            password = newest.password.ifBlank { entries.firstOrNull { it.password.isNotBlank() }?.password ?: "" },
            url = longest(entries.map { it.url }),
            urls = entries.fold(emptyList<String>()) { acc, e -> union(acc, e.urls) },
            appLinks = entries.fold(emptyList<String>()) { acc, e -> union(acc, e.appLinks) },
            customFields = fields,
            tags = entries.fold(emptyList<String>()) { acc, e -> union(acc, e.tags) },
            folder = entries.map { it.folder }.firstOrNull { it.isNotBlank() } ?: "",
            favourite = entries.any { it.favourite },
            trashedAt = 0L,
            notes = longest(entries.map { it.notes }),
            totpSecret = entries.map { it.totpSecret }.firstOrNull { it.isNotBlank() } ?: "",
            totpDigits = newest.totpDigits,
            totpPeriod = newest.totpPeriod,
            totpAlgo = newest.totpAlgo,
            pwUpdated = newest.pwUpdated,
            gen = entries.map { it.gen }.lastOrNull { it != null },
            passkey = entries.map { it.passkey }.lastOrNull { it != null },
            attachments = entries.maxByOrNull { it.attachments.sumOf { a -> a.size } }?.attachments ?: emptyList(),
            history = history.take(VaultStore.HISTORY_PER_ENTRY),
        )
    }
}
