package com.ironvault.app

/**
 * Vault searching, filtering and sorting - pure logic, fully unit-testable.
 * The home screen feeds the current UI state into [apply] and renders the result.
 */
object VaultQuery {

    enum class Sort { TITLE_AZ, TITLE_ZA, RECENT, WEAKEST, PASSWORD_AGE }

    /** Every value is optional; unset/null means "don't filter on it". */
    data class Filter(
        val query: String = "",
        val kind: String? = null,
        val tag: String? = null,
        val folder: String? = null,
        val favouritesOnly: Boolean = false,
        /** true = look IN the trash; false = live entries only. */
        val trash: Boolean = false,
        val sort: Sort = Sort.TITLE_AZ,
    )

    /** The searchable text of one entry: names, usernames, every website, notes, tags, field labels. */
    fun searchableText(e: Entry): String = buildString {
        append(e.title).append('\n')
        append(e.username).append('\n')
        append(e.url).append('\n')
        e.urls.forEach { append(it).append('\n') }
        append(e.notes).append('\n')
        e.tags.forEach { append(it).append('\n') }
        append(e.folder).append('\n')
        e.customFields.forEach { append(it.label).append('\n') }
    }

    fun apply(entries: List<Entry>, f: Filter): List<Entry> {
        var out = entries.filter { it.isTrashed == f.trash }
        if (f.favouritesOnly) out = out.filter { it.favourite }
        if (f.kind != null) out = out.filter { it.kind == f.kind }
        if (f.tag != null) out = out.filter { e -> e.tags.any { it.equals(f.tag, ignoreCase = true) } }
        if (f.folder != null) out = out.filter { it.folder == f.folder }
        val q = f.query.trim()
        if (q.isNotEmpty()) out = out.filter { searchableText(it).contains(q, ignoreCase = true) }
        return sort(out, f.sort)
    }

    fun sort(entries: List<Entry>, sort: Sort): List<Entry> = when (sort) {
        Sort.TITLE_AZ -> entries.sortedBy { it.title.lowercase().ifBlank { "\uFFFF" } }
        Sort.TITLE_ZA -> entries.sortedByDescending { it.title.lowercase() }
        Sort.RECENT -> entries.sortedByDescending { it.pwUpdated }
        Sort.WEAKEST -> entries.sortedWith(
            compareBy<Entry> {
                when {
                    // native metadata mode: the password lives in the core - rank as
                    // "unknown strength" (between the evaluated scores and blank)
                    it.password.isBlank() && it.pwSet -> 500
                    it.password.isBlank() -> 999
                    else -> PasswordStrength.evaluate(it.password).score
                }
            }.thenBy { it.title.lowercase() }
        )
        Sort.PASSWORD_AGE -> entries.sortedWith(
            compareBy<Entry> {
                // unknown ages last: entries saved before pwUpdated existed
                if (it.password.isBlank() && !it.pwSet) Long.MAX_VALUE
                else if (it.pwUpdated <= 0L) Long.MAX_VALUE
                else it.pwUpdated
            }
        )
    }

    /** All tags in use, alphabetically. */
    fun allTags(entries: List<Entry>): List<String> =
        entries.filter { !it.isTrashed }.flatMap { it.tags }.map { it.trim() }
            .filter { it.isNotEmpty() }.distinct()
            .sortedBy { it.lowercase() }

    /** All folders in use, alphabetically (blank = "no folder"). */
    fun allFolders(entries: List<Entry>): List<String> =
        entries.filter { !it.isTrashed }.map { it.folder }.filter { it.isNotBlank() }
            .distinct().sortedBy { it.lowercase() }

    /** How many entries are waiting in the trash (badge on the trash button). */
    fun trashCount(entries: List<Entry>): Int = entries.count { it.isTrashed }
}
