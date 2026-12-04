package com.ironvault.app

/**
 * Offline password health check: reused, weak and stale passwords.
 * Runs entirely on the device; nothing leaves the phone.
 */
object HealthCheck {

    enum class Kind { REUSED, WEAK, OLD }

    data class Issue(
        val entryId: String,
        val title: String,
        val kind: Kind,
        val detail: String,
    )

    /** Passwords older than this are flagged (0 = the app doesn't know when it was last changed). */
    const val OLD_AFTER_DAYS = 365

    fun check(entries: List<Entry>, nowMs: Long): List<Issue> {
        val issues = mutableListOf<Issue>()

        // reused passwords: same non-blank password on two or more entries
        val byPassword = entries
            .filter { !it.isNote && it.password.isNotBlank() }
            .groupBy { it.password }
        for ((pw, group) in byPassword) {
            if (group.size > 1) {
                val names = group.joinToString(", ") { it.title.ifBlank { "(untitled)" } }
                for (e in group) {
                    issues.add(Issue(e.id, e.title.ifBlank { "(untitled)" }, Kind.REUSED,
                        "This password is also used by: $names"))
                }
            }
        }

        for (e in entries) {
            if (e.isNote || e.password.isBlank()) continue
            val title = e.title.ifBlank { "(untitled)" }

            // weak passwords (the master-password length rule is not applied here)
            val r = PasswordStrength.evaluate(e.password)
            if (r.score <= 1) {
                issues.add(Issue(e.id, title, Kind.WEAK, "Weak password (${r.label.lowercase()})."))
            }

            // old passwords
            if (e.pwUpdated > 0) {
                val days = (nowMs - e.pwUpdated) / 86_400_000L
                if (days >= OLD_AFTER_DAYS) {
                    issues.add(Issue(e.id, title, Kind.OLD, "Unchanged for ${days / 30} months."))
                }
            }
        }
        return issues
    }

    fun counts(issues: List<Issue>): Map<Kind, Int> =
        issues.groupBy { it.kind }.mapValues { it.value.size }
}
