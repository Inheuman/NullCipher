package com.ironvault.app

/**
 * Per-site password-generator rules. A rule is stored ON the entry it was chosen for
 * (Entry.gen) and is then offered automatically whenever the generator is opened for any
 * other entry on the SAME registrable domain (or the same app package) - so a site that
 * forbids symbols or caps length at 12 keeps forbidding them everywhere.
 *
 * The caller passes the site candidates of the entry being edited (its website fields and
 * its app links); bare domains and Android package names are structurally identical, so
 * telling them apart is done by WHERE the value came from, not by guessing.
 */
object GeneratorRules {

    fun ruleFor(
        entries: List<Entry>,
        websites: List<String> = emptyList(),
        packages: List<String> = emptyList(),
    ): GenRule? {
        val domains = websites.mapNotNull { site ->
            AutofillMatch.hostOf(site)?.let { AutofillMatch.baseDomain(it) }
        }.toSet()
        val pkgs = packages.map { it.trim().lowercase() }.filter { it.isNotEmpty() }.toSet()
        if (domains.isEmpty() && pkgs.isEmpty()) return null

        var best: GenRule? = null
        var bestAt = Long.MIN_VALUE
        for (e in entries) {
            if (e.isTrashed) continue
            val rule = e.gen ?: continue
            val entrySites = (listOf(e.url) + e.urls).mapNotNull { u ->
                AutofillMatch.hostOf(u)?.let { AutofillMatch.baseDomain(it) }
            }
            val applies =
                (domains.isNotEmpty() && domains.any { it in entrySites }) ||
                    (pkgs.isNotEmpty() && AutofillMatch.appPackagesOf(e).any { it in pkgs })
            if (applies && e.pwUpdated >= bestAt) {
                best = rule
                bestAt = e.pwUpdated
            }
        }
        return best
    }
}
