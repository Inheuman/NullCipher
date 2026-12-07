package com.ironvault.app

/**
 * Decides which vault entries may be offered to a given app or web site.
 *
 * Autofill must never offer logins to the wrong recipient: a fake login page must not be able
 * to receive your bank password just because you tapped the wrong item. The rule is strict:
 * an entry is offered ONLY when
 *   - one of the entry's Website fields (the primary URL or any additional URL) points at
 *     the SAME web domain the browser is on (compared on the registrable domain, so
 *     accounts.example.com matches example.com), or
 *   - the entry names the requesting app's package exactly - either through an explicit
 *     app link ("androidapp://com.example.app") in its Website field, or through the
 *     manual "link this app to this entry" list.
 * Entries without any Website field or app link are never offered. If nothing matches,
 * autofill offers nothing (you can still copy from the app). Trashed entries are never
 * offered either.
 */
object AutofillMatch {

    // two-label public suffixes that need three labels to reach the registrable domain
    private val MULTI_PART_SUFFIXES = setOf(
        "co.uk", "org.uk", "gov.uk", "ac.uk", "me.uk",
        "com.au", "net.au", "org.au", "id.au",
        "co.jp", "or.jp", "ne.jp", "ac.jp",
        "com.br", "net.br", "org.br",
        "com.mx", "com.ar", "com.tr", "com.cn", "com.tw", "com.hk", "com.sg", "com.my",
        "co.in", "co.nz", "co.za", "co.kr", "com.ru", "com.ua", "co.il",
        "github.io", "appspot.com", "herokuapp.com", "web.app", "pages.dev",
    )

    private const val APP_SCHEME = "androidapp://"

    /** True when the Website field is an explicit link to an Android app package. */
    fun isAppLink(url: String): Boolean = url.trim().lowercase().startsWith(APP_SCHEME)

    /** The package named by an "androidapp://com.example.app" Website field, or null. */
    fun appPackageOf(url: String): String? {
        val u = url.trim()
        if (!isAppLink(u)) return null
        val pkg = u.substring(APP_SCHEME.length).trim().lowercase()
        // strictly a package name: letters/digits/dots/underscores, no paths or spaces
        return if (pkg.matches(Regex("[a-z0-9_]+(\\.[a-z0-9_]+)+"))) pkg else null
    }

    /**
     * The host of a Website field value. Accepts full URLs ("https://mail.site.com/x"),
     * bare domains ("site.com") and app links (returns null - use appPackageOf).
     */
    fun hostOf(url: String): String? {
        val u = url.trim()
        if (u.isEmpty()) return null
        if (isAppLink(u)) return null
        val host = if (u.contains("://")) {
            // java.net.URI is strict; fall back to manual parsing for sloppy input
            try {
                java.net.URI(u).host
            } catch (e: Exception) {
                manualHost(u)
            } ?: manualHost(u)
        } else {
            manualHost(u)
        }
        return host?.lowercase()?.trimEnd('.')?.takeIf { it.contains('.') && !it.contains(' ') }
    }

    /** Parses the authority part of something like "https://accounts.site.com:443/page" or "site.com". */
    private fun manualHost(s: String): String? {
        val afterScheme = if (s.contains("://")) s.substringAfter("://") else s
        val authority = afterScheme.substringBefore('/').substringBefore('?').substringBefore('#')
        // drop user@pass@, then :port
        val host = authority.substringAfterLast('@').substringBefore(':')
        return host.takeIf { it.isNotEmpty() && !it.contains(' ') }
    }

    /** The registrable domain: "www.accounts.example.co.uk" -> "example.co.uk". */
    fun baseDomain(host: String): String? {
        val h = host.trim().lowercase().removePrefix("www.").trimEnd('.')
        val labels = h.split('.').filter { it.isNotEmpty() }
        if (labels.size < 2) return null
        val lastTwo = labels.takeLast(2).joinToString(".")
        return if (MULTI_PART_SUFFIXES.contains(lastTwo)) {
            labels.takeLast(3).joinToString(".")
        } else {
            lastTwo
        }
    }

    /** Extracts the web domain from a FillContext web-domain Uri host, defensively. */
    fun cleanWebDomain(raw: String?): String? {
        if (raw.isNullOrBlank()) return null
        val host = raw.trim().lowercase().substringBefore(':').removePrefix("www.").trimEnd('.')
        return host.takeIf { it.contains('.') && !it.contains(' ') }
    }

    /**
     * Every web-site candidate of an entry: the primary URL plus all additional URLs
     * (multi-URL matching), in order, without duplicates.
     */
    fun websitesOf(entry: Entry): List<String> =
        (listOf(entry.url) + entry.urls)
            .map { it.trim() }
            .filter { it.isNotEmpty() }
            .distinct()

    /**
     * Every Android app package this entry is linked to: explicit "androidapp://" links in
     * any Website field plus the manually linked packages. Bare package names in the
     * Website field do not count (they look like sloppy domains); only the explicit
     * androidapp:// scheme or the manual link list do.
     */
    fun appPackagesOf(entry: Entry): List<String> =
        (websitesOf(entry).mapNotNull { appPackageOf(it) } + entry.appLinks.map { it.trim().lowercase() })
            .filter { it.isNotEmpty() }
            .distinct()

    /**
     * The actual match rule used by autofill. Both arguments may be null (unknown);
     * when nothing can be verified, nothing matches.
     */
    fun entryMatches(entry: Entry, webDomain: String?, appPackage: String?): Boolean =
        matchRank(entry, webDomain, appPackage) >= 0

    // ---- best-match ranking (which of the matching entries to offer first) ----

    /** Host comparison for the exact match: lowercase, no trailing dot, no leading "www.". */
    private fun normalizedHost(host: String): String =
        host.trim().lowercase().trimEnd('.').removePrefix("www.")

    /**
     * Rank of the BEST candidate of the entry:
     *   0 = exact: one of the entry's hosts IS the site the browser is on (after "www."
     *       folding), or the entry names the requesting app's package exactly
     *   1 = same site: entry and page sit on the same registrable domain
     *      ("accounts.example.com" filling for "example.com")
     *  -1 = no match (never offered)
     */
    fun matchRank(entry: Entry, webDomain: String?, appPackage: String?): Int {
        if (entry.isTrashed) return -1
        if (webDomain != null) {
            // browser context: ONLY web-domain matching counts, so an app-link entry is
            // never offered while a web page is asking (and vice versa, see below)
            val targetHost = cleanWebDomain(webDomain) ?: return -1
            var best = -1
            for (u in websitesOf(entry)) {
                val entryHost = hostOf(u) ?: continue
                val rank = if (normalizedHost(entryHost) == normalizedHost(targetHost)) {
                    0
                } else {
                    val a = baseDomain(entryHost) ?: continue
                    val b = baseDomain(targetHost)
                    if (a == b) 1 else -1
                }
                if (rank == 0) return 0
                if (rank > best) best = rank
            }
            return best
        }
        if (appPackage != null) {
            val pkg = appPackage.lowercase()
            return if (appPackagesOf(entry).contains(pkg)) 0 else -1
        }
        return -1
    }

    /**
     * Matching entries sorted best-first: exact matches, then same-registrable-domain
     * matches, each group alphabetically by title so the order is stable across fills.
     */
    fun ranked(entries: List<Entry>, webDomain: String?, appPackage: String?): List<Entry> =
        entries
            .map { it to matchRank(it, webDomain, appPackage) }
            .filter { it.second >= 0 }
            .sortedWith(
                compareBy<Pair<Entry, Int>> { it.second }
                    .thenBy { it.first.title.lowercase() }
                    .thenBy { it.first.username.lowercase() }
            )
            .map { it.first }

    // --- inline keyboard suggestion chip (locked vault, Gboard suggestion bar) ---

    /**
     * Primary text on the inline keyboard chip. The vault is always locked while another
     * app is on screen, so like Google Password Manager the chip names the manager, not
     * a credential; real, ranked credentials appear after unlock (see [ranked]).
     */
    fun inlineChipTitle(): String = "IronVault"

    /**
     * Secondary text on the inline keyboard chip: what the unlock will fill.
     * [target] is the web domain in browsers, else the app's label/package.
     */
    fun inlineChipSubtitle(target: String?): String =
        if (target.isNullOrBlank()) "Unlock to fill login fields" else "Unlock to fill for $target"
}
