package com.ironvault.app

import java.security.SecureRandom

/**
 * The vault's password/passphrase generator.
 *
 *  - Character mode: random characters with at least one from every selected group,
 *    Fisher-Yates shuffled with a cryptographic RNG. Optionally excludes look-alike
 *    characters (I l 1 | O 0 o B 8 S 5 Z 2 G 6 q 9 g) for sites with confusing fonts.
 *  - Passphrase mode: random words from the EFF large wordlist (7776 words, ~12.9 bits
 *    of entropy per word), optionally capitalized, optionally with a 2-digit number.
 */
object PasswordGenerator {
    private val rng = SecureRandom()
    private const val LOWER = "abcdefghijklmnopqrstuvwxyz"
    private const val UPPER = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    private const val DIGITS = "0123456789"
    private const val SYMBOLS = "!@#$%^&*()-_=+[]{};:,.?/"

    /** Characters that are easy to confuse when read aloud or in bad fonts. */
    const val LOOKALIKES = "Il1|!O0oB8S5Z2G6q9g"

    /** Generates from a stored [GenRule] (per-site rule or defaults). */
    fun generate(rule: GenRule): String =
        if (rule.mode == GenRule.MODE_WORDS) {
            generatePassphrase(rule.words, rule.separator, rule.capitalize, rule.addNumber)
        } else {
            generate(rule.length, rule.lower, rule.upper, rule.digits, rule.symbols, rule.noLookalike)
        }

    fun generate(
        length: Int,
        lower: Boolean,
        upper: Boolean,
        digits: Boolean,
        symbols: Boolean,
        noLookalike: Boolean = false,
    ): String {
        var pools = listOfNotNull(
            LOWER.takeIf { lower },
            UPPER.takeIf { upper },
            DIGITS.takeIf { digits },
            SYMBOLS.takeIf { symbols },
        )
        if (noLookalike) {
            val filtered = pools.map { p -> p.filter { it !in LOOKALIKES } }.filter { it.isNotEmpty() }
            // only switch to the filtered pools if something survives (all groups filtered
            // out would mean an empty alphabet)
            if (filtered.isNotEmpty()) pools = filtered
        }
        if (pools.isEmpty()) return generate(length, true, true, true, false, noLookalike)
        val len = length.coerceIn(pools.size, 128)
        val all = pools.joinToString("")
        val chars = MutableList(len) { all[rng.nextInt(all.length)] }
        // guarantee at least one character from every selected group
        pools.forEachIndexed { i, p -> chars[i] = p[rng.nextInt(p.length)] }
        // Fisher-Yates shuffle with a cryptographic RNG
        for (i in chars.size - 1 downTo 1) {
            val j = rng.nextInt(i + 1)
            val t = chars[i]
            chars[i] = chars[j]
            chars[j] = t
        }
        return chars.joinToString("")
    }

    /**
     * A passphrase of [wordCount] random EFF-large-list words joined by [separator].
     * ~12.9 bits of entropy per word: 6 words is already stronger than most passwords
     * people type, and far easier to remember. [capitalize] capitalizes every word and
     * [addNumber] appends a random 2-digit number as an extra element.
     */
    fun generatePassphrase(
        wordCount: Int,
        separator: String = "-",
        capitalize: Boolean = true,
        addNumber: Boolean = false,
    ): String {
        val n = wordCount.coerceIn(3, 12)
        val sep = if (separator.isEmpty()) "-" else separator
        val words = WordList.all()
        val parts = MutableList(n) {
            val w = words[rng.nextInt(words.size)]
            if (capitalize) w.replaceFirstChar { it.uppercaseChar() } else w
        }
        if (addNumber) parts.add("%02d".format(rng.nextInt(100)))
        return parts.joinToString(sep)
    }
}
