package com.ironvault.app

import java.security.SecureRandom

object PasswordGenerator {
    private val rng = SecureRandom()
    private const val LOWER = "abcdefghijklmnopqrstuvwxyz"
    private const val UPPER = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    private const val DIGITS = "0123456789"
    private const val SYMBOLS = "!@#$%^&*()-_=+[]{};:,.?/"

    fun generate(length: Int, lower: Boolean, upper: Boolean, digits: Boolean, symbols: Boolean): String {
        val pools = listOfNotNull(
            LOWER.takeIf { lower },
            UPPER.takeIf { upper },
            DIGITS.takeIf { digits },
            SYMBOLS.takeIf { symbols },
        )
        if (pools.isEmpty()) return generate(length, true, true, true, false)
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
}
