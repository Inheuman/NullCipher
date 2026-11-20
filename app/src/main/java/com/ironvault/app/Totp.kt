package com.ironvault.app

import android.net.Uri
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

data class ParsedOtp(
    val title: String,
    val account: String,
    val secret: String,
    val digits: Int,
    val period: Int,
    val algo: String,
)

/** RFC 6238 time-based one-time passwords (works with Google/Microsoft/GitHub/etc. keys). */
object Totp {
    private const val ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"

    fun decodeBase32(input: String): ByteArray? {
        val out = ByteArrayOutputStream()
        var buffer = 0
        var bits = 0
        for (ch in input.uppercase()) {
            if (ch == ' ' || ch == '-' || ch == '=') continue
            val v = ALPHABET.indexOf(ch)
            if (v < 0) return null
            buffer = (buffer shl 5) or v
            bits += 5
            if (bits >= 8) {
                out.write((buffer shr (bits - 8)) and 0xFF)
                bits -= 8
                buffer = buffer and ((1 shl bits) - 1)
            }
        }
        return out.toByteArray()
    }

    fun encodeBase32(data: ByteArray): String {
        val sb = StringBuilder()
        var buffer = 0
        var bits = 0
        for (b in data) {
            buffer = (buffer shl 8) or (b.toInt() and 0xFF)
            bits += 8
            while (bits >= 5) {
                sb.append(ALPHABET[(buffer shr (bits - 5)) and 31])
                bits -= 5
            }
            buffer = buffer and ((1 shl bits) - 1)
        }
        if (bits > 0) sb.append(ALPHABET[(buffer shl (5 - bits)) and 31])
        return sb.toString()
    }

    fun code(secret: ByteArray, timeMillis: Long, periodSec: Int, digitCount: Int, algo: String): String {
        val period = periodSec.coerceIn(1, 3600)
        val digits = digitCount.coerceIn(6, 8)
        val counter = timeMillis / 1000 / period
        val msg = ByteBuffer.allocate(8).putLong(counter).array()
        val macName = when (algo) {
            "SHA256" -> "HmacSHA256"
            "SHA512" -> "HmacSHA512"
            else -> "HmacSHA1"
        }
        val mac = Mac.getInstance(macName)
        mac.init(SecretKeySpec(secret, macName))
        val h = mac.doFinal(msg)
        val off = h[h.size - 1].toInt() and 0xF
        val bin = ((h[off].toInt() and 0x7F) shl 24) or
            ((h[off + 1].toInt() and 0xFF) shl 16) or
            ((h[off + 2].toInt() and 0xFF) shl 8) or
            (h[off + 3].toInt() and 0xFF)
        var mod = 1
        repeat(digits) { mod *= 10 }
        return (bin % mod).toString().padStart(digits, '0')
    }

    fun codeFor(e: Entry, nowMs: Long): String? {
        val key = decodeBase32(e.totpSecret) ?: return null
        if (key.isEmpty()) return null
        return try {
            code(key, nowMs, e.totpPeriod, e.totpDigits, e.totpAlgo)
        } catch (ex: Exception) {
            null
        }
    }

    /** Parses otpauth://totp/Issuer:account?secret=...&issuer=... */
    fun parseUri(raw: String): ParsedOtp? {
        val uri = try {
            Uri.parse(raw.trim())
        } catch (e: Exception) {
            return null
        }
        if (!uri.scheme.equals("otpauth", true) || !uri.host.equals("totp", true)) return null
        val secret = uri.getQueryParameter("secret")?.replace(" ", "")?.uppercase() ?: return null
        if (decodeBase32(secret) == null) return null

        val label = (uri.path ?: "").trimStart('/')
        val parts = label.split(":", limit = 2)
        val labelIssuer = if (parts.size == 2) parts[0].trim() else ""
        val account = (if (parts.size == 2) parts[1] else parts[0]).trim()
        val issuerParam = uri.getQueryParameter("issuer")
        val title = issuerParam?.takeIf { it.isNotBlank() } ?: labelIssuer.ifBlank { account }

        val algo = when (uri.getQueryParameter("algorithm")?.uppercase()) {
            "SHA256" -> "SHA256"
            "SHA512" -> "SHA512"
            else -> "SHA1"
        }
        val digits = uri.getQueryParameter("digits")?.toIntOrNull()?.takeIf { it in 6..8 } ?: 6
        val period = uri.getQueryParameter("period")?.toIntOrNull()?.takeIf { it in 15..120 } ?: 30
        return ParsedOtp(title, account, secret, digits, period, algo)
    }
}
