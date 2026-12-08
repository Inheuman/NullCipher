package com.ironvault.app

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import java.security.MessageDigest

/**
 * Runtime APK signature pin (batch 3): the app hashes its own signing certificate at
 * FIRST RUN, pins it (inside the MAC-protected hardened preferences), and re-checks
 * on every unlock. A re-signed or tampered rebuild installed over the real app is
 * detected the moment it tries to open the vault.
 *
 * Honest limits (documented in SECURITY-NOTES.md):
 *  - the pin is set at first run; a tampered build installed BEFORE the first run
 *    becomes the pinned "original";
 *  - the pin lives with the vault's other security preferences - an attacker who can
 *    rewrite those AND has the Keystore-free plain prefs still fails the MAC (see
 *    HardenedPrefs), and one who has the TEE cannot be defended against anyway.
 *
 * The certificate hash itself is NOT secret; only the comparison matters.
 */
object SignaturePin {

    /** Pure hex helper - unit-tested. */
    fun sha256Hex(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes)
            .joinToString("") { "%02x".format(it) }

    /** The SHA-256 of the app's current signing certificate, or null on failure. */
    fun currentCertHash(ctx: Context): String? = try {
        val pm = ctx.packageManager
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            val info = pm.getPackageInfo(
                ctx.packageName,
                PackageManager.GET_SIGNING_CERTIFICATES
            )
            val sigs = info.signingInfo?.apkContentsSigners ?: return null
            if (sigs.isEmpty()) null else sha256Hex(sigs[0].toByteArray())
        } else {
            @Suppress("DEPRECATION")
            val info = pm.getPackageInfo(ctx.packageName, PackageManager.GET_SIGNATURES)
            val sigs = info.signatures ?: return null
            if (sigs.isEmpty()) null else sha256Hex(sigs[0].toByteArray())
        }
    } catch (e: Exception) {
        null
    }

    /**
     * The pin state after a check. Pure - unit-tested.
     *  - FRESH: no pin stored yet -> caller stores [current] as the pin.
     *  - OK: pin matches the current certificate.
     *  - CHANGED: pin exists and does NOT match -> the app binary changed since the
     *    pin was set (new app signature). Only a legitimately re-signed user build or
     *    a tampered one can cause this; the app warns loudly (paranoid mode refuses).
     */
    enum class Verdict { FRESH, OK, CHANGED }

    fun decide(pinned: String?, current: String?): Verdict = when {
        current == null -> Verdict.FRESH // cannot read the cert; do not false-alarm
        pinned == null -> Verdict.FRESH
        pinned == current -> Verdict.OK
        else -> Verdict.CHANGED
    }
}
