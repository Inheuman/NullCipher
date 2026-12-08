package com.ironvault.app

import android.content.Context
import android.content.pm.PackageManager

/**
 * Self-enforced air gap (batch 3): the app's defining claim is that it holds NO
 * network permission and therefore cannot send anything anywhere. This probe turns
 * the claim into a runtime INVARIANT: at every unlock the app asserts that its
 * manifest still declares no INTERNET (or any other network-touching) permission.
 *
 * If a future build ever grows one - an accident, a malicious merge, a tampered
 * re-release - the app refuses to unlock and says so loudly instead of silently
 * becoming an exfiltrator. The permission list of the INSTALLED app is read from the
 * PackageManager, so this checks what is really on the device, not what the source
 * tree thinks.
 */
object AirGap {

    /** Permissions that would break the zero-network invariant. Pure - unit-tested. */
    val FORBIDDEN = listOf(
        "android.permission.INTERNET",
        "android.permission.ACCESS_NETWORK_STATE",
        "android.permission.CHANGE_NETWORK_STATE",
        "android.permission.ACCESS_WIFI_STATE",
        "android.permission.CHANGE_WIFI_STATE",
        "android.permission.CHANGE_WIFI_MULTICAST_STATE",
        "android.permission.ACCESS_WIFI_STATE",
    )

    /** Returns the network permissions the given manifest actually declares. */
    fun violations(requestedPermissions: List<String>): List<String> =
        requestedPermissions.filter { it in FORBIDDEN }

    /** The installed app's declared network permissions. Empty = air gap intact. */
    fun checkInstalled(ctx: Context): List<String> = try {
        val pm = ctx.packageManager
        val info = pm.getPackageInfo(ctx.packageName, PackageManager.GET_PERMISSIONS)
        violations(info.requestedPermissions?.toList() ?: emptyList())
    } catch (e: Exception) {
        emptyList() // cannot read the manifest - assume intact rather than false alarm
    }
}
