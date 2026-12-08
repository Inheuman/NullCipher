package com.ironvault.app

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Build
import java.io.File

/**
 * Device-posture probe (batch 3): root evidence, debuggable builds, permissive
 * SELinux. Detection only - a rooted device CANNOT be made safe for a password
 * manager by the app, so the goal is an honest, visible warning, not a block
 * (rooted users may deliberately run this way; paranoid mode additionally refuses
 * to unlock when RUNTIME instrumentation - not mere root - is detected).
 *
 * All probes are best-effort and require no permissions:
 *  - `ro.debuggable` / test-keys: a production Android build is neither.
 *  - su / Magisk artifacts in the usual locations.
 *  - `/sys/fs/selinux/enforce` == "0": SELinux in permissive mode.
 *  - Magisk / KernelSU markers in /proc/self/mounts and /data/adb.
 */
object Posture {

    /** Everything the probe found. Pure - unit-tested. */
    data class Report(
        val debuggableBuild: Boolean = false,
        val testKeys: Boolean = false,
        val suArtifacts: Boolean = false,
        val magiskArtifacts: Boolean = false,
        val selinuxPermissive: Boolean = false,
    ) {
        val hasRootEvidence: Boolean get() = suArtifacts || magiskArtifacts

        /** The warning lines for the hostile-environment banner. */
        fun warnings(): List<String> = buildList {
            if (hasRootEvidence) {
                add(
                    "This device shows signs of root (su/Magisk). A rooted system can read " +
                        "any app's memory - including this vault while it is open."
                )
            }
            if (debuggableBuild || testKeys) {
                add("This is a debuggable / test-signed Android build - not a production ROM.")
            }
            if (selinuxPermissive) {
                add("SELinux is in PERMISSIVE mode - apps can bypass the kernel's app sandbox.")
            }
        }
    }

    /** Pure classifier for testability: path list + flags -> report. */
    fun classify(
        selfDebuggable: Boolean,
        buildTags: String,
        existingPaths: List<String>,
        mountsBody: String,
        selinuxEnforce: String,
    ): Report {
        val suCandidates = listOf(
            "/system/bin/su", "/system/xbin/su", "/sbin/su", "/system/sd/xbin/su",
            "/vendor/bin/su", "/su/bin/su", "/data/local/tmp/su",
            "/data/adb/magisk", "/data/adb/ksu", "/data/local/ksu",
        )
        val su = existingPaths.any { it in suCandidates }
        val magisk = mountsBody.lowercase().contains("magisk") ||
            mountsBody.lowercase().contains("kernelsu")
        val testKeys = buildTags.contains("test-keys")
        val permissive = selinuxEnforce.trim() == "0"
        return Report(
            debuggableBuild = selfDebuggable,
            testKeys = testKeys,
            suArtifacts = su,
            magiskArtifacts = magisk,
            selinuxPermissive = permissive,
        )
    }

    fun probe(ctx: Context): Report = try {
        val debuggable = (ctx.applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0
        val existing = listOf(
            "/system/bin/su", "/system/xbin/su", "/sbin/su", "/system/sd/xbin/su",
            "/vendor/bin/su", "/su/bin/su", "/data/local/tmp/su",
            "/data/adb/magisk", "/data/adb/ksu", "/data/local/ksu",
        ).filter { runCatching { File(it).exists() }.getOrDefault(false) }
        val mounts = runCatching { File("/proc/self/mounts").readText() }.getOrDefault("")
        val enforce = runCatching { File("/sys/fs/selinux/enforce").readText() }.getOrDefault("")
        classify(debuggable, Build.TAGS ?: "", existing, mounts, enforce)
    } catch (e: Exception) {
        Report() // probe failed - report nothing rather than a false alarm
    }

    /** Package visibility helper for the overlay-app probe (see EnvWatch). */
    fun overlayAppCount(ctx: Context): Int = try {
        val pm = ctx.packageManager
        val perm = android.Manifest.permission.SYSTEM_ALERT_WINDOW
        val self = ctx.packageName
        var n = 0
        val flags = PackageManager.GET_PERMISSIONS
        for (app in pm.getInstalledPackages(flags)) {
            if (app.packageName == self) continue
            val requested = app.requestedPermissions ?: continue
            if (requested.contains(perm) &&
                (app.applicationInfo?.flags?.and(ApplicationInfo.FLAG_SYSTEM) == 0)
            ) {
                n++
            }
        }
        n
    } catch (e: Exception) {
        0
    }
}
