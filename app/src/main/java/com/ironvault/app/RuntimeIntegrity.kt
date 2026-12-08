package com.ironvault.app

import java.io.File

/**
 * Runtime-instrumentation tripwire (batch 3, item: anti-instrumentation).
 *
 * The native core's seccomp deny-list BLOCKS ptrace / process_vm_* / perf_event /
 * bpf / userfaultfd - but a debugger that attached BEFORE harden_process() ran, or
 * an injected instrumentation framework that does not need those syscalls, is not
 * blocked by anything. This check detects exactly that class:
 *
 *  - **TracerPid != 0** in `/proc/self/status`: SOMETHING is ptrace-attached to this
 *    process. A healthy password manager is never traced.
 *  - **Suspicious libraries mapped into this process** (`/proc/self/maps`): Frida
 *    (gum / gadget / frida-agent), Substrate, Xposed/EdXposed/LSPosed, SandHook and
 *    similar hooking frameworks inject .so files into the process - their file names
 *    are visible in the memory map.
 *
 * Findings are reported as plain strings so the (pure) decision logic can be unit
 * tested; the caller decides between a warning banner and a hard lock (paranoid
 * mode). Probes are best-effort: a kernel or SELinux policy that hides /proc returns
 * "no findings" rather than a false alarm.
 */
object RuntimeIntegrity {

    /** Substrings that mark a hooking / instrumentation framework in the memory map. */
    val SUSPICIOUS_MAP_MARKERS = listOf(
        "frida", "gum-js-loop", "gadget", "linjector", "substrate",
        "xposed", "edxposed", "lsposed", "sandhook", "whale_hook", "tai-chi",
    )

    /** Parses TracerPid out of a /proc/self/status body. Pure - unit-tested. */
    fun tracerPidFrom(statusBody: String): Int {
        val line = statusBody.lineSequence().firstOrNull { it.startsWith("TracerPid:") }
            ?: return 0
        return line.substringAfter(':').trim().toIntOrNull() ?: 0
    }

    /** Maps lines that reference a known instrumentation framework. Pure - unit-tested. */
    fun suspiciousMapLines(mapsBody: String): List<String> =
        mapsBody.lineSequence()
            .filter { line -> SUSPICIOUS_MAP_MARKERS.any { line.lowercase().contains(it) } }
            .distinct()
            .take(5)
            .toList()

    /** TracerPid of THIS process, 0 when unreadable (never a false alarm). */
    fun tracerPid(): Int = try {
        tracerPidFrom(File("/proc/self/status").readText())
    } catch (e: Exception) {
        0
    }

    /** Suspicious mapped libraries of THIS process, empty when unreadable. */
    fun suspiciousMaps(): List<String> = try {
        suspiciousMapLines(File("/proc/self/maps").readText())
    } catch (e: Exception) {
        emptyList()
    }

    /**
     * Full probe: one finding per problem, phrased for the hostile-environment
     * banner. Empty = clean.
     */
    fun check(): List<String> {
        val findings = mutableListOf<String>()
        val tp = tracerPid()
        if (tp != 0) {
            findings.add(
                "This app is being debugged right now (TracerPid $tp). If you are not " +
                    "debugging it yourself, treat the device as compromised."
            )
        }
        val maps = suspiciousMaps()
        if (maps.isNotEmpty()) {
            findings.add(
                "An instrumentation / hooking framework is injected into this app " +
                    "(${maps.size} match(es) in the memory map). Secrets typed or revealed " +
                    "here can be captured."
            )
        }
        return findings
    }
}
