package com.ironvault.app

import com.ironvault.core.hardenProcess
import com.ironvault.core.totpBase32Encode

/**
 * Bridge to the native Rust core (native/ironvault-core, UniFFI bindings in com.ironvault.core).
 *
 * The shared library (libironvault_core.so) is built by the Gradle task
 * `buildIronvaultCoreNative` with cargo-ndk when a Rust toolchain + Android NDK are
 * available - the CI release build does this automatically. When the library is missing
 * (JVM unit tests, or a build without Rust), everything transparently falls back to the
 * pure-Kotlin implementations, which remain the reference and are covered by the same
 * golden vectors (Kotlin <-> Rust equivalence is enforced in CI's rust-core job).
 *
 * Callers must check [available] before using the FFI-backed paths; the flag is computed
 * once by making a cheap, side-effect-free call into the core (which also runs UniFFI's
 * API checksum verification, so a stale/ mismatched .so reads as "not available" instead
 * of crashing later). The probe also applies the process-wide memory hardening FIRST
 * (core dumps off, non-dumpable, best-effort mlock limit raise - see
 * native/ironvault-core/src/hardening.rs), so no key material can ever exist before it.
 */
object CoreGateway {

    val available: Boolean = try {
        // applies setrlimit(RLIMIT_CORE, 0) + prctl(PR_SET_DUMPABLE, 0) once per process
        hardenProcess()
        // loads the library via JNA and verifies the generated API checksums
        totpBase32Encode(byteArrayOf(0x49, 0x52))
        true
    } catch (t: Throwable) {
        false
    }

    /** Human-readable status for the Settings screen. */
    fun statusText(): String =
        if (available) "native Rust core (FFI)" else "pure Kotlin reference implementation"
}
