// End-to-end smoke test for the generated UniFFI Kotlin bindings, run on the host JVM
// against the compiled libironvault_core.so. Proves the FFI layer works before any
// Android integration: TOTP, otpauth parsing, autofill matching, kit round-trip, and a
// full vault unlock -> edit -> seal -> re-open cycle, all through the bindings.
//
// Run via tools/run_bindings_smoke.sh (from this directory).

import com.ironvault.core.CoreException
import com.ironvault.core.CoreVault
import com.ironvault.core.autofillEntryMatches
import com.ironvault.core.autofillHostOf
import com.ironvault.core.kitIsKitFile
import com.ironvault.core.kitOpen
import com.ironvault.core.kitSeal
import com.ironvault.core.totpCode
import com.ironvault.core.totpParseUri
import java.io.File
import java.util.Base64
import org.json.JSONArray
import org.json.JSONObject

fun main(args: Array<String>) {
    val vectors = File(args[0])
    var checks = 0
    fun check(cond: Boolean, what: String) {
        if (!cond) throw IllegalStateException("FAIL: $what")
        checks++
    }

    // ---- TOTP through the FFI (RFC 6238 appendix B vectors) ----
    val sha1Key = "12345678901234567890".toByteArray(Charsets.US_ASCII)
    check(totpCode(sha1Key, 59_000, 30, 8, "SHA1") == "94287082", "totp SHA1")
    check(
        totpCode("12345678901234567890123456789012".toByteArray(Charsets.US_ASCII), 59_000, 30, 8, "SHA256") == "46119246",
        "totp SHA256",
    )

    // ---- otpauth:// parsing through the FFI ----
    val p = totpParseUri("otpauth://totp/Example:alice@google.com?secret=JBSWY3DPEHPK3PXP&issuer=Example")
    check(p != null && p.title == "Example" && p.account == "alice@google.com" && p.algo == "SHA1", "parseUri")
    check(totpParseUri("https://example.com") == null, "parseUri reject")

    // ---- autofill matching through the FFI ----
    check(autofillEntryMatches("https://mybank.example.com", "login.portal.example.com", null), "autofill web match")
    check(!autofillEntryMatches("https://mybank.example.com", "evil.example.org", null), "autofill web no match")
    check(autofillEntryMatches("androidapp://com.example.mobilebank", null, "com.example.mobilebank"), "autofill app link")
    check(!autofillEntryMatches("androidapp://com.example.mobilebank", null, "com.example.mobilebank.evil"), "autofill app no match")
    check(autofillHostOf("https://mail.example.com/login?next=/x") == "mail.example.com", "hostOf")

    // ---- encrypted kit round trip through the FFI ----
    val kit = kitSeal("SMOKE TEST SECRET KEY 1234", "smoke kit passphrase")
    check(kitIsKitFile(kit), "kit file format")
    check(kitOpen(kit, "smoke kit passphrase")!!.contains("SMOKE TEST SECRET KEY"), "kit open")
    check(kitOpen(kit, "wrong passphrase entirely") == null, "kit wrong passphrase")

    // ---- full vault cycle through the FFI, on the Kotlin-generated golden vault ----
    val v = JSONObject(vectors.readText()).getJSONArray("vault").getJSONObject(0)
    val pw = v.getString("password")
    val sk = Base64.getDecoder().decode(v.getString("secret_key"))

    val vault = CoreVault.fromFile(v.getString("file"))
    vault.use {
        check(it.usesSecretKey(), "sk flag")
        check(it.vaultId() != null, "vid present")
        check(it.unlock(pw, sk), "unlock via FFI")
        check(it.verifyPassword(pw, sk), "verifyPassword via FFI")
        val entries = JSONArray(it.entriesJson())
        check(entries.length() == 4, "entry count")
        check(entries.getJSONObject(0).getString("id") == "e-mail", "first entry id")

        // edit natively and seal; keep only the first entry for a compact check
        it.setEntriesJson(JSONArray().put(entries.getJSONObject(0)).toString())
        val sealed = it.sealFile()
        check(!CoreVault.fromFile(v.getString("file")).unlock(pw, null), "wrong password refused")
        check(CoreVault.fromFile(sealed).use { v2 -> v2.unlock(pw, sk) && JSONArray(v2.entriesJson()).length() == 1 }, "native seal re-opens")
        check(sealed.contains("\"dv\":3"), "v3 data binding")
    }

    // ---- lock semantics through the FFI ----
    val locked = CoreVault.fromFile(v.getString("file"))
    locked.use {
        var threw = false
        try {
            it.entriesJson()
        } catch (e: CoreException) {
            threw = true
        }
        check(threw, "locked vault refuses entries")
    }

    println("BindingsSmoke: $checks checks OK against libironvault_core")
}
