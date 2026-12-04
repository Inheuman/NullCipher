package com.ironvault.app

import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.util.Base64

/**
 * Regenerates vectors/golden.json - the shared test fixture that proves the Rust core
 * (native/ironvault-core) behaves byte-for-byte like this Kotlin reference implementation.
 *
 * Every vector is produced by the REAL app code (VaultCrypto / VaultStore / KitCrypto /
 * Totp / AutofillMatch); nothing here is hand-written. The Rust tests open this file and
 * must reproduce every value, and GoldenVectorTest re-verifies the Kotlin side too.
 *
 * Run via vectors/gen/run.sh (needs kotlinc + the org.json and BouncyCastle jars).
 */
object VectorGen {

    private fun b64(b: ByteArray): String = Base64.getEncoder().encodeToString(b)

    private fun entryMatchesVector(url: String, webDomain: String?, appPackage: String?): JSONObject =
        JSONObject()
            .put("url", url)
            .put("web_domain", webDomain ?: JSONObject.NULL)
            .put("app_package", appPackage ?: JSONObject.NULL)
            .put("match", AutofillMatch.entryMatches(Entry(id = "1", url = url), webDomain, appPackage))

    private fun optStr(inf: String?, v: String?): JSONObject =
        JSONObject().put("in", inf).put("out", v ?: JSONObject.NULL)

    private fun build(): JSONObject {
        val root = JSONObject()

        // ---- Argon2id: same parameters as the vault / kit layers ----
        root.put("argon2", JSONArray().also { arr ->
            arr.put(JSONObject()
                .put("password", "password").put("salt", b64(ByteArray(16) { 1 }))
                .put("m", 1024).put("t", 1).put("p", 1)
                .put("out", b64(VaultCrypto.deriveKey("password".toCharArray(), ByteArray(16) { 1 }, 1024, 1, 1))))
            arr.put(JSONObject()
                .put("password", "correct horse battery staple").put("salt", b64(ByteArray(16) { 2 }))
                .put("m", 1024).put("t", 2).put("p", 1)
                .put("out", b64(VaultCrypto.deriveKey("correct horse battery staple".toCharArray(), ByteArray(16) { 2 }, 1024, 2, 1))))
            // non-ASCII password pins the UTF-8 encoding of the passphrase
            arr.put(JSONObject()
                .put("password", "pässwörd🔑").put("salt", b64(ByteArray(16) { 3 }))
                .put("m", 1024).put("t", 1).put("p", 1)
                .put("out", b64(VaultCrypto.deriveKey("pässwörd🔑".toCharArray(), ByteArray(16) { 3 }, 1024, 1, 1))))
        })

        // ---- Secret Key mixing (HMAC-SHA256, key = password key, msg = context + secret key) ----
        root.put("mix", JSONArray().also { arr ->
            arr.put(JSONObject()
                .put("password_key", b64(ByteArray(32) { 1 })).put("secret_key", b64(ByteArray(20) { 3 }))
                .put("out", b64(VaultCrypto.mix(ByteArray(32) { 1 }, ByteArray(20) { 3 }))))
            arr.put(JSONObject()
                .put("password_key", b64(VaultCrypto.deriveKey("password".toCharArray(), ByteArray(16) { 1 }, 1024, 1, 1)))
                .put("secret_key", b64(ByteArray(20) { (it + 1).toByte() }))
                .put("out", b64(VaultCrypto.mix(
                    VaultCrypto.deriveKey("password".toCharArray(), ByteArray(16) { 1 }, 1024, 1, 1),
                    ByteArray(20) { (it + 1).toByte() }))))
        })

        // ---- AES-256-GCM: nonce || ciphertext+tag, 128-bit tag ----
        root.put("aead", JSONArray().also { arr ->
            val cases = listOf(
                Triple("aad context string".toByteArray(), "hello vault".toByteArray(), ByteArray(32) { it.toByte() }),
                Triple("ironvault:v3:data:x:1".toByteArray(), ByteArray(64) { 7 }, ByteArray(32) { (it * 5 + 1).toByte() }),
                Triple(byteArrayOf(), byteArrayOf(), ByteArray(32) { 9 }), // empty aad + empty plaintext
            )
            for ((aad, plain, key) in cases) {
                val blob = VaultCrypto.seal(key, plain, aad)
                arr.put(JSONObject()
                    .put("key", b64(key)).put("aad", b64(aad)).put("plaintext", b64(plain))
                    .put("nonce", b64(blob.copyOfRange(0, VaultCrypto.NONCE_LEN)))
                    .put("ciphertext", b64(blob.copyOfRange(VaultCrypto.NONCE_LEN, blob.size)))
                    .put("blob", b64(blob)))
            }
        })

        // ---- TOTP ----
        val totp = JSONObject()
        val sha1Key = "12345678901234567890".toByteArray(Charsets.US_ASCII)
        val sha256Key = "12345678901234567890123456789012".toByteArray(Charsets.US_ASCII)
        val sha512Key =
            "1234567890123456789012345678901234567890123456789012345678901234".toByteArray(Charsets.US_ASCII)
        totp.put("code", JSONArray().also { arr ->
            data class V(val t: Long, val sha1: String, val sha256: String, val sha512: String)
            // RFC 6238 appendix B, 8 digits
            val rfc = listOf(
                V(59L, "94287082", "46119246", "90693936"),
                V(1111111109L, "07081804", "68084774", "25091201"),
                V(1111111111L, "14050471", "67062674", "99943326"),
                V(1234567890L, "89005924", "91819424", "93441116"),
                V(2000000000L, "69279037", "90698825", "38618901"),
                V(20000000000L, "65353130", "77737706", "47863826"),
            )
            for (v in rfc) {
                arr.put(JSONObject().put("secret", b64(sha1Key)).put("time_ms", v.t * 1000)
                    .put("period", 30).put("digits", 8).put("algo", "SHA1").put("code", v.sha1))
                arr.put(JSONObject().put("secret", b64(sha256Key)).put("time_ms", v.t * 1000)
                    .put("period", 30).put("digits", 8).put("algo", "SHA256").put("code", v.sha256))
                arr.put(JSONObject().put("secret", b64(sha512Key)).put("time_ms", v.t * 1000)
                    .put("period", 30).put("digits", 8).put("algo", "SHA512").put("code", v.sha512))
            }
            // 6-digit truncation of the 8-digit code
            arr.put(JSONObject().put("secret", b64(sha1Key)).put("time_ms", 59_000)
                .put("period", 30).put("digits", 6).put("algo", "SHA1")
                .put("code", Totp.code(sha1Key, 59_000, 30, 6, "SHA1")))
            // custom period + 7 digits
            arr.put(JSONObject().put("secret", b64(sha256Key)).put("time_ms", 1_700_000_123_456)
                .put("period", 60).put("digits", 7).put("algo", "SHA256")
                .put("code", Totp.code(sha256Key, 1_700_000_123_456, 60, 7, "SHA256")))
        })
        totp.put("base32_decode", JSONArray().also { arr ->
            fun d(input: String): JSONObject {
                val bytes = Totp.decodeBase32(input)
                return JSONObject().put("in", input).put("out", if (bytes == null) JSONObject.NULL else b64(bytes))
            }
            arr.put(d("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"))
            arr.put(d("MZXW6==="))
            arr.put(d("gezd gnbv-gy3t qojq GEZDGNBVGY3TQOJQ")) // forgiving: case + spaces + dashes
            arr.put(d("ABC1"))   // invalid character -> null
            arr.put(d("hello!")) // invalid character -> null
            arr.put(d(""))
        })
        totp.put("base32_encode", JSONArray().also { arr ->
            arr.put(JSONObject().put("in", b64("foo".toByteArray())).put("out", Totp.encodeBase32("foo".toByteArray())))
            arr.put(JSONObject().put("in", b64(ByteArray(0))).put("out", Totp.encodeBase32(ByteArray(0))))
            arr.put(JSONObject().put("in", b64(byteArrayOf(0, -1, 127, 3))).put("out", Totp.encodeBase32(byteArrayOf(0, -1, 127, 3))))
        })
        totp.put("parse_uri", JSONArray().also { arr ->
            fun p(uri: String, r: ParsedOtp?): JSONObject = JSONObject().put("uri", uri).let { o ->
                if (r == null) o.put("ok", false)
                else o.put("ok", true)
                    .put("title", r.title).put("account", r.account).put("secret", r.secret)
                    .put("digits", r.digits).put("period", r.period).put("algo", r.algo)
            }
            arr.put(p("otpauth://totp/Example:alice@google.com?secret=JBSWY3DPEHPK3PXP&issuer=Example",
                Totp.parseUri("otpauth://totp/Example:alice@google.com?secret=JBSWY3DPEHPK3PXP&issuer=Example")))
            arr.put(p("otpauth://totp/Corp:bob?secret=JBSWY3DPEHPK3PXP&algorithm=SHA256&digits=8&period=60",
                Totp.parseUri("otpauth://totp/Corp:bob?secret=JBSWY3DPEHPK3PXP&algorithm=SHA256&digits=8&period=60")))
            arr.put(p("otpauth://totp/ACME%20Co:john.doe%40email.com?secret=HXDMVJECJJWSRB3HWIZR4IFUGFTMXBOZ&issuer=ACME%20Co",
                Totp.parseUri("otpauth://totp/ACME%20Co:john.doe%40email.com?secret=HXDMVJECJJWSRB3HWIZR4IFUGFTMXBOZ&issuer=ACME%20Co")))
            arr.put(p("otpauth://totp/alice?secret=JBSWY3DPEHPK3PXP",
                Totp.parseUri("otpauth://totp/alice?secret=JBSWY3DPEHPK3PXP")))
            arr.put(p("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=12&period=5&algorithm=MD5",
                Totp.parseUri("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=12&period=5&algorithm=MD5")))
            // rejected links
            arr.put(p("otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP&counter=1", null))
            arr.put(p("otpauth://totp/x", null))
            arr.put(p("otpauth://totp/x?secret=", null))
            arr.put(p("otpauth://totp/x?secret=not-base32-1!", null))
            arr.put(p("https://example.com", null))
            arr.put(p("otpauth-migration://offline?data=abc", null))
            arr.put(p("", null))
        })
        root.put("totp", totp)

        // ---- autofill matching ----
        val af = JSONObject()
        af.put("host_of", JSONArray().also { arr ->
            arr.put(optStr("https://mail.example.com/login?next=/x", AutofillMatch.hostOf("https://mail.example.com/login?next=/x")))
            arr.put(optStr("example.com", AutofillMatch.hostOf("example.com")))
            arr.put(optStr("https://example.com:443/page", AutofillMatch.hostOf("https://example.com:443/page")))
            arr.put(optStr("https://user:pass@example.com/x", AutofillMatch.hostOf("https://user:pass@example.com/x")))
            arr.put(optStr("HTTP://EXAMPLE.COM", AutofillMatch.hostOf("HTTP://EXAMPLE.COM")))
            arr.put(optStr("androidapp://com.example.app", AutofillMatch.hostOf("androidapp://com.example.app")))
            arr.put(optStr("", AutofillMatch.hostOf("")))
            arr.put(optStr("not a domain", AutofillMatch.hostOf("not a domain")))
        })
        af.put("base_domain", JSONArray().also { arr ->
            arr.put(optStr("accounts.example.com", AutofillMatch.baseDomain("accounts.example.com")))
            arr.put(optStr("www.example.com", AutofillMatch.baseDomain("www.example.com")))
            arr.put(optStr("example.com", AutofillMatch.baseDomain("example.com")))
            arr.put(optStr("shop.example.co.uk", AutofillMatch.baseDomain("shop.example.co.uk")))
            arr.put(optStr("www.bbc.co.uk", AutofillMatch.baseDomain("www.bbc.co.uk")))
            arr.put(optStr("user.github.io", AutofillMatch.baseDomain("user.github.io")))
            arr.put(optStr("other.github.io", AutofillMatch.baseDomain("other.github.io")))
            arr.put(optStr("localhost", AutofillMatch.baseDomain("localhost")))
        })
        af.put("app_package_of", JSONArray().also { arr ->
            arr.put(optStr("androidapp://com.example.app", AutofillMatch.appPackageOf("androidapp://com.example.app")))
            arr.put(optStr("ANDROIDAPP://COM.EXAMPLE.APP", AutofillMatch.appPackageOf("ANDROIDAPP://COM.EXAMPLE.APP")))
            arr.put(optStr("androidapp://com.example.app/settings", AutofillMatch.appPackageOf("androidapp://com.example.app/settings")))
            arr.put(optStr("androidapp://hello", AutofillMatch.appPackageOf("androidapp://hello")))
            arr.put(optStr("https://example.com", AutofillMatch.appPackageOf("https://example.com")))
        })
        af.put("clean_web_domain", JSONArray().also { arr ->
            arr.put(optStr("Example.com:443", AutofillMatch.cleanWebDomain("Example.com:443")))
            arr.put(optStr("www.example.com.", AutofillMatch.cleanWebDomain("www.example.com.")))
            arr.put(optStr("not a domain", AutofillMatch.cleanWebDomain("not a domain")))
            arr.put(optStr("", AutofillMatch.cleanWebDomain("")))
        })
        af.put("entry_matches", JSONArray().also { arr ->
            arr.put(entryMatchesVector("https://example.com", "example.com", null))
            arr.put(entryMatchesVector("https://example.com", "accounts.example.com", null))
            arr.put(entryMatchesVector("https://example.com", "www.example.com", null))
            arr.put(entryMatchesVector("https://mybank.example.com", "evil.example.org", null))
            arr.put(entryMatchesVector("https://mybank.example.com", "mybank.example.org", null))
            arr.put(entryMatchesVector("https://mybank.example.com", "badguy-mybank.com", null))
            arr.put(entryMatchesVector("https://mybank.example.com/login", "login.portal.example.com", null))
            arr.put(entryMatchesVector("https://www.bbc.co.uk/news", "news.bbc.co.uk", null))
            arr.put(entryMatchesVector("https://www.bbc.co.uk/news", "fakebbc.co.uk", null))
            arr.put(entryMatchesVector("androidapp://com.example.mobilebank", null, "com.example.mobilebank"))
            arr.put(entryMatchesVector("androidapp://com.example.mobilebank", null, "com.example.mobilebank.evil"))
            arr.put(entryMatchesVector("androidapp://com.example.mobilebank", null, "com.evil.app"))
            arr.put(entryMatchesVector("androidapp://com.example.mobilebank", "example.com", "com.example.mobilebank"))
            arr.put(entryMatchesVector("", "example.com", "com.example.app"))
            arr.put(entryMatchesVector("   ", "example.com", null))
            arr.put(entryMatchesVector("https://example.com", null, null))
            arr.put(entryMatchesVector("https://example.com", null, "com.other.app"))
            arr.put(entryMatchesVector("example.com", "example.com", null))
            arr.put(entryMatchesVector("example.com", "mail.example.com", null))
            arr.put(entryMatchesVector("https://EXAMPLE.com", "example.com.", null))
        })
        root.put("autofill", af)

        // ---- full vault files (created with the real VaultStore) ----
        val pw = "correct horse battery staple".toCharArray()
        val sk = ByteArray(20) { (it + 1).toByte() }

        val standard = File("/tmp/ivgen-standard.json")
        val s = VaultStore(standard)
        s.create(pw, sk)
        s.upsert(
            Entry(
                id = "e-mail", title = "Mail", username = "me@example.com", password = "pa55word!",
                url = "https://mail.example.com", notes = "work mail",
                totpSecret = "JBSWY3DPEHPK3PXP", pwUpdated = 1_700_000_000_000,
                attachments = listOf(
                    Attachment(id = "a1", name = "ssh key.txt", mime = "text/plain",
                        size = 4, data = b64("abcd".toByteArray()))
                )
            )
        )
        s.upsert(Entry(id = "e-bank", title = "Bank", username = "bob", password = "hunter22222",
            url = "androidapp://com.example.mobilebank"))
        s.upsert(Entry(id = "e-note", kind = Entry.KIND_NOTE, title = "Note", notes = "some secret note text"))
        s.upsert(Entry(id = "e-hist", title = "Original", password = "v1pass"))
        s.upsert(Entry(id = "e-hist", title = "Edited", password = "v2pass"))
        val expectedEntries = JSONArray().also { arr -> s.entries.forEach { arr.put(it.toJson()) } }.toString()

        root.put("vault", JSONArray().also { arr ->
            arr.put(JSONObject()
                .put("name", "standard")
                .put("file", standard.readText())
                .put("password", "correct horse battery staple")
                .put("secret_key", b64(sk))
                .put("maximum", false)
                .put("entries_json", expectedEntries))
        })

        val maximum = File("/tmp/ivgen-maximum.json")
        val s2 = VaultStore(maximum)
        s2.create(pw, sk, maximum = true)
        s2.upsert(Entry(id = "e-max", title = "Max Vault Entry", password = "pa55max"))
        root.getJSONArray("vault").put(JSONObject()
            .put("name", "maximum")
            .put("file", maximum.readText())
            .put("password", "correct horse battery staple")
            .put("secret_key", b64(sk))
            .put("maximum", true)
            .put("entries_json",
                JSONArray().also { arr -> s2.entries.forEach { arr.put(it.toJson()) } }.toString()))

        // ---- encrypted emergency kit ----
        val skText = SecretKeys.format(ByteArray(20) { (it * 7 + 3).toByte() })
        val kitPass = "kit passphrase 4 words long".toCharArray()
        val kitFile = KitCrypto.seal(skText, kitPass)
        root.put("kit", JSONArray().also { arr ->
            arr.put(JSONObject()
                .put("name", "default")
                .put("file", kitFile)
                .put("passphrase", "kit passphrase 4 words long")
                .put("expected_text", KitCrypto.kitText(skText)))
        })

        return root
    }

    @JvmStatic
    fun main(args: Array<String>) {
        val out = args.firstOrNull() ?: "golden.json"
        java.io.File(out).writeText(build().toString(2))
        println("wrote $out")
    }
}
