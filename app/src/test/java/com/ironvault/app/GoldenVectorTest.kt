package com.ironvault.app

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * The Kotlin half of the golden-vector harness.
 *
 * vectors/golden.json is generated from THIS codebase (see vectors/gen/run.sh); the Rust
 * core must reproduce every value (its own tests do exactly that). vectors/rust_sealed.json
 * is sealed by the Rust core (tests/cross.rs) and must be openable HERE with the app's own
 * classes - and the app must be able to keep writing on top of it.
 *
 * Together they prove: Kotlin -> Rust and Rust -> Kotlin are byte-compatible.
 */
class GoldenVectorTest {

    @get:Rule
    val tmp = TemporaryFolder()

    private fun vectorsDir(): File {
        val candidates = listOf(
            File("native/ironvault-core/vectors"),
            File("../native/ironvault-core/vectors"),
            File("../../native/ironvault-core/vectors"),
        )
        return candidates.firstOrNull { File(it, "golden.json").exists() }
            ?: error("golden.json not found - run from the repo root or the app/ module")
    }

    private fun golden(): JSONObject = JSONObject(File(vectorsDir(), "golden.json").readText())
    private fun rustSealed(): JSONObject = JSONObject(File(vectorsDir(), "rust_sealed.json").readText())

    private fun b64d(s: String): ByteArray = Base64.getDecoder().decode(s)
    private fun b64(b: ByteArray): String = Base64.getEncoder().encodeToString(b)

    private fun optionalString(o: JSONObject, key: String): String? =
        if (o.isNull(key)) null else o.getString(key)

    // ---------- primitives (Kotlin re-checks the file it generated) ----------

    @Test
    fun argon2Vectors() {
        for (v in golden().getJSONArray("argon2").let { arr -> (0 until arr.length()).map { arr.getJSONObject(it) } }) {
            val out = VaultCrypto.deriveKey(
                v.getString("password").toCharArray(), b64d(v.getString("salt")),
                v.getInt("m"), v.getInt("t"), v.getInt("p"),
            )
            assertArrayEquals("argon2 ${v.getString("password")}", b64d(v.getString("out")), out)
        }
    }

    @Test
    fun mixVectors() {
        for (v in asList(golden().getJSONArray("mix"))) {
            val out = VaultCrypto.mix(b64d(v.getString("password_key")), b64d(v.getString("secret_key")))
            assertArrayEquals(b64d(v.getString("out")), out)
        }
    }

    @Test
    fun aeadVectors() {
        for (v in asList(golden().getJSONArray("aead"))) {
            val key = b64d(v.getString("key"))
            val nonce = b64d(v.getString("nonce"))
            val aad = b64d(v.getString("aad"))
            val plain = b64d(v.getString("plaintext"))
            val blob = b64d(v.getString("blob"))

            // encrypt with a FIXED nonce (same construction as VaultCrypto.seal)
            val c = Cipher.getInstance("AES/GCM/NoPadding")
            c.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(VaultCrypto.TAG_BITS, nonce))
            c.updateAAD(aad)
            assertArrayEquals("ciphertext", b64d(v.getString("ciphertext")), c.doFinal(plain))

            // and the blob opens like VaultCrypto.open expects
            assertArrayEquals("decrypt", plain, VaultCrypto.open(key, blob, aad))
        }
    }

    @Test
    fun totpCodeVectors() {
        for (v in asList(golden().getJSONObject("totp").getJSONArray("code"))) {
            assertEquals(
                "${v.getString("algo")} at ${v.getLong("time_ms")}",
                v.getString("code"),
                Totp.code(
                    b64d(v.getString("secret")), v.getLong("time_ms"),
                    v.getInt("period"), v.getInt("digits"), v.getString("algo"),
                ),
            )
        }
    }

    @Test
    fun base32Vectors() {
        val totp = golden().getJSONObject("totp")
        for (v in asList(totp.getJSONArray("base32_decode"))) {
            val bytes = Totp.decodeBase32(v.getString("in"))
            if (v.isNull("out")) assertNull("decode ${v.getString("in")}", bytes)
            else assertArrayEquals("decode ${v.getString("in")}", b64d(v.getString("out")), bytes)
        }
        for (v in asList(totp.getJSONArray("base32_encode"))) {
            assertEquals(v.getString("out"), Totp.encodeBase32(b64d(v.getString("in"))))
        }
    }

    @Test
    fun parseUriVectors() {
        for (v in asList(golden().getJSONObject("totp").getJSONArray("parse_uri"))) {
            val p = Totp.parseUri(v.getString("uri"))
            if (v.getBoolean("ok")) {
                assertNotNull("must parse ${v.getString("uri")}", p)
                p!!
                assertEquals(v.getString("title"), p.title)
                assertEquals(v.getString("account"), p.account)
                assertEquals(v.getString("secret"), p.secret)
                assertEquals(v.getInt("digits"), p.digits)
                assertEquals(v.getInt("period"), p.period)
                assertEquals(v.getString("algo"), p.algo)
            } else {
                assertNull("must reject ${v.getString("uri")}", p)
            }
        }
    }

    @Test
    fun autofillVectors() {
        val af = golden().getJSONObject("autofill")
        for (v in asList(af.getJSONArray("host_of"))) {
            assertEquals("hostOf ${v.getString("in")}", optionalString(v, "out"), AutofillMatch.hostOf(v.getString("in")))
        }
        for (v in asList(af.getJSONArray("base_domain"))) {
            assertEquals("baseDomain ${v.getString("in")}", optionalString(v, "out"), AutofillMatch.baseDomain(v.getString("in")))
        }
        for (v in asList(af.getJSONArray("app_package_of"))) {
            assertEquals("appPackageOf ${v.getString("in")}", optionalString(v, "out"), AutofillMatch.appPackageOf(v.getString("in")))
        }
        for (v in asList(af.getJSONArray("clean_web_domain"))) {
            assertEquals("cleanWebDomain ${v.getString("in")}", optionalString(v, "out"), AutofillMatch.cleanWebDomain(v.getString("in")))
        }
        for (v in asList(af.getJSONArray("entry_matches"))) {
            val e = Entry(id = "1", url = v.getString("url"))
            assertEquals(
                "entryMatches url=${v.getString("url")} web=${optionalString(v, "web_domain")} app=${optionalString(v, "app_package")}",
                v.getBoolean("match"),
                AutofillMatch.entryMatches(e, optionalString(v, "web_domain"), optionalString(v, "app_package")),
            )
        }
    }

    // ---------- vault files (created by VaultStore, reopened by VaultStore) ----------

    @Test
    fun vaultVectorsOpenAndMatch() {
        for (v in asList(golden().getJSONArray("vault"))) {
            val f = File(tmp.root, "v-${v.getString("name")}.json")
            f.writeText(v.getString("file"))
            val pw = v.getString("password").toCharArray()
            val sk = b64d(v.getString("secret_key"))

            val s = VaultStore(f)
            assertTrue("unlock ${v.getString("name")}", s.unlock(pw, sk))
            assertTrue(s.usesSecretKey())
            assertEquals("maximum ${v.getString("name")}", v.getBoolean("maximum"), s.isMaximum())
            assertTrue("verifyPassword", s.verifyPassword(pw, sk))
            val expected = JSONArray(v.getString("entries_json"))
            val actual = JSONArray().also { arr -> s.entries.forEach { arr.put(it.toJson()) } }
            assertTrue("entries ${v.getString("name")}", expected.similar(actual))

            // wrong password and missing Secret Key must be refused
            assertFalse(VaultStore(f).unlock("not the password".toCharArray(), sk))
            assertFalse(VaultStore(f).unlock(pw, null))
        }
    }

    @Test
    fun kitVectorOpens() {
        val v = golden().getJSONArray("kit").getJSONObject(0)
        assertTrue(KitCrypto.isKitFile(v.getString("file")))
        assertEquals(v.getString("expected_text"), KitCrypto.open(v.getString("file"), v.getString("passphrase").toCharArray()))
        assertNull(KitCrypto.open(v.getString("file"), "wrong passphrase entirely".toCharArray()))
    }

    // ---------- the Rust core's output, opened with the app's own classes ----------

    @Test
    fun rustSealedVaultOpensAndTheAppCanKeepWriting() {
        val rs = rustSealed()
        val f = File(tmp.root, "rust-sealed.json")
        f.writeText(rs.getString("vault_file"))
        val pw = rs.getString("password").toCharArray()
        val sk = b64d(rs.getString("secret_key"))

        val s = VaultStore(f)
        assertTrue("Kotlin must open the Rust-sealed vault", s.unlock(pw, sk))
        val expected = JSONArray(rs.getString("entries_json"))
        val actual = JSONArray().also { arr -> s.entries.forEach { arr.put(it.toJson()) } }
        assertTrue("entries written by the Rust core", expected.similar(actual))
        val revAfterRust = JSONObject(f.readText()).getInt("rev")

        // the app continues editing this vault and saves with its own code
        s.upsert(Entry(id = "e-kotlin-after-rust", title = "Written by Kotlin after Rust", password = "interop!"))
        val reopened = VaultStore(f)
        assertTrue(reopened.unlock(pw, sk))
        assertEquals(6, reopened.entries.size)
        assertEquals(
            setOf("e-rust", "e-kotlin-after-rust"),
            reopened.entries.map { it.id }.intersect(setOf("e-rust", "e-kotlin-after-rust")),
        )
        assertEquals("revision kept counting across the language boundary", revAfterRust + 1, JSONObject(f.readText()).getInt("rev"))
    }

    @Test
    fun rustSealedKitOpens() {
        val rs = rustSealed()
        assertTrue(KitCrypto.isKitFile(rs.getString("kit_file")))
        assertEquals(
            rs.getString("kit_expected_text"),
            KitCrypto.open(rs.getString("kit_file"), rs.getString("kit_passphrase").toCharArray()),
        )
    }

    private fun asList(a: JSONArray): List<JSONObject> = (0 until a.length()).map { a.getJSONObject(it) }
}
