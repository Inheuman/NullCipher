package com.ironvault.app

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File

/**
 * Kotlin-side behaviour for the storage-padded vault format and the native-mode
 * metadata markers. The Rust core writes the padded blobs (4-byte big-endian real
 * length + JSON array + random filler, bucket-sized so the file size hides the
 * entry count) and the secret-stripped metadata copies with `pwSet` / `totpSet` /
 * `masked` markers; this test pins the half the JVM can exercise without the
 * native core: reading padded blobs + round-tripping the markers.
 */
class StoragePaddingAndMarkersTest {

    @get:Rule
    val tmp = TemporaryFolder()

    private val pw = "padded vault test password".toCharArray()
    private val sk = ByteArray(20) { (it * 7 + 3).toByte() }
    private val m = VaultCrypto.ARGON_MEM_KIB
    private val t = VaultCrypto.ARGON_ITER
    private val p = VaultCrypto.ARGON_PAR

    private fun b64(b: ByteArray): String = java.util.Base64.getEncoder().encodeToString(b)

    /** Builds a v2/sk vault file whose data plaintext is PADDED like the Rust core writes it. */
    private fun paddedVaultFile(f: File, entriesJson: String, noise: ByteArray) {
        val salt = VaultCrypto.randomBytes(16)
        val dek = VaultCrypto.randomBytes(32)
        val vid = b64(VaultCrypto.randomBytes(16))
        val kek = VaultCrypto.mix(VaultCrypto.deriveKey(pw, salt, m, t, p), sk)
        val wrap = VaultCrypto.seal(kek, dek, "ironvault:v3:wrap:$m:$t:$p:sk:$vid".toByteArray())
        val plain = entriesJson.toByteArray(Charsets.UTF_8)
        val padded = ByteArray(4 + plain.size + noise.size)
        padded[0] = ((plain.size ushr 24) and 0xFF).toByte()
        padded[1] = ((plain.size ushr 16) and 0xFF).toByte()
        padded[2] = ((plain.size ushr 8) and 0xFF).toByte()
        padded[3] = (plain.size and 0xFF).toByte()
        System.arraycopy(plain, 0, padded, 4, plain.size)
        System.arraycopy(noise, 0, padded, 4 + plain.size, noise.size)
        val data = VaultCrypto.seal(dek, padded, "ironvault:v3:data:$vid:1".toByteArray())
        val header = JSONObject()
            .put("v", 2)
            .put("sk", 1)
            .put("vid", vid)
            .put("wv", 3)
            .put("rev", 1)
            .put("salt", b64(salt))
            .put("m", m)
            .put("t", t)
            .put("p", p)
            .put("wrap", b64(wrap))
            .put("dv", 3)
            .put("data", b64(data))
        f.writeText(header.toString())
    }

    @Test
    fun kotlinReaderOpensRustStylePaddedBlobs() {
        val f = File(tmp.root, "vault.json")
        val entries = JSONArray()
            .put(
                JSONObject()
                    .put("id", "e1")
                    .put("title", "Padded entry")
                    .put("username", "u@x.io")
                    .put("password", "pw-in-padded-blob")
                    .put("history", JSONArray())
                    .put("attachments", JSONArray())
            )
        paddedVaultFile(f, entries.toString(), ByteArray(4096) { (it * 31 + 7).toByte() })

        val s = VaultStore(f)
        assertTrue("padded blob must unlock", s.unlock(pw, sk))
        assertEquals(1, s.entries.size)
        assertEquals("Padded entry", s.entries[0].title)
        assertEquals("pw-in-padded-blob", s.entries[0].password)

        // wrong password refused exactly as before
        assertFalse(VaultStore(File(tmp.root, "vault.json")).unlock("wrong".toCharArray(), sk))
    }

    @Test
    fun corruptedPaddingPrefixIsRejected() {
        val f = File(tmp.root, "vault.json")
        // a VALIDLY sealed blob whose length prefix claims 0xF4240 bytes - the GCM tag
        // authenticates, so the rejection must come from the padding-prefix check
        val salt = VaultCrypto.randomBytes(16)
        val dek = VaultCrypto.randomBytes(32)
        val vid = b64(VaultCrypto.randomBytes(16))
        val kek = VaultCrypto.mix(VaultCrypto.deriveKey(pw, salt, m, t, p), sk)
        val wrap = VaultCrypto.seal(kek, dek, "ironvault:v3:wrap:$m:$t:$p:sk:$vid".toByteArray())
        val plain = "[]".toByteArray(Charsets.UTF_8)
        val padded = ByteArray(4 + plain.size)
        padded[0] = 0x0F
        padded[1] = 0x42
        padded[2] = 0x40
        padded[3] = 0x00
        System.arraycopy(plain, 0, padded, 4, plain.size)
        val data = VaultCrypto.seal(dek, padded, "ironvault:v3:data:$vid:1".toByteArray())
        f.writeText(
            JSONObject()
                .put("v", 2)
                .put("sk", 1)
                .put("vid", vid)
                .put("wv", 3)
                .put("rev", 1)
                .put("salt", b64(salt))
                .put("m", m)
                .put("t", t)
                .put("p", p)
                .put("wrap", b64(wrap))
                .put("dv", 3)
                .put("data", b64(data))
                .toString()
        )
        assertFalse(VaultStore(f).unlock(pw, sk))
    }

    @Test
    fun legacyUnpaddedBlobsStillOpen() {
        val f = newVaultViaStore()
        assertTrue(VaultStore(f).unlock(pw, sk))
    }

    private fun newVaultViaStore(): File {
        val f = File(tmp.root, "vault.json")
        val s = VaultStore(f)
        s.create(pw, sk)
        s.upsert(Entry(id = "1", title = "Mail", username = "me", password = "pa55"))
        return f
    }

    @Test
    fun entryMarkersRoundTripAndStaySparse() {
        val clean = Entry(id = "c1", title = "Clean", password = "real-pw")
        val cleanJson = clean.toJson()
        assertFalse("untouched entries never carry markers", cleanJson.has("pwSet"))
        assertFalse(cleanJson.has("totpSet"))
        val back = Entry.fromJson(cleanJson)
        assertFalse(back.pwSet)
        assertTrue(back.hasPassword)
        assertFalse(back.hasTotp)

        val meta = Entry(id = "m1", title = "Meta", password = "", pwSet = true, totpSet = true)
        val metaJson = meta.toJson()
        assertTrue(metaJson.getBoolean("pwSet"))
        assertTrue(metaJson.getBoolean("totpSet"))
        val metaBack = Entry.fromJson(metaJson)
        assertTrue(metaBack.pwSet)
        assertTrue(metaBack.totpSet)
        assertTrue(metaBack.hasPassword)
        assertTrue(metaBack.hasTotp)
        assertEquals("", metaBack.password)
    }

    @Test
    fun customFieldMaskedMarkerRoundTrips() {
        val f = CustomField(id = "f1", label = "Card", value = "", hidden = true, masked = true)
        val json = f.toJson()
        assertTrue(json.getBoolean("masked"))
        assertEquals("", Entry.fromJson(
            JSONObject().put("cfields", JSONArray().put(json))
        ).customFields[0].value)
        // unmasked hidden fields keep no marker
        assertFalse(CustomField(label = "x", hidden = true).toJson().has("masked"))
    }

    @Test
    fun historyMarkersRoundTrip() {
        val h = HistoryItem(time = 5L, password = "", pwSet = true)
        val json = h.toJson()
        assertTrue(json.getBoolean("pwSet"))
        assertTrue(HistoryItem.fromJson(json).pwSet)
        assertFalse(HistoryItem.fromJson(json).totpSet)
    }
}
