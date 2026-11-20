package com.ironvault.app

import android.util.Base64
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.FileOutputStream
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.security.GeneralSecurityException

/**
 * Design:
 *  - A random 256-bit vault key (DEK) encrypts all entries with AES-256-GCM.
 *  - The DEK is wrapped by a key derived from the master password (Argon2id) MIXED with a
 *    random Secret Key that lives only on your devices / emergency kit, never in the file.
 *  - Optionally the DEK is ALSO wrapped by a hardware Keystore key that needs a strong biometric.
 *  - Changing the master password creates a brand-new DEK and re-encrypts everything.
 *  - Only ciphertext is ever written to disk.
 */
class VaultStore(private val file: File) {
    private var header: JSONObject? = null
    private var dek: ByteArray? = null

    var entries: MutableList<Entry> = mutableListOf()
        private set

    init {
        header = try {
            if (file.exists()) JSONObject(file.readText()) else null
        } catch (e: Exception) {
            null
        }
    }

    fun fileExists(): Boolean = file.exists()
    fun isUnlocked(): Boolean = dek != null

    /** True for vaults that need a Secret Key (all new vaults). Older vaults return false. */
    fun usesSecretKey(): Boolean = header?.optInt("sk", 0) == 1

    private fun b64(b: ByteArray): String = Base64.encodeToString(b, Base64.NO_WRAP)
    private fun b64d(s: String): ByteArray = Base64.decode(s, Base64.NO_WRAP)

    private val aadData = "ironvault:v1:data".toByteArray()

    private fun aadWrap(m: Int, t: Int, p: Int, sk: Boolean): ByteArray =
        if (sk) "ironvault:v2:wrap:$m:$t:$p:sk".toByteArray()
        else "ironvault:v1:wrap:$m:$t:$p".toByteArray()

    private fun readParams(h: JSONObject): Triple<Int, Int, Int> {
        val m = h.getInt("m")
        val t = h.getInt("t")
        val p = h.getInt("p")
        require(m in 8192..262144 && t in 1..10 && p in 1..8) { "Unsupported vault parameters" }
        return Triple(m, t, p)
    }

    private fun deriveKek(
        password: CharArray, salt: ByteArray, m: Int, t: Int, p: Int, secretKey: ByteArray?
    ): ByteArray {
        val base = VaultCrypto.deriveKey(password, salt, m, t, p)
        if (secretKey == null) return base
        val mixed = VaultCrypto.mix(base, secretKey)
        base.fill(0)
        return mixed
    }

    fun create(password: CharArray, secretKey: ByteArray) {
        val salt = VaultCrypto.randomBytes(16)
        val m = VaultCrypto.ARGON_MEM_KIB
        val t = VaultCrypto.ARGON_ITER
        val p = VaultCrypto.ARGON_PAR
        val kek = deriveKek(password, salt, m, t, p, secretKey)
        val newDek = VaultCrypto.randomBytes(32)
        val wrap = VaultCrypto.seal(kek, newDek, aadWrap(m, t, p, true))
        kek.fill(0)
        header = JSONObject()
            .put("v", 2)
            .put("sk", 1)
            .put("salt", b64(salt))
            .put("m", m)
            .put("t", t)
            .put("p", p)
            .put("wrap", b64(wrap))
        dek = newDek
        entries = mutableListOf()
        save()
    }

    /** Returns false for a wrong password / Secret Key. Throws if the vault file is unreadable. */
    fun unlock(password: CharArray, secretKey: ByteArray?): Boolean {
        val h = header ?: throw IllegalStateException("The vault file is damaged or unreadable")
        val (m, t, p) = readParams(h)
        val useSk = usesSecretKey()
        if (useSk && secretKey == null) return false
        val kek = deriveKek(password, b64d(h.getString("salt")), m, t, p, if (useSk) secretKey else null)
        return try {
            val d = VaultCrypto.open(kek, b64d(h.getString("wrap")), aadWrap(m, t, p, useSk))
            loadData(d)
        } catch (e: GeneralSecurityException) {
            false
        } finally {
            kek.fill(0)
        }
    }

    /** Used by biometric unlock. The array passed in is kept as the vault key. */
    fun unlockWithDek(d: ByteArray): Boolean = try {
        loadData(d)
    } catch (e: GeneralSecurityException) {
        false
    }

    private fun loadData(d: ByteArray): Boolean {
        val h = header ?: return false
        val list = mutableListOf<Entry>()
        if (h.has("data")) {
            val plain = VaultCrypto.open(d, b64d(h.getString("data")), aadData)
            val arr = JSONArray(String(plain, Charsets.UTF_8))
            for (i in 0 until arr.length()) list.add(Entry.fromJson(arr.getJSONObject(i)))
            plain.fill(0)
        }
        dek = d
        entries = list
        return true
    }

    fun lock() {
        dek?.fill(0)
        dek = null
        entries = mutableListOf()
    }

    fun dekCopy(): ByteArray = (dek ?: throw IllegalStateException("locked")).copyOf()

    fun upsert(e: Entry) {
        val i = entries.indexOfFirst { it.id == e.id }
        if (i >= 0) entries[i] = e else entries.add(e)
        save()
    }

    fun remove(id: String) {
        entries.removeAll { it.id == id }
        save()
    }

    fun save() {
        val d = dek ?: throw IllegalStateException("locked")
        val h = header ?: throw IllegalStateException("no header")
        val arr = JSONArray()
        entries.forEach { arr.put(it.toJson()) }
        val plain = arr.toString().toByteArray(Charsets.UTF_8)
        h.put("data", b64(VaultCrypto.seal(d, plain, aadData)))
        plain.fill(0)
        writeHeader()
    }

    private fun writeHeader() {
        val bytes = (header ?: return).toString().toByteArray(Charsets.UTF_8)
        val tmp = File(file.path + ".tmp")
        FileOutputStream(tmp).use {
            it.write(bytes)
            it.fd.sync()
        }
        Files.move(
            tmp.toPath(), file.toPath(),
            StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING
        )
    }

    /**
     * Sets a new master password AND rotates the vault key:
     * a brand-new random key is created, all entries are re-encrypted with it, and the old
     * biometric wrapping (which held the OLD key) is removed. Also upgrades older vaults to use a Secret Key.
     */
    fun changePassword(newPw: CharArray, secretKey: ByteArray) {
        val oldDek = dek ?: throw IllegalStateException("locked")
        val h = header ?: throw IllegalStateException("no header")
        val newDek = VaultCrypto.randomBytes(32)
        val salt = VaultCrypto.randomBytes(16)
        val m = VaultCrypto.ARGON_MEM_KIB
        val t = VaultCrypto.ARGON_ITER
        val p = VaultCrypto.ARGON_PAR
        val kek = deriveKek(newPw, salt, m, t, p, secretKey)
        h.put("v", 2).put("sk", 1)
        h.put("salt", b64(salt)).put("m", m).put("t", t).put("p", p)
        h.put("wrap", b64(VaultCrypto.seal(kek, newDek, aadWrap(m, t, p, true))))
        kek.fill(0)
        h.remove("bio")
        h.remove("bioIv")
        oldDek.fill(0)
        dek = newDek
        save() // re-encrypts every entry with the NEW key and writes the file in one atomic step
    }

    // ---- biometric wrapping ----
    private fun field(name: String): ByteArray? =
        header?.optString(name, "")?.takeIf { it.isNotEmpty() }?.let { b64d(it) }

    fun hasBio(): Boolean = header?.has("bio") == true
    fun bioBlob(): ByteArray? = field("bio")
    fun bioIv(): ByteArray? = field("bioIv")

    fun setBio(ct: ByteArray, iv: ByteArray) {
        val h = header ?: return
        h.put("bio", b64(ct)).put("bioIv", b64(iv))
        writeHeader()
    }

    fun clearBio() {
        val h = header ?: return
        h.remove("bio")
        h.remove("bioIv")
        writeHeader()
    }

    // ---- backup / restore (the backup is the already-encrypted vault, minus the device-bound biometric part) ----
    fun exportBytes(): ByteArray {
        val h = JSONObject((header ?: throw IllegalStateException("no vault")).toString())
        h.remove("bio")
        h.remove("bioIv")
        return h.toString().toByteArray(Charsets.UTF_8)
    }

    fun importBytes(bytes: ByteArray) {
        val h = JSONObject(String(bytes, Charsets.UTF_8))
        readParams(h)
        b64d(h.getString("salt"))
        b64d(h.getString("wrap"))
        require(h.has("data")) { "Not a vault backup" }
        h.remove("bio")
        h.remove("bioIv")
        lock()
        header = h
        writeHeader()
    }

    fun erase() {
        lock()
        header = null
        file.delete()
        File(file.path + ".tmp").delete()
    }
}
