package com.ironvault.app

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
 *  - Optionally the DEK is ALSO wrapped (AES-256-GCM) by a hardware Keystore key that needs a strong
 *    biometric; that wrap is bound to this specific vault with GCM associated data.
 *  - Changing the master password creates a brand-new DEK and re-encrypts everything.
 *  - "Maximum" mode uses heavier Argon2id settings.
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

    /** True when the vault uses the heavier "Maximum" Argon2id settings. */
    fun isMaximum(): Boolean = (header?.optInt("m", 0) ?: 0) >= VaultCrypto.MAX_MEM_KIB

    private fun b64(b: ByteArray): String = java.util.Base64.getEncoder().encodeToString(b)
    private fun b64d(s: String): ByteArray = java.util.Base64.getDecoder().decode(s)

    private val aadData = "ironvault:v1:data".toByteArray()
    private val aadBioPrefix = "ironvault:v2:bio:".toByteArray()

    private fun aadWrap(m: Int, t: Int, p: Int, sk: Boolean): ByteArray =
        if (sk) "ironvault:v2:wrap:$m:$t:$p:sk".toByteArray()
        else "ironvault:v1:wrap:$m:$t:$p".toByteArray()

    private fun paramsFor(maximum: Boolean): Triple<Int, Int, Int> =
        if (maximum) Triple(VaultCrypto.MAX_MEM_KIB, VaultCrypto.MAX_ITER, VaultCrypto.MAX_PAR)
        else Triple(VaultCrypto.ARGON_MEM_KIB, VaultCrypto.ARGON_ITER, VaultCrypto.ARGON_PAR)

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

    private fun dropBio(h: JSONObject) {
        h.remove("bio")
        h.remove("bioIv")
        h.remove("bioV")
    }

    fun create(password: CharArray, secretKey: ByteArray, maximum: Boolean = false) {
        val salt = VaultCrypto.randomBytes(16)
        val (m, t, p) = paramsFor(maximum)
        val kek = deriveKek(password, salt, m, t, p, secretKey)
        val newDek = VaultCrypto.randomBytes(32)
        val wrap = VaultCrypto.seal(kek, newDek, aadWrap(m, t, p, true))
        kek.fill(0)
        header = JSONObject()
            .put("v", 2)
            .put("sk", 1)
            .put("vid", b64(VaultCrypto.randomBytes(16)))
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
     * Keeps the current Argon2 strength unless told otherwise.
     */
    fun changePassword(newPw: CharArray, secretKey: ByteArray, maximum: Boolean = isMaximum()) {
        val oldDek = dek ?: throw IllegalStateException("locked")
        val h = header ?: throw IllegalStateException("no header")
        val newDek = VaultCrypto.randomBytes(32)
        val salt = VaultCrypto.randomBytes(16)
        val (m, t, p) = paramsFor(maximum)
        val kek = deriveKek(newPw, salt, m, t, p, secretKey)
        h.put("v", 2).put("sk", 1)
        h.put("salt", b64(salt)).put("m", m).put("t", t).put("p", p)
        h.put("wrap", b64(VaultCrypto.seal(kek, newDek, aadWrap(m, t, p, true))))
        kek.fill(0)
        dropBio(h)
        oldDek.fill(0)
        dek = newDek
        save() // re-encrypts every entry with the NEW key and writes the file in one atomic step
    }

    /**
     * Switches between standard and Maximum Argon2 settings. Needs the master password (we never keep it).
     * The vault key and the biometric wrap stay the same. Returns false if the password is wrong.
     */
    fun changeStrength(password: CharArray, secretKey: ByteArray?, maximum: Boolean): Boolean {
        val d = dek ?: throw IllegalStateException("locked")
        val h = header ?: throw IllegalStateException("no header")
        val (m0, t0, p0) = readParams(h)
        val useSk = usesSecretKey()
        if (useSk && secretKey == null) return false
        val sk = if (useSk) secretKey else null

        // 1) check the password against the CURRENT settings
        val oldKek = deriveKek(password, b64d(h.getString("salt")), m0, t0, p0, sk)
        try {
            VaultCrypto.open(oldKek, b64d(h.getString("wrap")), aadWrap(m0, t0, p0, useSk))
        } catch (e: GeneralSecurityException) {
            return false
        } finally {
            oldKek.fill(0)
        }

        // 2) wrap the same vault key again under the NEW settings (fresh salt)
        val salt = VaultCrypto.randomBytes(16)
        val (m, t, p) = paramsFor(maximum)
        val kek = deriveKek(password, salt, m, t, p, sk)
        h.put("salt", b64(salt)).put("m", m).put("t", t).put("p", p)
        h.put("wrap", b64(VaultCrypto.seal(kek, d, aadWrap(m, t, p, useSk))))
        kek.fill(0)
        writeHeader()
        return true
    }

    // ---- biometric wrapping ----
    private fun field(name: String): ByteArray? =
        header?.optString(name, "")?.takeIf { it.isNotEmpty() }?.let { b64d(it) }

    fun hasBio(): Boolean = header?.has("bio") == true
    fun bioBlob(): ByteArray? = field("bio")
    fun bioIv(): ByteArray? = field("bioIv")

    /** GCM context that ties a biometric wrap to THIS vault. Creates the vault id if an older vault lacks one. */
    fun bioAadForWrap(): ByteArray {
        val h = header ?: throw IllegalStateException("no vault")
        val existing = h.optString("vid", "")
        val id = if (existing.isNotEmpty()) {
            b64d(existing)
        } else {
            VaultCrypto.randomBytes(16).also { h.put("vid", b64(it)) }
        }
        return aadBioPrefix + id
    }

    /** The context to use when opening the biometric wrap, or null for older wraps made without one. */
    fun bioAadForUnwrap(): ByteArray? {
        val h = header ?: return null
        if (h.optInt("bioV", 1) < 2) return null
        val existing = h.optString("vid", "")
        if (existing.isEmpty()) return null
        return aadBioPrefix + b64d(existing)
    }

    fun setBio(ct: ByteArray, iv: ByteArray) {
        val h = header ?: return
        h.put("bio", b64(ct)).put("bioIv", b64(iv)).put("bioV", 2)
        writeHeader()
    }

    fun clearBio() {
        val h = header ?: return
        dropBio(h)
        writeHeader()
    }

    // ---- backup / restore (the backup is the already-encrypted vault, minus the device-bound biometric part) ----
    fun exportBytes(): ByteArray {
        val h = JSONObject((header ?: throw IllegalStateException("no vault")).toString())
        dropBio(h)
        return h.toString().toByteArray(Charsets.UTF_8)
    }

    fun importBytes(bytes: ByteArray) {
        val h = JSONObject(String(bytes, Charsets.UTF_8))
        readParams(h)
        b64d(h.getString("salt"))
        b64d(h.getString("wrap"))
        require(h.has("data")) { "Not a vault backup" }
        dropBio(h)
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
