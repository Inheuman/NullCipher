package com.ironvault.app

import com.ironvault.core.CoreVault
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
 *  - Optionally the DEK is ALSO wrapped (AES-256-GCM) by a hardware Keystore key that needs a
 *    strong biometric; that wrap is bound to this specific vault with GCM associated data.
 *  - Changing the master password creates a brand-new DEK and re-encrypts everything.
 *  - "Maximum" mode uses heavier Argon2id settings.
 *  - Only ciphertext is ever written to disk.
 *
 * Native core: when the Rust library is present ([CoreGateway.available]), the vault key AND
 * the decrypted entry list live inside the Rust core (`native/ironvault-core`, CoreVault over
 * UniFFI) in native memory, zeroized on lock/drop - they never sit on the JVM heap. The
 * pure-Kotlin path below remains the golden-vector-tested reference and is used automatically
 * when the native library is missing (unit tests, builds without Rust).
 */
class VaultStore(private val file: File) {

    companion object {
        /** How many previous versions are kept per entry (for the undo/history feature). */
        const val HISTORY_PER_ENTRY = 10
    }

    /** How many previous versions are kept per entry (for the undo/history feature). */
    val historyPerEntry = HISTORY_PER_ENTRY

    /** Days before a trashed entry is purged for real (0 = keep until emptied manually). */
    var trashDays: Int = 30

    private var header: JSONObject? = null

    // ---- native mode state (mutually exclusive with [dek]) ----
    private var core: CoreVault? = null
    private var nativeUnlocked = false

    // ---- Kotlin reference mode state ----
    private var dek: ByteArray? = null

    private val native: Boolean
        get() = core != null

    /** "native" | "kotlin" - which implementation currently backs this store. */
    val backend: String
        get() = if (native) "native" else "kotlin"

    var entries: MutableList<Entry> = mutableListOf()
        private set

    init {
        if (CoreGateway.available) {
            core = try {
                if (file.exists()) CoreVault.fromFile(file.readText()) else null
            } catch (e: Exception) {
                // damaged / unsupported header: behave exactly like the Kotlin path would
                null
            }
        }
        if (core == null) {
            header = try {
                if (file.exists()) JSONObject(file.readText()) else null
            } catch (e: Exception) {
                null
            }
        }
    }

    fun fileExists(): Boolean = file.exists()
    fun isUnlocked(): Boolean = if (native) nativeUnlocked else dek != null

    /** True for vaults that need a Secret Key (all new vaults). Older vaults return false. */
    fun usesSecretKey(): Boolean =
        if (native) core?.usesSecretKey() ?: false else header?.optInt("sk", 0) == 1

    /** True when the vault uses the heavier "Maximum" Argon2id settings. */
    fun isMaximum(): Boolean =
        if (native) core?.isMaximum() ?: false
        else (header?.optInt("m", 0) ?: 0) >= VaultCrypto.MAX_MEM_KIB

    private fun b64(b: ByteArray): String = java.util.Base64.getEncoder().encodeToString(b)
    private fun b64d(s: String): ByteArray = java.util.Base64.getDecoder().decode(s)

    // ============================== Kotlin reference path ==============================
    // (mirrored 1:1 by native/ironvault-core/src/vault.rs - keep both in sync)

    private val aadDataLegacy = "ironvault:v1:data".toByteArray()
    private val aadBioPrefix = "ironvault:v2:bio:".toByteArray()

    // Version-3 contexts bind the encrypted data to this vault's ID and a revision counter,
    // so a data blob (or a whole older file) can't be swapped in from somewhere else.
    private fun aadDataV3(vid: String, rev: Int): ByteArray =
        "ironvault:v3:data:$vid:$rev".toByteArray()

    private fun aadWrapV3(m: Int, t: Int, p: Int, vid: String): ByteArray =
        "ironvault:v3:wrap:$m:$t:$p:sk:$vid".toByteArray()

    private fun aadWrapLegacy(m: Int, t: Int, p: Int, sk: Boolean): ByteArray =
        if (sk) "ironvault:v2:wrap:$m:$t:$p:sk".toByteArray()
        else "ironvault:v1:wrap:$m:$t:$p".toByteArray()

    /** Which wrap context to use for THIS header's key-wrap blob. */
    private fun wrapAad(h: JSONObject, m: Int, t: Int, p: Int, sk: Boolean): ByteArray =
        if (h.optInt("wv", 1) >= 3) aadWrapV3(m, t, p, vaultIdOrEmpty(h))
        else aadWrapLegacy(m, t, p, sk)

    private fun vaultIdOrEmpty(h: JSONObject): String {
        val id = h.optString("vid", "")
        if (id.isEmpty()) throw GeneralSecurityException("vault id missing")
        return id
    }

    /** The vault ID (random 16 bytes, created with the vault). Older vaults may not have one yet. */
    fun vaultId(): String? =
        if (native) core?.vaultId() else header?.optString("vid", "")?.takeIf { it.isNotEmpty() }

    /** How many times the encrypted data has been re-written; used to detect rolled-back files. */
    fun revision(): Int =
        if (native) (core?.revision() ?: 0L).toInt() else header?.optInt("rev", 0) ?: 0

    private fun ensureVaultId(h: JSONObject): String {
        val existing = h.optString("vid", "")
        if (existing.isNotEmpty()) return existing
        val id = b64(VaultCrypto.randomBytes(16))
        h.put("vid", id)
        return id
    }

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
        val vid = b64(VaultCrypto.randomBytes(16))
        val wrap = VaultCrypto.seal(kek, newDek, aadWrapV3(m, t, p, vid))
        kek.fill(0)
        header = JSONObject()
            .put("v", 2)
            .put("sk", 1)
            .put("vid", vid)
            .put("wv", 3)
            .put("rev", 0)
            .put("salt", b64(salt))
            .put("m", m)
            .put("t", t)
            .put("p", p)
            .put("wrap", b64(wrap))
        entries = mutableListOf()
        if (native) {
            // The freshly generated vault key briefly exists on the JVM here (the Rust
            // core has no create() - creation reuses the Kotlin reference envelope code).
            // It is handed to the core and wiped immediately; every later unlock keeps the
            // key and the decrypted entries inside Rust memory only.
            writeText(headerText())
            header = null
            val adopted = try {
                val cv = CoreVault.fromFile(file.readText())
                val ok = cv.unlockWithDek(newDek)
                if (ok) cv else {
                    cv.close()
                    throw GeneralSecurityException("native core rejected the new vault key")
                }
            } finally {
                newDek.fill(0)
            }
            core = adopted
            nativeUnlocked = true
        } else {
            dek = newDek
            save()
        }
    }

    /** Returns false for a wrong password / Secret Key. Throws if the vault file is unreadable. */
    fun unlock(password: CharArray, secretKey: ByteArray?): Boolean {
        if (native) {
            val cv = core ?: return false
            val ok = try {
                cv.unlock(String(password), secretKey)
            } catch (e: Exception) {
                if (e is IllegalStateException) throw e
                throw IllegalStateException("The vault file is damaged or unreadable", e)
            }
            if (!ok) return false
            nativeUnlocked = true
            loadEntriesFromCore()
            return true
        }
        val h = header ?: throw IllegalStateException("The vault file is damaged or unreadable")
        val (m, t, p) = readParams(h)
        val useSk = usesSecretKey()
        if (useSk && secretKey == null) return false
        val kek = deriveKek(password, b64d(h.getString("salt")), m, t, p, if (useSk) secretKey else null)
        return try {
            val d = VaultCrypto.open(kek, b64d(h.getString("wrap")), wrapAad(h, m, t, p, useSk))
            loadData(d)
        } catch (e: GeneralSecurityException) {
            false
        } finally {
            kek.fill(0)
        }
    }

    /**
     * Verifies a master password WITHOUT unlocking (used to re-confirm sensitive actions).
     * Needs the Secret Key when the vault uses one, so it only works while the vault is open.
     */
    fun verifyPassword(password: CharArray, secretKey: ByteArray?): Boolean {
        if (native) {
            val cv = core ?: return false
            return try {
                cv.verifyPassword(String(password), secretKey)
            } catch (e: Exception) {
                false
            }
        }
        val h = header ?: throw IllegalStateException("no vault")
        val (m, t, p) = readParams(h)
        val useSk = usesSecretKey()
        if (useSk && secretKey == null) return false
        val kek = deriveKek(password, b64d(h.getString("salt")), m, t, p, if (useSk) secretKey else null)
        return try {
            VaultCrypto.open(kek, b64d(h.getString("wrap")), wrapAad(h, m, t, p, useSk))
            true
        } catch (e: GeneralSecurityException) {
            false
        } finally {
            kek.fill(0)
        }
    }

    /** Used by biometric unlock. The array passed in is kept as the vault key. */
    fun unlockWithDek(d: ByteArray): Boolean {
        return try {
            if (native) {
                val cv = core ?: return false
                if (!cv.unlockWithDek(d)) return false
                nativeUnlocked = true
                loadEntriesFromCore()
                true
            } else {
                loadData(d)
            }
        } catch (e: GeneralSecurityException) {
            false
        }
    }

    /** Parses the entry list held inside the native core into Kotlin [Entry]s for the UI. */
    private fun loadEntriesFromCore() {
        val json = core!!.entriesJson()
        val arr = JSONArray(json)
        val list = mutableListOf<Entry>()
        for (i in 0 until arr.length()) list.add(Entry.fromJson(arr.getJSONObject(i)))
        entries = list
    }

    private fun loadData(d: ByteArray): Boolean {
        val h = header ?: return false
        val list = mutableListOf<Entry>()
        if (h.has("data")) {
            // data blobs written before the vault-id binding used a fixed context; everything
            // written from version 1.5 on is bound to vid + revision
            val plain = if (h.optInt("dv", 1) >= 3) {
                if (h.optString("vid", "").isEmpty()) return false
                VaultCrypto.open(d, b64d(h.getString("data")), aadDataV3(h.getString("vid"), h.optInt("rev", 0)))
            } else {
                VaultCrypto.open(d, b64d(h.getString("data")), aadDataLegacy)
            }
            val arr = JSONArray(String(plain, Charsets.UTF_8))
            for (i in 0 until arr.length()) list.add(Entry.fromJson(arr.getJSONObject(i)))
            plain.fill(0)
        }
        dek = d
        entries = list
        return true
    }

    fun lock() {
        if (native) {
            core?.lock()
            nativeUnlocked = false
        } else {
            dek?.fill(0)
            dek = null
        }
        entries = mutableListOf()
    }

    fun dekCopy(): ByteArray =
        if (native) core?.dekCopy() ?: throw IllegalStateException("locked")
        else (dek ?: throw IllegalStateException("locked")).copyOf()

    fun upsert(e: Entry) {
        val i = entries.indexOfFirst { it.id == e.id }
        if (i >= 0) {
            // keep the previously stored versions so a bad edit can be undone
            // (the caller may hand back an entry without its history; the stored one wins)
            val old = entries[i]
            val snapshot = HistoryItem.of(old, System.currentTimeMillis())
            entries[i] = e.copy(history = (listOf(snapshot) + old.history).take(historyPerEntry))
        } else {
            entries.add(e)
        }
        save()
    }

    /** Rolls an entry back to one of its stored previous versions. The current version is kept in history. */
    fun restoreHistory(id: String, time: Long): Boolean {
        val i = entries.indexOfFirst { it.id == id }
        if (i < 0) return false
        val cur = entries[i]
        val item = cur.history.firstOrNull { it.time == time } ?: return false
        val restored = cur.copy(
            kind = item.kind,
            title = item.title,
            username = item.username,
            password = item.password,
            url = item.url,
            urls = item.urls,
            appLinks = item.appLinks,
            customFields = item.customFields,
            tags = item.tags,
            folder = item.folder,
            favourite = item.favourite,
            notes = item.notes,
            totpSecret = item.totpSecret,
            totpDigits = item.totpDigits,
            totpPeriod = item.totpPeriod,
            totpAlgo = item.totpAlgo,
            pwUpdated = item.pwUpdated,
            gen = item.gen,
            passkey = item.passkey,
            history = (listOf(HistoryItem.of(cur, System.currentTimeMillis())) +
                cur.history.filterNot { it.time == time }).take(historyPerEntry),
        )
        entries[i] = restored
        save()
        return true
    }

    /** Deletes ALL stored previous versions of an entry, without snapshotting the current one. */
    fun clearHistory(id: String): Boolean {
        val i = entries.indexOfFirst { it.id == id }
        if (i < 0) return false
        if (entries[i].history.isEmpty()) return true
        entries[i] = entries[i].copy(history = emptyList())
        save()
        return true
    }

    // ------------------------------ trash / recycle bin ------------------------------

    /** Moves an entry to the trash (recoverable). Real deletion happens via [purge]. */
    fun trash(id: String): Boolean {
        val i = entries.indexOfFirst { it.id == id }
        if (i < 0 || entries[i].isTrashed) return false
        entries[i] = entries[i].copy(trashedAt = System.currentTimeMillis())
        save()
        return true
    }

    /** Brings an entry back from the trash. */
    fun restoreFromTrash(id: String): Boolean {
        val i = entries.indexOfFirst { it.id == id }
        if (i < 0) return false
        entries[i] = entries[i].copy(trashedAt = 0L)
        save()
        return true
    }

    /** PERMANENTLY deletes the given ids (and their history). No undo. */
    fun purge(ids: List<String>): Int {
        if (ids.isEmpty()) return 0
        val before = entries.size
        entries.removeAll { it.id in ids }
        val n = before - entries.size
        if (n > 0) save()
        return n
    }

    /** PERMANENTLY removes one entry (and its history). For recoverable deletion use [trash]. */
    fun remove(id: String) {
        entries.removeAll { it.id == id }
        save()
    }

    /** PERMANENTLY deletes everything currently in the trash. Returns how many were removed. */
    fun emptyTrash(): Int = purge(entries.filter { it.isTrashed }.map { it.id })

    /**
     * Purges trashed entries older than [trashDays] (0 = never auto-purge).
     * Called after unlock. Returns how many were removed.
     */
    fun autoPurgeTrash(): Int {
        if (trashDays <= 0) return 0
        val cutoff = System.currentTimeMillis() - trashDays.toLong() * 86_400_000L
        val gone = entries.filter { it.isTrashed && it.trashedAt < cutoff }.map { it.id }
        return purge(gone)
    }

    /**
     * Adds imported entries in ONE save (no per-entry history snapshots, no
     * password-timestamp logic - that is the caller's job). Used by CSV import.
     */
    fun addImported(newEntries: List<Entry>) {
        if (newEntries.isEmpty()) return
        entries.addAll(newEntries)
        save()
    }

    /** Called after every successful save - the app keeps its anti-rollback bookkeeping in sync here. */
    var afterSave: (() -> Unit)? = null

    private fun headerText(): String = (header ?: throw IllegalStateException("no header")).toString()

    fun save() {
        val arr = JSONArray()
        entries.forEach { arr.put(it.toJson()) }
        val json = arr.toString()
        if (native) {
            val cv = core ?: throw IllegalStateException("locked")
            if (!nativeUnlocked) throw IllegalStateException("locked")
            cv.setEntriesJson(json)
            writeText(cv.sealFile())
        } else {
            val d = dek ?: throw IllegalStateException("locked")
            val h = header ?: throw IllegalStateException("no header")
            val vid = ensureVaultId(h)
            val rev = h.optInt("rev", 0) + 1
            h.put("rev", rev).put("dv", 3)
            val plain = json.toByteArray(Charsets.UTF_8)
            h.put("data", b64(VaultCrypto.seal(d, plain, aadDataV3(vid, rev))))
            plain.fill(0)
            writeText(headerText())
        }
        afterSave?.invoke()
    }

    private fun writeText(text: String) {
        val tmp = File(file.path + ".tmp")
        FileOutputStream(tmp).use {
            it.write(text.toByteArray(Charsets.UTF_8))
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
        if (native) {
            val cv = core ?: throw IllegalStateException("locked")
            val text = cv.changePassword(String(newPw), secretKey, maximum)
            writeText(text)
            return
        }
        val oldDek = dek ?: throw IllegalStateException("locked")
        val h = header ?: throw IllegalStateException("no header")
        val newDek = VaultCrypto.randomBytes(32)
        val salt = VaultCrypto.randomBytes(16)
        val (m, t, p) = paramsFor(maximum)
        val vid = ensureVaultId(h)
        val kek = deriveKek(newPw, salt, m, t, p, secretKey)
        h.put("v", 2).put("sk", 1).put("wv", 3)
        h.put("salt", b64(salt)).put("m", m).put("t", t).put("p", p)
        h.put("wrap", b64(VaultCrypto.seal(kek, newDek, aadWrapV3(m, t, p, vid))))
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
        if (native) {
            val cv = core ?: return false
            val text = cv.changeStrength(String(password), secretKey, maximum) ?: return false
            writeText(text)
            return true
        }
        val d = dek ?: throw IllegalStateException("locked")
        val h = header ?: throw IllegalStateException("no header")
        val (m0, t0, p0) = readParams(h)
        val useSk = usesSecretKey()
        if (useSk && secretKey == null) return false
        val sk = if (useSk) secretKey else null

        // 1) check the password against the CURRENT settings
        val oldKek = deriveKek(password, b64d(h.getString("salt")), m0, t0, p0, sk)
        try {
            VaultCrypto.open(oldKek, b64d(h.getString("wrap")), wrapAad(h, m0, t0, p0, useSk))
        } catch (e: GeneralSecurityException) {
            return false
        } finally {
            oldKek.fill(0)
        }

        // 2) wrap the same vault key again under the NEW settings (fresh salt) and upgrade
        //    the wrap to the vault-id-bound v3 context
        val salt = VaultCrypto.randomBytes(16)
        val (m, t, p) = paramsFor(maximum)
        val vid = ensureVaultId(h)
        val kek = deriveKek(password, salt, m, t, p, sk)
        h.put("wv", 3)
        h.put("salt", b64(salt)).put("m", m).put("t", t).put("p", p)
        h.put("wrap", b64(VaultCrypto.seal(kek, d, aadWrapV3(m, t, p, vid))))
        kek.fill(0)
        writeText(headerText())
        return true
    }

    // ------------------------------ biometric wrapping ------------------------------

    private fun field(name: String): ByteArray? =
        header?.optString(name, "")?.takeIf { it.isNotEmpty() }?.let { b64d(it) }

    fun hasBio(): Boolean = if (native) core?.hasBio() ?: false else header?.has("bio") == true

    fun bioBlob(): ByteArray? =
        if (native) core?.bioBlob() else field("bio")

    fun bioIv(): ByteArray? =
        if (native) core?.bioIv() else field("bioIv")

    /** GCM context that ties a biometric wrap to THIS vault. Creates the vault id if an older vault lacks one. */
    fun bioAadForWrap(): ByteArray {
        if (native) {
            val cv = core ?: throw IllegalStateException("no vault")
            return cv.bioAadForWrap()
        }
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
        if (native) {
            val cv = core ?: return null
            return cv.bioAadForUnwrap()
        }
        val h = header ?: return null
        if (h.optInt("bioV", 1) < 2) return null
        val existing = h.optString("vid", "")
        if (existing.isEmpty()) return null
        return aadBioPrefix + b64d(existing)
    }

    fun setBio(ct: ByteArray, iv: ByteArray) {
        if (native) {
            val cv = core ?: return
            writeText(cv.setBio(ct, iv))
            return
        }
        val h = header ?: return
        h.put("bio", b64(ct)).put("bioIv", b64(iv)).put("bioV", 2)
        writeText(headerText())
    }

    fun clearBio() {
        if (native) {
            val cv = core ?: return
            writeText(cv.clearBio())
            return
        }
        val h = header ?: return
        dropBio(h)
        writeText(headerText())
    }

    // ------------------------------ backup / restore ------------------------------
    // (the backup is the already-encrypted vault, minus the device-bound biometric part)

    fun exportBytes(): ByteArray =
        if (native) {
            val cv = core ?: throw IllegalStateException("no vault")
            cv.exportBytes().toByteArray(Charsets.UTF_8)
        } else {
            val h = JSONObject(headerText())
            dropBio(h)
            h.toString().toByteArray(Charsets.UTF_8)
        }

    fun importBytes(bytes: ByteArray) {
        val text = String(bytes, Charsets.UTF_8)
        if (native) {
            val cv = core ?: throw IllegalStateException("no vault")
            writeText(cv.importBytes(text))
            nativeUnlocked = false
            entries = mutableListOf()
            return
        }
        val h = JSONObject(text)
        readParams(h)
        b64d(h.getString("salt"))
        b64d(h.getString("wrap"))
        require(h.has("data")) { "Not a vault backup" }
        dropBio(h)
        lock()
        header = h
        writeText(headerText())
    }

    fun erase() {
        lock()
        val cv = core
        core = null
        header = null
        try {
            cv?.close()
        } catch (e: Exception) {
            // already gone
        }
        file.delete()
        File(file.path + ".tmp").delete()
    }
}
