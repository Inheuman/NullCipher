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
 * UniFFI) in native memory, zeroized on lock/drop - they never sit on the JVM heap. Creation,
 * unlocking and re-wrapping all happen inside the Rust core; the process additionally disables
 * core dumps + ptrace and keeps the key in an mlock'ed buffer, so it can never hit swap or a
 * core file. The UI reads a SECRET-STRIPPED metadata copy of the entries (markers `pwSet` /
 * `totpSet` / `masked`) and asks the core for ONE field at a time ([revealField]) at the
 * moment it is revealed - passwords are never loaded into the app in bulk. Multi-layer
 * vaults: [createHiddenPartition] adds a second, independent decryption layer - the standard
 * password opens a decoy partition, a second password opens the hidden one. Sealed blobs are
 * padded to fixed size buckets, so the file size reveals a bucket, never the entry count.
 * The pure-Kotlin path below remains the golden-vector-tested reference and is used
 * automatically when the native library is missing (unit tests, builds without Rust).
 */
class VaultStore(private val file: File) {

    companion object {
        /** How many previous versions are kept per entry (for the undo/history feature). */
        const val HISTORY_PER_ENTRY = 10

        /** Best-effort unix checks: regular file, exactly one hard link, no symlink. */
        fun verifyFileIsPlainRegular(f: File) {
            if (!f.exists()) return // first write - nothing to check yet
            try {
                val path = f.toPath()
                if (java.nio.file.Files.isSymbolicLink(path)) {
                    throw GeneralSecurityException("vault file is a symlink")
                }
                if (!java.nio.file.Files.isRegularFile(path, java.nio.file.LinkOption.NOFOLLOW_LINKS)) {
                    throw GeneralSecurityException("vault file is not a regular file")
                }
                val nlink = java.nio.file.Files.getAttribute(
                    path, "unix:nlink", java.nio.file.LinkOption.NOFOLLOW_LINKS
                ) as? Int
                if (nlink != null && nlink > 1) {
                    throw GeneralSecurityException(
                        "vault file has $nlink hard links - refusing to write"
                    )
                }
            } catch (e: UnsupportedOperationException) {
                // filesystem without unix attrs - checks unavailable, not fatal
            }
        }

        /** fsyncs the directory entry (POSIX-faithful atomic writes). Best-effort. */
        fun syncDirectory(dir: File?) {
            if (dir == null) return
            try {
                val fd = android.system.Os.open(dir.absolutePath, android.system.OsConstants.O_RDONLY, 0)
                try {
                    android.system.Os.fsync(fd)
                } finally {
                    android.system.Os.close(fd)
                }
            } catch (e: Exception) {
                // best-effort: older kernels / odd filesystems refuse directory fsync
            }
        }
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
                // rooted-attacker redirect checks BEFORE reading (symlink/hardlink/fifo)
                verifyFileIsPlainRegular(file)
                if (file.exists()) CoreVault.fromFile(file.readText()) else null
            } catch (e: Exception) {
                // damaged / unsupported header: behave exactly like the Kotlin path would
                null
            }
        }
        if (core == null) {
            header = try {
                verifyFileIsPlainRegular(file)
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
        if (CoreGateway.available) {
            // Everything - Argon2id, key generation, the wrap - happens inside the Rust
            // core; neither the master password nor the vault key ever exists on the JVM.
            val pw = password.clone()
            val cv = try {
                CoreVault.createNew(String(pw), secretKey, maximum)
            } finally {
                pw.fill('\u0000')
            }
            core = cv
            nativeUnlocked = true
            writeText(cv.sealFile())
            entries = mutableListOf()
            return
        }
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
        dek = newDek
        save()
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
            val d = openWrapWithCandidates(h, kek, m, t, p, useSk)
                ?: return false
            loadData(d)
        } catch (e: GeneralSecurityException) {
            false
        } finally {
            kek.fill(0)
        }
    }

    /**
     * Native unlock WITH the batch-3 unlock cadence: bumps the in-file unlock
     * counter and - every N unlocks - rotates the vault key. When [UnlockOutcome.rotated]
     * fired, the returned header MUST be persisted immediately and [keysInvalidatedByRotation]
     * is set: the biometric and YubiKey wraps held the PREVIOUS key and have to be
     * re-registered by the caller.
     */
    fun unlockEx(password: CharArray, secretKey: ByteArray?): Boolean {
        if (!native) return unlock(password, secretKey)
        val cv = core ?: return false
        val outcome = try {
            cv.unlockEx(String(password), secretKey)
        } catch (e: Exception) {
            if (e is IllegalStateException) throw e
            throw IllegalStateException("The vault file is damaged or unreadable", e)
        }
        if (!outcome.unlocked) return false
        nativeUnlocked = true
        if (outcome.rotated) {
            outcome.headerJson?.let { writeText(it) }
            keysInvalidatedByRotation = true
        }
        loadEntriesFromCore()
        return true
    }

    /** Set by [unlockEx] when the vault key was rotated (bio / YubiKey wraps stale). */
    var keysInvalidatedByRotation = false

    /** The Rust key-tamper watchdog status: "off" | "ok" | "poisoned". */
    fun integrityStatus(): String =
        if (native) core?.integrityStatus() ?: "off" else "off"

    /** How many epoch rotations the active layer has had. */
    fun epoch(): Int = if (native) (core?.epoch() ?: 0L).toInt() else 0

    /** Recomputes the tamper-evident audit chain (native mode, unlocked). */
    fun auditChainOk(): Boolean? = try {
        if (native) core?.auditVerify()?.ok else null
    } catch (e: Exception) {
        null
    }

    /**
     * Opens the key wrap trying every context this file could have been sealed
     * under, newest first: the layer-bound v5 context, the shared v3 context, the
     * pre-vid legacy contexts. Returns the unwrapped vault key or null (= wrong
     * password for every context).
     */
    private fun openWrapWithCandidates(
        h: JSONObject,
        kek: ByteArray,
        m: Int,
        t: Int,
        p: Int,
        sk: Boolean,
    ): ByteArray? {
        val blob = b64d(h.getString("wrap"))
        val candidates = mutableListOf<ByteArray>()
        val vid = h.optString("vid", "")
        if (vid.isNotEmpty()) {
            candidates.add("ironvault:v5:wrap:$m:$t:$p:${if (sk) "sk" else "nosk"}:$vid:decoy".toByteArray())
        }
        candidates.add(wrapAad(h, m, t, p, sk))
        for (aad in candidates) {
            try {
                return VaultCrypto.open(kek, blob, aad)
            } catch (e: GeneralSecurityException) {
                // try the next context
            }
        }
        return null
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

    /**
     * Parses the entry list held inside the native core into Kotlin [Entry]s for the
     * UI - the SECRET-STRIPPED metadata copy (`entriesMetaJson`): passwords, TOTP
     * seeds, passkey private keys and hidden custom-field values stay in the core;
     * the copy carries `pwSet` / `totpSet` / `masked` markers instead.
     */
    private fun loadEntriesFromCore() {
        val json = core!!.entriesMetaJson()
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
            val aad = if (h.optInt("dv", 1) >= 3) {
                if (h.optString("vid", "").isEmpty()) return false
                aadDataV3(h.getString("vid"), h.optInt("rev", 0))
            } else {
                aadDataLegacy
            }
            val blob = b64d(h.getString("data"))
            // key-commitment tag (batch 3): verified BEFORE the GCM open, so a
            // transplanted blob fails here instead of "decrypting" under a wrong key
            val tag = h.optString("ctag", "")
            if (tag.isNotEmpty() && !VaultCrypto.commitTagMatches(d, aad, blob, b64d(tag))) {
                return false
            }
            val plain = VaultCrypto.open(d, blob, aad)
            val arr = JSONArray(String(stripStoragePadding(plain), Charsets.UTF_8))
            for (i in 0 until arr.length()) list.add(Entry.fromJson(arr.getJSONObject(i)))
            plain.fill(0)
        }
        dek = d
        entries = list
        return true
    }

    /**
     * Sealed blobs written by the Rust core are PADDED to a fixed size bucket
     * (4-byte big-endian real length + JSON array + random filler) so the file size
     * never reveals the entry count. Legacy blobs are the raw JSON array, which
     * always starts with `[`. The Kotlin reference reader handles both formats.
     */
    private fun stripStoragePadding(plain: ByteArray): ByteArray {
        if (plain.isEmpty() || plain[0] == '['.code.toByte()) return plain
        if (plain.size < 4 + 2) throw GeneralSecurityException("damaged vault data")
        val n = ((plain[0].toInt() and 0xFF) shl 24) or ((plain[1].toInt() and 0xFF) shl 16) or
            ((plain[2].toInt() and 0xFF) shl 8) or (plain[3].toInt() and 0xFF)
        if (n < 2 || 4 + n > plain.size) throw GeneralSecurityException("damaged vault data")
        return plain.copyOfRange(4, 4 + n)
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

    /**
     * Saves one entry.
     *
     * Kotlin mode: snapshots the previous version into the history, then bulk-saves.
     * Native mode: the incoming entry is the METADATA copy whenever it carries the
     * core's markers (`pwSet` / `totpSet`), e.g. after a favourite / tag / attachment
     * change - such writes go through [save]'s merge, which re-inherits the stripped
     * secrets and does NOT create a history snapshot (metadata churn would otherwise
     * flood the history with secret-less snapshots). A metadata-free entry (the
     * editor's save, which materialized the full entry first, or a brand-new entry)
     * replaces the stored entry wholesale WITH a history snapshot - so the editor can
     * also clear a secret, and undo keeps the old password inside the core.
     */
    fun upsert(e: Entry) {
        if (native) {
            val cv = core ?: throw IllegalStateException("locked")
            if (!nativeUnlocked) throw IllegalStateException("locked")
            if (e.pwSet || e.totpSet) {
                // metadata-only change (favourite / tag / attachment / sign counter):
                // apply it to the app list, then let save()'s merge re-inherit the
                // stripped secrets from the core - no history snapshot for metadata churn
                val i = entries.indexOfFirst { it.id == e.id }
                if (i >= 0) entries[i] = e else entries.add(e)
                save()
                return
            }
            val old = if (entries.any { it.id == e.id }) {
                runCatching { entryFull(e.id) }.getOrNull()
            } else {
                null
            }
            val stamped = if (old != null) {
                e.copy(history = (listOf(HistoryItem.of(old, System.currentTimeMillis())) + old.history)
                    .take(historyPerEntry))
            } else {
                e
            }
            cv.upsertEntryFull(stamped.toJson().toString())
            writeText(cv.sealFile())
            loadEntriesFromCore()
            afterSave?.invoke()
            return
        }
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

    /**
     * Rolls an entry back to one of its stored previous versions. The current version
     * is kept in history. NATIVE mode: the restore happens INSIDE the core, so the old
     * secret values never pass through the app (the metadata copy carries no secrets).
     */
    fun restoreHistory(id: String, time: Long): Boolean {
        if (native) {
            val cv = core ?: return false
            if (!nativeUnlocked) return false
            if (!cv.restoreHistory(id, time)) return false
            writeText(cv.sealFile())
            loadEntriesFromCore()
            return true
        }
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
        if (native) {
            val cv = core ?: return false
            if (!nativeUnlocked) return false
            if (!cv.clearHistory(id)) return false
            writeText(cv.sealFile())
            loadEntriesFromCore()
            return true
        }
        val i = entries.indexOfFirst { it.id == id }
        if (i < 0) return false
        if (entries[i].history.isEmpty()) return true
        entries[i] = entries[i].copy(history = emptyList())
        save()
        return true
    }

    // ------------------------------ field-level reads ------------------------------
    // (native mode: ONE field at a time, decrypted at the moment the UI reveals it)

    /**
     * ONE full entry, secrets included - for the editor (and explicit exports). The
     * caller must treat the result as short-lived UI state, never a cache. Kotlin
     * mode simply returns the (always-full) stored entry.
     */
    fun entryFull(id: String): Entry? {
        if (native) {
            val cv = core ?: return null
            if (!nativeUnlocked) return null
            return try {
                Entry.fromJson(JSONObject(cv.entryFullJson(id)))
            } catch (e: Exception) {
                null
            }
        }
        return entries.firstOrNull { it.id == id }
    }

    /**
     * ONE secret field of ONE entry at the moment it is revealed: `password`,
     * `totpSecret`, `notes`, `passkeyPkcs8`, `cf:<customFieldId>` or
     * `attachment:<attachmentId>`. Kotlin mode reads the (always-full) stored entry.
     */
    fun revealField(id: String, field: String): String? {
        if (native) {
            val cv = core ?: return null
            if (!nativeUnlocked) return null
            return try {
                cv.revealField(id, field)
            } catch (e: Exception) {
                null
            }
        }
        val e = entries.firstOrNull { it.id == id } ?: return null
        return when (field) {
            "password" -> e.password
            "totpSecret" -> e.totpSecret
            "notes" -> e.notes
            "passkeyPkcs8" -> e.passkey?.privateKeyPkcs8
            else -> {
                if (field.startsWith("cf:")) {
                    val cfId = field.removePrefix("cf:")
                    e.customFields.firstOrNull { it.id == cfId }?.value
                } else if (field.startsWith("attachment:")) {
                    val attId = field.removePrefix("attachment:")
                    e.attachments.firstOrNull { it.id == attId }?.data
                } else {
                    null
                }
            }
        }
    }

    /**
     * Fully materialized copies of every entry - ONLY for explicit user-requested
     * bulk operations (CSV export, the health report, the duplicate finder). This is
     * the one place where all secrets legitimately cross to the JVM at once.
     */
    fun entriesFull(): List<Entry> {
        if (native) {
            val cv = core ?: return entries
            if (!nativeUnlocked) return entries
            return try {
                val arr = JSONArray(cv.entriesJson())
                val list = mutableListOf<Entry>()
                for (i in 0 until arr.length()) list.add(Entry.fromJson(arr.getJSONObject(i)))
                list
            } catch (e: Exception) {
                entries
            }
        }
        return entries
    }

    /**
     * The authenticator keys of the active partition, keyed by entry id. Native mode
     * fetches them in one narrow call (the TOTP rows and the widget need them while
     * the vault is open); Kotlin mode derives the map from the full entry list.
     */
    fun totpSecrets(): Map<String, String> {
        if (native) {
            val cv = core ?: return emptyMap()
            if (!nativeUnlocked) return emptyMap()
            return try {
                val o = JSONObject(cv.totpSecretsJson())
                val m = mutableMapOf<String, String>()
                for (k in o.keys()) m[k] = o.getString(k)
                m
            } catch (e: Exception) {
                emptyMap()
            }
        }
        return entries.filter { it.totpSecret.isNotBlank() }.associate { it.id to it.totpSecret }
    }

    // ------------------------------ hidden partition ------------------------------
    // A multi-layer vault keeps a SECOND, fully independent key wrap and entry list in
    // the same file: the standard (decoy) password opens mundane accounts, a second
    // password opens the hidden partition, and wrong passwords look identical for both.

    /** "decoy" or "hidden" - which layer is currently open. Kotlin mode is always decoy. */
    fun activePartition(): String =
        if (native) core?.activePartition() ?: "decoy" else "decoy"

    /** True when the vault file contains a hidden partition. Kotlin mode: never. */
    fun hasHiddenPartition(): Boolean =
        if (native) core?.hasHiddenPartition() ?: false else false

    /**
     * Creates the hidden partition with its own password. Must be called while
     * unlocked with the DECOY password. Returns false when the vault is locked, the
     * partition exists already, or the native core is unavailable.
     */
    fun createHiddenPartition(password: CharArray, secretKey: ByteArray, maximum: Boolean): Boolean {
        if (!native) return false
        val cv = core ?: return false
        if (!nativeUnlocked) return false
        val pw = password.clone()
        return try {
            writeText(cv.createHiddenPartition(String(pw), secretKey, maximum))
            loadEntriesFromCore()
            true
        } catch (e: Exception) {
            false
        } finally {
            pw.fill('\u0000')
        }
    }

    /**
     * Removes a hidden partition.
     *
     * DECOY session on a legacy pv:1 file: drops the whole v4 hidden layer (the
     * caller confirms). DECOY session on a v5 slot file: refused by the core (the
     * file deliberately cannot tell filler slots from real ones). HIDDEN session:
     * the core refills THIS session's own slot with fresh filler and locks the
     * vault - so after a successful call the session may be locked and the entries
     * list is simply emptied.
     */
    fun removeHiddenPartition(): Boolean {
        if (!native) return false
        val cv = core ?: return false
        if (!nativeUnlocked) return false
        return try {
            writeText(cv.removeHiddenPartition())
            try {
                loadEntriesFromCore()
            } catch (e: Exception) {
                // the core locked the vault (hidden session removed its own slot)
                nativeUnlocked = false
                entries = mutableListOf()
            }
            true
        } catch (e: Exception) {
            false
        }
    }

    /** Which hidden slot is currently open (-1 = decoy / none). Native core only. */
    fun activeSlotIndex(): Int =
        if (native) (core?.activeSlotIndex() ?: -1L).toInt() else -1

    /** The file's slot-layout version: 0 = single-layer v4, 1 = legacy pv:1, 2 = v5 slots. */
    fun slotsVersion(): Int =
        if (native) (core?.slotsVersion() ?: 0L).toInt() else 0

    // ------------------------------ burn code ------------------------------
    // A third, independent password typed at the lock screen. It never opens
    // anything: entering it silently re-fills BOTH hidden slots with fresh filler
    // (the decoy partition is untouched) and the UI reports an ordinary wrong
    // password, so coercion cannot tell a burned attempt from a typo.

    /** True when the vault file carries a burn code. */
    fun hasBurnCode(): Boolean =
        if (native) core?.hasBurnCode() ?: false else false

    /**
     * Sets (or replaces) the burn code. Must be called while unlocked with the
     * DECOY password; `secretKey` is the SAME Secret Key the unlock uses, so the
     * core can verify the burn code differs from every existing password. The
     * burn code itself is Secret-Key free (it still works if the Secret Key is lost).
     */
    fun setBurnCode(password: CharArray, secretKey: ByteArray?): Boolean {
        if (!native) return false
        val cv = core ?: return false
        if (!nativeUnlocked) return false
        val pw = password.clone()
        return try {
            writeText(cv.setBurnCode(String(pw), secretKey))
            true
        } catch (e: Exception) {
            false
        } finally {
            pw.fill('\u0000')
        }
    }

    /** Removes the burn code again (decoy session). */
    fun removeBurnCode(): Boolean {
        if (!native) return false
        val cv = core ?: return false
        if (!nativeUnlocked) return false
        return try {
            writeText(cv.removeBurnCode())
            true
        } catch (e: Exception) {
            false
        }
    }

    /**
     * Burn attempt from the LOCKED state, after a failed unlock. Returns true when
     * the vault was burned (the new header was persisted); any other outcome
     * ("opens_layer" = it was actually the master password, "no_match" = neither)
     * returns false and leaves the file untouched.
     *
     * Secret-Key vaults WITHOUT a Secret Key at hand skip the attempt entirely:
     * the core's opens-layer pre-check cannot see Secret-Key-mode layers without
     * it, and burning on a hidden-password typo would be worse than not burning.
     */
    fun burnAttempt(password: CharArray, secretKey: ByteArray?): Boolean {
        if (!native) return false
        val cv = core ?: return false
        if (usesSecretKey() && secretKey == null) return false
        val pw = password.clone()
        return try {
            val result = cv.burnFromLocked(String(pw), secretKey)
            if (result == "burned") {
                writeText(cv.headerJson())
                true
            } else {
                false
            }
        } catch (e: Exception) {
            false
        } finally {
            pw.fill('\u0000')
        }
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
            // The app's list is the metadata copy: the core re-inherits every stripped
            // secret from its stored state (and drops entries missing from the list,
            // exactly like the old wholesale replacement did).
            cv.mergeEntriesJson(json)
            writeText(cv.sealFile())
        } else {
            val d = dek ?: throw IllegalStateException("locked")
            val h = header ?: throw IllegalStateException("no header")
            val vid = ensureVaultId(h)
            val rev = h.optInt("rev", 0) + 1
            h.put("rev", rev).put("dv", 3)
            val plain = json.toByteArray(Charsets.UTF_8)
            val blob = VaultCrypto.seal(d, plain, aadDataV3(vid, rev))
            plain.fill(0)
            h.put("data", b64(blob))
            // commitment tag for the freshly sealed blob (same scheme as the core)
            h.put("ctag", b64(VaultCrypto.commitTag(d, aadDataV3(vid, rev), blob)))
            // a stale audit chain (sealed under the previous rev, written by the Rust
            // core) would read as "broken" - the Kotlin reference path cannot update
            // it, so it drops the field instead; the core re-creates the chain here
            h.remove("audit")
            writeText(headerText())
        }
        afterSave?.invoke()
    }

    private fun writeText(text: String) {
        // --- filesystem integrity checks (batch 3, item 21) ---
        // Refuse to write over a symlink, a hard-linked file or a non-regular file:
        // all three are classic rooted-attacker tricks to redirect the vault file.
        // Best-effort: filesystems without unix attr support skip the checks.
        verifyFileIsPlainRegular(file)
        val tmp = File(file.path + ".tmp")
        FileOutputStream(tmp).use {
            it.write(text.toByteArray(Charsets.UTF_8))
            it.fd.sync()
        }
        Files.move(
            tmp.toPath(), file.toPath(),
            StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING
        )
        // directory fsync: the rename itself must survive a power cut, or a crash
        // could leave an OLD vault file in place with a NEW key elsewhere
        syncDirectory(file.parentFile)
        // read-back verification: what is on disk is byte-for-byte what we meant to
        // write (guards against silent corruption / truncated writes)
        val written = file.readText(Charsets.UTF_8)
        if (written != text) {
            throw GeneralSecurityException(
                "vault file write could not be verified - refusing to continue"
            )
        }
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
