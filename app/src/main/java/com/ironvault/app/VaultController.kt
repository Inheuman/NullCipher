package com.ironvault.app

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.net.Uri
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.PersistableBundle
import android.os.SystemClock
import android.provider.Settings
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.util.Base64
import android.widget.Toast
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.lifecycleScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File
import javax.crypto.Cipher

sealed interface Route {
    data object Setup : Route
    data object Locked : Route
    data object Home : Route
    data class Detail(val id: String) : Route
    data class Edit(val id: String?) : Route
    data object Settings : Route
    data object Health : Route
    data object Trash : Route
    data object Duplicates : Route
    data class Kit(val firstTime: Boolean) : Route
}

fun passwordProblem(pw: String, confirm: String): String? = when {
    pw.length < 12 -> "Use at least 12 characters (a passphrase of 4+ random words is ideal)."
    pw != confirm -> "The two passwords don't match."
    else -> PasswordStrength.rejectionReason(pw)
}

/**
 * Sensitive actions that ask for the master password again, even when the vault is open.
 * This is the "Maximum protection" pattern applied everywhere it matters.
 */
enum class GateAction(val title: String, val explain: String) {
    CHANGE_PASSWORD(
        "Change master password",
        "Confirm your CURRENT master password to continue. A thief holding your unlocked phone " +
            "must not be able to set a new password and lock you out."
    ),
    EXPORT_BACKUP(
        "Export encrypted backup",
        "Confirm your master password to export a backup."
    ),
    EXPORT_CSV(
        "Export passwords as CSV (unprotected)",
        "A CSV file contains your usernames and passwords as PLAIN TEXT - anyone or any app " +
            "that gets the file can read every password in it. Confirm your master password to continue."
    ),
    SHOW_KIT(
        "View Secret Key",
        "Confirm your master password to show the Secret Key / emergency kit."
    ),
    DISABLE_BIO(
        "Turn off biometric unlock",
        "Confirm your master password to turn off biometric unlock."
    ),
    ERASE_ALL(
        "Erase everything",
        "Confirm your master password to erase the vault from this device."
    ),
    IMPORT_BACKUP(
        "Restore a backup",
        "Confirm your master password to replace the current vault with the backup."
    ),
    IMPORT_CSV(
        "Import passwords from CSV",
        "Confirm your master password to merge the entries of a CSV file (Bitwarden, Chrome, " +
            "LastPass, KeePass, Firefox...) into this vault. Existing entries are kept; " +
            "duplicates are skipped."
    ),
    TOTP_REVEAL(
        "Show authenticator codes",
        "Confirm your master password to show and copy one-time codes."
    ),
    DISABLE_YUBI(
        "Turn off YubiKey unlock",
        "Confirm your master password to turn off YubiKey unlock."
    ),
}

class VaultController(private val activity: FragmentActivity) {
    private val store = VaultStore(File(activity.filesDir, "vault.json"))
    private val skFile = File(activity.filesDir, "secretkey.bin")
    private val yubiFile = File(activity.filesDir, "yubi.bin")
    private val prefs = activity.getSharedPreferences("ironvault_prefs", Context.MODE_PRIVATE)
    private val scope = activity.lifecycleScope
    private val handler = Handler(Looper.getMainLooper())

    /** The Secret Key, only while the vault is unlocked. */
    private var sessionSk: ByteArray? = null

    var route by mutableStateOf<Route>(if (store.fileExists()) Route.Locked else Route.Setup)
    var entries by mutableStateOf<List<Entry>>(emptyList())
    var busy by mutableStateOf(false)
    var errorMsg by mutableStateOf<String?>(null)
    var notice by mutableStateOf<String?>(null)
    var bioOn by mutableStateOf(store.hasBio())
    var skEnabled by mutableStateOf(store.usesSecretKey())
    var skOnDevice by mutableStateOf(DeviceSecret.load(skFile) != null)
    var pwDays by mutableIntStateOf(prefs.getInt("pw_days", 7))
    var maxArgon by mutableStateOf(store.isMaximum())
    var privateKeyboard by mutableStateOf(prefs.getBoolean("private_kb", true))
    var inactivityMin by mutableIntStateOf(prefs.getInt("inactivity_min", 5))
    var eraseAfter by mutableIntStateOf(prefs.getInt("erase_after", 0))
    var autofillOn by mutableStateOf(prefs.getBoolean("autofill_enabled", false))
    var totpLockOn by mutableStateOf(prefs.getBoolean("totp_lock", false))
    var trashDays by mutableIntStateOf(prefs.getInt("trash_days", 30))
    var yubiOn by mutableStateOf(hasYubiWrap())
        private set

    /** The password gate: a sensitive action waiting for the current master password. */
    var gate by mutableStateOf<GateAction?>(null)
        private set
    var gateError by mutableStateOf<String?>(null)

    /** Set once TOTP codes were revealed for this unlock session (only used when totpLockOn). */
    var totpUnlocked by mutableStateOf(false)
        private set

    /**
     * Authenticator keys of the active partition (native mode keeps ONLY these on the
     * JVM - passwords and everything else stay in the Rust core until revealed).
     */
    var totpSecrets by mutableStateOf<Map<String, String>>(emptyMap())
        private set

    /** "decoy" or "hidden" - the partition unlocked right now. */
    var activePartition by mutableStateOf("decoy")
        private set

    /** True when the vault file carries a hidden partition (multi-layer vault). */
    var hasHiddenPartition by mutableStateOf(false)
        private set

    /** True when the vault file carries a burn code (duress passphrase). */
    var hasBurnCode by mutableStateOf(false)
        private set

    /** Which hidden slot is open right now (-1 = decoy). Lets the UI manage "THIS hidden partition". */
    val activeSlotIndex: Int get() = store.activeSlotIndex()

    /** The file's slot-layout version: 0 = single-layer v4, 1 = legacy pv:1, 2 = v5 slots. */
    var slotsVersion by mutableStateOf(store.slotsVersion())
        private set

    /**
     * Hostile-environment warnings (ADB on, screen readers, third-party keyboard).
     * Refreshed on every resume; never requires a permission.
     */
    var envWarnings by mutableStateOf<List<String>>(emptyList())
        private set

    /** Installed apps that can draw over other apps (shown by name; the banner opens the list). */
    var overlayApps by mutableStateOf<List<Posture.OverlayApp>>(emptyList())
        private set

    /** Paranoid mode: refuse to reveal secrets while a screen-reading accessibility service is on. */
    var paranoidOn by mutableStateOf(prefs.getBoolean("paranoid_env", false))

    /** Shake-to-panic: lock + wipe clipboard + close the app when the phone is shaken hard. */
    var panicShakeOn by mutableStateOf(prefs.getBoolean("panic_shake", true))

    /**
     * In-app secure keyboard (batch 3): the master password is typed into a
     * self-drawn key grid into a char buffer - no third-party IME ever sees a
     * keystroke of it.
     */
    var secureKeyboardOn by mutableStateOf(prefs.getBoolean("secure_kb", true))

    /** Lock the vault the moment the screen goes off (cold-boot defence, batch 3). */
    var lockScreenOffOn by mutableStateOf(prefs.getBoolean("lock_screen_off", true))

    /** Set when the pinned app signature no longer matches (tampered/re-signed build). */
    var signatureChanged by mutableStateOf(false)
        private set

    fun refreshEnvWatch() {
        val base = EnvWatch.report(activity).warnings(paranoidOn)
        val posture = Posture.probe(activity).warnings()
        overlayApps = Posture.overlayApps(activity)
        envWarnings = base + posture + RuntimeIntegrity.check()
    }

    fun updateParanoidEnv(on: Boolean) {
        paranoidOn = on
        prefs.edit().putBoolean("paranoid_env", on).apply()
        HardenedPrefs.save(activity, prefs)
        refreshEnvWatch()
    }

    fun updatePanicShake(on: Boolean) {
        panicShakeOn = on
        prefs.edit().putBoolean("panic_shake", on).apply()
        HardenedPrefs.save(activity, prefs)
    }

    fun updateSecureKeyboard(on: Boolean) {
        secureKeyboardOn = on
        prefs.edit().putBoolean("secure_kb", on).apply()
        HardenedPrefs.save(activity, prefs)
    }

    fun updateLockScreenOff(on: Boolean) {
        lockScreenOffOn = on
        prefs.edit().putBoolean("lock_screen_off", on).apply()
        HardenedPrefs.save(activity, prefs)
    }

    // ---------- batch-3 status accessors (Settings screen) ----------

    /** Key-tamper watchdog status right now: "off" | "ok" | "poisoned". */
    fun integrityNow(): String = store.integrityStatus()

    /** Epoch rotation count of the active layer. */
    fun epochNow(): Int = store.epoch()

    /** Audit-chain verdict: true (holds), false (broken), null (no chain / not native). */
    fun auditNow(): Boolean? = store.auditChainOk()

    /** True when the installed build declares no network permission. */
    fun airGapIntact(): Boolean = AirGap.checkInstalled(activity).isEmpty()

    /** Set while a system file picker is open, so the vault doesn't lock itself. */
    var suppressLock = false
    var exportHook: (String) -> Unit = {}
    var importHook: () -> Unit = {}
    var exportCsvHook: (String) -> Unit = {}
    var importCsvHook: () -> Unit = {}
    var kitHook: (String) -> Unit = {}
    var yubiSetupHook: (ByteArray) -> Unit = {}

    val needsTypedSecretKey: Boolean get() = skEnabled && !skOnDevice

    fun toast(m: String) {
        Toast.makeText(activity, m, Toast.LENGTH_SHORT).show()
    }

    // ---------- "type your master password every so often" ----------
    //
    // The biometric window is measured with SystemClock.elapsedRealtime(), the phone's
    // monotonic "since boot" clock. Setting the wall clock back can no longer stretch it.
    // elapsedRealtime() resets on reboot - and rebooting also invalidates the window via
    // the boot counter, so the combination is safe.

    private fun bootCount(): Int = try {
        Settings.Global.getInt(activity.contentResolver, Settings.Global.BOOT_COUNT)
    } catch (e: Exception) {
        -1
    }

    private fun markPasswordUnlock() {
        prefs.edit()
            .putLong("last_pw_elapsed", SystemClock.elapsedRealtime())
            .putInt("boot", bootCount())
            .apply()
    }

    /** Biometrics are only allowed shortly after a real password unlock, and never after a restart. */
    fun bioAllowed(): Boolean {
        if (!store.hasBio()) return false
        val last = prefs.getLong("last_pw_elapsed", 0L)
        if (last == 0L) return false
        if (prefs.getInt("boot", -2) != bootCount()) return false
        val age = SystemClock.elapsedRealtime() - last
        return age >= 0 && age <= pwDays * 86_400_000L
    }

    fun updatePrivateKeyboard(on: Boolean) {
        privateKeyboard = on
        prefs.edit().putBoolean("private_kb", on).apply()
        HardenedPrefs.save(activity, prefs)
    }

    fun updatePwDays(d: Int) {
        pwDays = d
        prefs.edit().putInt("pw_days", d).apply()
        HardenedPrefs.save(activity, prefs)
    }

    fun updateInactivityMin(m: Int) {
        inactivityMin = m
        prefs.edit().putInt("inactivity_min", m).apply()
        HardenedPrefs.save(activity, prefs)
    }

    fun updateEraseAfter(n: Int) {
        eraseAfter = n
        prefs.edit().putInt("erase_after", n).apply()
        HardenedPrefs.save(activity, prefs)
    }

    fun updateAutofill(on: Boolean) {
        autofillOn = on
        prefs.edit().putBoolean("autofill_enabled", on).apply()
        HardenedPrefs.save(activity, prefs)
    }

    fun updateTotpLock(on: Boolean) {
        totpLockOn = on
        if (!on) totpUnlocked = false
        prefs.edit().putBoolean("totp_lock", on).apply()
        HardenedPrefs.save(activity, prefs)
        pushWidget()
    }

    fun updateTrashDays(d: Int) {
        trashDays = d
        store.trashDays = d
        prefs.edit().putInt("trash_days", d).apply()
        HardenedPrefs.save(activity, prefs)
    }

    // ---------- brute-force defence: delays after wrong passwords, optional erase ----------

    fun remainingLockSeconds(): Int {
        // the delay is bound to THIS boot: elapsedRealtime() restarts near zero after a
        // reboot, so an old delay_until would otherwise leave the user waiting for the whole
        // uptime of the previous boot. After a reboot the wait is dropped, but the failure
        // count stays, so erase-after-N still works.
        if (prefs.getInt("delay_boot", -2) != bootCount()) return 0
        val until = prefs.getLong("delay_until", 0L)
        val rem = ((until - SystemClock.elapsedRealtime()) / 1000L).toInt()
        return if (rem > 0) rem else 0
    }

    private fun wrongAttempt() {
        val n = prefs.getInt("fails", 0) + 1
        val e = prefs.edit().putInt("fails", n)
        if (n >= 3) {
            // 5 s, 10 s, 20 s, 40 s, then capped at 60 s
            val delay = minOf(60_000L, 5000L shl (n - 3))
            e.putLong("delay_until", SystemClock.elapsedRealtime() + delay)
            e.putInt("delay_boot", bootCount())
        }
        e.apply()
        val limit = eraseAfter
        if (limit >= 1 && n >= limit) {
            toast("Too many wrong attempts - erasing the vault as configured.")
            eraseAll()
        }
    }

    private fun attemptsCleared() {
        prefs.edit().remove("fails").remove("delay_until").remove("delay_boot").apply()
    }

    // ---------- vault identity: detect a rolled-back / swapped vault file ----------
    //
    // The encrypted data is bound to the vault's random ID and a revision counter (see
    // VaultStore), and the last-seen (vid, rev) is recorded OUTSIDE the vault file with a
    // device-bound HMAC tag (AndroidKeyStore key that cannot be exported or restored from
    // a backup): rolling the file back to an older save, swapping in a different vault, or
    // rewriting file AND preferences together is detectable at the next unlock (RollbackGuard).

    private fun rememberVaultIdentity() {
        val vid = store.vaultId() ?: return
        RollbackGuard.record(prefs, vid, store.revision())
    }

    private fun vaultSwapDetected(): Boolean {
        val vid = store.vaultId() ?: return false
        return RollbackGuard.verdict(prefs, vid, store.revision()) == RollbackGuard.Verdict.TAMPERED
    }

    private fun warnAboutSwappedVault() {
        // a vault file of unknown origin must not keep a biometric shortcut
        try {
            store.clearBio()
            BioKeys.delete()
        } catch (e: Exception) {
            // ignore
        }
        bioOn = false
        notice =
            "WARNING: the vault file on disk is NOT the one this app wrote last.\n\n" +
            "It may have been replaced by an older copy or by a different vault. If you did this " +
            "on purpose (restoring a backup), everything is fine - biometric unlock was reset, " +
            "and it is wise to change your master password now. If you did NOT do this, treat " +
            "every password in the vault as compromised."
        rememberVaultIdentity()
    }

    // ---------- create / unlock / lock ----------

    fun createVault(pw: String, confirm: String, maximum: Boolean = false) {
        passwordProblem(pw, confirm)?.let {
            errorMsg = it
            return
        }
        if (store.fileExists()) {
            errorMsg = "A vault already exists on this device."
            return
        }
        busy = true
        errorMsg = null
        scope.launch {
            val chars = pw.toCharArray()
            val sk = SecretKeys.generate()
            try {
                // save the Secret Key on this phone FIRST so it can never be lost
                DeviceSecret.save(skFile, sk)
                withContext(Dispatchers.Default) { store.create(chars, sk, maximum) }
                skOnDevice = true
                skEnabled = true
                maxArgon = maximum
                sessionSk = sk
                markPasswordUnlock()
                attemptsCleared()
                rememberVaultIdentity()
                reloadFromStore()
                afterVaultOpened()
                route = Route.Kit(true)
            } catch (e: OutOfMemoryError) {
                DeviceSecret.delete(skFile)
                skOnDevice = false
                errorMsg = "This phone doesn't have enough free memory for Maximum mode. Turn it off and try again."
            } catch (e: Exception) {
                DeviceSecret.delete(skFile)
                skOnDevice = false
                errorMsg = "Couldn't create the vault: ${e.message}"
            } finally {
                chars.fill('\u0000')
                busy = false
            }
        }
    }

    fun unlock(pw: String, typedKey: String = "") {
        if (busy) return
        // ---- batch-3 unlock gates (fail-closed) ----
        // 1) air-gap invariant: a build that declares a network permission is not the
        //    app the user thinks it is - refuse to open the vault with it.
        val netPerms = AirGap.checkInstalled(activity)
        if (netPerms.isNotEmpty()) {
            errorMsg = "REFUSING TO UNLOCK: this build declares network permission(s) " +
                "(${netPerms.joinToString(", ")}) - the zero-network guarantee is broken. " +
                "Do not enter your master password. Reinstall the app from a trusted source."
            return
        }
        // 2) runtime instrumentation: a debugger or hooking framework in THIS process
        //    sees every keystroke. Paranoid mode refuses; otherwise the banner shows it.
        val findings = RuntimeIntegrity.check()
        if (findings.isNotEmpty() && paranoidOn) {
            errorMsg = findings.first()
            refreshEnvWatch()
            return
        }
        // 3) pinned app signature: a re-signed (tampered or foreign) build warns loudly,
        //    and paranoid mode refuses to unlock it.
        val verdict = SignaturePin.decide(
            prefs.getString("apk_sig_pin", null),
            SignaturePin.currentCertHash(activity)
        )
        if (verdict == SignaturePin.Verdict.CHANGED) {
            signatureChanged = true
            if (paranoidOn) {
                errorMsg = "This app binary is NOT the one that was originally installed " +
                    "(its signing key changed). Paranoid mode refuses to unlock. Reinstall " +
                    "from a trusted source, or turn paranoid mode off if you re-signed it " +
                    "on purpose."
                return
            }
        }
        val wait = remainingLockSeconds()
        if (wait > 0) {
            errorMsg = "Too many wrong attempts. Wait $wait s and try again."
            return
        }
        val usesSk = store.usesSecretKey()
        var found: ByteArray? = null
        if (usesSk) {
            found = DeviceSecret.load(skFile) ?: SecretKeys.parse(typedKey)
            if (found == null) {
                errorMsg = "Enter your Secret Key exactly as shown in your emergency kit (8 groups of 4)."
                return
            }
        }
        val sk: ByteArray? = found
        busy = true
        errorMsg = null
        scope.launch {
            val chars = pw.toCharArray()
            try {
                // unlockEx = unlock + the epoch cadence (unlock counter, periodic key
                // rotation); the rotation path is handled right after
                val ok = withContext(Dispatchers.Default) { store.unlockEx(chars, sk) }
                if (ok) {
                    if (sk != null) {
                        sessionSk = sk
                        if (!skOnDevice) {
                            DeviceSecret.save(skFile, sk)
                            skOnDevice = true
                        }
                    }
                    markPasswordUnlock()
                    attemptsCleared()
                    reloadFromStore()
                    afterVaultOpened()
                    if (store.keysInvalidatedByRotation) {
                        // the epoch rotation re-wrapped the vault key: the biometric
                        // and YubiKey wraps held the OLD key and are dead now
                        store.keysInvalidatedByRotation = false
                        try {
                            store.clearBio()
                            BioKeys.delete()
                        } catch (e: Exception) {
                            // ignore
                        }
                        bioOn = false
                        disableYubi()
                        notice = "Security rotation completed: the vault got a fresh " +
                            "encryption key this unlock (epoch ${store.epoch()}).\n\n" +
                            "- Biometric unlock and the YubiKey wrap were tied to the old " +
                            "key - re-enable them in Settings.\n" +
                            "- Old file copies still open with your master password." // honest: not forward secrecy
                    }
                    if (vaultSwapDetected()) warnAboutSwappedVault() else rememberVaultIdentity()
                    // audit chain: report (advisory) - never block the unlock on it
                    if (store.auditChainOk() == false) {
                        notice = (notice ?: "") +
                            "\n\nNOTE: the vault's tamper-evident audit chain did NOT verify. " +
                            "The file may have been modified or rolled back outside this app."
                    }
                    route = Route.Home
                } else {
                    // The burn attempt runs BEFORE the lockout bookkeeping and must be
                    // invisible: a burned attempt looks exactly like this wrong password.
                    withContext(Dispatchers.Default) {
                        store.burnAttempt(chars, sk)
                    }
                    wrongAttempt()
                    val w = remainingLockSeconds()
                    errorMsg = if (usesSk) "Wrong master password or Secret Key." else "Wrong master password."
                    if (w > 0) errorMsg = "Wrong master password. Locked for $w s - too many attempts."
                }
            } catch (e: OutOfMemoryError) {
                errorMsg = "Not enough free memory to open this vault (it uses Maximum mode). Close other apps and try again."
            } catch (e: Exception) {
                errorMsg = e.message ?: "Couldn't open the vault."
            } finally {
                chars.fill('\u0000')
                busy = false
            }
        }
    }

    fun lock() {
        store.lock()
        sessionSk?.fill(0)
        sessionSk = null
        entries = emptyList()
        totpSecrets = emptyMap()
        activePartition = "decoy"
        hasHiddenPartition = store.hasHiddenPartition()
        errorMsg = null
        gate = null
        gateError = null
        gatePwHash?.fill(0)
        gatePwHash = null
        totpUnlocked = false
        TotpWidgetBus.clear()
        TotpWidgetProvider.requestUpdate(activity)
        rememberVaultIdentity()
        if (store.fileExists()) route = Route.Locked
    }

    /**
     * Panic: the "someone is walking toward me" moment. Wipes the clipboard, locks
     * the vault (keys and decrypted entries are zeroized inside the core) and closes
     * the app. Nothing is deleted - the vault reopens normally with the password.
     * Triggered by the shake gesture (MainActivity) while [panicShakeOn] is set.
     */
    fun panic() {
        try {
            handler.removeCallbacks(clearClip)
            activity.getSystemService(ClipboardManager::class.java).clearPrimaryClip()
            copiedText = null
        } catch (e: Exception) {
            // best effort
        }
        lock()
        toast("Panic - locked")
        activity.finishAffinity()
    }

    /** Refreshes the Compose-visible state from the store (metadata list + TOTP keys + partition). */
    private fun reloadFromStore() {
        entries = store.entries.toList()
        totpSecrets = store.totpSecrets()
        activePartition = store.activePartition()
        hasHiddenPartition = store.hasHiddenPartition()
        hasBurnCode = store.hasBurnCode()
        slotsVersion = store.slotsVersion()
        // keep the locked-state passkey provider in sync (standard partition only, so the
        // index can never hint that a hidden partition exists)
        if (activePartition == "decoy" && store.isUnlocked()) {
            PasskeyIndex.update(activity, entries)
        }
    }

    /** Shared bookkeeping after any successful unlock (purge old trash, refresh the widget). */
    private fun afterVaultOpened() {
        val purged = store.autoPurgeTrash()
        reloadFromStore()
        if (purged > 0) toast("$purged old trashed item(s) were permanently deleted")
        yubiOn = hasYubiWrap()
        pushWidget()
    }

    // ---------- biometrics ----------

    fun bioAvailable(): Boolean =
        BiometricManager.from(activity)
            .canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) ==
            BiometricManager.BIOMETRIC_SUCCESS

    private fun showPrompt(title: String, cipher: Cipher, onOk: (Cipher) -> Unit) {
        val executor = ContextCompat.getMainExecutor(activity)
        val prompt = BiometricPrompt(activity, executor, object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                result.cryptoObject?.cipher?.let(onOk)
            }

            override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                if (errorCode != BiometricPrompt.ERROR_USER_CANCELED &&
                    errorCode != BiometricPrompt.ERROR_NEGATIVE_BUTTON &&
                    errorCode != BiometricPrompt.ERROR_CANCELED
                ) {
                    this@VaultController.errorMsg = errString.toString()
                }
            }
        })
        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle(title)
            .setNegativeButtonText("Use master password")
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
            .build()
        prompt.authenticate(info, BiometricPrompt.CryptoObject(cipher))
    }

    fun unlockWithBio() {
        if (!store.hasBio() || busy) return
        if (!bioAllowed()) {
            errorMsg = "Please type your master password now - it's been a while, or your phone restarted."
            return
        }
        if (vaultSwapDetected()) {
            warnAboutSwappedVault()
            return
        }
        val iv = store.bioIv() ?: return
        val ct = store.bioBlob() ?: return
        val cipher = try {
            BioKeys.decryptCipher(iv)
        } catch (e: KeyPermanentlyInvalidatedException) {
            store.clearBio()
            BioKeys.delete()
            bioOn = false
            errorMsg = "Your biometrics changed, so biometric unlock was turned off. Use your master password."
            return
        } catch (e: Exception) {
            errorMsg = "Biometric unlock isn't available. Use your master password."
            return
        }
        val aad = store.bioAadForUnwrap()
        showPrompt("Unlock IronVault", cipher) { c ->
            try {
                if (aad != null) c.updateAAD(aad)
                val d = c.doFinal(ct)
                if (store.unlockWithDek(d)) {
                    sessionSk = DeviceSecret.load(skFile)
                    reloadFromStore()
                    errorMsg = null
                    rememberVaultIdentity()
                    afterVaultOpened()
                    route = Route.Home
                }
            } catch (e: Exception) {
                errorMsg = "Biometric unlock failed. Use your master password."
            }
        }
    }

    fun enableBio() {
        if (!bioAvailable()) {
            toast("Set up a fingerprint or face unlock in Android settings first")
            return
        }
        try {
            BioKeys.createKey()
            val cipher = BioKeys.encryptCipher()
            val aad = store.bioAadForWrap()
            showPrompt("Enable biometric unlock", cipher) { c ->
                try {
                    val d = store.dekCopy()
                    c.updateAAD(aad)
                    val ct = c.doFinal(d)
                    d.fill(0)
                    store.setBio(ct, c.iv)
                    bioOn = true
                } catch (e: Exception) {
                    BioKeys.delete()
                    toast("Couldn't enable biometric unlock")
                }
            }
        } catch (e: Exception) {
            toast("Couldn't enable biometric unlock")
        }
    }

    fun disableBio() {
        store.clearBio()
        BioKeys.delete()
        bioOn = false
    }

    // ---------- entries ----------

    fun find(id: String): Entry? = entries.firstOrNull { it.id == id }

    /**
     * ONE fully materialized entry (secrets included) for the editor. Native mode
     * fetches it from the core at the moment it is needed; treat it as short-lived
     * UI state, never a cache.
     */
    fun materialize(id: String): Entry? = store.entryFull(id) ?: find(id)

    /**
     * ONE revealed field value (`password`, `totpSecret`, `notes`, `passkeyPkcs8`,
     * `cf:<fieldId>`, `attachment:<attId>`) - fetched from the core at the moment
     * the UI shows or copies it. Kotlin mode reads the in-memory entry.
     */
    fun revealField(id: String, field: String): String? {
        // paranoid environment mode: a screen-reading accessibility service is
        // enabled - refuse to hand out secrets at all (shown as ordinary bullets)
        if (paranoidOn && EnvWatch.report(activity).screenReaders.isNotEmpty()) return null
        return store.revealField(id, field)
    }

    /** Fully materialized copies for explicit bulk operations (export, health, duplicates). */
    fun fullEntries(): List<Entry> = store.entriesFull()

    fun saveEntry(e: Entry) {
        try {
            // compare against the FULL stored entry - the metadata copy carries no password
            val old = store.entryFull(e.id) ?: find(e.id)
            val stamped = if (!e.isNote && e.password.isNotBlank() &&
                (old == null || e.password != old.password)
            ) {
                // the password changed (or is new): restart the "old password" clock
                e.copy(pwUpdated = System.currentTimeMillis())
            } else {
                e
            }
            store.upsert(stamped)
            reloadFromStore()
            pushWidget()
            route = Route.Detail(e.id)
        } catch (x: Exception) {
            toast("Couldn't save: ${x.message}")
        }
    }

    /** Moves an entry to the trash (recoverable, auto-purged after trashDays). */
    fun trashEntry(id: String) {
        try {
            if (store.trash(id)) {
                reloadFromStore()
                pushWidget()
                route = Route.Home
                toast("Moved to the trash")
            }
        } catch (x: Exception) {
            toast("Couldn't move to the trash: ${x.message}")
        }
    }

    fun restoreEntry(id: String) {
        try {
            if (store.restoreFromTrash(id)) {
                reloadFromStore()
                pushWidget()
                toast("Restored")
            }
        } catch (x: Exception) {
            toast("Couldn't restore: ${x.message}")
        }
    }

    /** PERMANENTLY deletes the given entries - no undo, no trash. */
    fun purgeEntries(ids: List<String>) {
        try {
            val n = store.purge(ids)
            reloadFromStore()
            pushWidget()
            if (n > 0) toast("Deleted $n item(s) for good")
        } catch (x: Exception) {
            toast("Couldn't delete: ${x.message}")
        }
    }

    fun emptyTrash() {
        purgeEntries(entries.filter { it.isTrashed }.map { it.id })
    }

    /** Merges duplicate entries into one (keep = the entry whose id is in [keepId]). */
    fun mergeEntries(ids: List<String>, keepId: String) {
        try {
            val group = ids.mapNotNull { find(it) }
            val merged = Duplicates.merge(group, keepId) ?: return
            store.purge(ids)
            store.upsert(merged)
            reloadFromStore()
            pushWidget()
            toast("Merged into \"${merged.title}\"")
        } catch (x: Exception) {
            toast("Couldn't merge: ${x.message}")
        }
    }

    // ---------- YubiKey (second-factor unlock) ----------

    /** True when a YubiKey wrap exists on this device for the CURRENT vault. */
    fun hasYubiWrap(): Boolean = try {
        if (!yubiFile.exists()) false
        else {
            val wrap = YubiKeyCrypto.YubiWrap.fromJson(yubiFile.readText())
            wrap != null && (store.vaultId() == null || wrap.vid == store.vaultId())
        }
    } catch (e: Exception) {
        false
    }

    /** The static challenge to send to the key (null = no wrap). */
    fun yubiChallenge(): ByteArray? = try {
        YubiKeyCrypto.YubiWrap.fromJson(yubiFile.readText())?.challenge
    } catch (e: Exception) {
        null
    }

    /** Attempts the possession-factor unlock after a successful tap. */
    fun yubiUnlock(response: ByteArray): Boolean {
        if (!store.fileExists() || store.isUnlocked()) return false
        val wrap = try {
            YubiKeyCrypto.YubiWrap.fromJson(yubiFile.readText()) ?: return false
        } catch (e: Exception) {
            return false
        }
        if (wrap.vid != store.vaultId()) return false
        val dek = YubiKeyCrypto.openWrap(wrap, response) ?: return false
        try {
            if (store.unlockWithDek(dek)) {
                sessionSk = DeviceSecret.load(skFile)
                reloadFromStore()
                errorMsg = null
                rememberVaultIdentity()
                afterVaultOpened()
                route = Route.Home
                return true
            }
            return false
        } finally {
            dek.fill(0)
        }
    }

    fun disableYubi() {
        yubiFile.delete()
        File(yubiFile.path + ".tmp").delete()
        yubiOn = false
    }

    /** Starts the setup flow: opens the YubiKey activity with a fresh random challenge. */
    fun startYubiSetup() {
        if (!store.isUnlocked()) {
            toast("Unlock the vault first, then set up the YubiKey")
            return
        }
        yubiSetupHook(VaultCrypto.randomBytes(32))
    }

    /** Called when the YubiKey setup activity returned. */
    fun finishYubiSetup(ok: Boolean, digest: ByteArray?, challenge: ByteArray?) {
        yubiOn = hasYubiWrap()
        if (ok && digest != null && challenge != null) {
            try {
                val vid = store.vaultId() ?: throw IllegalStateException("no vault id")
                val dek = store.dekCopy()
                try {
                    val wrap = YubiKeyCrypto.createWrap(dek, digest, vid, challenge)
                    yubiFile.writeText(wrap.toJson())
                } finally {
                    dek.fill(0)
                }
                yubiOn = true
                toast("YubiKey unlock enabled")
            } catch (e: Exception) {
                toast("Couldn't set up the YubiKey wrap: ${e.message}")
            }
        } else if (!ok) {
            toast("YubiKey setup was cancelled")
        }
    }

    // ---------- widget push ----------

    /**
     * The live code for one entry. Native mode joins the seed in from [totpSecrets]
     * (the metadata copy carries no secrets); Kotlin mode reads the entry directly.
     */
    fun totpCodeFor(e: Entry, now: Long): String? {
        if (e.totpSecret.isNotBlank()) return Totp.codeFor(e, now)
        val seed = totpSecrets[e.id] ?: return null
        return Totp.codeFor(e.copy(totpSecret = seed), now)
    }

    /** Mirrors the live TOTP codes into the home-screen widget (cleared when locked). */
    fun pushWidget() {
        try {
            val open = store.isUnlocked()
            val rows = if (open && (!totpLockOn || totpUnlocked)) {
                val now = System.currentTimeMillis()
                entries.filter { !it.isTrashed && (it.totpSecret.isNotBlank() || totpSecrets.containsKey(it.id)) }
                    .map { e ->
                        // native mode: the seed lives in the core - join it in for the code math
                        val withSecret = if (e.totpSecret.isBlank()) {
                            e.copy(totpSecret = totpSecrets[e.id] ?: "")
                        } else {
                            e
                        }
                        val period = withSecret.totpPeriod.coerceIn(1, 3600)
                        val expiresIn = period - ((now / 1000) % period).toInt()
                        TotpWidgetBus.Row(
                            entryId = e.id,
                            title = e.title,
                            code = Totp.codeFor(withSecret, now) ?: "",
                            expiresAtRealtime = SystemClock.elapsedRealtime() + expiresIn * 1000L,
                            periodSec = period,
                        )
                    }.filter { it.code.isNotBlank() }
            } else {
                emptyList()
            }
            TotpWidgetBus.push(open, rows)
            TotpWidgetProvider.requestUpdate(activity)
        } catch (e: Exception) {
            // widget not installed / not yet bound - codes stay only in the app
        }
    }

    fun restoreHistory(entryId: String, time: Long) {
        try {
            if (store.restoreHistory(entryId, time)) {
                reloadFromStore()
                toast("Restored the previous version")
            }
        } catch (x: Exception) {
            toast("Couldn't restore: ${x.message}")
        }
    }

    fun clearHistory(entryId: String) {
        try {
            if (store.clearHistory(entryId)) {
                reloadFromStore()
                toast("History cleared")
            }
        } catch (x: Exception) {
            toast("Couldn't clear the history: ${x.message}")
        }
    }

    // ---------- hidden partition (decoy + second password) ----------

    /**
     * Creates the hidden partition. The result arrives through [onDone] (null = success,
     * otherwise a message for the dialog) because one check - "is this just the standard
     * master password again?" - needs a full key derivation and so runs in the background.
     *
     * A hidden password equal to the standard one would make the standard unlock open the
     * decoy layer first and the hidden partition could never be reached, so it is refused.
     */
    fun createHiddenPartition(pw: String, confirm: String, maximum: Boolean, onDone: (String?) -> Unit) {
        if (busy) { onDone("Another operation is still running."); return }
        passwordProblem(pw, confirm)?.let { onDone(it); return }
        if (!CoreGateway.available) { onDone("The hidden partition needs the native Rust core."); return }
        if (activePartition != "decoy") { onDone("Unlock the vault with the standard password first."); return }
        val sk = sessionSk
        if (sk == null) { onDone("No Secret Key in this session."); return }
        busy = true
        scope.launch {
            var result: String? = null
            try {
                val chars = pw.toCharArray()
                try {
                    val sameAsMain = withContext(Dispatchers.Default) { store.verifyPassword(chars, sk) }
                    if (sameAsMain) {
                        result = "The hidden password must be different from your standard master password."
                    } else {
                        val ok = withContext(Dispatchers.Default) {
                            store.createHiddenPartition(chars, sk, maximum)
                        }
                        if (ok) {
                            reloadFromStore()
                            toast("Hidden partition created - its password now opens a separate vault")
                        } else {
                            result = "Couldn't create the hidden partition."
                        }
                    }
                } finally {
                    chars.fill('\u0000')
                }
            } catch (x: Exception) {
                result = "Couldn't create the hidden partition."
            } finally {
                busy = false
            }
            onDone(result)
        }
    }

    /** Removes THIS session's hidden partition (from the hidden session), or a legacy
     * v4 hidden partition from the decoy session. Its entries are lost. Returns null
     * on success, an error otherwise. */
    fun removeHiddenPartition(): String? {
        if (busy) return "Another operation is still running."
        if (activePartition != "decoy" && activePartition != "hidden") {
            return "Unlock the vault first."
        }
        val fromHidden = activePartition == "hidden"
        busy = true
        scope.launch {
            try {
                val ok = withContext(Dispatchers.Default) { store.removeHiddenPartition() }
                if (ok) {
                    reloadFromStore()
                    if (fromHidden) {
                        // the core locked the vault after refilling the slot with filler
                        toast("This hidden partition is gone - it is now an indistinguishable empty slot")
                    } else {
                        toast("Hidden partition removed")
                    }
                } else {
                    toast("Couldn't remove the hidden partition")
                }
            } finally {
                busy = false
            }
        }
        return null
    }

    // ---------- burn code (duress passphrase) ----------

    /**
     * Sets (or replaces) the burn code from the DECOY session. The burn code must
     * differ from every existing password (the core checks what it can without the
     * Secret Key; the UI additionally refuses the current master password typed in
     * the step-up gate).
     */
    fun setBurnCode(candidate: String, confirm: String): String? {
        if (busy) return "Another operation is still running."
        if (activePartition != "decoy") return "Switch back to the standard password first."
        if (candidate.length < 12) return "Use at least 12 characters for the burn code."
        if (candidate != confirm) return "The two passphrases don't match."
        gatePwHash?.let {
            if (java.security.MessageDigest.isEqual(sha256(candidate.toByteArray(Charsets.UTF_8)), it)) {
                return "The burn code must differ from your master password."
            }
        }
        busy = true
        scope.launch {
            try {
                val sk = sessionSk
                val ok = withContext(Dispatchers.Default) { store.setBurnCode(candidate.toCharArray(), sk) }
                reloadFromStore()
                if (ok) {
                    toast("Burn code set. Typing it at the lock screen silently destroys every hidden partition.")
                } else {
                    errorMsg = "Couldn't set the burn code (the native core is required)."
                }
            } finally {
                busy = false
            }
        }
        return null
    }

    /** Removes the burn code (decoy session). */
    fun removeBurnCode(): String? {
        if (busy) return "Another operation is still running."
        if (activePartition != "decoy") return "Switch back to the standard password first."
        busy = true
        scope.launch {
            try {
                val ok = withContext(Dispatchers.Default) { store.removeBurnCode() }
                reloadFromStore()
                if (ok) toast("Burn code removed") else errorMsg = "Couldn't remove the burn code."
            } finally {
                busy = false
            }
        }
        return null
    }

    // ---------- attachments ----------

    /** Per-entry cap: a few dozen attachments would slow down every save and unlock. */
    private val maxAttachmentTotal = 5_000_000
    private val maxAttachmentFile = 2_000_000

    fun addAttachment(entryId: String, uri: Uri) {
        val e = find(entryId) ?: return
        try {
            val bytes = activity.contentResolver.openInputStream(uri)!!.use { it.readBytes() }
            if (bytes.size > maxAttachmentFile) {
                toast("File too large - attachments are limited to 2 MB each")
                return
            }
            val totalNow = e.attachments.sumOf { it.size }
            if (totalNow + bytes.size > maxAttachmentTotal) {
                toast("Not enough room - attachments are limited to 5 MB per entry")
                return
            }
            val name = queryDisplayName(uri) ?: uri.lastPathSegment ?: "file.bin"
            val mime = activity.contentResolver.getType(uri) ?: "application/octet-stream"
            val att = Attachment(
                name = name.take(100),
                mime = mime.take(100),
                size = bytes.size,
                data = Base64.encodeToString(bytes, Base64.NO_WRAP),
            )
            store.upsert(e.copy(attachments = e.attachments + att))
            reloadFromStore()
            toast("Attached (${bytes.size / 1024} KB)")
        } catch (x: Exception) {
            toast("Couldn't attach the file")
        }
    }

    fun removeAttachment(entryId: String, attId: String) {
        val e = find(entryId) ?: return
        try {
            store.upsert(e.copy(attachments = e.attachments.filterNot { it.id == attId }))
            reloadFromStore()
        } catch (x: Exception) {
            toast("Couldn't remove the attachment")
        }
    }

    fun openAttachment(entryId: String, attId: String) {
        val e = find(entryId) ?: return
        val att = e.attachments.firstOrNull { it.id == attId } ?: return
        try {
            val safeName = att.name.replace(Regex("[^A-Za-z0-9._ -]"), "_")
            val dir = File(activity.cacheDir, "attachments").apply { mkdirs() }
            val f = File(dir, "${att.id}_$safeName")
            f.writeBytes(Base64.decode(att.data, Base64.NO_WRAP))
            val uri = androidx.core.content.FileProvider.getUriForFile(
                activity, activity.packageName + ".files", f
            )
            val intent = android.content.Intent(android.content.Intent.ACTION_VIEW).apply {
                setDataAndType(uri, att.mime.ifBlank { "application/octet-stream" })
                addFlags(android.content.Intent.FLAG_GRANT_READ_URI_PERMISSION)
            }
            activity.startActivity(intent)
        } catch (x: Exception) {
            toast("Couldn't open the attachment")
        }
    }

    private fun queryDisplayName(uri: Uri): String? = try {
        activity.contentResolver.query(uri, null, null, null, null)?.use { c ->
            val idx = c.getColumnIndex(android.provider.OpenableColumns.DISPLAY_NAME)
            if (idx >= 0 && c.moveToFirst()) c.getString(idx) else null
        }
    } catch (e: Exception) {
        null
    }

    fun back() {
        route = when (val r = route) {
            is Route.Edit -> if (r.id != null) Route.Detail(r.id) else Route.Home
            is Route.Detail -> Route.Home
            Route.Settings -> Route.Home
            Route.Health -> Route.Home
            Route.Trash -> Route.Home
            Route.Duplicates -> Route.Home
            is Route.Kit -> Route.Settings
            else -> r
        }
    }

    // ---------- clipboard ----------

    private var copiedText: String? = null

    private val clearClip = Runnable {
        try {
            val cm = activity.getSystemService(ClipboardManager::class.java)
            // clear only if the clipboard still holds what THIS app copied - never
            // wipe something the user copied from another app in the meantime
            val current = cm.primaryClip?.getItemAt(0)?.coerceToText(activity)?.toString()
            if (current != null && current == copiedText) {
                cm.clearPrimaryClip()
            }
            copiedText = null
        } catch (e: Exception) {
            // best effort
        }
    }

    fun copy(label: String, text: String) {
        val cm = activity.getSystemService(ClipboardManager::class.java)
        val clip = ClipData.newPlainText(label, text)
        clip.description.extras = PersistableBundle().apply {
            putBoolean("android.content.extra.IS_SENSITIVE", true)
        }
        cm.setPrimaryClip(clip)
        copiedText = text
        handler.removeCallbacks(clearClip)
        handler.postDelayed(clearClip, 30_000)
        if (Build.VERSION.SDK_INT < 33) toast("Copied - clears in 30 seconds")
    }

    // ---------- Secret Key / emergency kit ----------

    fun secretKeyText(): String? = sessionSk?.let { SecretKeys.format(it) }

    fun copySecretKey() {
        secretKeyText()?.let { copy("Secret Key", it) }
    }

    /** Kit files are ALWAYS encrypted with a separate passphrase - never plain text. */
    private var pendingKitPass: CharArray? = null

    fun startKitExport(kitPass: CharArray) {
        pendingKitPass = kitPass
        kitHook("ironvault-emergency-kit.encrypted.txt")
    }

    fun finishKit(uri: Uri?) {
        suppressLock = false
        val pass = pendingKitPass
        pendingKitPass = null
        if (uri == null || pass == null) return
        val key = secretKeyText() ?: return
        try {
            val content = KitCrypto.seal(key, pass)
            activity.contentResolver.openOutputStream(uri, "wt")!!.use { it.write(content.toByteArray()) }
            toast("Encrypted kit saved - safe to sync, but keep the passphrase safe")
        } catch (e: Exception) {
            toast("Couldn't save the file")
        }
    }

    // ---------- master-password gate for sensitive actions ----------

    /** Opens the gate for a sensitive action. The UI shows a "type your master password" dialog. */
    fun requestGate(action: GateAction) {
        gateError = null
        gate = action
    }

    fun cancelGate() {
        gate = null
        gateError = null
    }

    /** Called by the gate dialog. Runs the action when the CURRENT master password checks out. */
    fun submitGate(pw: String) {
        val action = gate ?: return
        if (busy) return
        val wait = remainingLockSeconds()
        if (wait > 0) {
            gateError = "Too many wrong attempts. Wait $wait s and try again."
            return
        }
        if (!store.isUnlocked() || sessionSk == null) {
            // the vault locked itself meanwhile - the user has to unlock again
            gate = null
            gateError = null
            route = if (store.fileExists()) Route.Locked else Route.Setup
            return
        }
        busy = true
        scope.launch {
            val chars = pw.toCharArray()
            try {
                val ok = withContext(Dispatchers.Default) { store.verifyPassword(chars, sessionSk) }
                if (ok) {
                    attemptsCleared()
                    gate = null
                    gateError = null
                    gatePwHash = sha256(pw.toByteArray(Charsets.UTF_8))
                    runGated(action)
                } else {
                    wrongAttempt()
                    val w = remainingLockSeconds()
                    gateError = "Wrong master password." + if (w > 0) " Locked for $w s." else ""
                }
            } catch (e: Exception) {
                gateError = "Couldn't verify the password - lock and unlock the vault, then try again."
            } finally {
                chars.fill('\u0000')
                busy = false
            }
        }
    }

    private fun runGated(action: GateAction) {
        when (action) {
            GateAction.CHANGE_PASSWORD -> gateAfterChangePassword = true
            GateAction.EXPORT_BACKUP -> startExport()
            GateAction.EXPORT_CSV -> startCsvExport()
            GateAction.SHOW_KIT -> {
                route = Route.Kit(false)
            }
            GateAction.DISABLE_BIO -> disableBio()
            GateAction.DISABLE_YUBI -> disableYubi()
            GateAction.ERASE_ALL -> eraseAll()
            GateAction.IMPORT_BACKUP -> importHook()
            GateAction.IMPORT_CSV -> importCsvHook()
            GateAction.TOTP_REVEAL -> totpUnlocked = true
        }
    }

    /**
     * SHA-256 of the master password the step-up gate last verified. Lets the
     * burn-code dialog refuse "same as master password" without ever storing the
     * master password itself. Wiped on lock.
     */
    private var gatePwHash: ByteArray? = null

    private fun sha256(bytes: ByteArray): ByteArray =
        java.security.MessageDigest.getInstance("SHA-256").digest(bytes)

    /** Set when the change-password dialog may open (after the gate verified the current password). */
    var gateAfterChangePassword by mutableStateOf(false)
        private set

    fun clearChangePasswordApproval() {
        gateAfterChangePassword = false
    }

    // ---------- inactivity timeout ----------

    private var lastInteraction = 0L

    fun onUserInteraction() {
        lastInteraction = SystemClock.elapsedRealtime()
    }

    /** Called every ~15 s and on resume; locks the vault after N minutes of no touching. */
    fun checkInactivity() {
        if (!store.isUnlocked()) return
        if (suppressLock) return
        if (inactivityMin <= 0) return
        if (lastInteraction == 0L) return
        val idle = SystemClock.elapsedRealtime() - lastInteraction
        if (idle >= inactivityMin * 60_000L) {
            lock()
            toast("Locked after $inactivityMin min of inactivity")
        }
    }

    private val inactivityTicker = object : Runnable {
        override fun run() {
            checkInactivity()
            checkIntegrityWatch()
            handler.postDelayed(this, 15_000)
        }
    }

    /**
     * Key-tamper watchdog polling (batch 3): the native core re-verifies an HMAC tag
     * over the sharded vault key every few seconds; if it ever reports "poisoned" the
     * key no longer matches what was armed (memory corruption / tampering) - wipe
     * everything and make the user re-unlock.
     */
    fun checkIntegrityWatch() {
        if (!store.isUnlocked()) return
        if (store.integrityStatus() == "poisoned") {
            lock()
            notice = "The vault key integrity check FAILED (its memory was modified " +
                "or left RAM). The vault was locked and wiped as a precaution. Re-unlock " +
                "- and if this repeats, treat this device as compromised."
        }
    }

    /** Locks the vault when the screen goes off (cold-boot defence, can be turned off). */
    private val screenOffReceiver = object : android.content.BroadcastReceiver() {
        override fun onReceive(ctx: android.content.Context?, intent: android.content.Intent?) {
            if (intent?.action == android.content.Intent.ACTION_SCREEN_OFF &&
                lockScreenOffOn && store.isUnlocked() && !suppressLock
            ) {
                lock()
            }
        }
    }

    init {
        // decrypted attachment copies are short-lived: wipe whatever an earlier session left
        // behind. Deliberately NOT cleared on lock() - the app locks when going to the
        // background, which would delete a file an external viewer is about to open.
        clearAttachmentCache()
        lastInteraction = SystemClock.elapsedRealtime()
        store.afterSave = { rememberVaultIdentity() }
        store.trashDays = trashDays
        handler.postDelayed(inactivityTicker, 15_000)
        restoreHardenedPrefs()
        pinSignatureOnFirstRun()
        try {
            androidx.core.content.ContextCompat.registerReceiver(
                activity,
                screenOffReceiver,
                android.content.IntentFilter(android.content.Intent.ACTION_SCREEN_OFF),
                androidx.core.content.ContextCompat.RECEIVER_NOT_EXPORTED,
            )
        } catch (e: Exception) {
            // receiver registration failed - the inactivity timeout still covers locking
        }
    }

    /**
     * Hardened prefs restore (batch 3): the security-relevant settings are mirrored
     * into a MAC-protected store. On startup the protected values are restored FROM
     * that store, so plain-preferences edits made outside the app (root) are reverted;
     * a broken tag means someone tampered with them - wipe the store, warn loudly.
     */
    private fun restoreHardenedPrefs() {
        val hp = HardenedPrefs.load(activity)
        if (hp.tampered) {
            HardenedPrefs.wipe(activity)
            notice = "WARNING: the app's protected settings were MODIFIED outside this " +
                "app (their integrity tag failed). They were reset to defaults. If you did " +
                "not do this, treat the device as compromised."
            return
        }
        val json = hp.json ?: return
        var changed = false
        val e = prefs.edit()
        for (k in HardenedPrefs.PROTECTED_KEYS) {
            if (!json.has(k)) continue
            when (val v = json.get(k)) {
                is Boolean -> {
                    if (prefs.getBoolean(k, !v) != v) {
                        e.putBoolean(k, v); changed = true
                        when (k) {
                            "paranoid_env" -> paranoidOn = v
                            "panic_shake" -> panicShakeOn = v
                            "private_kb" -> privateKeyboard = v
                            "autofill_enabled" -> autofillOn = v
                            "totp_lock" -> totpLockOn = v
                            "secure_kb" -> secureKeyboardOn = v
                            "lock_screen_off" -> lockScreenOffOn = v
                        }
                    }
                }
                is Int -> {
                    if (prefs.getInt(k, -1) != v) {
                        e.putInt(k, v); changed = true
                        when (k) {
                            "pw_days" -> pwDays = v
                            "inactivity_min" -> inactivityMin = v
                            "erase_after" -> eraseAfter = v
                            "trash_days" -> {
                                trashDays = v
                                store.trashDays = v
                            }
                        }
                    }
                }
            }
        }
        if (changed) e.apply()
    }

    /**
     * Runtime APK signature pin (batch 3): the FIRST run records the signing
     * certificate hash (inside the MAC-protected store); every later unlock compares.
     */
    private fun pinSignatureOnFirstRun() {
        val current = SignaturePin.currentCertHash(activity) ?: return
        if (prefs.getString("apk_sig_pin", null) == null) {
            prefs.edit().putString("apk_sig_pin", current).apply()
            HardenedPrefs.save(activity, prefs)
        } else {
            val verdict = SignaturePin.decide(
                prefs.getString("apk_sig_pin", null),
                current
            )
            signatureChanged = verdict == SignaturePin.Verdict.CHANGED
            if (signatureChanged) {
                refreshEnvWatch()
            }
        }
    }

    private fun clearAttachmentCache() {
        try {
            File(activity.cacheDir, "attachments").deleteRecursively()
        } catch (e: Exception) {
            // best effort
        }
    }

    // ---------- password health ----------

    fun healthIssues(): List<HealthCheck.Issue> =
        HealthCheck.check(fullEntries(), System.currentTimeMillis())

    // ---------- settings ----------

    /** Sets a new master password, rotates the vault key, and (for older vaults) turns on the Secret Key. */
    fun changePassword(pw: String, done: () -> Unit) {
        if (busy) return
        val wasEnabled = store.usesSecretKey()
        val current = sessionSk
        val sk: ByteArray = current ?: if (wasEnabled) {
            toast("Your Secret Key isn't loaded. Lock the vault, then unlock with your master password and Secret Key.")
            return
        } else {
            SecretKeys.generate()
        }
        busy = true
        scope.launch {
            val chars = pw.toCharArray()
            try {
                // keep a copy on this phone first so a new Secret Key can never be lost
                DeviceSecret.save(skFile, sk)
                withContext(Dispatchers.Default) { store.changePassword(chars, sk) }
                skOnDevice = true
                skEnabled = true
                sessionSk = sk
                try {
                    BioKeys.delete()
                } catch (e: Exception) {
                    // ignore
                }
                bioOn = false
                markPasswordUnlock()
                rememberVaultIdentity()
                notice = "Your master password was changed and your vault's encryption key was ROTATED " +
                    "(a brand-new key now protects everything).\n\n" +
                    "- Biometric unlock was switched off because it was tied to the old key. Turn it back on in Settings.\n" +
                    "- Old backups still open with your OLD master password. Export a fresh backup now."
                if (!wasEnabled) route = Route.Kit(true)
                done()
            } catch (e: OutOfMemoryError) {
                toast("Not enough free memory for this strength. Close other apps and try again.")
            } catch (e: Exception) {
                toast("Couldn't change the password")
            } finally {
                chars.fill('\u0000')
                busy = false
            }
        }
    }

    /** Switches between standard and Maximum Argon2 settings. Needs the master password. done(null) = success. */
    fun changeStrength(pw: String, maximum: Boolean, done: (String?) -> Unit) {
        if (busy) return
        val sk = sessionSk
        if (store.usesSecretKey() && sk == null) {
            done("Your Secret Key isn't loaded. Lock the vault, then unlock with your master password and Secret Key.")
            return
        }
        busy = true
        scope.launch {
            val chars = pw.toCharArray()
            try {
                val ok = withContext(Dispatchers.Default) { store.changeStrength(chars, sk, maximum) }
                if (ok) {
                    maxArgon = maximum
                    markPasswordUnlock()
                    rememberVaultIdentity()
                    toast(if (maximum) "Maximum protection is on" else "Standard protection is on")
                    done(null)
                } else {
                    done("Wrong master password.")
                }
            } catch (e: OutOfMemoryError) {
                done("This phone doesn't have enough free memory for Maximum mode.")
            } catch (e: Exception) {
                done("Couldn't change the setting.")
            } finally {
                chars.fill('\u0000')
                busy = false
            }
        }
    }

    fun eraseAll() {
        handler.removeCallbacks(clearClip)
        try {
            activity.getSystemService(ClipboardManager::class.java).clearPrimaryClip()
        } catch (e: Exception) {
            // ignore
        }
        try {
            BioKeys.delete()
        } catch (e: Exception) {
            // ignore
        }
        yubiFile.delete()
        File(yubiFile.path + ".tmp").delete()
        DeviceSecret.delete(skFile)
        HardenedPrefs.wipe(activity)
        PasskeyIndex.clear(activity)
        prefs.edit().clear().apply()
        store.erase()
        sessionSk?.fill(0)
        sessionSk = null
        entries = emptyList()
        bioOn = false
        skEnabled = false
        skOnDevice = false
        pwDays = 7
        maxArgon = false
        privateKeyboard = true
        inactivityMin = 5
        eraseAfter = 0
        autofillOn = false
        totpLockOn = false
        totpUnlocked = false
        trashDays = 30
        yubiOn = false
        signatureChanged = false
        secureKeyboardOn = true
        lockScreenOffOn = true
        gate = null
        gateError = null
        errorMsg = null
        route = Route.Setup
    }

    fun startExport() = exportHook("ironvault-backup.ivault")

    /** CSV export is gated (plain text!) - this runs only after the password gate passed. */
    fun startCsvExport() {
        if (!store.isUnlocked()) {
            toast("Unlock the vault first")
            return
        }
        exportCsvHook(VaultTransfer.EXPORT_NAME)
    }

    fun finishCsvExport(uri: Uri?) {
        suppressLock = false
        if (uri == null) return
        try {
            val csv = VaultTransfer.exportRows(fullEntries())
            activity.contentResolver.openOutputStream(uri, "wt")!!.use {
                it.write(Csv.write(csv).toByteArray(Charsets.UTF_8))
            }
            notice = "CSV saved - and it is UNPROTECTED.\n\n" +
                "The file contains every username and password as plain text. Import it where you " +
                "need it, then delete it (also from the trash / cloud sync of wherever you put it)."
        } catch (e: Exception) {
            toast("Couldn't save the CSV")
        }
    }

    /** Adds entries from another password manager's CSV; existing entries are never changed. */
    fun startCsvImport() {
        if (!store.isUnlocked()) {
            toast("Unlock the vault first")
            return
        }
        importCsvHook()
    }

    fun finishCsvImport(uri: Uri?) {
        suppressLock = false
        if (uri == null) return
        try {
            val bytes = activity.contentResolver.openInputStream(uri)!!.use { it.readBytes() }
            if (bytes.size > 10_000_000) throw IllegalArgumentException("too big")
            val (parsed, skipped) = VaultTransfer.importEntries(String(bytes, Charsets.UTF_8))
            if (parsed.isEmpty()) {
                errorMsg = "No logins found in that CSV. Export from the other password manager as CSV and try again."
                return
            }
            val (fresh, dup) = VaultTransfer.newEntries(fullEntries(), parsed)
            if (fresh.isEmpty()) {
                toast("Nothing new to import" +
                    (if (dup > 0) " ($dup duplicates skipped)" else "") + ".")
                return
            }
            store.addImported(fresh)
            reloadFromStore()
            // imported entries may contain 2FA seeds: the TOTP lock resets on import
            totpUnlocked = false
            toast(
                "Imported ${fresh.size} new entries" +
                    (if (dup > 0) " ($dup duplicates skipped)" else "") +
                    (if (skipped > 0) " ($skipped rows unreadable)" else "") +
                    "."
            )
        } catch (e: Exception) {
            errorMsg = "Couldn't read that CSV. Export from the other password manager as CSV and try again."
        }
    }

    fun finishExport(uri: Uri?) {
        suppressLock = false
        if (uri == null) return
        try {
            val bytes = store.exportBytes()
            activity.contentResolver.openOutputStream(uri, "wt")!!.use { it.write(bytes) }
            toast("Encrypted backup saved")
        } catch (e: Exception) {
            toast("Couldn't save the backup")
        }
    }

    /** Import is only offered with an explicit "this replaces your vault" confirmation + password. */
    fun startImport() {
        if (store.fileExists()) requestGate(GateAction.IMPORT_BACKUP)
        else importHook()
    }

    fun finishImport(uri: Uri?) {
        suppressLock = false
        if (uri == null) return
        try {
            val bytes = activity.contentResolver.openInputStream(uri)!!.use { it.readBytes() }
            if (bytes.size > 20_000_000) throw IllegalArgumentException("too big")
            store.importBytes(bytes)
            bioOn = false
            skEnabled = store.usesSecretKey()
            maxArgon = store.isMaximum()
            skOnDevice = DeviceSecret.load(skFile) != null
            totpUnlocked = false
            errorMsg = null
            rememberVaultIdentity()
            route = Route.Locked
            toast(
                if (skEnabled) "Backup restored. Enter its master password and Secret Key."
                else "Backup restored. Enter its master password."
            )
        } catch (e: Exception) {
            errorMsg = "That file isn't a valid IronVault backup."
        }
    }

    // ---------- hardware-backed key reporting ----------

    /** Null = unknown. Used by Settings to warn when keys are NOT in secure hardware. */
    fun hardwareStatus(): Pair<Boolean?, Boolean?> = try {
        Pair(BioKeys.hardwareBacked(), DeviceSecret.hardwareBacked())
    } catch (e: Exception) {
        Pair(null, null)
    }
}
