package com.ironvault.app

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.net.Uri
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.PersistableBundle
import android.provider.Settings
import android.security.keystore.KeyPermanentlyInvalidatedException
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
    data class Kit(val firstTime: Boolean) : Route
}

fun passwordProblem(pw: String, confirm: String): String? = when {
    pw.length < 12 -> "Use at least 12 characters (a passphrase of 4+ random words is ideal)."
    pw != confirm -> "The two passwords don't match."
    else -> null
}

class VaultController(private val activity: FragmentActivity) {
    private val store = VaultStore(File(activity.filesDir, "vault.json"))
    private val skFile = File(activity.filesDir, "secretkey.bin")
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

    val needsTypedSecretKey: Boolean get() = skEnabled && !skOnDevice

    /** Set while a system file picker is open, so the vault doesn't lock itself. */
    var suppressLock = false
    var exportHook: (String) -> Unit = {}
    var importHook: () -> Unit = {}
    var kitHook: (String) -> Unit = {}

    fun toast(m: String) {
        Toast.makeText(activity, m, Toast.LENGTH_SHORT).show()
    }

    // ---------- "type your master password every so often" ----------

    private fun bootCount(): Int = try {
        Settings.Global.getInt(activity.contentResolver, Settings.Global.BOOT_COUNT)
    } catch (e: Exception) {
        -1
    }

    private fun markPasswordUnlock() {
        prefs.edit()
            .putLong("last_pw", System.currentTimeMillis())
            .putInt("boot", bootCount())
            .apply()
    }

    /** Biometrics are only allowed shortly after a real password unlock, and never after a restart. */
    fun bioAllowed(): Boolean {
        if (!store.hasBio()) return false
        val last = prefs.getLong("last_pw", 0L)
        if (last == 0L) return false
        if (prefs.getInt("boot", -2) != bootCount()) return false
        val age = System.currentTimeMillis() - last
        return age >= 0 && age <= pwDays * 86_400_000L
    }

    fun updatePrivateKeyboard(on: Boolean) {
        privateKeyboard = on
        prefs.edit().putBoolean("private_kb", on).apply()
    }

    fun updatePwDays(d: Int) {
        pwDays = d
        prefs.edit().putInt("pw_days", d).apply()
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
                entries = store.entries.toList()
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
                val ok = withContext(Dispatchers.Default) { store.unlock(chars, sk) }
                if (ok) {
                    if (sk != null) {
                        sessionSk = sk
                        if (!skOnDevice) {
                            DeviceSecret.save(skFile, sk)
                            skOnDevice = true
                        }
                    }
                    markPasswordUnlock()
                    entries = store.entries.toList()
                    route = Route.Home
                } else {
                    errorMsg = if (usesSk) "Wrong master password or Secret Key." else "Wrong master password."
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
        errorMsg = null
        if (store.fileExists()) route = Route.Locked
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
                    entries = store.entries.toList()
                    errorMsg = null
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

    fun saveEntry(e: Entry) {
        try {
            store.upsert(e)
            entries = store.entries.toList()
            route = Route.Detail(e.id)
        } catch (x: Exception) {
            toast("Couldn't save: ${x.message}")
        }
    }

    fun deleteEntry(id: String) {
        try {
            store.remove(id)
            entries = store.entries.toList()
            route = Route.Home
        } catch (x: Exception) {
            toast("Couldn't delete: ${x.message}")
        }
    }

    fun back() {
        route = when (val r = route) {
            is Route.Edit -> if (r.id != null) Route.Detail(r.id) else Route.Home
            is Route.Detail -> Route.Home
            Route.Settings -> Route.Home
            is Route.Kit -> Route.Settings
            else -> r
        }
    }

    // ---------- clipboard ----------

    private val clearClip = Runnable {
        try {
            activity.getSystemService(ClipboardManager::class.java).clearPrimaryClip()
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
        handler.removeCallbacks(clearClip)
        handler.postDelayed(clearClip, 30_000)
        if (Build.VERSION.SDK_INT < 33) toast("Copied - clears in 30 seconds")
    }

    // ---------- Secret Key / emergency kit ----------

    fun secretKeyText(): String? = sessionSk?.let { SecretKeys.format(it) }

    fun copySecretKey() {
        secretKeyText()?.let { copy("Secret Key", it) }
    }

    fun startKitExport() = kitHook("ironvault-emergency-kit.txt")

    fun finishKit(uri: Uri?) {
        suppressLock = false
        if (uri == null) return
        val key = secretKeyText() ?: return
        val text = "IRONVAULT EMERGENCY KIT\n\n" +
            "Secret Key: $key\n\n" +
            "You need this Secret Key AND your master password to open an IronVault backup on a new phone.\n" +
            "Keep this somewhere safe and SEPARATE from your vault backups (print it, or store it in a different password manager).\n" +
            "Never share it. Delete this file from your phone once it is stored safely.\n"
        try {
            activity.contentResolver.openOutputStream(uri, "wt")!!.use { it.write(text.toByteArray()) }
            toast("Saved. Move it somewhere safe, then delete it from this phone.")
        } catch (e: Exception) {
            toast("Couldn't save the file")
        }
    }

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
        DeviceSecret.delete(skFile)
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
        errorMsg = null
        route = Route.Setup
    }

    fun startExport() = exportHook("ironvault-backup.ivault")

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
            errorMsg = null
            route = Route.Locked
            toast(
                if (skEnabled) "Backup restored. Enter its master password and Secret Key."
                else "Backup restored. Enter its master password."
            )
        } catch (e: Exception) {
            errorMsg = "That file isn't a valid IronVault backup."
        }
    }
}
