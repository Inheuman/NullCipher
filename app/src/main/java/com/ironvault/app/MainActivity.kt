package com.ironvault.app

import android.os.Build
import android.os.Bundle
import android.view.View
import android.view.WindowManager
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.ui.Modifier
import androidx.fragment.app.FragmentActivity

class MainActivity : FragmentActivity() {
    private lateinit var c: VaultController

    private val exportLauncher = registerForActivityResult(
        ActivityResultContracts.CreateDocument("application/octet-stream")
    ) { uri -> c.finishExport(uri) }

    private val importLauncher = registerForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri -> c.finishImport(uri) }

    private val exportCsvLauncher = registerForActivityResult(
        ActivityResultContracts.CreateDocument("text/csv")
    ) { uri -> c.finishCsvExport(uri) }

    private val importCsvLauncher = registerForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri -> c.finishCsvImport(uri) }

    private val kitLauncher = registerForActivityResult(
        ActivityResultContracts.CreateDocument("application/octet-stream")
    ) { uri -> c.finishKit(uri) }

    private val yubiSetupLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        val digest = result.data?.getByteArrayExtra(YubiKeyActivity.EXTRA_DIGEST)
        val challenge = result.data?.getByteArrayExtra(YubiKeyActivity.EXTRA_CHALLENGE)
        c.finishYubiSetup(
            result.resultCode == YubiKeyActivity.RESULT_TAPPED && digest != null && challenge != null,
            digest,
            challenge,
        )
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // Blocks screenshots, screen recording and the recent-apps thumbnail.
        window.setFlags(
            WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE
        )
        enableEdgeToEdge()

        c = VaultController(this)
        c.exportHook = { name ->
            c.suppressLock = true
            exportLauncher.launch(name)
        }
        c.importHook = {
            c.suppressLock = true
            importLauncher.launch(arrayOf("*/*"))
        }
        c.exportCsvHook = { name ->
            c.suppressLock = true
            exportCsvLauncher.launch(name)
        }
        c.importCsvHook = {
            c.suppressLock = true
            importCsvLauncher.launch(arrayOf("*/*"))
        }
        c.kitHook = { name ->
            c.suppressLock = true
            kitLauncher.launch(name)
        }
        c.yubiSetupHook = { challenge ->
            c.suppressLock = true
            yubiSetupLauncher.launch(
                android.content.Intent(this, YubiKeyActivity::class.java)
                    .putExtra(YubiKeyActivity.EXTRA_CHALLENGE, challenge)
            )
        }

        setContent {
            val dark = isSystemInDarkTheme()
            MaterialTheme(colorScheme = if (dark) darkColorScheme() else lightColorScheme()) {
                Surface(modifier = Modifier.fillMaxSize()) {
                    App(c)
                }
            }
        }

        hardenWindow()
    }

    /** Screen-leak protection that is always on. */
    private fun hardenWindow() {
        val decor = window.decorView
        // other apps / autofill services can't read or save what is in our fields
        decor.importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS
        // ignore taps while another app is drawing over us (tap-jacking)
        decor.filterTouchesWhenObscured = true
        // hide other apps' overlay windows while we are on screen (Android 12+)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            window.setHideOverlayWindows(true)
        }
        // only real accessibility tools (e.g. TalkBack) may read the screen (Android 14+)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            decor.setAccessibilityDataSensitive(View.ACCESSIBILITY_DATA_SENSITIVE_YES)
        }
    }

    // Every touch / key press counts as activity for the inactivity timeout.
    override fun onUserInteraction() {
        super.onUserInteraction()
        if (::c.isInitialized) c.onUserInteraction()
    }

    // The vault locks the moment you leave the app, and after the configured
    // number of minutes without any interaction.
    override fun onStop() {
        super.onStop()
        if (::c.isInitialized && !c.suppressLock) c.lock()
    }

    override fun onResume() {
        super.onResume()
        if (::c.isInitialized) {
            c.checkInactivity()
            startNfcUnlockIfArmed()
        }
    }

    override fun onPause() {
        super.onPause()
        if (::c.isInitialized) YubiKeyReader.stop(this)
    }

    /**
     * While the lock screen is up and a YubiKey wrap exists for this vault, listen for the
     * key: one tap sends the stored challenge and unlocks (possession factor).
     */
    private fun startNfcUnlockIfArmed() {
        val challenge = if (::c.isInitialized && c.yubiOn && c.route == Route.Locked) c.yubiChallenge() else null
        if (challenge != null) {
            val ok = YubiKeyReader.start(this, YubiKeyCrypto.SLOT_CHAL_HMAC1, challenge) { digest ->
                if (!c.yubiUnlock(digest)) {
                    c.errorMsg = "The YubiKey didn't unlock this vault. Use your master password."
                }
            }
            if (!ok) YubiKeyReader.stop(this)
        } else {
            YubiKeyReader.stop(this)
        }
    }
}
