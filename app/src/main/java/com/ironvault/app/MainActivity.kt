package com.ironvault.app

import android.app.Activity
import android.hardware.Sensor
import android.hardware.SensorEvent
import android.hardware.SensorEventListener
import android.hardware.SensorManager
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

    /**
     * Shake-to-panic: two hard acceleration spikes within a short window trigger
     * [VaultController.panic] (clipboard wiped, vault locked, app closed). This is
     * the "someone is walking toward me" gesture - nothing is deleted.
     */
    private val shakeListener = object : SensorEventListener {
        private var firstSpikeAt = 0L
        override fun onSensorChanged(event: SensorEvent) {
            val g = 9.81f
            val x = event.values[0] / g
            val y = event.values[1] / g
            val z = event.values[2] / g
            val force = Math.sqrt((x * x + y * y + z * z).toDouble())
            if (force > PANIC_SHAKE_FORCE) {
                val now = System.currentTimeMillis()
                if (now - firstSpikeAt < PANIC_SHAKE_WINDOW_MS && ::c.isInitialized) {
                    firstSpikeAt = 0L
                    c.panic()
                } else {
                    firstSpikeAt = now
                }
            }
        }

        override fun onAccuracyChanged(sensor: Sensor?, accuracy: Int) {}
    }

    private fun startShakeWatch() {
        val sm = getSystemService(SENSOR_SERVICE) as? SensorManager ?: return
        val accel = sm.getDefaultSensor(Sensor.TYPE_ACCELEROMETER) ?: return
        sm.registerListener(shakeListener, accel, SensorManager.SENSOR_DELAY_GAME)
    }

    private fun stopShakeWatch() {
        try {
            (getSystemService(SENSOR_SERVICE) as? SensorManager)?.unregisterListener(shakeListener)
        } catch (e: Exception) {
            // best effort
        }
    }

    private companion object {
        /** Gravity multiples that count as a "hard shake" spike. */
        const val PANIC_SHAKE_FORCE = 4.0
        /** Two spikes within this window trigger the panic. */
        const val PANIC_SHAKE_WINDOW_MS = 600L
    }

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
            try {
                window.setHideOverlayWindows(true)
            } catch (e: Exception) {
                // a vendor ROM or test environment can refuse the call; overlay hiding is
                // defense-in-depth on top of filterTouchesWhenObscured and must never
                // take the whole activity down
            }
        }
        // only real accessibility tools (e.g. TalkBack) may read the screen (Android 14+)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            decor.setAccessibilityDataSensitive(View.ACCESSIBILITY_DATA_SENSITIVE_YES)
        }
        // no task-switcher thumbnail either (FLAG_SECURE already blanks it; this
        // removes the screenshot machinery entirely, Android 13+)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            setRecentsScreenshotEnabled(false)
        }
        // Android 14+: if a screenshot is taken anyway (some vendor builds let one
        // through despite FLAG_SECURE), lock immediately - belt and braces. Backed
        // by the DETECT_SCREEN_CAPTURE permission (normal, non-network: the air-gap
        // invariant in AirGap.kt is untouched).
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            try {
                registerScreenCaptureCallback(
                    androidx.core.content.ContextCompat.getMainExecutor(this),
                    Activity.ScreenCaptureCallback {
                        if (::c.isInitialized && !c.suppressLock) c.lock()
                    }
                )
            } catch (e: Exception) {
                // a vendor ROM rejected the registration; FLAG_SECURE remains the guard
            }
        }
    }

    // Every touch / key press counts as activity for the inactivity timeout.
    override fun onUserInteraction() {
        super.onUserInteraction()
        if (::c.isInitialized) c.onUserInteraction()
    }

    /**
     * Process-death scrub (batch 3): when the system is about to kill us and memory
     * goes away, drop everything unlockable first - the vault lock zeroizes the
     * native key and the decrypted entries; the clipboard cache dies with the task.
     */
    override fun onTrimMemory(level: Int) {
        super.onTrimMemory(level)
        if (::c.isInitialized && level >= TRIM_MEMORY_COMPLETE && !c.suppressLock) {
            if (c.route != Route.Locked) c.lock()
        }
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
            c.refreshEnvWatch()
            startNfcUnlockIfArmed()
            // the shake gesture only listens while the app is on screen
            if (c.panicShakeOn) startShakeWatch()
        }
    }

    override fun onPause() {
        super.onPause()
        if (::c.isInitialized) YubiKeyReader.stop(this)
        stopShakeWatch()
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
