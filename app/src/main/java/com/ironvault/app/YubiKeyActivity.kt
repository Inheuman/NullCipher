package com.ironvault.app

import android.app.Activity
import android.content.Intent
import android.nfc.NfcAdapter
import android.nfc.Tag
import android.nfc.tech.IsoDep
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Button
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.fragment.app.FragmentActivity
import java.security.SecureRandom

/**
 * NFC plumbing for the YubiKey second factor: reader-mode registration plus a small
 * activity that walks the user through the setup tap (the unlock tap happens directly in
 * the main app, see [VaultController.yubiUnlock] and MainActivity's reader hook).
 *
 * This activity NEVER holds vault secrets - it only captures the HMAC-SHA1 digest of a
 * fixed challenge and hands it back to the caller, whose (unlocked) controller derives
 * the wrap key. The challenge-response protocol (SELECT A0000005272001, INS 0x01,
 * P1 = slot, 20-byte digest) lives in [YubiKeyCrypto]; no Yubico library is used.
 */
object YubiKeyReader {

    /** Starts reader-mode dispatch. Returns false when this device has no NFC. */
    fun start(activity: Activity, slot: Int, challenge: ByteArray, onDigest: (ByteArray) -> Unit): Boolean {
        val adapter = NfcAdapter.getDefaultAdapter(activity) ?: return false
        val timeout = 30_000 // a touch-required slot blocks until the sensor is touched
        return try {
            adapter.enableReaderMode(
                activity,
                { tag ->
                    val digest = readDigest(tag, slot, challenge, timeout)
                    if (digest != null) {
                        activity.runOnUiThread { onDigest(digest) }
                    }
                },
                NfcAdapter.FLAG_READER_NFC_A or NfcAdapter.FLAG_READER_NFC_B or
                    NfcAdapter.FLAG_READER_SKIP_NDEF_CHECK,
                null,
            )
            true
        } catch (e: Exception) {
            false
        }
    }

    fun stop(activity: Activity) {
        try {
            NfcAdapter.getDefaultAdapter(activity)?.disableReaderMode(activity)
        } catch (e: Exception) {
            // ignore
        }
    }

    /** SELECTs the OTP applet and runs one challenge-response. */
    internal fun readDigest(tag: Tag, slot: Int, challenge: ByteArray, timeoutMs: Int): ByteArray? {
        val iso = IsoDep.get(tag) ?: return null
        return try {
            iso.connect()
            iso.timeout = timeoutMs
            val sel = iso.transceive(YubiKeyCrypto.selectApdu())
            if (sel.size < 2 || sel[sel.size - 2].toInt() != 0x90 || sel[sel.size - 1].toInt() != 0x00) {
                return null
            }
            YubiKeyCrypto.parseResponse(iso.transceive(YubiKeyCrypto.challengeApdu(slot, challenge)))
        } catch (e: Exception) {
            null
        } finally {
            try {
                iso.close()
            } catch (e: Exception) {
                // ignore
            }
        }
    }
}

/**
 * Setup screen: captures one challenge-response tap from the YubiKey (slot 1 must be
 * configured for HMAC-SHA1 challenge-response, e.g. `ykman otp chalresp slot1 --generate`)
 * and returns the digest to the caller, which wraps the vault key and stores yubi.bin.
 */
@OptIn(ExperimentalMaterial3Api::class)
class YubiKeyActivity : FragmentActivity() {

    companion object {
        const val EXTRA_CHALLENGE = "challenge"
        const val EXTRA_DIGEST = "digest"
        const val RESULT_TAPPED = 7
    }

    private var status by mutableStateOf("Waiting for your YubiKey...")
    private var done by mutableStateOf(false)
    private var challenge: ByteArray = ByteArray(32)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        try {
            enableEdgeToEdge()
        } catch (e: Exception) {
            // ignore
        }
        challenge = intent.getByteArrayExtra(EXTRA_CHALLENGE) ?: ByteArray(32).also {
            SecureRandom().nextBytes(it)
        }
        val nfcOk = NfcAdapter.getDefaultAdapter(this) != null
        if (!nfcOk) status = "This phone doesn't have NFC, so it can't talk to a YubiKey."
        setContent {
            MaterialTheme(colorScheme = if (isSystemInDarkTheme()) darkColorScheme() else lightColorScheme()) {
                Surface(modifier = Modifier.fillMaxSize()) {
                    YubiSetupScreen()
                }
            }
        }
    }

    override fun onResume() {
        super.onResume()
        if (!done) {
            YubiKeyReader.start(this, YubiKeyCrypto.SLOT_CHAL_HMAC1, challenge, ::onDigest)
        }
    }

    override fun onPause() {
        super.onPause()
        YubiKeyReader.stop(this)
    }

    private fun onDigest(digest: ByteArray) {
        done = true
        status = "Got it! Return to IronVault to finish the setup."
        val data = Intent().putExtra(EXTRA_DIGEST, digest).putExtra(EXTRA_CHALLENGE, challenge)
        setResult(RESULT_TAPPED, data)
    }

    @Composable
    private fun YubiSetupScreen() {
        Scaffold { pad ->
            Column(
                Modifier
                    .padding(pad)
                    .fillMaxSize()
                    .padding(24.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp, androidx.compose.ui.Alignment.CenterVertically),
            ) {
                Text("Set up YubiKey unlock", style = MaterialTheme.typography.headlineSmall)
                Text(
                    "Hold your YubiKey flat against the BACK of this phone until it vibrates. " +
                        "The key must be configured for HMAC-SHA1 challenge-response on slot 1 " +
                        "(ykman otp chalresp slot1 --generate). IronVault derives a second " +
                        "unlock key from the tap and wraps your vault key with it - the wrap is " +
                        "stored on this device only, never in backups.",
                    style = MaterialTheme.typography.bodyMedium
                )
                Text(status, style = MaterialTheme.typography.bodySmall)
                Button(
                    onClick = { finishAs(done) },
                    enabled = done,
                    modifier = Modifier.fillMaxWidth(),
                ) { Text(if (done) "Done" else "Waiting for tap...") }
                Button(
                    onClick = { finishAs(false) },
                    modifier = Modifier.fillMaxWidth(),
                ) { Text("Cancel") }
            }
        }
    }

    private fun finishAs(ok: Boolean) {
        if (!ok) setResult(RESULT_CANCELED)
        finish()
    }
}
