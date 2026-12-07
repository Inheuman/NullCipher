package com.ironvault.app

import androidx.biometric.BiometricManager
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File

/**
 * On-device vault tests: real Android Keystore availability, the full
 * create -> save -> reopen -> unlock cycle on the device filesystem, trash behavior
 * and which backend is live (native Rust core when the .so shipped, Kotlin otherwise).
 */
@RunWith(AndroidJUnit4::class)
class VaultStoreDeviceTest {

    private val ctx get() = InstrumentationRegistry.getInstrumentation().targetContext

    private fun cleanVaultDir() {
        File(ctx.filesDir, "vault.json").delete()
        File(ctx.filesDir, "vault.json.tmp").delete()
    }

    @Test
    fun vaultLifecycleOnDevice() {
        cleanVaultDir()
        val pw = "instrumented test master password 42!"
        val sk = SecretKeys.generate()

        val store = VaultStore(File(ctx.filesDir, "vault.json"))
        assertTrue("backend must be one of the two", store.backend in setOf("native", "kotlin"))
        assertFalse(store.fileExists())
        store.create(pw.toCharArray(), sk)
        assertTrue(store.fileExists())
        assertTrue(store.isUnlocked())

        store.upsert(Entry(id = "d1", title = "Device entry", username = "u@dev.io", password = "pw123456789"))
        store.trash("d1")
        assertTrue(store.entries.single().isTrashed)
        store.restoreFromTrash("d1")
        assertFalse(store.entries.single().isTrashed)
        store.lock()
        assertFalse(store.isUnlocked())

        val again = VaultStore(File(ctx.filesDir, "vault.json"))
        assertTrue(again.unlock(pw.toCharArray(), sk))
        assertEquals(1, again.entries.size)
        assertEquals("Device entry", again.entries[0].title)

        // wrong password refused
        assertFalse(VaultStore(File(ctx.filesDir, "vault.json")).unlock("wrong".toCharArray(), sk))
        cleanVaultDir()
    }

    @Test
    fun keystoreBackedSecretKeyRoundTrip() {
        // DeviceSecret uses a plain AndroidKeystore AES key (no user-auth gate), so this
        // exercises the REAL hardware keystore path on the emulator
        val f = File(ctx.filesDir, "test-sk.bin")
        f.delete()
        val sk = SecretKeys.generate()
        DeviceSecret.save(f, sk)
        val loaded = DeviceSecret.load(f)
        assertNotNull("Keystore-backed save/load must round-trip on device", loaded)
        assertTrue(sk.contentEquals(loaded!!))
        DeviceSecret.delete(f)
        assertFalse(f.exists())
        // hardware-backed flag is device-dependent, just make sure the call doesn't blow up
        DeviceSecret.hardwareBacked()
    }

    @Test
    fun biometricKeyCanBeCreatedAndDeleted() {
        // AndroidKeyStore refuses to GENERATE a per-use-auth biometric key when no strong
        // biometric is enrolled (enforced since API 30, see AndroidKeyStoreKeyGeneratorSpi
        // engineInit: "At least one biometric must be enrolled..."). CI emulators have no
        // fingerprint/face enrolled, so this only runs where the feature actually exists:
        // a real device (or an emulator with an enrolled biometric). The prompt/decrypt
        // side is covered by the manual UI flows.
        val canAuth = BiometricManager.from(ctx)
            .canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG)
        assumeTrue(
            "needs an enrolled strong biometric (canAuthenticate=$canAuth)",
            canAuth == BiometricManager.BIOMETRIC_SUCCESS
        )
        BioKeys.createKey()
        BioKeys.delete()
    }
}
