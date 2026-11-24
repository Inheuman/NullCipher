package com.ironvault.app

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File

class VaultStoreTest {
    @get:Rule
    val tmp = TemporaryFolder()

    private val pw = "correct horse battery staple".toCharArray()
    private val sk = ByteArray(20) { (it + 1).toByte() }

    private fun newFile() = File(tmp.root, "vault.json")
    private fun b64(b: ByteArray): String = java.util.Base64.getEncoder().encodeToString(b)
    private fun unb64(s: String): ByteArray = java.util.Base64.getDecoder().decode(s)

    private fun vaultWithOneEntry(f: File): VaultStore {
        val s = VaultStore(f)
        s.create(pw, sk)
        s.upsert(Entry(id = "1", title = "Mail", username = "me", password = "pa55"))
        return s
    }

    @Test
    fun createThenUnlockRestoresEntries() {
        val f = newFile()
        vaultWithOneEntry(f)
        val reopened = VaultStore(f)
        assertTrue(reopened.usesSecretKey())
        assertTrue(reopened.unlock(pw, sk))
        assertEquals(listOf("Mail"), reopened.entries.map { it.title })
        assertEquals("pa55", reopened.entries[0].password)
    }

    @Test
    fun wrongPasswordWrongSecretKeyAndMissingSecretKeyAreAllRejected() {
        val f = newFile()
        vaultWithOneEntry(f)
        assertFalse(VaultStore(f).unlock("not the password".toCharArray(), sk))
        assertFalse(VaultStore(f).unlock(pw, ByteArray(20) { 99 }))
        assertFalse(VaultStore(f).unlock(pw, null))
    }

    @Test
    fun theFileOnDiskContainsNoPlaintext() {
        val f = newFile()
        val s = VaultStore(f)
        s.create(pw, sk)
        s.upsert(
            Entry(
                id = "1", title = "TopSecretTitle", username = "alice@example.com",
                password = "SuperSecretPassw0rd!", notes = "private-note-text",
                totpSecret = "JBSWY3DPEHPK3PXP",
            )
        )
        val text = f.readText()
        for (secret in listOf(
            "TopSecretTitle", "alice@example.com", "SuperSecretPassw0rd!",
            "private-note-text", "JBSWY3DPEHPK3PXP"
        )) {
            assertFalse("file leaks: $secret", text.contains(secret))
        }
    }

    @Test
    fun tamperingWithTheEncryptedDataIsDetected() {
        val f = newFile()
        vaultWithOneEntry(f)
        val j = JSONObject(f.readText())
        val data = unb64(j.getString("data"))
        data[data.size / 2] = (data[data.size / 2].toInt() xor 0x55).toByte()
        j.put("data", b64(data))
        f.writeText(j.toString())
        assertFalse(VaultStore(f).unlock(pw, sk))
    }

    @Test
    fun tamperingWithTheKeyDerivationSettingsIsDetected() {
        val f = newFile()
        vaultWithOneEntry(f)
        val j = JSONObject(f.readText())
        j.put("t", j.getInt("t") - 1)
        f.writeText(j.toString())
        assertFalse(VaultStore(f).unlock(pw, sk))
    }

    @Test
    fun absurdSettingsInTheFileAreRefusedInsteadOfCrashingThePhone() {
        val f = newFile()
        vaultWithOneEntry(f)
        val j = JSONObject(f.readText())
        j.put("m", 999_999_999)
        f.writeText(j.toString())
        assertThrows(IllegalArgumentException::class.java) { VaultStore(f).unlock(pw, sk) }
    }

    @Test
    fun aDamagedFileIsReportedNotTreatedAsEmpty() {
        val f = newFile()
        f.writeText("this is not a vault")
        val s = VaultStore(f)
        assertTrue(s.fileExists())
        assertThrows(IllegalStateException::class.java) { s.unlock(pw, sk) }
    }

    @Test
    fun changingThePasswordRotatesTheKeyAndLeavesNoOldAccess() {
        val f = newFile()
        val a = vaultWithOneEntry(f)
        a.setBio(byteArrayOf(1, 2, 3), byteArrayOf(4, 5))
        assertTrue(a.hasBio())
        val oldDek = a.dekCopy()
        val oldData = JSONObject(f.readText()).getString("data")

        val newPw = "a totally different passphrase".toCharArray()
        a.changePassword(newPw, sk)

        assertFalse("vault key must change", oldDek.contentEquals(a.dekCopy()))
        assertFalse("biometric wrapping held the old key and must be removed", a.hasBio())
        assertFalse("data must be re-encrypted", oldData == JSONObject(f.readText()).getString("data"))

        val b = VaultStore(f)
        assertFalse(b.unlock(pw, sk))
        assertTrue(b.unlock(newPw, sk))
        assertEquals("pa55", b.entries.single().password)

        assertFalse("old vault key must not open the new file", VaultStore(f).unlockWithDek(oldDek))
    }

    private fun writeLegacyVault(f: File) {
        // exactly how version 1 of the app wrote vaults: no Secret Key, "v1" context strings
        val salt = ByteArray(16) { 9 }
        val m = 8192
        val t = 1
        val p = 1
        val kek = VaultCrypto.deriveKey(pw, salt, m, t, p)
        val dek = ByteArray(32) { 3 }
        val wrap = VaultCrypto.seal(kek, dek, "ironvault:v1:wrap:$m:$t:$p".toByteArray())
        val entries = JSONArray().put(Entry(id = "1", title = "Old", password = "oldpw").toJson()).toString()
        val data = VaultCrypto.seal(dek, entries.toByteArray(), "ironvault:v1:data".toByteArray())
        val h = JSONObject()
            .put("v", 1).put("salt", b64(salt)).put("m", m).put("t", t).put("p", p)
            .put("wrap", b64(wrap)).put("data", b64(data))
        f.writeText(h.toString())
    }

    @Test
    fun olderVaultsStillOpenAndCanBeUpgradedToASecretKey() {
        val f = newFile()
        writeLegacyVault(f)
        val s = VaultStore(f)
        assertFalse(s.usesSecretKey())
        assertTrue(s.unlock(pw, null))
        assertEquals("Old", s.entries.single().title)

        s.changePassword(pw, sk)
        assertTrue(s.usesSecretKey())

        val again = VaultStore(f)
        assertTrue(again.usesSecretKey())
        assertFalse("password alone must no longer be enough", again.unlock(pw, null))
        assertTrue(again.unlock(pw, sk))
        assertEquals("oldpw", again.entries.single().password)
    }

    @Test
    fun exportDropsTheBiometricPartAndImportRestoresTheVault() {
        val f = newFile()
        val a = vaultWithOneEntry(f)
        a.setBio(byteArrayOf(1, 2, 3), byteArrayOf(4, 5))
        val bytes = a.exportBytes()
        assertFalse(String(bytes).contains("\"bio\""))

        val f2 = File(tmp.root, "restored.json")
        val restored = VaultStore(f2)
        restored.importBytes(bytes)
        assertTrue(f2.exists())
        assertFalse(restored.hasBio())
        val reopened = VaultStore(f2)
        assertTrue(reopened.unlock(pw, sk))
        assertEquals("Mail", reopened.entries.single().title)
        assertFalse("restoring needs the Secret Key too", VaultStore(f2).unlock(pw, null))
    }

    @Test
    fun importRejectsGarbageAndLeavesNothingBehind() {
        val f = File(tmp.root, "x.json")
        assertThrows(Exception::class.java) { VaultStore(f).importBytes("not json".toByteArray()) }
        assertThrows(Exception::class.java) { VaultStore(f).importBytes("{}".toByteArray()) }
        assertFalse(f.exists())
    }

    @Test
    fun biometricStyleUnlockWithTheVaultKeyWorks() {
        val f = newFile()
        val a = vaultWithOneEntry(f)
        val dek = a.dekCopy()
        val b = VaultStore(f)
        assertTrue(b.unlockWithDek(dek))
        assertEquals("Mail", b.entries.single().title)
        assertFalse(VaultStore(f).unlockWithDek(ByteArray(32) { 1 }))
    }

    @Test
    fun lockForgetsEverything() {
        val f = newFile()
        val s = vaultWithOneEntry(f)
        assertTrue(s.isUnlocked())
        s.lock()
        assertFalse(s.isUnlocked())
        assertTrue(s.entries.isEmpty())
        assertThrows(IllegalStateException::class.java) { s.save() }
    }

    @Test
    fun deletingAnEntryIsPersisted() {
        val f = newFile()
        val s = vaultWithOneEntry(f)
        s.remove("1")
        val again = VaultStore(f)
        assertTrue(again.unlock(pw, sk))
        assertTrue(again.entries.isEmpty())
    }

    @Test
    fun eraseDeletesTheFile() {
        val f = newFile()
        val s = vaultWithOneEntry(f)
        s.erase()
        assertFalse(f.exists())
        assertFalse(s.fileExists())
    }

    @Test
    fun maximumModeCanBeChosenAtCreationAndSwitchedLater() {
        val f = newFile()
        val s = VaultStore(f)
        s.create(pw, sk, maximum = true)
        s.upsert(Entry(id = "1", title = "Mail", password = "pa55"))
        assertTrue(s.isMaximum())
        val j = JSONObject(f.readText())
        assertEquals(131072, j.getInt("m"))
        assertEquals(4, j.getInt("t"))

        val again = VaultStore(f)
        assertTrue(again.isMaximum())
        assertTrue(again.unlock(pw, sk))

        // a wrong password must be refused and must not touch the file
        val before = f.readText()
        assertFalse(again.changeStrength("wrong password".toCharArray(), sk, false))
        assertEquals("file must be untouched", before, f.readText())

        // the right password switches back to standard settings
        assertTrue(again.changeStrength(pw, sk, false))
        assertFalse(again.isMaximum())
        val reopened = VaultStore(f)
        assertFalse(reopened.isMaximum())
        assertTrue(reopened.unlock(pw, sk))
        assertEquals("pa55", reopened.entries.single().password)
    }

    @Test
    fun changingStrengthKeepsTheVaultKeyAndTheBiometricWrap() {
        val f = newFile()
        val s = vaultWithOneEntry(f)
        s.setBio(byteArrayOf(1, 2, 3), byteArrayOf(4, 5))
        val dek = s.dekCopy()
        val aad = s.bioAadForUnwrap()
        assertNotNull(aad)
        assertTrue(s.changeStrength(pw, sk, true))
        assertTrue(s.isMaximum())
        assertArrayEquals(dek, s.dekCopy())
        assertTrue(s.hasBio())
        assertArrayEquals(aad, s.bioAadForUnwrap())
    }

    @Test
    fun biometricWrapIsBoundToThisVault() {
        val a = vaultWithOneEntry(newFile())
        val b = vaultWithOneEntry(File(tmp.root, "other.json"))
        a.setBio(byteArrayOf(1), byteArrayOf(2))
        b.setBio(byteArrayOf(1), byteArrayOf(2))
        assertFalse(a.bioAadForUnwrap()!!.contentEquals(b.bioAadForUnwrap()!!))
    }

    @Test
    fun olderBiometricWrapsMadeWithoutContextAreStillRecognised() {
        val f = newFile()
        val s = vaultWithOneEntry(f)
        s.setBio(byteArrayOf(1), byteArrayOf(2))
        val j = JSONObject(f.readText())
        j.remove("bioV")
        f.writeText(j.toString())
        assertNull(VaultStore(f).bioAadForUnwrap())
    }
}
