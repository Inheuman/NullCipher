package com.ironvault.app

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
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

    // ---- v3 binding: vault id + revision counter ----

    @Test
    fun newVaultsBindDataAndWrapToTheVaultId() {
        val f = newFile()
        vaultWithOneEntry(f)
        val j = JSONObject(f.readText())
        assertTrue("every vault has an id", j.getString("vid").isNotEmpty())
        assertEquals(3, j.getInt("wv"))
        assertEquals(3, j.getInt("dv"))
        assertTrue("revision counted", j.getInt("rev") >= 1)
    }

    @Test
    fun aDataBlobFromAnotherVaultCannotBeTransplanted() {
        val fA = newFile()
        val fB = File(tmp.root, "other.json")
        val a = vaultWithOneEntry(fA)
        a.upsert(Entry(id = "2", title = "OnlyInA", password = "pa55"))
        vaultWithOneEntry(fB) // same password/Secret Key, different vault id

        val jA = JSONObject(fA.readText())
        val jB = JSONObject(fB.readText())
        jB.put("data", jA.getString("data"))
        fB.writeText(jB.toString())

        val reopened = VaultStore(fB)
        assertFalse("transplanted data must fail the GCM check", reopened.unlock(pw, sk))
    }

    @Test
    fun aRolledBackDataBlobCannotBeSwappedIn() {
        val f = newFile()
        val s = vaultWithOneEntry(f)
        val snap1 = JSONObject(f.readText())
        val data1 = snap1.getString("data")
        val rev1 = snap1.getInt("rev")
        s.upsert(Entry(id = "2", title = "Second", password = "pa55")) // file is now rev+1
        assertTrue(JSONObject(f.readText()).getInt("rev") > rev1)

        // attacker puts the older encrypted data back (e.g. from an earlier stolen copy)
        // but the header still says the new rev: the GCM context (which includes the rev) breaks
        val j = JSONObject(f.readText())
        j.put("data", data1)
        f.writeText(j.toString())
        assertFalse("data sealed with rev N must not open under rev N+1", VaultStore(f).unlock(pw, sk))

        // rolling the header rev back too creates a NON-ATOMIC file state: data + rev come
        // from the older save, but the key-commitment tag (batch 3) still belongs to the
        // newer one. The commitment check refuses that splice BEFORE the GCM open - the
        // Rust core refuses the exact same state (vault.rs open_data_blob).
        j.put("rev", rev1)
        f.writeText(j.toString())
        assertFalse("a spliced data+rev rollback must fail the commitment-tag check", VaultStore(f).unlock(pw, sk))

        // a FULL rollback - every header field taken from the older save, i.e. restoring
        // an old backup - is a consistent file again and still opens. Availability stays
        // with the user: RollbackGuard's prefs copy of (vid, rev) is what warns about a
        // rolled-back vault, not a lockout.
        f.writeText(snap1.toString())
        val restored = VaultStore(f)
        assertTrue("a fully consistent older file (backup restore) still opens", restored.unlock(pw, sk))
        assertEquals("rev N kept the old entry list", listOf("Mail"), restored.entries.map { it.title })
    }

    @Test
    fun verifyPasswordAcceptsTheRightOneAndRejectsTheWrong() {
        val s = vaultWithOneEntry(newFile())
        assertTrue(s.verifyPassword(pw, sk))
        assertFalse(s.verifyPassword("nope not it".toCharArray(), sk))
        assertFalse("secret key is required", s.verifyPassword(pw, null))
    }

    @Test
    fun theWrapOfANewVaultIsBoundToItsVaultId() {
        val a = vaultWithOneEntry(newFile())
        val b = vaultWithOneEntry(File(tmp.root, "b.json"))
        assertNotEquals(a.vaultId(), b.vaultId())
        // swapping one vault's wrap into the other file must fail even with the same password
        val jA = JSONObject(File(tmp.root, "vault.json").readText())
        val fB = File(tmp.root, "b.json")
        val jB = JSONObject(fB.readText())
        jB.put("wrap", jA.getString("wrap")).put("salt", jA.getString("salt"))
        fB.writeText(jB.toString())
        assertFalse(VaultStore(fB).unlock(pw, sk))
    }

    @Test
    fun legacyVaultsUpgradeTheirDataBindingOnTheNextSave() {
        val f = newFile()
        writeLegacyVault(f)
        val s = VaultStore(f)
        assertTrue(s.unlock(pw, null)) // opens with the legacy context
        s.upsert(Entry(id = "2", title = "New", password = "pa55")) // writes with the v3 binding

        val again = VaultStore(f)
        assertEquals(3, JSONObject(f.readText()).getInt("dv"))
        assertTrue(again.unlock(pw, null))
        assertEquals(listOf("Old", "New"), again.entries.map { it.title })
    }
}
