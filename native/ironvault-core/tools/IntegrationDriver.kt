package com.ironvault.app

import com.ironvault.core.hardenProcess
import java.io.File

/**
 * Ad-hoc integration driver (NOT part of the shipped app): exercises the FULL
 * Kotlin <-> Rust native stack on a plain JVM - creation inside the core, the
 * metadata-only entry list, one-field reveals, secret-merge on save, the hidden
 * partition from both passwords, and core-side history restore.
 */
fun main(args: Array<String>) {
    val dir = File(args[0])
    dir.mkdirs()
    val f = File(dir, "vault.json")
    f.delete()

    check(hardenProcess()) { "hardenProcess first call must apply" }
    check(CoreGateway.available) { "native core must be available" }

    val pw = "driver decoy password 1".toCharArray()
    val pwB = "driver hidden password 2".toCharArray()
    val sk = ByteArray(20) { (it * 3 + 5).toByte() }

    // ---- creation happens INSIDE the core ----
    val s = VaultStore(f)
    s.create(pw, sk)
    check(s.backend == "native") { "backend=${s.backend}" }
    check(s.isUnlocked())

    // ---- a metadata-visible entry with secrets ----
    s.upsert(
        Entry(
            id = "e1", title = "Driver site", username = "u@x.io",
            password = "real-password-1",
            totpSecret = "GEZDGNBVGY3TQOJQ",
            customFields = listOf(CustomField(id = "f1", label = "Card", value = "411111", hidden = true)),
        )
    )
    val meta = s.entries.single()
    check(meta.title == "Driver site")
    check(meta.password.isEmpty() && meta.pwSet) { "metadata copy must strip the password" }
    check(meta.totpSecret.isEmpty() && meta.totpSet)
    check(meta.customFields[0].value.isEmpty() && meta.customFields[0].masked)
    check(meta.hasPassword && meta.hasTotp)

    // ---- one-field reveals ----
    check(s.revealField("e1", "password") == "real-password-1")
    check(s.revealField("e1", "cf:f1") == "411111")
    check(s.revealField("e1", "totpSecret") == "GEZDGNBVGY3TQOJQ")
    check(s.revealField("zz", "password") == null)
    val full = s.entryFull("e1")!!
    check(full.password == "real-password-1" && full.customFields[0].value == "411111")

    // ---- TOTP map ----
    check(s.totpSecrets() == mapOf("e1" to "GEZDGNBVGY3TQOJQ"))

    // ---- metadata edit (favourite) must NOT lose the secrets ----
    s.upsert(meta.copy(favourite = true))
    check(s.entries.single().favourite)
    s.lock()
    val s2 = VaultStore(f)
    check(s2.unlock(pw, sk))
    val afterMetaEdit = s2.entries.single()
    check(afterMetaEdit.favourite)
    check(s2.revealField("e1", "password") == "real-password-1") { "merge must re-inherit secrets" }
    check(s2.revealField("e1", "cf:f1") == "411111")

    // ---- editor path: change password via full entry, then history restore ----
    val editable = s2.entryFull("e1")!!.copy(password = "changed-password-2")
    s2.upsert(editable)
    check(s2.entryFull("e1")!!.password == "changed-password-2")
    check(s2.entries.single().history.isNotEmpty()) { "editor save must snapshot history" }
    val histTime = s2.entries.single().history[0].time
    check(s2.restoreHistory("e1", histTime))
    check(s2.entryFull("e1")!!.password == "real-password-1") { "core-side restore brings the old secret back" }
    check(s2.clearHistory("e1")) { "clearHistory succeeds when the entry exists" }
    check(s2.entryFull("e1")!!.history.isEmpty())
    s2.upsert(s2.entryFull("e1")!!.copy(password = "current-password-3"))

    // ---- hidden partition ----
    check(!s2.hasHiddenPartition())
    check(s2.createHiddenPartition(pwB, sk, false))
    check(s2.hasHiddenPartition())
    check(s2.activePartition() == "decoy")

    // password B opens the EMPTY hidden partition
    val sB = VaultStore(f)
    check(sB.unlock(pwB, sk)) { "second password must open the hidden partition" }
    check(sB.activePartition() == "hidden")
    check(sB.entries.isEmpty())
    check(!sB.hasBio())

    // wrong passwords look identical for both layers
    check(!VaultStore(f).unlock("wrong".toCharArray(), sk))

    // hidden entry + save; the decoy blob must survive (no rev conflict)
    sB.upsert(Entry(id = "h1", title = "Real bank", password = "hidden-pw-1"))
    check(sB.entries.single().pwSet && sB.entries.single().title == "Real bank")

    // A still opens the decoy partition with its entry
    val sA = VaultStore(f)
    check(sA.unlock(pw, sk))
    check(sA.activePartition() == "decoy")
    check(sA.entries.single().id == "e1")
    check(sA.revealField("e1", "password") == "current-password-3")

    // B still opens the hidden partition with its entry
    val sB2 = VaultStore(f)
    check(sB2.unlock(pwB, sk))
    check(sB2.activePartition() == "hidden")
    check(sB2.revealField("h1", "password") == "hidden-pw-1")

    // hidden password change, per-layer
    check(sB2.activePartition() == "hidden")
    check(sB2.usesSecretKey())
    val changed = runCatching {
        sB2.changePassword(String(pwB).let { "driver hidden password 3".toCharArray() }, sk, false)
    }.isSuccess
    check(changed)
    check(!VaultStore(f).unlock(pwB, sk))
    val sB3 = VaultStore(f)
    check(sB3.unlock("driver hidden password 3".toCharArray(), sk))
    check(sB3.revealField("h1", "password") == "hidden-pw-1")

    // decoy password still opens after all of it
    val sA2 = VaultStore(f)
    check(sA2.unlock(pw, sk))
    check(sA2.activePartition() == "decoy")

    // bulk export sees the ACTIVE partition only
    check(sA2.entriesFull().map { it.id } == listOf("e1"))
    check(sB3.entriesFull().map { it.id } == listOf("h1"))

    // cleanup: remove the hidden partition (decoy session)
    check(sA2.removeHiddenPartition())
    check(!sA2.hasHiddenPartition())
    val sFinal = VaultStore(f)
    check(sFinal.unlock(pw, sk))
    check(sFinal.entries.single().id == "e1")
    check(!sFinal.unlock(pwB, sk)) // hmm: single-layer again, B must fail

    f.delete()
    File(f.path + ".tmp").delete()
    println("DRIVER OK - full native flow verified")
}
