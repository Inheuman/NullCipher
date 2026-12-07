package com.ironvault.app

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import java.io.File
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** Helpers for the Secret Key: 160 random bits shown as 8 groups of 4 letters/digits. */
object SecretKeys {
    const val LENGTH = 20

    fun generate(): ByteArray = VaultCrypto.randomBytes(LENGTH)

    fun format(sk: ByteArray): String = Totp.encodeBase32(sk).chunked(4).joinToString("-")

    fun parse(text: String): ByteArray? {
        val cleaned = text.uppercase().filter { it.isLetterOrDigit() }
        if (cleaned.length != 32) return null
        val bytes = Totp.decodeBase32(cleaned) ?: return null
        return if (bytes.size == LENGTH) bytes else null
    }
}

/**
 * Keeps the Secret Key on THIS phone, encrypted by a hardware Keystore key.
 * It is never written into the vault file or into backups.
 */
object DeviceSecret {
    private const val ALIAS = "ironvault_secret_key_wrap"

    private fun keyStore(): KeyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    private fun getOrCreateKey(): SecretKey {
        val ks = keyStore()
        if (!ks.containsAlias(ALIAS)) {
            val kg = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
            try {
                kg.init(spec(unlockedDeviceRequired = true))
                kg.generateKey()
            } catch (e: Exception) {
                // A few keystore2 builds (some emulators, some vendor ROMs) refuse
                // UNLOCKED_DEVICE_REQUIRED at key GENERATION time even though using
                // such keys works. Retry once without the flag instead of blocking
                // vault creation: the Secret Key stays wrapped by a Keystore key
                // either way, and the wrapped file lives in app-private storage, so
                // the post-boot window the flag normally guards is not reachable by
                // other apps.
                try {
                    kg.init(spec(unlockedDeviceRequired = false))
                    kg.generateKey()
                } catch (e2: Exception) {
                    // keystore itself is broken - surface the original, more meaningful error
                    throw e
                }
            }
        }
        return ks.getKey(ALIAS, null) as SecretKey
    }

    private fun spec(unlockedDeviceRequired: Boolean): KeyGenParameterSpec =
        KeyGenParameterSpec.Builder(
            ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            // never usable while the device is locked (e.g. right after boot) -
            // dropped on keystore2 builds that reject it at generation time
            .setUnlockedDeviceRequired(unlockedDeviceRequired)
            .build()

    fun save(file: File, sk: ByteArray) {
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.ENCRYPT_MODE, getOrCreateKey())
        val iv = c.iv
        val blob = iv + c.doFinal(sk)
        val tmp = File(file.path + ".tmp")
        tmp.writeBytes(blob)
        Files.move(
            tmp.toPath(), file.toPath(),
            StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING
        )
    }

    fun load(file: File): ByteArray? {
        if (!file.exists()) return null
        return try {
            val blob = file.readBytes()
            val key = keyStore().getKey(ALIAS, null) as? SecretKey ?: return null
            val c = Cipher.getInstance("AES/GCM/NoPadding")
            c.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, blob, 0, 12))
            c.doFinal(blob, 12, blob.size - 12)
        } catch (e: Exception) {
            null
        }
    }

    fun delete(file: File) {
        file.delete()
        File(file.path + ".tmp").delete()
        try {
            val ks = keyStore()
            if (ks.containsAlias(ALIAS)) ks.deleteEntry(ALIAS)
        } catch (e: Exception) {
            // ignore
        }
    }

    /** True when the wrapping key really lives in secure hardware; null = unknown. */
    fun hardwareBacked(): Boolean? = try {
        val secretKey = keyStore().getKey(ALIAS, null) as? SecretKey ?: return null
        val factory = javax.crypto.SecretKeyFactory.getInstance(secretKey.algorithm, "AndroidKeyStore")
        val info = factory.getKeySpec(secretKey, KeyInfo::class.java) as KeyInfo
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            // getSecurityLevel() replaces the deprecated isInsideSecureHardware() (API 31+)
            when (info.securityLevel) {
                KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT,
                KeyProperties.SECURITY_LEVEL_STRONGBOX -> true
                KeyProperties.SECURITY_LEVEL_SOFTWARE -> false
                else -> null
            }
        } else {
            null
        }
    } catch (e: Exception) {
        null
    }
}
