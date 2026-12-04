package com.ironvault.app

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** Hardware-backed Android Keystore key that can only be used right after a strong biometric check. */
object BioKeys {
    private const val ALIAS = "ironvault_bio_key"

    private fun keyStore(): KeyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
    private fun key(): SecretKey = keyStore().getKey(ALIAS, null) as SecretKey

    fun delete() {
        val ks = keyStore()
        if (ks.containsAlias(ALIAS)) ks.deleteEntry(ALIAS)
    }

    fun createKey() {
        delete()
        fun spec(strongBox: Boolean): KeyGenParameterSpec =
            KeyGenParameterSpec.Builder(
                ALIAS,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .setUserAuthenticationRequired(true)
                .setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
                .setInvalidatedByBiometricEnrollment(true)
                .setIsStrongBoxBacked(strongBox)
                // the key may only be used while the device is unlocked, never e.g. right after boot
                .setUnlockedDeviceRequired(true)
                .build()

        val kg = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        try {
            kg.init(spec(true))
            kg.generateKey()
        } catch (e: Exception) {
            kg.init(spec(false))
            kg.generateKey()
        }
    }

    /**
     * True when the key really lives in secure hardware (TEE / StrongBox).
     * Null = unknown (the key doesn't exist yet, or the device doesn't expose the flag -
     * getSecurityLevel() needs API 31+, below that we report unknown).
     */
    fun hardwareBacked(): Boolean? = try {
        val secretKey = key()
        val factory = javax.crypto.SecretKeyFactory.getInstance(secretKey.algorithm, "AndroidKeyStore")
        val info = factory.getKeySpec(secretKey, KeyInfo::class.java) as KeyInfo
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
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

    fun encryptCipher(): Cipher {
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.ENCRYPT_MODE, key())
        return c
    }

    fun decryptCipher(iv: ByteArray): Cipher {
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(128, iv))
        return c
    }
}
