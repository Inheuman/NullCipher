package com.ironvault.app

import android.content.ComponentName
import android.content.pm.PackageManager
import android.os.Build
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Wiring tests: every integration surface (autofill service, passkey provider,
 * widget, activities) is registered in the manifest with the right permissions.
 * These run against the merged manifest of the real APK.
 */
@RunWith(AndroidJUnit4::class)
class ManifestWiringTest {

    private val ctx get() = InstrumentationRegistry.getInstrumentation().targetContext
    private val pm get() = ctx.packageManager

    @Test
    fun autofillServiceIsBoundWithTheRightPermission() {
        val info = pm.getServiceInfo(
            ComponentName(ctx, VaultAutofillService::class.java),
            PackageManager.GET_META_DATA,
        )
        assertEquals("android.permission.BIND_AUTOFILL_SERVICE", info.permission)
        assertTrue(info.metaData != null && info.metaData.containsKey("android.autofill"))
    }

    @Test
    fun passkeyProviderIsRegisteredOnApi34Plus() {
        if (Build.VERSION.SDK_INT < 34) {
            // the service class exists but is inert below Android 14; skip assertions
            return
        }
        val info = pm.getServiceInfo(
            ComponentName(ctx, PasskeyProviderService::class.java),
            PackageManager.GET_META_DATA,
        )
        assertEquals("android.permission.BIND_CREDENTIAL_PROVIDER_SERVICE", info.permission)
        assertTrue(info.metaData != null && info.metaData.containsKey("android.credentials.provider"))
    }

    @Test
    fun totpWidgetIsRegistered() {
        val info = pm.getReceiverInfo(
            ComponentName(ctx, TotpWidgetProvider::class.java),
            PackageManager.GET_META_DATA,
        )
        assertTrue(info.metaData != null && info.metaData.containsKey("android.appwidget.provider"))
    }

    @Test
    fun coreActivitiesExist() {
        listOf(
            MainActivity::class.java,
            AutofillAuthActivity::class.java,
            AutofillSaveActivity::class.java,
            YubiKeyActivity::class.java,
        ).forEach { cls ->
            pm.getActivityInfo(ComponentName(ctx, cls), 0)
        }
        if (Build.VERSION.SDK_INT >= 34) {
            pm.getActivityInfo(ComponentName(ctx, PasskeyActivity::class.java), 0)
        }
    }

    @Test
    fun appHasNoInternetPermission() {
        // the flagship guarantee: nothing in this app can talk to the network
        val info = pm.getPackageInfo(ctx.packageName, PackageManager.GET_PERMISSIONS)
        val requested = info.requestedPermissions?.toList() ?: emptyList()
        assertTrue(requested.none { it == "android.permission.INTERNET" })
    }
}
