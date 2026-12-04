package com.ironvault.app

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.CancellationSignal
import android.service.autofill.AutofillService
import android.service.autofill.Dataset
import android.service.autofill.FillCallback
import android.service.autofill.FillRequest
import android.service.autofill.FillResponse
import android.service.autofill.SaveCallback
import android.service.autofill.SaveRequest
import android.util.Log
import android.view.autofill.AutofillValue
import android.widget.RemoteViews
import java.io.File

/**
 * Offers vault entries to other apps' login forms.
 *
 * Design: the service NEVER holds plaintext, and it NEVER decides which entry to offer - it
 * doesn't have the unlocked vault. It hands the requesting app's package and (for browsers)
 * the web domain to [AutofillAuthActivity]; there, after you unlock, only entries whose
 * Website field matches that app or domain are offered (see [AutofillMatch]). If nothing
 * matches, nothing is filled.
 *
 * Saving works via [AutofillSaveActivity]; because Android restricts starting activities from
 * a background service, the activity is opened directly first and, if the system refuses,
 * through a notification the user taps.
 *
 * The whole feature is opt-in (Settings > Autofill) and stays OFF until the user enables it.
 */
class VaultAutofillService : AutofillService() {

    private fun enabled(): Boolean =
        getSharedPreferences("ironvault_prefs", Context.MODE_PRIVATE)
            .getBoolean("autofill_enabled", false)

    override fun onFillRequest(request: FillRequest, cancellationSignal: CancellationSignal, callback: FillCallback) {
        try {
            if (!enabled()) return callback.onSuccess(null)
            if (!File(applicationContext.filesDir, "vault.json").exists()) return callback.onSuccess(null)
            val fields = AutofillParser.parse(request, packageName) ?: return callback.onSuccess(null)
            if (!fields.fillable) return callback.onSuccess(null)

            // The vault is always locked while another app is on screen (lock on leave),
            // so the fill always goes through the unlock activity.
            val presentation = RemoteViews(packageName, android.R.layout.simple_list_item_1).apply {
                val target = fields.webDomain ?: appLabel(fields.appPackage)
                setTextViewText(android.R.id.text1, "IronVault - unlock to fill for $target")
            }
            val authIntent = Intent(this, AutofillAuthActivity::class.java).apply {
                putExtra(AutofillContract.EXTRA_USERNAME_ID, fields.usernameId)
                putExtra(AutofillContract.EXTRA_PASSWORD_ID, fields.passwordId)
                putExtra(AutofillContract.EXTRA_APP_PACKAGE, fields.appPackage)
                putExtra(AutofillContract.EXTRA_WEB_DOMAIN, fields.webDomain)
            }
            val pending = PendingIntent.getActivity(
                this,
                0,
                authIntent,
                PendingIntent.FLAG_CANCEL_CURRENT or PendingIntent.FLAG_MUTABLE
            )
            val dataset = Dataset.Builder()
            if (fields.usernameId != null) {
                dataset.setValue(fields.usernameId, AutofillValue.forText(""), presentation)
            }
            if (fields.passwordId != null) {
                dataset.setValue(fields.passwordId, AutofillValue.forText(""), presentation)
            }
            dataset.setAuthentication(pending.intentSender)
            val responseBuilder = FillResponse.Builder()
                .addDataset(dataset.build())
            // offer to save new/updated credentials (the save flow unlocks in AutofillSaveActivity)
            val required = listOfNotNull(fields.usernameId, fields.passwordId).toTypedArray()
            if (required.isNotEmpty()) {
                responseBuilder.setSaveInfo(
                    android.service.autofill.SaveInfo.Builder(
                        android.service.autofill.SaveInfo.SAVE_DATA_TYPE_PASSWORD,
                        required
                    ).build()
                )
            }
            callback.onSuccess(responseBuilder.build())
        } catch (e: Exception) {
            Log.w("IronVaultAutofill", "fill failed", e)
            callback.onSuccess(null)
        }
    }

    override fun onSaveRequest(request: SaveRequest, callback: SaveCallback) {
        try {
            if (!enabled()) return callback.onSuccess()
            val fields = AutofillParser.parse(request, packageName) ?: return callback.onSuccess()
            if (!fields.savable) return callback.onSuccess()

            // NOTE: Android restricts starting activities from a background context. Try the
            // direct path first (many devices allow it for autofill services); if the system
            // refuses, fall back to a notification the user taps. Verify this flow on a real
            // phone before relying on it.
            val saveIntent = Intent(this, AutofillSaveActivity::class.java).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                putExtra(AutofillContract.EXTRA_USERNAME, fields.usernameText)
                putExtra(AutofillContract.EXTRA_PASSWORD, fields.passwordText)
                putExtra(AutofillContract.EXTRA_APP, appLabel(fields.appPackage))
                putExtra(AutofillContract.EXTRA_APP_PACKAGE, fields.appPackage)
                putExtra(AutofillContract.EXTRA_WEB_DOMAIN, fields.webDomain)
            }
            var started = false
            try {
                startActivity(saveIntent)
                started = true
            } catch (e: Exception) {
                Log.i("IronVaultAutofill", "direct save start refused, trying notification", e)
            }
            if (started) {
                callback.onSuccess()
            } else {
                started = notifySave(saveIntent)
                if (started) callback.onSuccess() else callback.onFailure(
                    "IronVault could not open its save dialog. Copy the login from the IronVault app instead."
                )
            }
        } catch (e: Exception) {
            Log.w("IronVaultAutofill", "save failed", e)
            callback.onSuccess()
        }
    }

    /** Posts a "tap to save" notification; returns false when notifications are unavailable. */
    private fun notifySave(saveIntent: Intent): Boolean {
        return try {
            val nm = getSystemService(NotificationManager::class.java)
            if (!nm.areNotificationsEnabled()) return false
            // Android 13+ requires the runtime POST_NOTIFICATIONS permission to post
            if (Build.VERSION.SDK_INT >= 33 &&
                checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
            ) {
                return false
            }
            nm.createNotificationChannel(
                NotificationChannel(SAVE_CHANNEL, "Save logins", NotificationManager.IMPORTANCE_HIGH)
            )
            val tap = PendingIntent.getActivity(
                this, 1, saveIntent,
                PendingIntent.FLAG_CANCEL_CURRENT or PendingIntent.FLAG_MUTABLE
            )
            val notification: Notification = Notification.Builder(this, SAVE_CHANNEL)
                .setSmallIcon(android.R.drawable.ic_lock_lock)
                .setContentTitle("IronVault")
                .setContentText("Tap to save the login you just entered")
                .setContentIntent(tap)
                .setAutoCancel(true)
                .build()
            nm.notify(SAVE_NOTIFICATION_ID, notification)
            true
        } catch (e: Exception) {
            Log.w("IronVaultAutofill", "notification save failed", e)
            false
        }
    }

    private fun appLabel(pkg: String): String = try {
        val pm = applicationContext.packageManager
        pm.getApplicationLabel(pm.getApplicationInfo(pkg, 0)).toString()
    } catch (e: Exception) {
        pkg
    }

    private companion object {
        const val SAVE_CHANNEL = "ironvault_autofill_save"
        const val SAVE_NOTIFICATION_ID = 42
    }
}
