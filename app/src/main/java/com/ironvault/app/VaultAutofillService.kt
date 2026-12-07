package com.ironvault.app

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.annotation.SuppressLint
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
import android.service.autofill.InlinePresentation
import android.service.autofill.SaveCallback
import android.service.autofill.SaveRequest
import android.util.Log
import android.view.autofill.AutofillValue
import android.widget.RemoteViews
import android.widget.inline.InlinePresentationSpec
import androidx.autofill.inline.UiVersions
import androidx.autofill.inline.v1.InlineSuggestionUi
import androidx.core.graphics.drawable.IconCompat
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
            // so the fill always goes through the unlock flow: either the unlock chip in
            // the keyboard's suggestion bar (inline, Android 12+) or the dataset picker.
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
            val responseBuilder = FillResponse.Builder()
            val inlineSpec = if (Build.VERSION.SDK_INT >= 31) inlineV1Spec(request) else null
            responseBuilder.addDataset(
                if (inlineSpec != null) {
                    buildInlineUnlockDataset(fields, pending, inlineSpec)
                        // slice building never throws into the framework: on any failure the
                        // classic dataset picker still works
                        ?: authDataset(fields, pending)
                } else {
                    authDataset(fields, pending)
                }
            )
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

    /**
     * The IME's inline presentation spec when the keyboard supports the v1 inline UI
     * template (the one [InlineSuggestionUi] builds), else null. Requires API 31: the
     * Dataset overload that pairs an inline presentation with a RemoteViews fallback
     * was added in Android 12; Android 11 devices keep the dataset-picker flow.
     */
    private fun inlineV1Spec(request: FillRequest): InlinePresentationSpec? {
        val inlineRequest = request.inlineSuggestionsRequest ?: return null
        if (inlineRequest.maxSuggestionCount <= 0) return null
        val spec = inlineRequest.inlinePresentationSpecs.firstOrNull() ?: return null
        // The keyboard advertises which UI templates it can render; build chips only for v1.
        return if (UiVersions.getVersions(spec.style).contains(UiVersions.INLINE_UI_VERSION_1)) {
            spec
        } else {
            null
        }
    }

    /**
     * The locked-vault chip shown in the keyboard's suggestion bar, Google Password
     * Manager style. The service never holds plaintext and the vault is always locked
     * while another app is on screen, so - like every password manager - the chip is a
     * single "unlock" action; matching credential chips appear in [AutofillAuthActivity]
     * after you unlock, ranked by [AutofillMatch].
     *
     * Returns null (never throws) on any failure so the picker flow stays available.
     */
    @SuppressLint("RestrictedApi") // SlicedContent.getSlice is class-restricted to the library,
    // yet the androidx.autofill Javadoc explicitly instructs autofill providers to build the
    // inline chip exactly this way ("builder.build().getSlice()" in InlineSuggestionUi's docs).
    private fun buildInlineUnlockDataset(
        fields: AutofillParser.Fields,
        authPending: PendingIntent,
        spec: InlinePresentationSpec,
    ): Dataset? = try {
        val target = fields.webDomain ?: appLabel(fields.appPackage)
        val slice = InlineSuggestionUi.newContentBuilder(attributionPendingIntent())
            .setTitle(AutofillMatch.inlineChipTitle())
            .setSubtitle(AutofillMatch.inlineChipSubtitle(target))
            .setStartIcon(IconCompat.createWithResource(this, R.mipmap.ic_launcher).toIcon(this))
            .build()
            .slice
        val inline = InlinePresentation(slice, spec, false)
        // Same text as the picker, so if the keyboard drops the inline UI the
        // RemoteViews fallback still renders this dataset in the dropdown.
        val legacy = RemoteViews(packageName, android.R.layout.simple_list_item_1).apply {
            setTextViewText(android.R.id.text1, "IronVault - unlock to fill for $target")
        }
        Dataset.Builder().apply {
            fields.usernameId?.let { setValue(it, AutofillValue.forText(""), legacy, inline) }
            fields.passwordId?.let { setValue(it, AutofillValue.forText(""), legacy, inline) }
            setAuthentication(authPending.intentSender)
        }.build()
    } catch (e: Exception) {
        Log.w("IronVaultAutofill", "inline chip build failed, falling back to picker", e)
        null
    }

    /** Long-press on the chip attributes the suggestion to IronVault and opens the vault. */
    private fun attributionPendingIntent(): PendingIntent = PendingIntent.getActivity(
        this,
        2,
        Intent(this, MainActivity::class.java),
        PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
    )

    /** The classic full-screen dataset picker (pre-inline flow), unchanged. */
    private fun authDataset(fields: AutofillParser.Fields, authPending: PendingIntent): Dataset {
        val presentation = RemoteViews(packageName, android.R.layout.simple_list_item_1).apply {
            val target = fields.webDomain ?: appLabel(fields.appPackage)
            setTextViewText(android.R.id.text1, "IronVault - unlock to fill for $target")
        }
        val builder = Dataset.Builder()
        fields.usernameId?.let { builder.setValue(it, AutofillValue.forText(""), presentation) }
        fields.passwordId?.let { builder.setValue(it, AutofillValue.forText(""), presentation) }
        builder.setAuthentication(authPending.intentSender)
        return builder.build()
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
