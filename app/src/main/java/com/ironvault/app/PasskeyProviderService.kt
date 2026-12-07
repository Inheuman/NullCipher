package com.ironvault.app

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.os.CancellationSignal
import android.os.OutcomeReceiver
import androidx.credentials.ClearCredentialException
import androidx.credentials.CreateCredentialException
import androidx.credentials.CreateCredentialUnknownException
import androidx.credentials.GetCredentialException
import androidx.credentials.GetCredentialUnknownException
import androidx.credentials.provider.AuthenticationAction
import androidx.credentials.provider.BeginCreateCredentialRequest
import androidx.credentials.provider.BeginCreateCredentialResponse
import androidx.credentials.provider.BeginCreatePublicKeyCredentialRequest
import androidx.credentials.provider.BeginGetCredentialRequest
import androidx.credentials.provider.BeginGetCredentialResponse
import androidx.credentials.provider.BeginGetPublicKeyCredentialOption
import androidx.credentials.provider.CredentialProviderService
import androidx.credentials.provider.CreateEntry
import androidx.credentials.provider.PendingIntentHandler
import androidx.credentials.provider.PublicKeyCredentialEntry
import java.io.File

/**
 * The Credential Manager passkey provider (Android 14+). The system binds to this service
 * when an app or browser calls CredentialManager create/get with a public-key credential.
 *
 * Security model (identical to the autofill service): the service NEVER decrypts anything.
 * It answers the "begin" phase with a single entry per request that opens
 * [PasskeyActivity]; there the user unlocks the vault and only entries whose Website
 * matches the request's rpId are used, so a malicious RP cannot pull another site's
 * passkey. Creation and assertion happen entirely on this device; private keys live
 * encrypted inside the vault, and attestation is "none".
 *
 * The service is registered in the manifest with the BIND_CREDENTIAL_PROVIDER_SERVICE
 * permission and the android.credentials.provider meta-data (res/xml/passkey_provider.xml);
 * the user chooses IronVault as their credential provider in system settings.
 */
@RequiresPasskeyApi
class PasskeyProviderService : CredentialProviderService() {

    companion object {
        const val ACTION_CREATE = "com.ironvault.app.action.PASSKEY_CREATE"
        const val ACTION_GET = "com.ironvault.app.action.PASSKEY_GET"

        private fun vaultExists(ctx: Context): Boolean =
            File(ctx.filesDir, "vault.json").exists()

        internal fun launchIntent(ctx: Context, action: String): Intent =
            Intent(ctx, PasskeyActivity::class.java).setAction(action)
    }

    override fun onBeginCreateCredentialRequest(
        request: BeginCreateCredentialRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<BeginCreateCredentialResponse, CreateCredentialException>,
    ) {
        try {
            if (request !is BeginCreatePublicKeyCredentialRequest || !vaultExists(this)) {
                callback.onError(CreateCredentialUnknownException("IronVault has no vault to save a passkey into"))
                return
            }
            val rpId = try {
                WebAuthn.CreationOptions.parse(request.requestJson).rpId
            } catch (e: Exception) {
                ""
            }
            val pi = PendingIntent.getActivity(
                this,
                1001,
                launchIntent(this, ACTION_CREATE),
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_MUTABLE,
            )
            val entry = CreateEntry(
                "IronVault",
                pi,
                if (rpId.isEmpty()) "Save the passkey locally, encrypted in your vault"
                else "Save a passkey for $rpId in your encrypted vault",
            )
            callback.onResult(BeginCreateCredentialResponse(createEntries = listOf(entry)))
        } catch (e: Exception) {
            callback.onError(CreateCredentialUnknownException(e.message ?: "passkey begin-create failed"))
        }
    }

    override fun onBeginGetCredentialRequest(
        request: BeginGetCredentialRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<BeginGetCredentialResponse, androidx.credentials.GetCredentialException>,
    ) {
        try {
            if (!vaultExists(this)) {
                callback.onError(androidx.credentials.GetCredentialUnknownException("no vault"))
                return
            }
            val entries = mutableListOf<PublicKeyCredentialEntry>()
            val actions = mutableListOf<AuthenticationAction>()
            for (option in request.beginGetCredentialOptions) {
                if (option !is BeginGetPublicKeyCredentialOption) continue
                val rpId = try {
                    WebAuthn.RequestOptions.parse(option.requestJson).rpId
                } catch (e: Exception) {
                    continue
                }
                val pi = PendingIntent.getActivity(
                    this,
                    1002,
                    launchIntent(this, ACTION_GET),
                    PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_MUTABLE,
                )
                entries.add(
                    PublicKeyCredentialEntry.Builder(
                        this,
                        "IronVault - passkey for $rpId",
                        pi,
                        option,
                    )
                        .setAutoSelectAllowed(false)
                        .build()
                )
            }
            if (entries.isEmpty()) {
                callback.onError(androidx.credentials.GetCredentialUnknownException("no matching passkey provider option"))
                return
            }
            callback.onResult(
                BeginGetCredentialResponse(
                    credentialEntries = entries,
                    actions = emptyList(),
                    authenticationActions = emptyList(),
                    remoteEntry = null,
                )
            )
        } catch (e: Exception) {
            callback.onError(androidx.credentials.GetCredentialUnknownException(e.message ?: "passkey begin-get failed"))
        }
    }

    override fun onClearCredentialStateRequest(
        request: android.service.credentials.ClearCredentialStateRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<Void?, ClearCredentialException>,
    ) {
        // nothing session-scoped to clear: the vault is always locked when we are not on screen
        callback.onResult(null)
    }
}
