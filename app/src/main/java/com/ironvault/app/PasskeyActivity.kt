package com.ironvault.app

import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.annotation.RequiresApi
import androidx.compose.foundation.clickable
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.credentials.CreatePublicKeyCredentialRequest
import androidx.credentials.CreatePublicKeyCredentialResponse
import androidx.credentials.GetCredentialResponse
import androidx.credentials.GetPublicKeyCredentialOption
import androidx.credentials.PublicKeyCredential
import androidx.credentials.exceptions.CreateCredentialUnknownException
import androidx.credentials.exceptions.GetCredentialUnknownException
import androidx.credentials.provider.CallingAppInfo
import androidx.credentials.provider.PendingIntentHandler
import androidx.fragment.app.FragmentActivity
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.security.SecureRandom

/**
 * The passkey provider's final-stage activity: after the system hands over the pending
 * WebAuthn request, the user unlocks the vault here (password / biometrics) and IronVault
 * creates the passkey (registration) or signs the challenge (assertion).
 *
 * Matching is strict, re-checked in the app after unlock: only entries whose stored
 * passkey was made for the SAME rpId (or whose Website points at the same registrable
 * domain) are offered. Private keys never leave the vault; everything is signed locally
 * with ES256, user verification = the fresh vault unlock.
 */
@OptIn(ExperimentalMaterial3Api::class)
// The activity only ever receives its PendingIntents from PasskeyProviderService, so the
// whole flow (and everything it calls, e.g. PendingIntentHandler) is Android 14+ only.
@RequiresApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
class PasskeyActivity : FragmentActivity() {

    companion object {
        private val rng = SecureRandom()

        /**
         * True when [e] can serve rpId [rpId]: same stored rpId, or (for entries without a
         * stored rpId, i.e. plain websites) the same registrable domain.
         */
        fun passkeyMatches(e: Entry, rpId: String): Boolean {
            val pk = e.passkey ?: return false
            if (pk.rpId.isNotBlank()) return pk.rpId.equals(rpId.trim(), ignoreCase = true)
            val base = AutofillMatch.baseDomain(rpId) ?: return false
            return (listOf(e.url) + e.urls).any { u ->
                AutofillMatch.hostOf(u)?.let { AutofillMatch.baseDomain(it) } == base
            }
        }

        /** The client's origin for native apps: "android:apk-key-hash:<cert sha256 b64url>". */
        fun originOf(callingApp: CallingAppInfo?): String {
            val hash = try {
                val cert = callingApp?.signingInfo?.apkContentsSigners?.firstOrNull()
                if (cert != null) WebAuthn.b64uEncode(WebAuthn.sha256(cert.toByteArray()))
                else "unknown"
            } catch (e: Exception) {
                "unknown"
            }
            return "android:apk-key-hash:$hash"
        }

        private class PasskeyNoMatch : Exception()
    }

    private lateinit var c: VaultController
    private var createRequest: CreatePublicKeyCredentialRequest? = null
    private var getOption: GetPublicKeyCredentialOption? = null
    private var callingApp: CallingAppInfo? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        try {
            enableEdgeToEdge()
        } catch (e: Exception) {
            // ignore
        }
        c = VaultController(this)

        val createReq = try {
            PendingIntentHandler.retrieveProviderCreateCredentialRequest(intent)
        } catch (e: Exception) {
            null
        }
        val getReq = try {
            PendingIntentHandler.retrieveProviderGetCredentialRequest(intent)
        } catch (e: Exception) {
            null
        }
        when {
            createReq != null && createReq.callingRequest is CreatePublicKeyCredentialRequest -> {
                createRequest = createReq.callingRequest as CreatePublicKeyCredentialRequest
                callingApp = createReq.callingAppInfo
            }
            getReq != null -> {
                getOption = getReq.credentialOptions.filterIsInstance<GetPublicKeyCredentialOption>().firstOrNull()
                callingApp = getReq.callingAppInfo
            }
        }
        if (createRequest == null && getOption == null) {
            setContent {
                MaterialTheme(colorScheme = if (isSystemInDarkTheme()) darkColorScheme() else lightColorScheme()) {
                    Surface(modifier = Modifier.fillMaxSize()) {
                        SimpleMessage(
                            "Passkey request lost",
                            "This screen was opened outside the normal passkey flow. Close it and try again in the app or site that asked for the passkey.",
                        ) { finishAsCancelled() }
                    }
                }
            }
            return
        }

        setContent {
            MaterialTheme(colorScheme = if (isSystemInDarkTheme()) darkColorScheme() else lightColorScheme()) {
                Surface(modifier = Modifier.fillMaxSize()) {
                    PasskeyScreen()
                }
            }
        }
        hardenWindowCompat()
    }

    override fun onStop() {
        super.onStop()
        if (::c.isInitialized && !c.suppressLock) c.lock()
    }

    private fun hardenWindowCompat() {
        val decor = window.decorView
        decor.importantForAutofill = android.view.View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS
        decor.filterTouchesWhenObscured = true
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            window.setHideOverlayWindows(true)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            decor.setAccessibilityDataSensitive(android.view.View.ACCESSIBILITY_DATA_SENSITIVE_YES)
        }
    }

    private fun finishAsCancelled() {
        setResult(RESULT_CANCELED)
        finish()
    }

    // ------------------------------ the screen ------------------------------

    @Composable
    private fun PasskeyScreen() {
        val scope = androidx.compose.runtime.rememberCoroutineScope()
        var working by remember { mutableStateOf(false) }
        var error by remember { mutableStateOf<String?>(null) }
        var choices by remember { mutableStateOf<List<Entry>?>(null) } // assertion picker (empty = no match)
        var confirmCreate by remember { mutableStateOf<Entry?>(null) } // creation attach-target confirmation
        val rpTitle = try {
            when {
                createRequest != null -> WebAuthn.CreationOptions.parse(createRequest!!.requestJson).rpId
                getOption != null -> WebAuthn.RequestOptions.parse(getOption!!.requestJson).rpId
                else -> ""
            }
        } catch (e: Exception) {
            ""
        }

        BackHandler { finishAsCancelled() }

        // after unlock: run the flow (unless waiting in a dialog)
        LaunchedEffect(c.route) {
            if (c.route == Route.Home && !working && error == null && choices == null && confirmCreate == null) {
                if (getOption != null) {
                    working = true
                    try {
                        runGetFlow(rpTitle, onNeedChoice = { choices = it }, onDone = {
                            working = false
                            finishGet(it)
                        })
                    } catch (e: PasskeyNoMatch) {
                        working = false
                        choices = emptyList()
                    } catch (e: Exception) {
                        working = false
                        error = e.message ?: "Passkey sign-in failed"
                    }
                } else if (createRequest != null) {
                    // attach to the matching entry (with confirmation) or make a new item
                    try {
                        val options = WebAuthn.CreationOptions.parse(createRequest!!.requestJson)
                        for (excluded in options.excludedCredentialIds) {
                            val exists = c.entries.any { e ->
                                e.passkey?.let {
                                    WebAuthn.b64uDecode(it.credentialId).contentEquals(excluded)
                                } == true
                            }
                            if (exists) {
                                error = "This site already has a passkey in IronVault - use it instead of creating a second one."
                                return@LaunchedEffect
                            }
                        }
                        val target = c.entries
                            .filter { !it.isTrashed && passkeyMatches(it, options.rpId) }
                            .firstOrNull()
                        if (target != null) {
                            confirmCreate = target
                        } else {
                            working = true
                            val json = runCreateFlow(
                                Entry(
                                    title = options.rpName.ifBlank { options.rpId },
                                    username = options.userName,
                                    url = "https://${options.rpId}",
                                ),
                            )
                            working = false
                            finishCreate(json)
                        }
                    } catch (e: Exception) {
                        working = false
                        error = e.message ?: "Passkey creation failed"
                    }
                }
            }
        }

        androidx.compose.runtime.CompositionLocalProvider(LocalPrivateKeyboard provides c.privateKeyboard) {
            when (c.route) {
                Route.Setup -> SimpleMessage(
                    "No vault yet",
                    "Create a vault in IronVault first, then it can store your passkeys here, fully encrypted on this device.",
                ) { finishAsCancelled() }

                Route.Locked -> LockedScreen(c)

                else -> Scaffold { pad ->
                    Column(
                        Modifier
                            .padding(pad)
                            .fillMaxSize()
                            .imePadding()
                            .padding(16.dp)
                            .verticalScroll(rememberScrollState()),
                        verticalArrangement = Arrangement.spacedBy(12.dp),
                    ) {
                        Text("IronVault passkeys", style = MaterialTheme.typography.headlineSmall)
                        if (rpTitle.isNotBlank()) {
                            Text(
                                "Site: $rpTitle",
                                style = MaterialTheme.typography.titleMedium,
                            )
                        }
                        Text(
                            "Your vault is unlocked. IronVault signs the request locally - the private key never leaves the encrypted vault.",
                            style = MaterialTheme.typography.bodySmall
                        )
                        if (working) Text("Signing...")
                        error?.let {
                            Text(it, color = MaterialTheme.colorScheme.error)
                            Button(onClick = { finishAsCancelled() }, modifier = Modifier.fillMaxWidth()) {
                                Text("Close")
                            }
                        }
                    }
                }
            }
        }

        // multiple passkeys match: let the user pick one
        choices?.let { list ->
            AlertDialog(
                onDismissRequest = { finishAsCancelled() },
                title = { Text(if (list.isEmpty()) "No matching passkey" else "Use which passkey?") },
                text = {
                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        if (list.isEmpty()) {
                            Text(
                                "No passkey in IronVault matches this site. Save one first (from the site's own passkey setup page), then try again."
                            )
                        }
                        list.forEach { e ->
                            Card(
                                Modifier.fillMaxWidth().clickable {
                                    choices = null
                                    working = true
                                    scope.launch {
                                        try {
                                            val opt = getOption!!
                                            val json = withContext(Dispatchers.Default) {
                                                signFor(e, WebAuthn.RequestOptions.parse(opt.requestJson), opt.clientDataHash)
                                            }
                                            working = false
                                            finishGet(json)
                                        } catch (ex: Exception) {
                                            working = false
                                            error = ex.message ?: "Passkey sign-in failed"
                                        }
                                    }
                                },
                            ) {
                                Column(Modifier.padding(12.dp)) {
                                    Text(e.title.ifBlank { "(untitled)" })
                                    Text(
                                        e.username.ifBlank { e.passkey?.rpId ?: "" },
                                        style = MaterialTheme.typography.bodySmall,
                                    )
                                    Text("Tap to sign in", style = MaterialTheme.typography.labelSmall)
                                }
                            }
                        }
                    }
                },
                confirmButton = { TextButton(onClick = { finishAsCancelled() }) { Text("Cancel") } },
            )
        }

        // creation: confirm that the passkey is attached to an existing item
        confirmCreate?.let { target ->
            AlertDialog(
                onDismissRequest = { finishAsCancelled() },
                title = { Text("Add passkey to \"${target.title}\"?") },
                text = {
                    Text("The passkey's private key will be stored encrypted inside your vault, bound to this item.")
                },
                confirmButton = {
                    Button(
                        enabled = !working,
                        onClick = {
                            working = true
                            confirmCreate = null
                            scope.launch {
                                try {
                                    val json = withContext(Dispatchers.Default) { runCreateFlow(target) }
                                    working = false
                                    finishCreate(json)
                                } catch (e: Exception) {
                                    working = false
                                    error = e.message ?: "Passkey creation failed"
                                }
                            }
                        },
                    ) { Text("Continue") }
                },
                dismissButton = {
                    TextButton(enabled = !working, onClick = { finishAsCancelled() }) { Text("Cancel") }
                },
            )
        }
    }

    // ------------------------------ flows ------------------------------

    /** @throws PasskeyNoMatch when no entry matches, other exceptions on hard failures. */
    private fun runGetFlow(rpTitle: String, onNeedChoice: (List<Entry>) -> Unit, onDone: (String) -> Unit) {
        val option = getOption ?: throw IllegalStateException("request lost")
        val options = WebAuthn.RequestOptions.parse(option.requestJson)
        val matches = c.entries
            .filter { !it.isTrashed && passkeyMatches(it, options.rpId) }
            .filter { e ->
                val id = e.passkey?.credentialId?.let { WebAuthn.b64uDecode(it) }
                options.allowedCredentialIds.isEmpty() || id?.let { mine ->
                    options.allowedCredentialIds.any { it.contentEquals(mine) }
                } == true
            }
        if (matches.isEmpty()) throw PasskeyNoMatch()
        if (matches.size > 1) {
            onNeedChoice(matches)
            return
        }
        onDone(signFor(matches.first(), options, option.clientDataHash))
    }

    /** Creates the key pair, signs the registration and stores the passkey in the vault. */
    private fun runCreateFlow(target: Entry): String {
        val request = createRequest ?: throw IllegalStateException("request lost")
        val options = WebAuthn.CreationOptions.parse(request.requestJson)

        val kp = WebAuthn.generateKeyPair()
        val pkcs8 = WebAuthn.privateKeyPkcs8(kp)
        val cose = WebAuthn.coseKeyFor(kp.public)
        val credId = ByteArray(32).also { rng.nextBytes(it) }

        val clientDataJsonText = WebAuthn.clientDataJson(
            "webauthn.create",
            options.challenge,
            originOf(callingApp),
        )
        val clientDataHash = request.clientDataHash
            ?: WebAuthn.sha256(clientDataJsonText.toByteArray(Charsets.UTF_8))

        val authData = WebAuthn.authDataRegistration(options.rpId, true, credId, cose)
        val signature = WebAuthn.signEs256(pkcs8, authData + clientDataHash)
        val attestation = WebAuthn.attestationObject(authData)
        val json = WebAuthn.creationResponseJson(credId, clientDataJsonText, attestation, cose)

        val passkey = PasskeyCredential(
            rpId = options.rpId,
            credentialId = WebAuthn.b64uEncode(credId),
            privateKeyPkcs8 = java.util.Base64.getEncoder().encodeToString(pkcs8),
            publicKeyCose = java.util.Base64.getEncoder().encodeToString(cose),
            userHandle = WebAuthn.b64uEncode(options.userId),
            signCount = 0,
            createdAt = System.currentTimeMillis(),
        )
        c.saveEntry(target.copy(passkey = passkey))
        return json
    }

    /** Signs the challenge with the entry's passkey and bumps the stored sign count. */
    private fun signFor(e: Entry, options: WebAuthn.RequestOptions, clientDataHash: ByteArray?): String {
        val pk = e.passkey ?: throw IllegalStateException("entry has no passkey")
        val clientDataJsonText = WebAuthn.clientDataJson(
            "webauthn.get",
            options.challenge,
            originOf(callingApp),
        )
        val hash = clientDataHash ?: WebAuthn.sha256(clientDataJsonText.toByteArray(Charsets.UTF_8))
        val authData = WebAuthn.authDataAssertion(options.rpId, true, pk.signCount + 1)
        // Native mode: the metadata copy carries no private key - fetch it from the
        // core for THIS signature, right now (the sign counter still travels through
        // the metadata copy; the core re-inherits the key itself on save).
        val pkcs8 = c.revealField(e.id, "passkeyPkcs8") ?: pk.privateKeyPkcs8
        val signature = WebAuthn.signEs256(
            java.util.Base64.getDecoder().decode(pkcs8),
            authData + hash,
        )
        val userHandle = if (pk.userHandle.isNotBlank()) WebAuthn.b64uDecode(pk.userHandle) else byteArrayOf(0)
        val json = WebAuthn.assertionResponseJson(
            WebAuthn.b64uDecode(pk.credentialId),
            authData,
            clientDataJsonText,
            signature,
            userHandle,
        )
        c.saveEntry(e.copy(passkey = pk.copy(signCount = pk.signCount + 1)))
        return json
    }

    // ------------------------------ finishing ------------------------------

    private fun finishCreate(json: String) {
        val result = Intent()
        try {
            PendingIntentHandler.setCreateCredentialResponse(result, CreatePublicKeyCredentialResponse(json))
            setResult(RESULT_OK, result)
        } catch (e: Exception) {
            PendingIntentHandler.setCreateCredentialException(
                result,
                CreateCredentialUnknownException(e.message ?: "passkey creation failed"),
            )
            setResult(RESULT_OK, result)
        }
        finish()
    }

    private fun finishGet(json: String) {
        val result = Intent()
        try {
            PendingIntentHandler.setGetCredentialResponse(result, GetCredentialResponse(PublicKeyCredential(json)))
            setResult(RESULT_OK, result)
        } catch (e: Exception) {
            PendingIntentHandler.setGetCredentialException(
                result,
                GetCredentialUnknownException(e.message ?: "passkey sign-in failed"),
            )
            setResult(RESULT_OK, result)
        }
        finish()
    }
}
