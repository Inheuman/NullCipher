package com.ironvault.app

import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.service.autofill.Dataset
import android.service.autofill.FillResponse
import android.view.WindowManager
import android.view.autofill.AutofillId
import android.view.autofill.AutofillValue
import android.widget.RemoteViews
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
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
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.foundation.isSystemInDarkTheme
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
import androidx.fragment.app.FragmentActivity

/**
 * Opened by the autofill service when an app asks for credentials and the vault is locked.
 * The user unlocks here (password or biometrics), then the real values are handed to the
 * system autofill framework - the service itself never touches plaintext.
 *
 * This activity is also where the SAFETY MATCH happens: only entries whose Website field
 * matches the requesting app or web domain are offered (AutofillMatch). A fake login page can
 * therefore not receive passwords that belong to another site. When nothing matches, nothing
 * is filled and the user is told why.
 */
@OptIn(ExperimentalMaterial3Api::class)
class AutofillAuthActivity : FragmentActivity() {
    private lateinit var c: VaultController
    private var appPackage: String = ""
    private var webDomain: String? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        try {
            enableEdgeToEdge()
        } catch (e: Exception) {
            // ignore
        }
        c = VaultController(this)

        val usernameId = intent.parcelableExtraCompat(AutofillContract.EXTRA_USERNAME_ID) as? AutofillId
        val passwordId = intent.parcelableExtraCompat(AutofillContract.EXTRA_PASSWORD_ID) as? AutofillId
        appPackage = intent.getStringExtra(AutofillContract.EXTRA_APP_PACKAGE) ?: ""
        webDomain = intent.getStringExtra(AutofillContract.EXTRA_WEB_DOMAIN)?.takeIf { it.isNotBlank() }

        setContent {
            MaterialTheme(colorScheme = if (isSystemInDarkTheme()) darkColorScheme() else lightColorScheme()) {
                Surface(modifier = Modifier.fillMaxSize()) {
                    AutofillAuthScreen(c, usernameId, passwordId)
                }
            }
        }
        hardenWindowCompat()
    }

    override fun onStop() {
        super.onStop()
        if (::c.isInitialized && !c.suppressLock) c.lock()
    }

    @OptIn(ExperimentalMaterial3Api::class)
    @Composable
    private fun AutofillAuthScreen(c: VaultController, usernameId: AutofillId?, passwordId: AutofillId?) {
        var done by remember { mutableStateOf(false) }
        var noMatch by remember { mutableStateOf(false) }
        BackHandler { finishAs(resultCode = RESULT_CANCELED) }

        LaunchedEffect(c.route) {
            if (c.route == Route.Home && !done) {
                done = true
                val response = buildResponse(usernameId, passwordId)
                if (response != null) {
                    val data = Intent().putExtra(
                        android.view.autofill.AutofillManager.EXTRA_AUTHENTICATION_RESULT,
                        response
                    )
                    finishAs(RESULT_OK, data)
                } else {
                    // nothing matches this app/site - explain it instead of failing silently
                    c.lock()
                    noMatch = true
                }
            }
        }

        androidx.compose.runtime.CompositionLocalProvider(LocalPrivateKeyboard provides c.privateKeyboard) {
            when (c.route) {
                Route.Setup -> SimpleMessage(
                    "No vault yet",
                    "Create a vault in IronVault first, then autofill can offer your logins here."
                ) { finishAs(RESULT_CANCELED) }
                else -> LockedScreen(c) // unlocks with password or biometrics, exactly like the app
            }
        }
        if (c.busy) {
            AlertDialog(
                onDismissRequest = {},
                title = { Text("Unlocking…") },
                text = { Text("Decrypting the vault. This can take a few seconds.") },
                confirmButton = {},
            )
        }
        if (noMatch) {
            AlertDialog(
                onDismissRequest = { finishAs(RESULT_CANCELED) },
                title = { Text("No matching entry") },
                text = {
                    Text(
                        "No vault entry matches " + whatIsAsking() + ".\n\n" +
                            "IronVault only fills entries whose Website field points at this same " +
                            "web site (or an \"androidapp://<package>\" link naming this app), so a " +
                            "fake page can't ask for another site's password.\n\n" +
                            "To link an entry, set its Website field to the site's address or to " +
                            "\"androidapp://" + appPackage + "\".",
                        style = MaterialTheme.typography.bodySmall
                    )
                },
                confirmButton = {
                    TextButton(onClick = { finishAs(RESULT_CANCELED) }) { Text("OK") }
                },
            )
        }
    }

    private fun whatIsAsking(): String = webDomain ?: ("the app \"" + appPackage + "\"")

    /**
     * Builds the fill response from MATCHING entries only. The requester identity comes from
     * the system's fill context (app package + web domain), and the filter is re-checked here,
     * after unlock, so a wrong match can never be introduced by the (locked) service.
     * Entries are offered best-match first (exact site, then same registrable domain).
     */
    private fun buildResponse(usernameId: AutofillId?, passwordId: AutofillId?): FillResponse? {
        if (usernameId == null && passwordId == null) return null
        // Native mode: `entries` is the secret-stripped metadata copy, so the password
        // gate uses the `pwSet` marker and the password itself is fetched from the core
        // ONE field at a time, only now, only for the entries actually offered.
        val candidates = c.entries
            .filter { !it.isNote && (it.username.isNotBlank() || it.hasPassword) }
            .let { AutofillMatch.ranked(it, webDomain, appPackage) }
            .take(6)
        if (candidates.isEmpty()) return null
        val builder = FillResponse.Builder()
        for (e in candidates) {
            val label = when {
                e.title.isNotBlank() && e.username.isNotBlank() -> "${e.title} - ${e.username}"
                e.title.isNotBlank() -> e.title
                else -> e.username.ifBlank { "(entry)" }
            }
            val presentation = RemoteViews(packageName, android.R.layout.simple_list_item_1).apply {
                setTextViewText(android.R.id.text1, label)
            }
            val dataset = Dataset.Builder()
            if (usernameId != null) {
                dataset.setValue(usernameId, AutofillValue.forText(e.username), presentation)
            }
            if (passwordId != null) {
                val pw = c.revealField(e.id, "password") ?: e.password
                dataset.setValue(passwordId, AutofillValue.forText(pw), presentation)
            }
            builder.addDataset(dataset.build())
        }
        return builder.build()
    }

    private fun finishAs(resultCode: Int, data: Intent? = null) {
        if (data != null) setResult(resultCode, data) else setResult(resultCode)
        finish()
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
}

@Composable
@OptIn(ExperimentalMaterial3Api::class)
internal fun SimpleMessage(title: String, body: String, onClose: () -> Unit) {
    Scaffold { pad ->
        Column(
            Modifier
                .padding(pad)
                .fillMaxSize()
                .imePadding()
                .padding(24.dp)
                .verticalScroll(rememberScrollState()),
            verticalArrangement = Arrangement.spacedBy(12.dp, androidx.compose.ui.Alignment.CenterVertically),
        ) {
            Text(title, style = MaterialTheme.typography.headlineSmall)
            Text(body, style = MaterialTheme.typography.bodyMedium)
            Button(onClick = onClose, modifier = Modifier.fillMaxWidth()) { Text("Close") }
        }
    }
}

/**
 * Opened by the autofill service when another app's login form submits credentials.
 * The user unlocks the vault here, confirms, and the new login is stored in the vault.
 */
@OptIn(ExperimentalMaterial3Api::class)
class AutofillSaveActivity : FragmentActivity() {
    private lateinit var c: VaultController

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        try {
            enableEdgeToEdge()
        } catch (e: Exception) {
            // ignore
        }
        c = VaultController(this)

        val username = intent.getStringExtra(AutofillContract.EXTRA_USERNAME) ?: ""
        val password = intent.getStringExtra(AutofillContract.EXTRA_PASSWORD) ?: ""
        val app = intent.getStringExtra(AutofillContract.EXTRA_APP) ?: "App"
        val appPackage = intent.getStringExtra(AutofillContract.EXTRA_APP_PACKAGE) ?: ""
        val webDomain = intent.getStringExtra(AutofillContract.EXTRA_WEB_DOMAIN)?.takeIf { it.isNotBlank() }
        // prefill matching so the saved entry can be autofilled later: a web domain goes
        // into the Website field, an app context becomes a manual app link
        val suggestedUrl = webDomain?.let { "https://$it" } ?: ""
        val suggestedApps = appPackage.takeIf { it.isNotBlank() && webDomain == null }?.let { listOf(it) } ?: emptyList()

        setContent {
            MaterialTheme(colorScheme = if (isSystemInDarkTheme()) darkColorScheme() else lightColorScheme()) {
                Surface(modifier = Modifier.fillMaxSize()) {
                    AutofillSaveScreen(c, app, username, password, suggestedUrl, suggestedApps)
                }
            }
        }
        val decor = window.decorView
        decor.importantForAutofill = android.view.View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS
        decor.filterTouchesWhenObscured = true
    }

    override fun onStop() {
        super.onStop()
        if (::c.isInitialized && !c.suppressLock) c.lock()
    }

    @Composable
    private fun AutofillSaveScreen(
        c: VaultController,
        app: String,
        username: String,
        password: String,
        suggestedUrl: String,
        suggestedApps: List<String>,
    ) {
        var title by remember { mutableStateOf(app) }
        var user by remember { mutableStateOf(username) }
        var pass by remember { mutableStateOf(password) }
        var url by remember { mutableStateOf(suggestedUrl) }
        var saved by remember { mutableStateOf(false) }

        BackHandler { finishAsCancelled() }

        androidx.compose.runtime.CompositionLocalProvider(LocalPrivateKeyboard provides c.privateKeyboard) {
            when {
                c.route == Route.Setup -> SimpleMessage(
                    "No vault yet",
                    "Create a vault in IronVault first, then new logins can be saved here."
                ) { finishAsCancelled() }

                c.route == Route.Locked -> LockedScreen(c)

                else -> Scaffold { pad ->
                    Column(
                        Modifier
                            .padding(pad)
                            .fillMaxSize()
                            .imePadding()
                            .padding(16.dp)
                            .verticalScroll(rememberScrollState()),
                        verticalArrangement = Arrangement.spacedBy(12.dp)
                    ) {
                        Text("Save new login", style = MaterialTheme.typography.headlineSmall)
                        Text(
                            "These credentials were entered in another app. They will be encrypted " +
                                "into your vault. Make sure they look right before saving.",
                            style = MaterialTheme.typography.bodySmall
                        )
                        PlainField("Name", title, { title = it })
                        PlainField("Username / email", user, { user = it })
                        SecretField(pass, { pass = it }, "Password")
                        if (suggestedApps.isNotEmpty()) {
                            Text(
                                "Will be linked to the app " + suggestedApps.joinToString(),
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.primary,
                            )
                        }
                        if (suggestedApps.isEmpty()) {
                            PlainField("Website (used to match autofill)", url, { url = it })
                        }
                        Button(
                            onClick = {
                                c.saveEntry(
                                    Entry(
                                        title = title.ifBlank { app },
                                        username = user,
                                        password = pass,
                                        url = url.trim(),
                                        appLinks = suggestedApps,
                                        pwUpdated = System.currentTimeMillis(),
                                    )
                                )
                                saved = true
                                setResult(RESULT_OK)
                                finish()
                            },
                            enabled = !c.busy && title.isNotBlank() && pass.isNotBlank() && !saved,
                            modifier = Modifier.fillMaxWidth()
                        ) { Text("Save to vault") }
                        OutlinedButton(onClick = { finishAsCancelled() }, modifier = Modifier.fillMaxWidth()) {
                            Text("Don't save")
                        }
                    }
                }
            }
        }
    }

    private fun finishAsCancelled() {
        setResult(RESULT_CANCELED)
        finish()
    }
}
