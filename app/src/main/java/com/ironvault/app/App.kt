@file:OptIn(ExperimentalMaterial3Api::class)

package com.ironvault.app

import androidx.activity.compose.BackHandler
import android.Manifest
import android.content.pm.PackageManager
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.PickVisualMediaRequest
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.platform.LocalContext
import androidx.core.content.ContextCompat
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.Checkbox
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Slider
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.compositionLocalOf
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.delay
import java.util.UUID
import kotlin.math.roundToInt

/** True = every text field tells the keyboard it is sensitive (no learning / suggestions / sync). */
val LocalPrivateKeyboard = compositionLocalOf { true }

@Composable
fun App(c: VaultController) {
    val route = c.route
    BackHandler(
        enabled = route is Route.Detail || route is Route.Edit || route == Route.Settings ||
            route == Route.Health || (route is Route.Kit && !route.firstTime)
    ) {
        c.back()
    }
    CompositionLocalProvider(LocalPrivateKeyboard provides c.privateKeyboard) {
        when (route) {
            Route.Setup -> SetupScreen(c)
            Route.Locked -> LockedScreen(c)
            Route.Home -> HomeScreen(c)
            is Route.Detail -> DetailScreen(c, route.id)
            is Route.Edit -> EditScreen(c, route.id)
            Route.Settings -> SettingsScreen(c)
            Route.Health -> HealthScreen(c)
            is Route.Kit -> KitScreen(c, route.firstTime)
        }
    }
    c.notice?.let { msg ->
        AlertDialog(
            onDismissRequest = { c.notice = null },
            title = { Text("Please read") },
            text = { Text(msg) },
            confirmButton = { TextButton(onClick = { c.notice = null }) { Text("OK") } }
        )
    }
    // Sensitive actions (export, Secret Key, disabling biometrics, ...) confirm the
    // CURRENT master password first - see GateAction.
    PasswordGateDialog(c)
}

/**
 * The dialog behind every "Maximum protection" moment: type your CURRENT master password
 * to perform a sensitive action, even though the vault is already open.
 */
@Composable
fun PasswordGateDialog(c: VaultController) {
    val action = c.gate ?: return
    var pw by remember(action) { mutableStateOf("") }
    AlertDialog(
        onDismissRequest = { if (!c.busy) c.cancelGate() },
        title = { Text(action.title) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                if (action == GateAction.IMPORT_BACKUP) {
                    Text(
                        "This will REPLACE the vault currently on this device - its entries, its " +
                            "Secret Key and its settings. Export a fresh backup first if you might need it.",
                        color = MaterialTheme.colorScheme.error,
                        style = MaterialTheme.typography.bodySmall
                    )
                }
                Text(action.explain, style = MaterialTheme.typography.bodySmall)
                SecretField(pw, { pw = it }, "Current master password", ImeAction.Done) { c.submitGate(pw) }
                c.gateError?.let { Text(it, color = MaterialTheme.colorScheme.error) }
            }
        },
        confirmButton = {
            TextButton(
                enabled = !c.busy && pw.isNotEmpty(),
                onClick = { c.submitGate(pw) }
            ) { Text(if (c.busy) "Checking…" else "Confirm") }
        },
        dismissButton = {
            TextButton(enabled = !c.busy, onClick = { c.cancelGate() }) { Text("Cancel") }
        }
    )
}

// ---------------------------------------------------------------- helpers

@Composable
fun rememberNow(): Long {
    var now by remember { mutableLongStateOf(System.currentTimeMillis()) }
    LaunchedEffect(Unit) {
        while (true) {
            now = System.currentTimeMillis()
            delay(1000 - (now % 1000))
        }
    }
    return now
}

fun formatCode(code: String): String =
    if (code.length >= 6) code.chunked(code.length / 2).joinToString(" ") else code

@Composable
fun SecretField(
    value: String,
    onChange: (String) -> Unit,
    label: String,
    imeAction: ImeAction = ImeAction.Next,
    onDone: () -> Unit = {},
) {
    var show by remember { mutableStateOf(false) }
    OutlinedTextField(
        value = value,
        onValueChange = onChange,
        label = { Text(label) },
        singleLine = true,
        modifier = Modifier.fillMaxWidth(),
        visualTransformation = if (show) VisualTransformation.None else PasswordVisualTransformation(),
        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password, imeAction = imeAction),
        keyboardActions = KeyboardActions(onDone = { onDone() }),
        trailingIcon = {
            TextButton(onClick = { show = !show }) { Text(if (show) "Hide" else "Show") }
        },
    )
}

@Composable
fun PlainField(
    label: String,
    value: String,
    onChange: (String) -> Unit,
    singleLine: Boolean = true,
    keyboardType: KeyboardType = KeyboardType.Text,
) {
    // "Private keyboard mode": a password-type field makes keyboards skip learning, suggestions and sync
    val private = LocalPrivateKeyboard.current
    OutlinedTextField(
        value = value,
        onValueChange = onChange,
        label = { Text(label) },
        singleLine = singleLine,
        minLines = if (singleLine) 1 else 3,
        keyboardOptions = KeyboardOptions(keyboardType = if (private) KeyboardType.Password else keyboardType),
        modifier = Modifier.fillMaxWidth(),
    )
}

@Composable
fun FieldRow(label: String, value: String, trailing: @Composable RowScope.() -> Unit = {}) {
    Card(Modifier.fillMaxWidth()) {
        Row(
            Modifier.padding(start = 16.dp, top = 8.dp, bottom = 8.dp, end = 8.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(Modifier.weight(1f)) {
                Text(label, style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                Text(value, style = MaterialTheme.typography.bodyLarge)
            }
            trailing()
        }
    }
}

// ---------------------------------------------------------------- setup / lock

@Composable
fun SetupScreen(c: VaultController) {
    var pw by remember { mutableStateOf("") }
    var pw2 by remember { mutableStateOf("") }
    var maximum by remember { mutableStateOf(false) }
    Scaffold { pad ->
        Column(
            Modifier
                .fillMaxSize()
                .padding(pad)
                .imePadding()
                .padding(24.dp)
                .verticalScroll(rememberScrollState()),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Text("Create your vault", style = MaterialTheme.typography.headlineMedium)
            Text(
                "Your master password encrypts everything on this device. It is never stored or sent " +
                    "anywhere and it CAN'T be recovered - if you forget it, the vault is gone. " +
                    "Use a long passphrase (4+ random words)."
            )
            SecretField(pw, { pw = it }, "Master password")
            SecretField(pw2, { pw2 = it }, "Confirm master password", ImeAction.Done) { c.createVault(pw, pw2, maximum) }
            Text("${pw.length} characters (12 or more required)", style = MaterialTheme.typography.bodySmall)
            val strength = if (pw.isBlank()) null else PasswordStrength.evaluate(pw)
            strength?.let { s ->
                Text(
                    "Strength: ${s.label}",
                    style = MaterialTheme.typography.bodySmall,
                    color = when {
                        s.score >= PasswordStrength.REQUIRED_SCORE -> MaterialTheme.colorScheme.primary
                        else -> MaterialTheme.colorScheme.error
                    }
                )
                s.warnings.forEach { w ->
                    Text(w, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
                }
            }
            Card(Modifier.fillMaxWidth()) {
                Row(Modifier.padding(16.dp), verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text("Maximum Argon2 protection", style = MaterialTheme.typography.titleMedium)
                        Text(
                            "Makes every guess against your vault file far more expensive (128 MiB of memory and " +
                                "4 passes instead of 64 MiB and 3). Cost: unlocking takes longer - several seconds on " +
                                "slower phones - and very old, low-memory phones may not manage it. " +
                                "You can change this later in Settings.",
                            style = MaterialTheme.typography.bodySmall
                        )
                    }
                    Switch(checked = maximum, onCheckedChange = { maximum = it })
                }
            }
            c.errorMsg?.let { Text(it, color = MaterialTheme.colorScheme.error) }
            Button(
                onClick = { c.createVault(pw, pw2, maximum) },
                enabled = !c.busy,
                modifier = Modifier.fillMaxWidth()
            ) { Text(if (c.busy) "Creating..." else "Create vault") }
            TextButton(onClick = { c.startImport() }, modifier = Modifier.fillMaxWidth()) {
                Text("Restore from encrypted backup")
            }
        }
    }
}

@Composable
fun LockedScreen(c: VaultController) {
    var pw by remember { mutableStateOf("") }
    var sk by remember { mutableStateOf("") }
    val bioReady = c.bioAllowed()
    // brute-force protection: after several wrong attempts the app enforces a wait
    var countdown by remember { mutableIntStateOf(c.remainingLockSeconds()) }
    LaunchedEffect(Unit) {
        while (true) {
            countdown = c.remainingLockSeconds()
            delay(1000)
        }
    }
    LaunchedEffect(Unit) { if (c.bioAllowed()) c.unlockWithBio() }
    Scaffold { pad ->
        Column(
            Modifier
                .fillMaxSize()
                .padding(pad)
                .imePadding()
                .padding(24.dp)
                .verticalScroll(rememberScrollState()),
            verticalArrangement = Arrangement.spacedBy(12.dp, Alignment.CenterVertically),
            horizontalAlignment = Alignment.CenterHorizontally
        ) {
            Icon(Icons.Default.Lock, contentDescription = null, modifier = Modifier.padding(8.dp))
            Text("IronVault", style = MaterialTheme.typography.headlineMedium)
            if (countdown > 0) {
                Text(
                    "Too many wrong attempts. Locked for $countdown s.",
                    color = MaterialTheme.colorScheme.error
                )
            }
            SecretField(
                pw, { pw = it }, "Master password",
                if (c.needsTypedSecretKey) ImeAction.Next else ImeAction.Done
            ) { c.unlock(pw, sk) }
            if (c.needsTypedSecretKey) {
                Text(
                    "This phone doesn't have your Secret Key yet. Type it from your emergency kit (one time only).",
                    style = MaterialTheme.typography.bodySmall
                )
                SecretField(sk, { sk = it }, "Secret Key", ImeAction.Done) { c.unlock(pw, sk) }
            }
            if (c.bioOn && !bioReady) {
                Text(
                    "Please type your master password now - it's been a while, or your phone restarted.",
                    style = MaterialTheme.typography.bodySmall
                )
            }
            c.errorMsg?.let { Text(it, color = MaterialTheme.colorScheme.error) }
            Button(
                onClick = { c.unlock(pw, sk) },
                enabled = !c.busy && pw.isNotEmpty() && countdown == 0 &&
                    (!c.needsTypedSecretKey || sk.isNotEmpty()),
                modifier = Modifier.fillMaxWidth()
            ) { Text(if (c.busy) "Unlocking..." else "Unlock") }
            if (bioReady && countdown == 0) {
                OutlinedButton(onClick = { c.unlockWithBio() }, modifier = Modifier.fillMaxWidth()) {
                    Text("Use biometrics")
                }
            }
        }
    }
}

// ---------------------------------------------------------------- home

@Composable
fun HomeScreen(c: VaultController) {
    var query by remember { mutableStateOf("") }
    val now = rememberNow()
    val shown = c.entries
        .filter {
            query.isBlank() ||
                it.title.contains(query, true) ||
                it.username.contains(query, true) ||
                it.url.contains(query, true)
        }
        .sortedBy { it.title.lowercase() }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("IronVault") },
                actions = {
                    IconButton(onClick = { c.lock() }) { Icon(Icons.Default.Lock, "Lock now") }
                    IconButton(onClick = { c.route = Route.Settings }) { Icon(Icons.Default.Settings, "Settings") }
                }
            )
        },
        floatingActionButton = {
            FloatingActionButton(onClick = { c.route = Route.Edit(null) }) {
                Icon(Icons.Default.Add, "Add item")
            }
        },
    ) { pad ->
        Column(Modifier.padding(pad)) {
            OutlinedTextField(
                value = query,
                onValueChange = { query = it },
                placeholder = { Text("Search") },
                singleLine = true,
                keyboardOptions = KeyboardOptions(
                    keyboardType = if (LocalPrivateKeyboard.current) KeyboardType.Password else KeyboardType.Text
                ),
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 16.dp, vertical = 8.dp)
            )
            if (shown.isEmpty()) {
                Text(
                    if (c.entries.isEmpty()) "Nothing here yet. Tap + to add a login or an authenticator code."
                    else "No matches.",
                    modifier = Modifier.padding(24.dp)
                )
            }
            LazyColumn(
                contentPadding = PaddingValues(start = 16.dp, end = 16.dp, bottom = 96.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                items(shown, key = { it.id }) { e -> EntryRow(c, e, now) }
            }
        }
    }
}

@Composable
fun EntryRow(c: VaultController, e: Entry, now: Long) {
    Card(onClick = { c.route = Route.Detail(e.id) }, modifier = Modifier.fillMaxWidth()) {
        Row(Modifier.padding(16.dp), verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text(e.title.ifBlank { "(untitled)" }, style = MaterialTheme.typography.titleMedium)
                if (e.username.isNotBlank()) {
                    Text(e.username, style = MaterialTheme.typography.bodyMedium)
                }
            }
            if (e.totpSecret.isNotBlank()) {
                if (c.totpLockOn && !c.totpUnlocked) {
                    // separate lock for codes: only show that they exist
                    Column(horizontalAlignment = Alignment.End) {
                        Text(
                            "Locked",
                            style = MaterialTheme.typography.titleMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        Text("unlock in Settings", style = MaterialTheme.typography.labelSmall)
                    }
                } else {
                    val code = Totp.codeFor(e, now)
                    val period = e.totpPeriod.coerceIn(1, 3600)
                    val remaining = period - ((now / 1000) % period).toInt()
                    Column(
                        horizontalAlignment = Alignment.End,
                        modifier = Modifier.clickable(enabled = code != null) { code?.let { c.copy("Code", it) } }
                    ) {
                        Text(
                            code?.let { formatCode(it) } ?: "Invalid key",
                            style = MaterialTheme.typography.titleLarge,
                            fontFamily = FontFamily.Monospace,
                            color = if (remaining <= 5) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.primary
                        )
                        Text("${remaining}s - tap to copy", style = MaterialTheme.typography.labelSmall)
                    }
                }
            }
        }
    }
}

// ---------------------------------------------------------------- detail

@Composable
fun DetailScreen(c: VaultController, id: String) {
    var showPw by remember { mutableStateOf(false) }
    var confirmDelete by remember { mutableStateOf(false) }
    var confirmClearHistory by remember { mutableStateOf(false) }
    val pickAttachment = rememberLauncherForActivityResult(ActivityResultContracts.GetContent()) { uri ->
        c.suppressLock = false
        if (uri != null) c.addAttachment(id, uri)
    }
    LaunchedEffect(showPw) {
        if (showPw) {
            delay(15_000)
            showPw = false
        }
    }
    val now = rememberNow()
    val e = c.find(id)
    if (e == null) {
        LaunchedEffect(Unit) { c.route = Route.Home }
        return
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(e.title.ifBlank { "Item" }) },
                navigationIcon = {
                    IconButton(onClick = { c.back() }) { Icon(Icons.AutoMirrored.Filled.ArrowBack, "Back") }
                },
                actions = {
                    IconButton(onClick = { c.route = Route.Edit(e.id) }) { Icon(Icons.Default.Edit, "Edit") }
                    IconButton(onClick = { confirmDelete = true }) { Icon(Icons.Default.Delete, "Delete") }
                }
            )
        }
    ) { pad ->
        Column(
            Modifier
                .padding(pad)
                .padding(16.dp)
                .verticalScroll(rememberScrollState()),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            if (e.isNote) {
                Card(Modifier.fillMaxWidth()) {
                    Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text("Secure note", style = MaterialTheme.typography.labelMedium)
                        Text(e.notes.ifBlank { "(empty note)" })
                    }
                }
            } else {
                if (e.totpSecret.isNotBlank()) {
                    if (c.totpLockOn && !c.totpUnlocked) {
                        Card(Modifier.fillMaxWidth()) {
                            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                Text("One-time code", style = MaterialTheme.typography.labelMedium)
                                Text(
                                    "Authenticator codes are locked separately. Unlock them to see and copy this code.",
                                    style = MaterialTheme.typography.bodySmall
                                )
                                Button(onClick = { c.requestGate(GateAction.TOTP_REVEAL) }) {
                                    Text("Unlock codes")
                                }
                            }
                        }
                    } else {
                        val code = Totp.codeFor(e, now)
                        val period = e.totpPeriod.coerceIn(1, 3600)
                        val remaining = period - ((now / 1000) % period).toInt()
                        Card(Modifier.fillMaxWidth()) {
                            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                Text("One-time code", style = MaterialTheme.typography.labelMedium)
                                Text(
                                    code?.let { formatCode(it) } ?: "Invalid secret key",
                                    style = MaterialTheme.typography.headlineLarge,
                                    fontFamily = FontFamily.Monospace
                                )
                                LinearProgressIndicator(
                                    progress = { remaining / period.toFloat() },
                                    modifier = Modifier.fillMaxWidth()
                                )
                                Row(verticalAlignment = Alignment.CenterVertically) {
                                    Text("${remaining}s left")
                                    Spacer(Modifier.weight(1f))
                                    TextButton(
                                        onClick = { code?.let { c.copy("Code", it) } },
                                        enabled = code != null
                                    ) { Text("Copy") }
                                }
                            }
                        }
                    }
                }
                if (e.username.isNotBlank()) {
                    FieldRow("Username", e.username) {
                        TextButton(onClick = { c.copy("Username", e.username) }) { Text("Copy") }
                    }
                }
                if (e.password.isNotBlank()) {
                    FieldRow("Password", if (showPw) e.password else "\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022") {
                        TextButton(onClick = { showPw = !showPw }) { Text(if (showPw) "Hide" else "Show") }
                        TextButton(onClick = { c.copy("Password", e.password) }) { Text("Copy") }
                    }
                }
                if (e.url.isNotBlank()) FieldRow("Website", e.url)
                if (e.notes.isNotBlank()) FieldRow("Notes", e.notes)
            }

            // attachments (stored encrypted inside the vault)
            if (e.attachments.isNotEmpty()) {
                Card(Modifier.fillMaxWidth()) {
                    Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Text("Attachments", style = MaterialTheme.typography.labelMedium)
                        e.attachments.forEach { att ->
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Column(Modifier.weight(1f)) {
                                    Text(att.name, style = MaterialTheme.typography.bodyMedium)
                                    Text("${att.size / 1024} KB", style = MaterialTheme.typography.labelSmall)
                                }
                                TextButton(onClick = { c.openAttachment(e.id, att.id) }) { Text("Open") }
                                TextButton(onClick = { c.removeAttachment(e.id, att.id) }) { Text("Remove") }
                            }
                        }
                    }
                }
            }

            if (!e.isNote) {
                OutlinedButton(
                    onClick = {
                        c.suppressLock = true
                        pickAttachment.launch("*/*")
                    },
                    modifier = Modifier.fillMaxWidth()
                ) { Text("Attach file (max 2 MB)") }
            }

            // entry history: undo a bad edit
            if (e.history.isNotEmpty()) {
                Card(Modifier.fillMaxWidth()) {
                    Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Text("History", style = MaterialTheme.typography.labelMedium, modifier = Modifier.weight(1f))
                            TextButton(onClick = { confirmClearHistory = true }) { Text("Clear history") }
                        }
                        e.history.forEach { h ->
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Column(Modifier.weight(1f)) {
                                    Text(
                                        java.text.DateFormat.getDateTimeInstance().format(java.util.Date(h.time)),
                                        style = MaterialTheme.typography.bodySmall
                                    )
                                    val bits = mutableListOf<String>()
                                    if (h.title.isNotBlank() && h.title != e.title) bits.add(h.title)
                                    if (h.password.isNotBlank()) bits.add("had a password")
                                    if (h.notes.isNotBlank()) bits.add("had notes")
                                    Text(
                                        bits.joinToString(" · ").ifBlank { "earlier version" },
                                        style = MaterialTheme.typography.labelSmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                }
                                TextButton(onClick = { c.restoreHistory(e.id, h.time) }) { Text("Restore") }
                            }
                        }
                    }
                }
            }
        }
    }

    if (confirmDelete) {
        AlertDialog(
            onDismissRequest = { confirmDelete = false },
            title = { Text("Delete this item?") },
            text = { Text("This can't be undone.") },
            confirmButton = { TextButton(onClick = { c.deleteEntry(e.id) }) { Text("Delete") } },
            dismissButton = { TextButton(onClick = { confirmDelete = false }) { Text("Cancel") } }
        )
    }

    if (confirmClearHistory) {
        AlertDialog(
            onDismissRequest = { confirmClearHistory = false },
            title = { Text("Clear the history of this item?") },
            text = { Text(
                "This permanently deletes all ${e.history.size} stored previous versions, including their " +
                    "old passwords. The current version is kept and can't be restored from history afterwards."
            ) },
            confirmButton = {
                TextButton(onClick = { confirmClearHistory = false; c.clearHistory(e.id) }) { Text("Clear") }
            },
            dismissButton = { TextButton(onClick = { confirmClearHistory = false }) { Text("Cancel") } }
        )
    }
}

// ---------------------------------------------------------------- edit

@Composable
fun CheckRow(label: String, checked: Boolean, onChange: (Boolean) -> Unit) {
    Row(verticalAlignment = Alignment.CenterVertically) {
        Checkbox(checked = checked, onCheckedChange = onChange)
        Text(label)
    }
}

@Composable
fun EditScreen(c: VaultController, id: String?) {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    val existing = remember(id) { id?.let { c.find(it) } }
    var isNote by remember(id) { mutableStateOf(existing?.isNote ?: false) }
    var title by remember { mutableStateOf(existing?.title ?: "") }
    var username by remember { mutableStateOf(existing?.username ?: "") }
    var password by remember { mutableStateOf(existing?.password ?: "") }
    var url by remember { mutableStateOf(existing?.url ?: "") }
    var notes by remember { mutableStateOf(existing?.notes ?: "") }
    var totp by remember { mutableStateOf(existing?.totpSecret ?: "") }
    var err by remember { mutableStateOf<String?>(null) }
    var scanInfo by remember { mutableStateOf<String?>(null) }
    var scanning by remember { mutableStateOf(false) }

    var showGen by remember { mutableStateOf(false) }
    var genLen by remember { mutableIntStateOf(20) }
    var genLower by remember { mutableStateOf(true) }
    var genUpper by remember { mutableStateOf(true) }
    var genNums by remember { mutableStateOf(true) }
    var genSyms by remember { mutableStateOf(true) }

    BackHandler(enabled = scanning) { scanning = false }

    fun applyQr(text: String) {
        val raw = text.trim()
        val parsed = Totp.parseUri(raw)
        scanInfo = null
        when {
            parsed != null -> {
                totp = raw
                if (title.isBlank()) title = parsed.title
                if (username.isBlank()) username = parsed.account
                err = null
                scanInfo = "Authenticator code added from the QR code. Tap Save to keep it."
            }
            raw.startsWith("otpauth-migration://", ignoreCase = true) ->
                err = "That's a Google Authenticator export QR code, which isn't supported yet. " +
                    "Add each account using the site's own setup QR code instead."
            raw.startsWith("otpauth://hotp", ignoreCase = true) ->
                err = "Counter-based (HOTP) codes aren't supported - only the usual time-based ones."
            else ->
                err = "That QR code isn't an authenticator setup code."
        }
    }

    fun save() {
        var secret = totp.trim()
        var digits = existing?.totpDigits ?: 6
        var period = existing?.totpPeriod ?: 30
        var algo = existing?.totpAlgo ?: "SHA1"
        var t = title.trim()
        var u = username.trim()

        if (secret.startsWith("otpauth://", ignoreCase = true)) {
            val parsed = Totp.parseUri(secret)
            if (parsed == null) {
                err = "That authenticator link isn't valid."
                return
            }
            secret = parsed.secret
            digits = parsed.digits
            period = parsed.period
            algo = parsed.algo
            if (t.isBlank()) t = parsed.title
            if (u.isBlank()) u = parsed.account
        }
        secret = secret.replace(" ", "").replace("-", "").uppercase()
        if (secret.isNotEmpty() && Totp.decodeBase32(secret) == null) {
            err = "The authenticator key may only contain letters A-Z and digits 2-7."
            return
        }
        if (t.isBlank()) {
            err = "Please give it a title."
            return
        }
        c.saveEntry(
            Entry(
                id = existing?.id ?: UUID.randomUUID().toString(),
                kind = if (isNote) Entry.KIND_NOTE else Entry.KIND_LOGIN,
                title = t,
                username = if (isNote) "" else u,
                password = if (isNote) "" else password,
                url = url.trim(),
                notes = notes,
                totpSecret = if (isNote) "" else secret,
                totpDigits = digits,
                totpPeriod = period,
                totpAlgo = algo,
                attachments = existing?.attachments ?: emptyList(),
                history = existing?.history ?: emptyList(),
            )
        )
    }

    val camPermission = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
        c.suppressLock = false
        if (granted) {
            scanning = true
        } else {
            err = "Camera permission was denied. You can still use \"From gallery\" or paste the key."
        }
    }

    val pickLauncher = rememberLauncherForActivityResult(ActivityResultContracts.PickVisualMedia()) { uri ->
        c.suppressLock = false
        if (uri != null) {
            scope.launch {
                val text = withContext(Dispatchers.Default) {
                    try {
                        QrDecoder.fromUri(ctx, uri)
                    } catch (e: Exception) {
                        null
                    }
                }
                if (text == null) {
                    scanInfo = null
                    err = "No QR code found in that image. Try a sharper, closer picture."
                } else {
                    applyQr(text)
                    scanInfo = scanInfo?.let { it + " Tip: delete that screenshot - it contains your 2FA key." }
                }
            }
        }
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(if (existing == null) "New item" else "Edit item") },
                navigationIcon = {
                    IconButton(onClick = { if (scanning) scanning = false else c.back() }) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, "Back")
                    }
                }
            )
        }
    ) { pad ->
        if (scanning) {
            Column(Modifier.fillMaxSize().padding(pad)) {
                Text(
                    "Point the camera at the QR code on the site's two-factor setup page.",
                    modifier = Modifier.padding(16.dp)
                )
                QrCameraView(Modifier.weight(1f).fillMaxWidth()) { text ->
                    scanning = false
                    applyQr(text)
                }
                TextButton(
                    onClick = { scanning = false },
                    modifier = Modifier.fillMaxWidth().padding(8.dp)
                ) { Text("Cancel") }
            }
        } else {
            Column(
                Modifier
                    .fillMaxSize()
                    .padding(pad)
                    .imePadding()
                    .padding(16.dp)
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                    if (isNote) {
                        OutlinedButton(onClick = { isNote = false }, modifier = Modifier.weight(1f)) { Text("Login") }
                        Button(onClick = {}, modifier = Modifier.weight(1f)) { Text("Secure note") }
                    } else {
                        Button(onClick = {}, modifier = Modifier.weight(1f)) { Text("Login") }
                        OutlinedButton(onClick = { isNote = true }, modifier = Modifier.weight(1f)) { Text("Secure note") }
                    }
                }
                Text(
                    if (isNote) "A secure note is just encrypted text - for recovery codes, Wi-Fi keys, seeds, anything."
                    else "A login stores a username, a password and optionally an authenticator code.",
                    style = MaterialTheme.typography.bodySmall
                )
                PlainField("Title", title, { title = it })
                if (isNote) {
                    PlainField("Note", notes, { notes = it }, singleLine = false)
                } else {
                PlainField("Username / email", username, { username = it })
                SecretField(password, { password = it }, "Password")
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                    OutlinedButton(onClick = {
                        password = PasswordGenerator.generate(genLen, genLower, genUpper, genNums, genSyms)
                    }) { Text("Generate") }
                    TextButton(onClick = { showGen = !showGen }) { Text(if (showGen) "Hide options" else "Options") }
                }
                if (showGen) {
                    Text("Length: $genLen")
                    Slider(
                        value = genLen.toFloat(),
                        onValueChange = { genLen = it.roundToInt() },
                        valueRange = 8f..64f
                    )
                    CheckRow("Lowercase (a-z)", genLower) { genLower = it }
                    CheckRow("Uppercase (A-Z)", genUpper) { genUpper = it }
                    CheckRow("Numbers (0-9)", genNums) { genNums = it }
                    CheckRow("Symbols (!@#...)", genSyms) { genSyms = it }
                }
                PlainField("Website", url, { url = it }, keyboardType = KeyboardType.Uri)
                SecretField(totp, { totp = it }, "Authenticator key or otpauth:// link (optional)")
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                    OutlinedButton(onClick = {
                        err = null
                        if (ContextCompat.checkSelfPermission(ctx, Manifest.permission.CAMERA) ==
                            PackageManager.PERMISSION_GRANTED
                        ) {
                            scanning = true
                        } else {
                            c.suppressLock = true
                            camPermission.launch(Manifest.permission.CAMERA)
                        }
                    }) { Text("Scan QR") }
                    OutlinedButton(onClick = {
                        err = null
                        c.suppressLock = true
                        pickLauncher.launch(
                            PickVisualMediaRequest(ActivityResultContracts.PickVisualMedia.ImageOnly)
                        )
                    }) { Text("From gallery") }
                }
                }
                scanInfo?.let { Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.primary) }
                if (!isNote) {
                    PlainField("Notes", notes, { notes = it }, singleLine = false)
                }
                err?.let { Text(it, color = MaterialTheme.colorScheme.error) }
                Button(onClick = { save() }, modifier = Modifier.fillMaxWidth()) { Text("Save") }
                TextButton(onClick = { c.back() }, modifier = Modifier.fillMaxWidth()) { Text("Cancel") }
            }
        }
    }
}

// ---------------------------------------------------------------- settings

@Composable
fun SettingsScreen(c: VaultController) {
    var showErase by remember { mutableStateOf(false) }
    var showCsvExportWarn by remember { mutableStateOf(false) }
    var p1 by remember { mutableStateOf("") }
    var p2 by remember { mutableStateOf("") }
    var perr by remember { mutableStateOf<String?>(null) }

    var showStrength by remember { mutableStateOf(false) }
    var wantMax by remember { mutableStateOf(false) }
    var spw by remember { mutableStateOf("") }
    var serr by remember { mutableStateOf<String?>(null) }

    val ctx = LocalContext.current

    // hardware-backed key check for the Settings warning
    var hw by remember { mutableStateOf<Pair<Boolean?, Boolean?>?>(null) }
    LaunchedEffect(Unit) { hw = c.hardwareStatus() }
    val hwUnknown = hw == null || (hw!!.first == null && hw!!.second == null)
    val hwBad = hw?.first == false || hw?.second == false

    // the change-password dialog only opens after the gate verified the CURRENT password
    LaunchedEffect(c.gateAfterChangePassword) {
        if (c.gateAfterChangePassword) {
            p1 = ""
            p2 = ""
            perr = null
        }
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("Settings") },
                navigationIcon = {
                    IconButton(onClick = { c.back() }) { Icon(Icons.AutoMirrored.Filled.ArrowBack, "Back") }
                }
            )
        }
    ) { pad ->
        Column(
            Modifier
                .padding(pad)
                .padding(16.dp)
                .verticalScroll(rememberScrollState()),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Card(Modifier.fillMaxWidth()) {
                Row(Modifier.padding(16.dp), verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text("Biometric unlock", style = MaterialTheme.typography.titleMedium)
                        Text(
                            "Fingerprint or face unlock (strong biometrics only). It never skips the encryption: " +
                                "your fingerprint releases a hardware-protected key that opens the vault key, " +
                                "and everything stays AES-256-GCM encrypted. Your master password always works as a fallback.",
                            style = MaterialTheme.typography.bodySmall
                        )
                        if (hwBad) {
                            Text(
                                "WARNING: your device reports that its Keystore keys are NOT in secure " +
                                    "hardware. Encryption still works, but the keys may be extractable from a " +
                                    "rooted phone. Prefer a longer master password on this device.",
                                color = MaterialTheme.colorScheme.error,
                                style = MaterialTheme.typography.bodySmall
                            )
                        } else if (!hwUnknown && hw?.first == true) {
                            Text(
                                "Your keys are in secure hardware (TEE/StrongBox).",
                                style = MaterialTheme.typography.bodySmall
                            )
                        }
                    }
                    Switch(
                        checked = c.bioOn,
                        onCheckedChange = { if (it) c.enableBio() else c.requestGate(GateAction.DISABLE_BIO) },
                        enabled = c.bioAvailable() || c.bioOn
                    )
                }
            }

            Card(Modifier.fillMaxWidth()) {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Lock after inactivity", style = MaterialTheme.typography.titleMedium)
                    Text(
                        "Locks the vault after this many minutes WITHOUT touching the app - you don't have to " +
                            "leave the app for it to lock.",
                        style = MaterialTheme.typography.bodySmall
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        listOf(0, 1, 5, 15).forEach { m ->
                            val label = if (m == 0) "Off" else "${m}m"
                            if (c.inactivityMin == m) {
                                Button(
                                    onClick = { c.updateInactivityMin(m) },
                                    contentPadding = PaddingValues(horizontal = 12.dp)
                                ) { Text(label) }
                            } else {
                                OutlinedButton(
                                    onClick = { c.updateInactivityMin(m) },
                                    contentPadding = PaddingValues(horizontal = 12.dp)
                                ) { Text(label) }
                            }
                        }
                    }
                }
            }

            Card(Modifier.fillMaxWidth()) {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Ask for master password every", style = MaterialTheme.typography.titleMedium)
                    Text(
                        "Biometrics only work if you typed your master password within this many days - and never after a phone restart.",
                        style = MaterialTheme.typography.bodySmall
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        listOf(1, 3, 7, 30).forEach { d ->
                            if (c.pwDays == d) {
                                Button(
                                    onClick = { c.updatePwDays(d) },
                                    contentPadding = PaddingValues(horizontal = 12.dp)
                                ) { Text("${d}d") }
                            } else {
                                OutlinedButton(
                                    onClick = { c.updatePwDays(d) },
                                    contentPadding = PaddingValues(horizontal = 12.dp)
                                ) { Text("${d}d") }
                            }
                        }
                    }
                }
            }

            Card(Modifier.fillMaxWidth()) {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Column(Modifier.weight(1f)) {
                            Text("Lock authenticator codes", style = MaterialTheme.typography.titleMedium)
                            Text(
                                "One-time (2FA) codes stay hidden and can't be copied until you confirm your " +
                                    "master password. Keeps passwords and codes separated: a stolen unlocked " +
                                    "vault is not enough to get into your accounts.",
                                style = MaterialTheme.typography.bodySmall
                            )
                        }
                        Switch(checked = c.totpLockOn, onCheckedChange = { c.updateTotpLock(it) })
                    }
                }
            }

            Card(Modifier.fillMaxWidth()) {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("After too many wrong passwords", style = MaterialTheme.typography.titleMedium)
                    Text(
                        "Every wrong attempt first enforces a growing wait (5 s, 10 s, 20 s, 40 s, 60 s...). " +
                            "This switch additionally ERASES the vault after this many failed tries - only " +
                            "enable it if you always have an exported backup AND your Secret Key somewhere safe.",
                        style = MaterialTheme.typography.bodySmall
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        listOf(0, 5, 10).forEach { n ->
                            val label = if (n == 0) "Never" else "$n tries"
                            if (c.eraseAfter == n) {
                                Button(
                                    onClick = { c.updateEraseAfter(n) },
                                    contentPadding = PaddingValues(horizontal = 12.dp)
                                ) { Text(label) }
                            } else {
                                OutlinedButton(
                                    onClick = { c.updateEraseAfter(n) },
                                    contentPadding = PaddingValues(horizontal = 12.dp)
                                ) { Text(label) }
                            }
                        }
                    }
                }
            }

            Card(Modifier.fillMaxWidth()) {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Column(Modifier.weight(1f)) {
                            Text("Maximum Argon2 protection", style = MaterialTheme.typography.titleMedium)
                            Text(
                                if (c.maxArgon) "ON - 128 MiB memory, 4 passes"
                                else "OFF - standard: 64 MiB memory, 3 passes",
                                style = MaterialTheme.typography.labelMedium
                            )
                        }
                        Switch(
                            checked = c.maxArgon,
                            onCheckedChange = {
                                spw = ""
                                serr = null
                                wantMax = it
                                showStrength = true
                            }
                        )
                    }
                    Text(
                        "Argon2 is what slows down someone who stole your vault file and tries millions of master " +
                            "passwords. Maximum mode doubles the memory and adds a pass, so every guess costs them much more. " +
                            "Cost to you: unlocking takes longer (several seconds on slower phones), and very old or low-memory " +
                            "phones may fail to open the vault. Applying it needs your master password. " +
                            "Backups made earlier keep their old settings.",
                        style = MaterialTheme.typography.bodySmall
                    )
                }
            }

            Card(Modifier.fillMaxWidth()) {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Column(Modifier.weight(1f)) {
                            Text("Autofill for other apps", style = MaterialTheme.typography.titleMedium)
                            Text(
                                "Lets other apps' login forms be filled from your vault, and offers to save " +
                                    "new logins. The vault is always locked while you are in another app, so " +
                                    "filling first asks you to unlock (password or biometrics). IronVault only " +
                                    "offers entries whose Website field matches the app or web site asking: " +
                                    "put the site's address in the Website field, or \"androidapp://<package>\" " +
                                    "for an app. Entries without a Website field are never filled, and if " +
                                    "nothing matches, nothing is offered - a fake page can't ask for another " +
                                    "site's password.",
                                style = MaterialTheme.typography.bodySmall
                            )
                        }
                        Switch(checked = c.autofillOn, onCheckedChange = { c.updateAutofill(it) })
                    }
                    if (c.autofillOn) {
                        OutlinedButton(
                            onClick = {
                                try {
                                    ctx.startActivity(
                                        android.content.Intent(
                                            android.provider.Settings.ACTION_REQUEST_SET_AUTOFILL_SERVICE,
                                            android.net.Uri.parse("package:com.ironvault.app")
                                        )
                                    )
                                } catch (e: Exception) {
                                    c.toast("Open system settings > Passwords > Autofill service")
                                }
                            },
                            modifier = Modifier.fillMaxWidth()
                        ) { Text("Enable the IronVault autofill service") }
                        Text(
                            "Heads-up: autofill is convenient but widens the attack surface - any app that " +
                                "can draw overlays or abuse the system's autofill flow becomes more interesting " +
                                "to attackers. Keep it off if you don't need it. Passkeys (WebAuthn) are not " +
                                "supported by this version.",
                            style = MaterialTheme.typography.bodySmall
                        )
                    }
                }
            }

            Card(Modifier.fillMaxWidth()) {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Secret Key", style = MaterialTheme.typography.titleMedium)
                    if (c.skEnabled) {
                        Text(
                            "A random key mixed into your encryption. Even a stolen vault file plus a guessed master password can't be opened without it.",
                            style = MaterialTheme.typography.bodySmall
                        )
                        OutlinedButton(
                            onClick = { c.requestGate(GateAction.SHOW_KIT) },
                            modifier = Modifier.fillMaxWidth()
                        ) { Text("View Secret Key / emergency kit") }
                    } else {
                        Text(
                            "Not enabled - your vault was created before Secret Keys existed. Tap below, choose your master password (you can type the same one) and it will be switched on.",
                            style = MaterialTheme.typography.bodySmall
                        )
                        Button(
                            onClick = { c.requestGate(GateAction.CHANGE_PASSWORD) },
                            modifier = Modifier.fillMaxWidth()
                        ) { Text("Enable Secret Key") }
                    }
                }
            }

            Card(Modifier.fillMaxWidth()) {
                Row(Modifier.padding(16.dp), verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text("Password health", style = MaterialTheme.typography.titleMedium)
                        Text(
                            "Find reused, weak and stale passwords. Runs entirely on this device.",
                            style = MaterialTheme.typography.bodySmall
                        )
                    }
                    OutlinedButton(onClick = { c.route = Route.Health }) { Text("Check") }
                }
            }

            Card(Modifier.fillMaxWidth()) {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Column(Modifier.weight(1f)) {
                            Text("Private keyboard mode", style = MaterialTheme.typography.titleMedium)
                            Text(
                                "Tells your keyboard that every field here is sensitive, like a password box, so it " +
                                    "won't learn, suggest or sync what you type. Turn it off if your keyboard struggles " +
                                    "with multi-line notes or non-English text.",
                                style = MaterialTheme.typography.bodySmall
                            )
                        }
                        Switch(checked = c.privateKeyboard, onCheckedChange = { c.updatePrivateKeyboard(it) })
                    }
                    Text(
                        "Always on:\n" +
                            "\u2022 Screenshots, screen recording and the recent-apps preview are blocked\n" +
                            "\u2022 Other apps and autofill services can't read or save this app's fields\n" +
                            "\u2022 Taps are ignored while another app draws over this one, and overlays are hidden (Android 12+)\n" +
                            "\u2022 Only genuine accessibility tools can read the screen (Android 14+)\n" +
                            "\u2022 Revealed passwords hide again after 15 seconds\n" +
                            "\u2022 Copied items are marked sensitive and cleared after 30 seconds (only if you haven't copied something else)\n\n" +
                            "A keyboard app sees everything you type, so only use one you trust.",
                        style = MaterialTheme.typography.bodySmall
                    )
                }
            }

            Button(
                onClick = { c.requestGate(GateAction.CHANGE_PASSWORD) },
                modifier = Modifier.fillMaxWidth()
            ) { Text("Change master password") }
            OutlinedButton(onClick = { c.requestGate(GateAction.EXPORT_BACKUP) }, modifier = Modifier.fillMaxWidth()) {
                Text("Export encrypted backup")
            }
            OutlinedButton(onClick = { c.startImport() }, modifier = Modifier.fillMaxWidth()) {
                Text("Restore from encrypted backup")
            }

            Card(Modifier.fillMaxWidth()) {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Move data between password managers", style = MaterialTheme.typography.titleMedium)
                    Text(
                        "Import adds logins from a CSV exported by another password manager " +
                            "(Bitwarden, Chrome, LastPass, KeePass, Firefox, ...). Your existing " +
                            "entries are never changed, and duplicates are skipped.\n\n" +
                            "Export writes an UNPROTECTED CSV file: every password in plain text, " +
                            "readable by any app that can open it. Delete the file right after " +
                            "importing it elsewhere.",
                        style = MaterialTheme.typography.bodySmall
                    )
                    OutlinedButton(onClick = { c.startCsvImport() }, modifier = Modifier.fillMaxWidth()) {
                        Text("Import logins from CSV")
                    }
                    OutlinedButton(
                        onClick = { showCsvExportWarn = true },
                        colors = ButtonDefaults.outlinedButtonColors(contentColor = MaterialTheme.colorScheme.error),
                        modifier = Modifier.fillMaxWidth()
                    ) { Text("Export logins as CSV (unprotected)") }
                }
            }
            OutlinedButton(
                onClick = { showErase = true },
                colors = ButtonDefaults.outlinedButtonColors(contentColor = MaterialTheme.colorScheme.error),
                modifier = Modifier.fillMaxWidth()
            ) { Text("Erase everything") }
            Text(
                "How it's protected: AES-256-GCM encryption, key derived from your master password and Secret Key with " +
                    "Argon2id (" + (if (c.maxArgon) "128 MiB, 4 passes" else "64 MiB, 3 passes") + "). " +
                    "Crypto core: " + CoreGateway.statusText() + ". " +
                    "This app has no internet permission, locks the moment you leave it, and locks after the " +
                    "inactivity time you chose. " +
                    "Backups need your master password AND Secret Key - keep both safe, in different places.",
                style = MaterialTheme.typography.bodySmall
            )
        }
    }

    if (showStrength) {
        AlertDialog(
            onDismissRequest = { if (!c.busy) showStrength = false },
            title = { Text(if (wantMax) "Turn on Maximum protection" else "Go back to standard protection") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        "Type your master password to apply this. It can take several seconds.",
                        style = MaterialTheme.typography.bodySmall
                    )
                    SecretField(spw, { spw = it }, "Master password", ImeAction.Done)
                    serr?.let { Text(it, color = MaterialTheme.colorScheme.error) }
                }
            },
            confirmButton = {
                TextButton(
                    enabled = !c.busy && spw.isNotEmpty(),
                    onClick = {
                        c.changeStrength(spw, wantMax) { err ->
                            if (err == null) {
                                showStrength = false
                                spw = ""
                            } else {
                                serr = err
                            }
                        }
                    }
                ) { Text(if (c.busy) "Working..." else "Apply") }
            },
            dismissButton = {
                TextButton(enabled = !c.busy, onClick = { showStrength = false }) { Text("Cancel") }
            }
        )
    }

    if (c.gateAfterChangePassword) {
        AlertDialog(
            onDismissRequest = { if (!c.busy) { c.clearChangePasswordApproval() } },
            title = { Text(if (c.skEnabled) "Change master password" else "Enable Secret Key") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        "This also replaces your vault's encryption key with a brand-new one.",
                        style = MaterialTheme.typography.bodySmall
                    )
                    SecretField(p1, { p1 = it }, "New master password")
                    val s = if (p1.isBlank()) null else PasswordStrength.evaluate(p1)
                    s?.let {
                        Text(
                            "Strength: ${it.label}",
                            style = MaterialTheme.typography.bodySmall,
                            color = if (it.score >= PasswordStrength.REQUIRED_SCORE) MaterialTheme.colorScheme.primary
                            else MaterialTheme.colorScheme.error
                        )
                    }
                    SecretField(p2, { p2 = it }, "Confirm new password", ImeAction.Done)
                    perr?.let { Text(it, color = MaterialTheme.colorScheme.error) }
                }
            },
            confirmButton = {
                TextButton(
                    enabled = !c.busy,
                    onClick = {
                        val problem = passwordProblem(p1, p2)
                        if (problem != null) perr = problem
                        else c.changePassword(p1) {
                            c.clearChangePasswordApproval()
                            p1 = ""
                            p2 = ""
                        }
                    }
                ) { Text(if (c.busy) "Working..." else if (c.skEnabled) "Change" else "Enable") }
            },
            dismissButton = {
                TextButton(enabled = !c.busy, onClick = { c.clearChangePasswordApproval() }) { Text("Cancel") }
            }
        )
    }

    if (showErase) {
        AlertDialog(
            onDismissRequest = { showErase = false },
            title = { Text("Erase everything?") },
            text = { Text("This permanently deletes your vault and Secret Key from this device. Make sure you have an exported backup AND your Secret Key written down first.") },
            confirmButton = {
                TextButton(onClick = { showErase = false; c.requestGate(GateAction.ERASE_ALL) }) { Text("Erase") }
            },
            dismissButton = { TextButton(onClick = { showErase = false }) { Text("Cancel") } }
        )
    }

    if (showCsvExportWarn) {
        AlertDialog(
            onDismissRequest = { showCsvExportWarn = false },
            title = { Text("Export as plain-text CSV?") },
            text = {
                Text(
                    "The file will contain every username and password as PLAIN TEXT - no encryption, " +
                        "no Secret Key, nothing. Any person or app that gets the file can read all of it.\n\n" +
                        "Do this only to move into another password manager, and delete the file as soon " +
                        "as the import there worked."
                )
            },
            confirmButton = {
                TextButton(onClick = { showCsvExportWarn = false; c.requestGate(GateAction.EXPORT_CSV) }) {
                    Text("I understand, export")
                }
            },
            dismissButton = { TextButton(onClick = { showCsvExportWarn = false }) { Text("Cancel") } }
        )
    }
}

// ---------------------------------------------------------------- Secret Key / emergency kit

@Composable
fun KitScreen(c: VaultController, firstTime: Boolean) {
    var saved by remember { mutableStateOf(false) }
    var showSaveDialog by remember { mutableStateOf(false) }
    val key = c.secretKeyText()
    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("Your Secret Key") },
                navigationIcon = {
                    if (!firstTime) {
                        IconButton(onClick = { c.back() }) { Icon(Icons.AutoMirrored.Filled.ArrowBack, "Back") }
                    }
                }
            )
        }
    ) { pad ->
        Column(
            Modifier
                .padding(pad)
                .padding(16.dp)
                .verticalScroll(rememberScrollState()),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Text(
                "This random Secret Key is mixed into your encryption. Even if someone steals your vault file " +
                    "AND guesses your master password, they still can't open it without this key."
            )
            Text(
                "This phone remembers it, so you won't type it day to day. You WILL need it (plus your master " +
                    "password) to open a backup on a new phone.",
                style = MaterialTheme.typography.bodyMedium
            )
            Card(Modifier.fillMaxWidth()) {
                Column(Modifier.padding(16.dp)) {
                    Text("Secret Key", style = MaterialTheme.typography.labelMedium)
                    Text(
                        key ?: "Not available right now. Lock the vault, unlock with your master password, then open this screen again.",
                        style = MaterialTheme.typography.titleLarge,
                        fontFamily = FontFamily.Monospace
                    )
                }
            }
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(onClick = { c.copySecretKey() }, enabled = key != null) { Text("Copy (30s)") }
                OutlinedButton(onClick = { showSaveDialog = true }, enabled = key != null) {
                    Text("Save encrypted file")
                }
            }
            Text(
                "Best: write it on paper or store it in a DIFFERENT password manager, and keep it separate from your backups. " +
                    "If you lose this phone and this key, your backups can never be opened - nobody can recover it.",
                style = MaterialTheme.typography.bodySmall
            )
            Text(
                "The saved kit file is ALWAYS encrypted with a separate kit passphrase (never plain text), so " +
                    "syncing it to Google Drive or Dropbox is acceptable. It is only as safe as that passphrase - " +
                    "don't reuse your master password for it.",
                style = MaterialTheme.typography.bodySmall
            )
            if (firstTime) {
                CheckRow("I've saved my Secret Key somewhere safe", saved) { saved = it }
                Button(
                    onClick = { c.route = Route.Home },
                    enabled = saved,
                    modifier = Modifier.fillMaxWidth()
                ) { Text("Continue") }
            }
        }
    }

    if (showSaveDialog) {
        var pass by remember { mutableStateOf("") }
        var pass2 by remember { mutableStateOf("") }
        var perr by remember { mutableStateOf<String?>(null) }
        AlertDialog(
            onDismissRequest = { if (!c.busy) showSaveDialog = false },
            title = { Text("Kit passphrase") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        "The kit file will be encrypted with this separate passphrase. Use at least 14 " +
                            "characters you don't use anywhere else - the file is meant to be synced to the " +
                            "cloud, so this passphrase is its only protection. If you lose it, the kit file is useless.",
                        style = MaterialTheme.typography.bodySmall
                    )
                    SecretField(pass, { pass = it }, "Kit passphrase")
                    SecretField(pass2, { pass2 = it }, "Repeat kit passphrase", ImeAction.Done)
                    perr?.let { Text(it, color = MaterialTheme.colorScheme.error) }
                }
            },
            confirmButton = {
                TextButton(
                    enabled = pass.length >= 14 && pass == pass2,
                    onClick = {
                        c.startKitExport(pass.toCharArray())
                        showSaveDialog = false
                    }
                ) { Text("Save file") }
            },
            dismissButton = {
                TextButton(onClick = { showSaveDialog = false }) { Text("Cancel") }
            }
        )
    }
}

// ---------------------------------------------------------------- password health

@Composable
fun HealthScreen(c: VaultController) {
    val issues = c.healthIssues()
    val counts = HealthCheck.counts(issues)
    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("Password health") },
                navigationIcon = {
                    IconButton(onClick = { c.back() }) { Icon(Icons.AutoMirrored.Filled.ArrowBack, "Back") }
                }
            )
        }
    ) { pad ->
        Column(
            Modifier
                .padding(pad)
                .padding(16.dp)
                .verticalScroll(rememberScrollState()),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                listOf(
                    HealthCheck.Kind.REUSED to "reused",
                    HealthCheck.Kind.WEAK to "weak",
                    HealthCheck.Kind.OLD to "stale",
                ).forEach { (kind, label) ->
                    val n = counts[kind] ?: 0
                    if (n > 0) {
                        Button(
                            onClick = {},
                            contentPadding = PaddingValues(horizontal = 12.dp)
                        ) { Text("$n $label") }
                    } else {
                        OutlinedButton(
                            onClick = {},
                            contentPadding = PaddingValues(horizontal = 12.dp)
                        ) { Text("0 $label") }
                    }
                }
            }
            if (issues.isEmpty()) {
                Text("Nothing found. Every password is unique, strong and recent.")
            }
            issues.forEach { issue ->
                Card(Modifier.fillMaxWidth()) {
                    Row(Modifier.padding(16.dp), verticalAlignment = Alignment.CenterVertically) {
                        Column(Modifier.weight(1f)) {
                            Text(issue.title, style = MaterialTheme.typography.titleMedium)
                            Text(
                                issue.detail + "  (" + when (issue.kind) {
                                    HealthCheck.Kind.REUSED -> "reused"
                                    HealthCheck.Kind.WEAK -> "weak"
                                    HealthCheck.Kind.OLD -> "stale"
                                } + ")",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                        TextButton(onClick = { c.route = Route.Detail(issue.entryId) }) { Text("Open") }
                    }
                }
            }
            Text(
                "Checks run on this device only: passwords used on more than one entry, passwords the " +
                    "offline strength meter calls weak, and passwords not changed for over a year " +
                    "(known from the last time you saved them; older entries without a date aren't flagged).",
                style = MaterialTheme.typography.bodySmall
            )
        }
    }
}
