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
import androidx.compose.ui.platform.LocalDensity
import androidx.core.content.ContextCompat
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.ui.draw.clip
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.height
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.unit.Constraints
import androidx.compose.ui.unit.takeOrElse
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.automirrored.filled.List
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Menu
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.MoreVert
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material.icons.filled.KeyboardArrowRight
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.Star
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Badge
import androidx.compose.material3.BadgedBox
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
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
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.drawText
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.rememberTextMeasurer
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
            route == Route.Health || route == Route.Trash || route == Route.Duplicates ||
            (route is Route.Kit && !route.firstTime)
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
            Route.Trash -> TrashScreen(c)
            Route.Duplicates -> DuplicatesScreen(c)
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
    val secureState = remember(action) { SecureTextState() }
    val typedReady = if (c.secureKeyboardOn) secureState.length > 0 else pw.isNotEmpty()
    val submit = {
        if (c.secureKeyboardOn) {
            val chars = secureState.chars()
            val pwText = String(chars)
            chars.fill('\u0000')
            secureState.clear()
            c.submitGate(pwText)
        } else {
            c.submitGate(pw)
        }
        Unit
    }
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
                if (c.secureKeyboardOn) {
                    // same in-app keyboard as the lock screen: no IME sees the master password
                    SecureSecretField(
                        secureState,
                        "Current master password",
                        randomizeOrder = c.paranoidOn,
                        onDone = { submit() },
                    )
                } else {
                    SecretField(pw, { pw = it }, "Current master password", ImeAction.Done) { submit() }
                }
                c.gateError?.let { Text(it, color = MaterialTheme.colorScheme.error) }
            }
        },
        confirmButton = {
            TextButton(
                enabled = !c.busy && typedReady,
                onClick = { submit() }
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
        // contentDescription pins the field's identity in the semantics tree INDEPENDENTLY
        // of the floating-label animation/merge state: screen readers announce the field
        // consistently, and UI tests can address the REAL editable node (it also carries
        // SetText) instead of a bare label Text that merely looks like the field.
        modifier = Modifier
            .fillMaxWidth()
            .semantics { contentDescription = label },
        visualTransformation = if (show) VisualTransformation.None else PasswordVisualTransformation(),
        // autoCorrect=false also sets IME_FLAG_NO_PERSONALIZED_LEARNING (no learning,
        // no suggestions, no sync) and capitalization.None keeps a hostile IME from
        // profiling the passphrase shape
        keyboardOptions = KeyboardOptions(
            keyboardType = KeyboardType.Password,
            autoCorrect = false,
            capitalization = KeyboardCapitalization.None,
            imeAction = imeAction,
        ),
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
    modifier: Modifier = Modifier.fillMaxWidth(),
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
        // same semantics pinning as [SecretField] - see the note there
        modifier = modifier.semantics { contentDescription = label },
    )
}

@Composable
fun FieldRow(label: String, value: String, trailing: @Composable RowScope.() -> Unit = {}) {
    Panel {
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

/**
 * Draws a secret as text on a Canvas instead of a `Text` composable: canvas text is
 * NOT in the accessibility tree (no screen reader - not even a "trusted" one - can
 * read it), cannot be selected, copied, autofilled or shared, and never enters any
 * clipboard or IME buffer. The only way to capture it is a camera pointed at the
 * screen, which FLAG_SECURE already blanks.
 */
@Composable
fun SecretCanvasText(text: String, style: TextStyle = MaterialTheme.typography.bodyLarge) {
    val measurer = rememberTextMeasurer()
    val color = MaterialTheme.colorScheme.onSurface
    val density = LocalDensity.current
    val height = with(density) {
        style.lineHeight.takeOrElse { style.fontSize * 1.4f }.toDp() + 4.dp
    }
    Canvas(
        Modifier
            .fillMaxWidth()
            .height(height)
            .clearAndSetSemantics { },
    ) {
        if (text.isNotEmpty()) {
            val layout = measurer.measure(
                AnnotatedString(text),
                style,
                maxLines = 1,
                softWrap = false,
                constraints = Constraints(),
            )
            drawText(
                textLayoutResult = layout,
                color = color,
                topLeft = Offset(0f, (size.height - layout.size.height) / 2f),
            )
        }
    }
}

/** Like [FieldRow], but the value is drawn on a Canvas (see [SecretCanvasText]). */
@Composable
fun FieldRowSecret(label: String, value: String, trailing: @Composable RowScope.() -> Unit = {}) {
    Panel {
        Row(
            Modifier.padding(start = 16.dp, top = 8.dp, bottom = 8.dp, end = 8.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(Modifier.weight(1f)) {
                Text(label, style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                SecretCanvasText(value)
            }
            trailing()
        }
    }
}

/** The app's standard bordered surface (replaces the default filled Card everywhere). */
@Composable
fun Panel(modifier: Modifier = Modifier, content: @Composable androidx.compose.foundation.layout.ColumnScope.() -> Unit) {
    Card(
        modifier = modifier.fillMaxWidth(),
        shape = MaterialTheme.shapes.medium,
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerLow),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
        content = content,
    )
}

/** Small all-caps section heading used to group cards (Settings) and lists. */
@Composable
fun SectionLabel(text: String, modifier: Modifier = Modifier) {
    Text(
        text.uppercase(),
        style = MaterialTheme.typography.labelMedium,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
        modifier = modifier.padding(start = 4.dp, top = 20.dp, bottom = 2.dp),
    )
}

/** A round monochrome badge with the first letter of [text] - the entry "avatar". */
@Composable
fun LetterAvatar(text: String, size: androidx.compose.ui.unit.Dp = 42.dp) {
    Box(
        Modifier
            .size(size)
            .clip(CircleShape)
            .background(MaterialTheme.colorScheme.primary),
        contentAlignment = Alignment.Center,
    ) {
        Text(
            text.trim().firstOrNull()?.uppercase() ?: "?",
            color = MaterialTheme.colorScheme.onPrimary,
            style = MaterialTheme.typography.titleMedium,
        )
    }
}

/**
 * The hostile-environment banner: USB debugging on, screen-reading accessibility
 * services, a third-party keyboard, overlay-capable apps. Refreshed on resume by the
 * controller; shown on the lock screen and the vault home so it is seen BEFORE any
 * secret is revealed. Tapping the overlay-apps line opens the list of those apps.
 */
@Composable
fun EnvBanner(c: VaultController) {
    var showApps by remember { mutableStateOf(false) }
    if (c.envWarnings.isEmpty() && c.overlayApps.isEmpty()) return
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = MaterialTheme.shapes.medium,
        color = MaterialTheme.colorScheme.errorContainer,
        contentColor = MaterialTheme.colorScheme.onErrorContainer,
    ) {
        Column(
            Modifier.padding(horizontal = 16.dp, vertical = 12.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Icon(Icons.Default.Warning, null, Modifier.size(18.dp))
                Text("Heads up - your environment", style = MaterialTheme.typography.labelLarge)
            }
            c.envWarnings.forEach { w ->
                Text(w, style = MaterialTheme.typography.bodySmall)
            }
            if (c.overlayApps.isNotEmpty()) {
                val names = c.overlayApps.map { it.label }
                val shown = names.take(4).joinToString(", ") +
                    if (names.size > 4) " and ${names.size - 4} more" else ""
                Row(
                    Modifier
                        .fillMaxWidth()
                        .clip(MaterialTheme.shapes.small)
                        .clickable { showApps = true }
                        .padding(vertical = 4.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(Modifier.weight(1f)) {
                        Text(
                            "${names.size} app(s) can draw over other apps: $shown. They could fake or " +
                                "capture what you tap.",
                            style = MaterialTheme.typography.bodySmall,
                        )
                        Text("Tap to see the list", style = MaterialTheme.typography.labelMedium)
                    }
                    Icon(Icons.Default.KeyboardArrowRight, null)
                }
            }
        }
    }
    if (showApps) OverlayAppsDialog(c.overlayApps) { showApps = false }
}

/** Names of every app that can draw over others; tap one to open its system app page. */
@Composable
fun OverlayAppsDialog(apps: List<Posture.OverlayApp>, onClose: () -> Unit) {
    val ctx = LocalContext.current
    fun open(intent: android.content.Intent): Boolean = try {
        ctx.startActivity(intent.addFlags(android.content.Intent.FLAG_ACTIVITY_NEW_TASK))
        true
    } catch (e: Exception) {
        false
    }
    AlertDialog(
        onDismissRequest = onClose,
        title = { Text("Apps that can draw over other apps") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(
                    "Tap an app to open its settings (you can uninstall it there). Uninstall the ones you don't explicitly trust.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Column(
                    Modifier
                        .padding(top = 8.dp)
                        .heightIn(max = 320.dp)
                        .verticalScroll(rememberScrollState()),
                ) {
                    apps.forEach { app ->
                        Row(
                            Modifier
                                .fillMaxWidth()
                                .clip(MaterialTheme.shapes.small)
                                .clickable {
                                    open(
                                        android.content.Intent(
                                            android.provider.Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                                            android.net.Uri.parse("package:${app.packageName}"),
                                        )
                                    )
                                }
                                .padding(vertical = 10.dp, horizontal = 4.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(12.dp),
                        ) {
                            LetterAvatar(app.label, 34.dp)
                            Text(app.label, Modifier.weight(1f), style = MaterialTheme.typography.bodyLarge)
                            Icon(Icons.Default.KeyboardArrowRight, null, tint = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                    }
                }
            }
        },
        confirmButton = {
            TextButton(onClick = {
                val ok = open(android.content.Intent(android.provider.Settings.ACTION_MANAGE_OVERLAY_PERMISSION))
                if (!ok) open(android.content.Intent(android.provider.Settings.ACTION_MANAGE_ALL_APPLICATIONS_SETTINGS))
            }) { Text("Open system list") }
        },
        dismissButton = { TextButton(onClick = onClose) { Text("Close") } },
    )
}

// ---------------------------------------------------------------- setup / lock

@Composable
fun SetupScreen(c: VaultController) {
    var pw by remember { mutableStateOf("") }
    var pw2 by remember { mutableStateOf("") }
    // in-app keyboard buffers (used when the secure keyboard is on, which is the default)
    val sPw = remember { SecureTextState() }
    val sPw2 = remember { SecureTextState() }
    var active by remember { mutableIntStateOf(0) } // 0 = password, 1 = confirmation
    var maximum by remember { mutableStateOf(false) }
    val secure = c.secureKeyboardOn

    fun textOf(st: SecureTextState): String {
        val chars = st.chars()
        val t = String(chars)
        chars.fill('\u0000')
        return t
    }
    val pwText = if (secure) textOf(sPw) else pw
    val pw2Text = if (secure) textOf(sPw2) else pw2
    val create = {
        c.createVault(pwText, pw2Text, maximum)
        Unit
    }

    Scaffold { pad ->
        Column(
            Modifier
                .fillMaxSize()
                .padding(pad)
                .imePadding()
                .padding(horizontal = 24.dp, vertical = 16.dp)
                .verticalScroll(rememberScrollState()),
            verticalArrangement = Arrangement.spacedBy(14.dp)
        ) {
            Spacer(Modifier.height(8.dp))
            Box(
                Modifier.size(56.dp).clip(MaterialTheme.shapes.medium).background(MaterialTheme.colorScheme.primary),
                contentAlignment = Alignment.Center,
            ) { Icon(Icons.Default.Lock, null, tint = MaterialTheme.colorScheme.onPrimary) }
            Text("Create your vault", style = MaterialTheme.typography.headlineMedium)
            Text(
                "Your master password encrypts everything on this device. It is never stored or sent " +
                    "anywhere and it can't be recovered. Use a long passphrase (4+ random words).",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )

            if (secure) {
                // two "slots" that show the length only; the keyboard below types into the active one
                listOf("Master password" to sPw, "Confirm master password" to sPw2).forEachIndexed { i, (label, st) ->
                    Surface(
                        onClick = { active = i },
                        shape = MaterialTheme.shapes.medium,
                        color = MaterialTheme.colorScheme.surfaceContainerLow,
                        border = BorderStroke(
                            if (active == i) 2.dp else 1.dp,
                            if (active == i) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.outlineVariant,
                        ),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Row(
                            Modifier.padding(horizontal = 16.dp, vertical = 14.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Column(Modifier.weight(1f)) {
                                Text(label, style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                                Text(
                                    if (st.length == 0) "Tap to type" else "\u2022".repeat(st.length.coerceAtMost(32)),
                                    style = MaterialTheme.typography.titleMedium,
                                )
                            }
                            Text("${st.length}", style = MaterialTheme.typography.labelLarge)
                        }
                    }
                }
                SecureSecretField(
                    if (active == 0) sPw else sPw2,
                    if (active == 0) "Master password" else "Confirm master password",
                    randomizeOrder = c.paranoidOn,
                    onDone = { if (active == 0) active = 1 else create() },
                )
            } else {
                SecretField(pw, { pw = it }, "Master password")
                SecretField(pw2, { pw2 = it }, "Confirm master password", ImeAction.Done) { create() }
            }

            Text(
                "${pwText.length} characters (12 or more required)",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            val strength = if (pwText.isBlank()) null else PasswordStrength.evaluate(pwText)
            strength?.let { st ->
                Text(
                    "Strength: ${st.label}",
                    style = MaterialTheme.typography.labelLarge,
                )
                st.warnings.forEach { w ->
                    Text(w, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }

            Surface(
                shape = MaterialTheme.shapes.medium,
                color = MaterialTheme.colorScheme.surfaceContainerLow,
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Row(Modifier.padding(16.dp), verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text("Maximum protection", style = MaterialTheme.typography.titleMedium)
                        Text(
                            "Stronger Argon2 (128 MiB, 4 passes). Unlocking takes a few seconds longer; " +
                                "very old phones may struggle. Changeable later in Settings.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    Switch(checked = maximum, onCheckedChange = { maximum = it })
                }
            }
            c.errorMsg?.let { Text(it, color = MaterialTheme.colorScheme.error, fontWeight = FontWeight.SemiBold) }
            Button(
                onClick = { create() },
                enabled = !c.busy,
                modifier = Modifier.fillMaxWidth().height(52.dp)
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
    val secureState = remember { SecureTextState() }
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
    val typedPwReady = if (c.secureKeyboardOn) secureState.length > 0 else pw.isNotEmpty()
    val submit = {
        if (c.secureKeyboardOn) {
            val chars = secureState.chars()
            val pwText = String(chars)
            chars.fill('\u0000')
            secureState.clear()
            c.unlock(pwText, sk)
        } else {
            c.unlock(pw, sk)
        }
        Unit
    }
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
            EnvBanner(c)
            Box(
                Modifier.size(64.dp).clip(CircleShape).background(MaterialTheme.colorScheme.primary),
                contentAlignment = Alignment.Center,
            ) {
                Icon(Icons.Default.Lock, contentDescription = null, tint = MaterialTheme.colorScheme.onPrimary)
            }
            Text("IronVault", style = MaterialTheme.typography.headlineMedium)
            Text(
                "Enter your master password to unlock",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            if (countdown > 0) {
                Text(
                    "Too many wrong attempts. Locked for $countdown s.",
                    color = MaterialTheme.colorScheme.error
                )
            }
            if (c.secureKeyboardOn) {
                // in-app keyboard: no third-party IME ever sees the master password;
                // the value lives in a char buffer until submit wipes it
                SecureSecretField(
                    secureState,
                    "Master password",
                    randomizeOrder = c.paranoidOn,
                    onDone = { submit() },
                )
            } else {
                SecretField(
                    pw, { pw = it }, "Master password",
                    if (c.needsTypedSecretKey) ImeAction.Next else ImeAction.Done
                ) { submit() }
            }
            if (c.needsTypedSecretKey) {
                Text(
                    "This phone doesn't have your Secret Key yet. Type it from your emergency kit (one time only).",
                    style = MaterialTheme.typography.bodySmall
                )
                SecretField(sk, { sk = it }, "Secret Key", ImeAction.Done) { submit() }
            }
            if (c.bioOn && !bioReady) {
                Text(
                    "Please type your master password now - it's been a while, or your phone restarted.",
                    style = MaterialTheme.typography.bodySmall
                )
            }
            c.errorMsg?.let { Text(it, color = MaterialTheme.colorScheme.error) }
            Button(
                onClick = { submit() },
                enabled = !c.busy && typedPwReady && countdown == 0 &&
                    (!c.needsTypedSecretKey || sk.isNotEmpty()),
                modifier = Modifier.fillMaxWidth().height(52.dp)
            ) { Text(if (c.busy) "Unlocking..." else "Unlock") }
            if (bioReady && countdown == 0) {
                OutlinedButton(onClick = { c.unlockWithBio() }, modifier = Modifier.fillMaxWidth().height(52.dp)) {
                    Text("Use biometrics")
                }
            }
            if (c.yubiOn) {
                Text(
                    "YubiKey ready - hold the key flat against the BACK of the phone to unlock.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }
    }
}

// ---------------------------------------------------------------- home

@Composable
fun HomeScreen(c: VaultController) {
    var query by remember { mutableStateOf("") }
    var kind by remember { mutableStateOf<String?>(null) }
    var tag by remember { mutableStateOf<String?>(null) }
    var folder by remember { mutableStateOf<String?>(null) }
    var favouritesOnly by remember { mutableStateOf(false) }
    var sort by remember { mutableStateOf(VaultQuery.Sort.TITLE_AZ) }
    var showSortMenu by remember { mutableStateOf(false) }
    var showFolderMenu by remember { mutableStateOf(false) }
    val now = rememberNow()

    val filter = VaultQuery.Filter(
        query = query, kind = kind, tag = tag, folder = folder,
        favouritesOnly = favouritesOnly, trash = false, sort = sort,
    )
    val shown = VaultQuery.apply(c.entries, filter)
    val tags = VaultQuery.allTags(c.entries)
    val folders = VaultQuery.allFolders(c.entries)
    val trashCount = VaultQuery.trashCount(c.entries)

    Scaffold(
        topBar = {
            TopAppBar(
                title = {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text("IronVault")
                        if (c.activePartition == "hidden") {
                            Text(
                                "HIDDEN",
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurface,
                                modifier = Modifier
                                    .padding(start = 8.dp)
                                    .border(
                                        1.dp,
                                        MaterialTheme.colorScheme.onSurface,
                                        MaterialTheme.shapes.small,
                                    )
                                    .padding(horizontal = 6.dp, vertical = 2.dp),
                            )
                        }
                    }
                },
                actions = {
                    IconButton(onClick = { c.lock() }) { Icon(Icons.Default.Lock, "Lock now") }
                    IconButton(onClick = { c.route = Route.Settings }) { Icon(Icons.Default.Settings, "Settings") }
                    Box {
                        IconButton(onClick = { showSortMenu = true }) {
                            BadgedBox(badge = { if (trashCount > 0) Badge() }) {
                                Icon(Icons.Default.MoreVert, "More")
                            }
                        }
                        DropdownMenu(expanded = showSortMenu, onDismissRequest = { showSortMenu = false }) {
                            Text(
                                "SORT BY",
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                modifier = Modifier.padding(horizontal = 16.dp, vertical = 6.dp),
                            )
                            listOf(
                                VaultQuery.Sort.TITLE_AZ to "Title (A-Z)",
                                VaultQuery.Sort.TITLE_ZA to "Title (Z-A)",
                                VaultQuery.Sort.RECENT to "Recently updated",
                                VaultQuery.Sort.WEAKEST to "Weakest first",
                                VaultQuery.Sort.PASSWORD_AGE to "Oldest passwords first",
                            ).forEach { (key, label) ->
                                DropdownMenuItem(
                                    text = { Text(label) },
                                    onClick = { sort = key; showSortMenu = false },
                                    trailingIcon = { if (sort == key) Icon(Icons.Default.Check, null) },
                                )
                            }
                            HorizontalDivider()
                            DropdownMenuItem(
                                text = { Text("Find duplicates") },
                                onClick = { showSortMenu = false; c.route = Route.Duplicates },
                            )
                            DropdownMenuItem(
                                text = { Text(if (trashCount > 0) "Trash ($trashCount)" else "Trash") },
                                onClick = { showSortMenu = false; c.route = Route.Trash },
                            )
                        }
                    }
                }
            )
        },
        floatingActionButton = {
            FloatingActionButton(
                onClick = { c.route = Route.Edit(null) },
                containerColor = MaterialTheme.colorScheme.primary,
                contentColor = MaterialTheme.colorScheme.onPrimary,
                shape = CircleShape,
            ) {
                Icon(Icons.Default.Add, "Add item")
            }
        },
    ) { pad ->
        Column(Modifier.padding(pad)) {
            EnvBanner(c)
            OutlinedTextField(
                value = query,
                onValueChange = { query = it },
                placeholder = { Text("Search your vault") },
                leadingIcon = { Icon(Icons.Default.Search, null) },
                shape = CircleShape,
                singleLine = true,
                keyboardOptions = KeyboardOptions(
                    keyboardType = if (LocalPrivateKeyboard.current) KeyboardType.Password else KeyboardType.Text
                ),
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 16.dp, vertical = 8.dp)
            )
            // filter chips: type / favourites / tag / folder
            Row(
                Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState())
                    .padding(horizontal = 16.dp),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                FilterChip(
                    selected = kind == null && tag == null && folder == null && !favouritesOnly,
                    onClick = { kind = null; tag = null; folder = null; favouritesOnly = false },
                    label = { Text("All") },
                )
                FilterChip(
                    selected = favouritesOnly,
                    onClick = { favouritesOnly = !favouritesOnly },
                    label = { Text("Favourites") },
                    leadingIcon = { Icon(Icons.Default.Star, null, Modifier.size(16.dp)) },
                )
                Entry.KINDS.forEach { (k, label) ->
                    FilterChip(
                        selected = kind == k,
                        onClick = { kind = if (kind == k) null else k },
                        label = { Text(label) },
                    )
                }
                if (tags.isNotEmpty()) {
                    tags.take(8).forEach { t ->
                        FilterChip(
                            selected = tag == t,
                            onClick = { tag = if (tag == t) null else t },
                            label = { Text("#$t") },
                        )
                    }
                }
                if (folders.isNotEmpty()) {
                    Box {
                        FilterChip(
                            selected = folder != null,
                            onClick = { showFolderMenu = true },
                            label = { Text(folder ?: "Folder") },
                        )
                        DropdownMenu(expanded = showFolderMenu, onDismissRequest = { showFolderMenu = false }) {
                            DropdownMenuItem(
                                text = { Text("Any folder") },
                                onClick = { folder = null; showFolderMenu = false },
                            )
                            folders.forEach { f ->
                                DropdownMenuItem(
                                    text = { Text(f) },
                                    onClick = { folder = f; showFolderMenu = false },
                                )
                            }
                        }
                    }
                }
            }
            if (shown.isEmpty()) {
                Column(
                    Modifier.fillMaxWidth().padding(horizontal = 32.dp, vertical = 48.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    Icon(Icons.Default.Lock, null, Modifier.size(32.dp), tint = MaterialTheme.colorScheme.outline)
                    Text(
                        if (c.entries.none { !it.isTrashed }) "Your vault is empty" else "No matches",
                        style = MaterialTheme.typography.titleMedium,
                    )
                    Text(
                        if (c.entries.none { !it.isTrashed }) "Tap + to add a login or an authenticator code."
                        else "Try a different search or clear the filters.",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        textAlign = TextAlign.Center,
                    )
                }
            }
            LazyColumn(
                contentPadding = PaddingValues(start = 16.dp, end = 16.dp, bottom = 96.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                items(shown, key = { it.id }) { e -> EntryRow(c, e, now) }
            }
        }
    }
}

@Composable
fun EntryRow(c: VaultController, e: Entry, now: Long) {
    Card(
        onClick = { c.route = Route.Detail(e.id) },
        modifier = Modifier.fillMaxWidth(),
        shape = MaterialTheme.shapes.medium,
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerLow),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
    ) {
        Row(
            Modifier.padding(horizontal = 14.dp, vertical = 12.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(14.dp),
        ) {
            LetterAvatar(e.title.ifBlank { e.username })
            Column(Modifier.weight(1f)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        e.title.ifBlank { "(untitled)" },
                        style = MaterialTheme.typography.titleMedium,
                        maxLines = 1,
                    )
                    if (e.favourite) {
                        Icon(
                            Icons.Default.Star, "Favourite",
                            Modifier.padding(start = 4.dp).size(14.dp),
                            tint = MaterialTheme.colorScheme.onSurface,
                        )
                    }
                }
                if (e.username.isNotBlank()) {
                    Text(
                        e.username,
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 1,
                    )
                }
                if (e.passkey != null || e.tags.isNotEmpty()) {
                    Text(
                        (listOfNotNull(if (e.passkey != null) "passkey" else null) + e.tags.map { "#$it" })
                            .joinToString("  "),
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 1,
                    )
                }
            }
            if (e.hasTotp) {
                if (c.totpLockOn && !c.totpUnlocked) {
                    Column(horizontalAlignment = Alignment.End) {
                        Text(
                            "Locked",
                            style = MaterialTheme.typography.titleSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        Text("unlock in Settings", style = MaterialTheme.typography.labelSmall)
                    }
                } else {
                    val code = c.totpCodeFor(e, now)
                    val period = e.totpPeriod.coerceIn(1, 3600)
                    val remaining = period - ((now / 1000) % period).toInt()
                    Column(
                        horizontalAlignment = Alignment.End,
                        modifier = Modifier
                            .clip(MaterialTheme.shapes.small)
                            .clickable(enabled = code != null) { code?.let { c.copy("Code", it) } }
                            .padding(4.dp)
                    ) {
                        Text(
                            code?.let { formatCode(it) } ?: "Invalid key",
                            style = MaterialTheme.typography.titleLarge,
                            fontFamily = FontFamily.Monospace,
                            fontWeight = if (remaining <= 5) FontWeight.Normal else FontWeight.Bold,
                            color = if (remaining <= 5) MaterialTheme.colorScheme.onSurfaceVariant else MaterialTheme.colorScheme.onSurface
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
    var confirmDelete by remember { mutableStateOf(false) }
    var confirmPurge by remember { mutableStateOf(false) }
    var confirmClearHistory by remember { mutableStateOf(false) }
    // Press-and-hold reveal: the value exists in UI state ONLY while a finger is down
    // (and is fetched from the core at the moment the touch starts). Release = gone.
    var heldPassword by remember { mutableStateOf<String?>(null) }
    var heldFields by remember { mutableStateOf<Map<String, String>>(emptyMap()) }
    val holdScope = rememberCoroutineScope()
    val pickAttachment = rememberLauncherForActivityResult(ActivityResultContracts.GetContent()) { uri ->
        c.suppressLock = false
        if (uri != null) c.addAttachment(id, uri)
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
                    IconButton(onClick = { c.saveEntry(e.copy(favourite = !e.favourite)) }) {
                        Icon(
                            Icons.Default.Star,
                            if (e.favourite) "Remove from favourites" else "Add to favourites",
                            tint = if (e.favourite) MaterialTheme.colorScheme.primary
                            else MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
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
            if (e.isTrashed) {
                Panel {
                    Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text(
                            "This item is in the trash.",
                            color = MaterialTheme.colorScheme.error,
                            style = MaterialTheme.typography.titleMedium,
                        )
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            Button(onClick = { c.restoreEntry(e.id) }) { Text("Restore") }
                            OutlinedButton(
                                onClick = { confirmPurge = true },
                                colors = ButtonDefaults.outlinedButtonColors(contentColor = MaterialTheme.colorScheme.error),
                            ) { Text("Delete forever") }
                        }
                    }
                }
            }
            if (e.tags.isNotEmpty() || e.folder.isNotBlank()) {
                Text(
                    (if (e.folder.isNotBlank()) "Folder: ${e.folder}  " else "") +
                        e.tags.joinToString(" ") { "#$it" },
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            if (e.isNote) {
                Panel {
                    Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text("Secure note", style = MaterialTheme.typography.labelMedium)
                        Text(e.notes.ifBlank { "(empty note)" })
                    }
                }
            } else {
                if (e.hasTotp) {
                    if (c.totpLockOn && !c.totpUnlocked) {
                        Panel {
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
                        val code = c.totpCodeFor(e, now)
                        val period = e.totpPeriod.coerceIn(1, 3600)
                        val remaining = period - ((now / 1000) % period).toInt()
                        Panel {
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
                    FieldRow(e.usernameLabel, e.username) {
                        TextButton(onClick = { c.copy("Username", e.username) }) { Text("Copy") }
                    }
                }
                if (e.hasPassword) {
                    val revealed = heldPassword ?: "\u2022".repeat(12)
                    FieldRowSecret(e.passwordLabel, revealed) {
                        Text(
                            if (heldPassword != null) "Release to hide" else "Hold to show",
                            style = MaterialTheme.typography.labelLarge,
                            color = MaterialTheme.colorScheme.primary,
                            modifier = Modifier.pointerInput(e.id) {
                                detectTapGestures(
                                    onPress = {
                                        holdScope.launch { heldPassword = c.revealField(e.id, "password") }
                                        tryAwaitRelease()
                                        heldPassword = null
                                    }
                                )
                            },
                        )
                        TextButton(onClick = {
                            holdScope.launch {
                                val pw = c.revealField(e.id, "password")
                                if (pw != null) c.copy("Password", pw)
                            }
                        }) { Text("Copy") }
                    }
                }
                // every website field, primary first
                for (u in AutofillMatch.websitesOf(e)) {
                    FieldRow(
                        if (u == e.url.trim()) "Website" else "Also on",
                        u,
                    ) {
                        TextButton(onClick = { c.copy("Website", u) }) { Text("Copy") }
                    }
                }
                if (e.appLinks.isNotEmpty()) {
                    for (pkg in e.appLinks) {
                        FieldRow("Linked app", pkg) {
                            TextButton(onClick = { c.copy("Package", pkg) }) { Text("Copy") }
                        }
                    }
                }
                e.customFields.forEach { f ->
                    val held = heldFields[f.id]
                    if (f.hidden) {
                        // hidden values are drawn on a Canvas: never in the
                        // accessibility tree, never selectable, never copyable
                        FieldRowSecret(f.label, held ?: "\u2022".repeat(10)) {
                            Text(
                                if (held != null) "Release to hide" else "Hold to show",
                                style = MaterialTheme.typography.labelLarge,
                                color = MaterialTheme.colorScheme.primary,
                                modifier = Modifier.pointerInput(f.id) {
                                    detectTapGestures(
                                        onPress = {
                                            holdScope.launch {
                                                c.revealField(e.id, "cf:" + f.id)?.let { v ->
                                                    heldFields = heldFields + (f.id to v)
                                                }
                                            }
                                            tryAwaitRelease()
                                            heldFields = heldFields - f.id
                                        }
                                    )
                                },
                            )
                            TextButton(onClick = {
                                holdScope.launch {
                                    val v = c.revealField(e.id, "cf:" + f.id) ?: f.value
                                    c.copy(f.label.ifBlank { "Field" }, v)
                                }
                            }) { Text("Copy") }
                        }
                    } else {
                        FieldRow(f.label, f.value.ifBlank { "(empty)" }) {
                            TextButton(onClick = {
                                c.copy(f.label.ifBlank { "Field" }, f.value)
                            }) { Text("Copy") }
                        }
                    }
                }
                if (e.notes.isNotBlank()) FieldRow("Notes", e.notes)
            }

            // the passkey stored on this entry (created via Credential Manager, Android 14+)
            e.passkey?.let { pk ->
                Panel {
                    Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text("Passkey", style = MaterialTheme.typography.labelMedium)
                        Text("For: ${pk.rpId.ifBlank { "?" }}", style = MaterialTheme.typography.bodyMedium)
                        Text(
                            "Created " + (if (pk.createdAt > 0) java.text.DateFormat.getDateInstance().format(java.util.Date(pk.createdAt)) else "earlier") +
                                "  -  " + pk.signCount + " sign-ins so far. The private key never leaves your encrypted vault.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                        TextButton(onClick = {
                            // meta copy -> merge path drops the passkey (absence = removal)
                            c.saveEntry(e.copy(passkey = null))
                            c.toast("Passkey removed from this item")
                        }) { Text("Remove this passkey") }
                    }
                }
            }

            // attachments (stored encrypted inside the vault)
            if (e.attachments.isNotEmpty()) {
                Panel {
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
                Panel {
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
                                    if (h.password.isNotBlank() || h.pwSet) bits.add("had a password")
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
            title = { Text("Move to trash?") },
            text = { Text(
                "\u201C${e.title.ifBlank { "This item" }}\u201D will be moved to the trash and kept there for " +
                    "a while - restore it any time. IronVault permanently removes trashed items " +
                    (if (c.trashDays > 0) "after ${c.trashDays} days" else "only when you empty the trash") + "."
            ) },
            confirmButton = { TextButton(onClick = { confirmDelete = false; c.trashEntry(e.id) }) { Text("Move to trash") } },
            dismissButton = { TextButton(onClick = { confirmDelete = false }) { Text("Cancel") } }
        )
    }

    if (confirmPurge) {
        AlertDialog(
            onDismissRequest = { confirmPurge = false },
            title = { Text("Delete forever?") },
            text = { Text("This permanently deletes the item AND all of its history. There is no undo.") },
            confirmButton = {
                TextButton(onClick = { confirmPurge = false; c.purgeEntries(listOf(e.id)) }) { Text("Delete forever") }
            },
            dismissButton = { TextButton(onClick = { confirmPurge = false }) { Text("Cancel") } }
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
    val existing = remember(id) { id?.let { c.materialize(it) } }
    var kind by remember(id) { mutableStateOf(existing?.kind ?: Entry.KIND_LOGIN) }
    var title by remember { mutableStateOf(existing?.title ?: "") }
    var username by remember { mutableStateOf(existing?.username ?: "") }
    var password by remember { mutableStateOf(existing?.password ?: "") }
    var url by remember { mutableStateOf(existing?.url ?: "") }
    var extraUrls by remember { mutableStateOf(existing?.urls ?: emptyList()) }
    var appLinks by remember { mutableStateOf(existing?.appLinks ?: emptyList()) }
    var customFields by remember { mutableStateOf(existing?.customFields ?: emptyList()) }
    var tagsText by remember { mutableStateOf(existing?.tags?.joinToString(", ") ?: "") }
    var folder by remember { mutableStateOf(existing?.folder ?: "") }
    var favourite by remember { mutableStateOf(existing?.favourite ?: false) }
    var notes by remember { mutableStateOf(existing?.notes ?: "") }
    var totp by remember { mutableStateOf(existing?.totpSecret ?: "") }
    var saveSiteRule by remember { mutableStateOf(false) }
    var err by remember { mutableStateOf<String?>(null) }
    var scanInfo by remember { mutableStateOf<String?>(null) }
    var scanning by remember { mutableStateOf(false) }

    // ---- generator state (upgraded: passphrase mode, look-alikes, per-site rules) ----
    var showGen by remember { mutableStateOf(false) }
    var genMode by remember { mutableStateOf(existing?.gen?.mode ?: GenRule.MODE_CHARS) }
    var genLen by remember { mutableIntStateOf(existing?.gen?.length ?: 20) }
    var genLower by remember { mutableStateOf(existing?.gen?.lower ?: true) }
    var genUpper by remember { mutableStateOf(existing?.gen?.upper ?: true) }
    var genNums by remember { mutableStateOf(existing?.gen?.digits ?: true) }
    var genSyms by remember { mutableStateOf(existing?.gen?.symbols ?: true) }
    var genNoLookalike by remember { mutableStateOf(existing?.gen?.noLookalike ?: false) }
    var genWords by remember { mutableIntStateOf(existing?.gen?.words ?: 6) }
    var genSep by remember { mutableStateOf(existing?.gen?.separator ?: "-") }
    var genCap by remember { mutableStateOf(existing?.gen?.capitalize ?: true) }
    var genNumber by remember { mutableStateOf(existing?.gen?.addNumber ?: false) }
    var genOut by remember { mutableStateOf("") }

    BackHandler(enabled = scanning) { scanning = false }

    val websitesForRules = (listOf(url) + extraUrls).filter { it.isNotBlank() }
    val packagesForRules = (appLinks + listOfNotNull(AutofillMatch.appPackageOf(url))).filter { it.isNotBlank() }
    val siteRule = remember(url, extraUrls, appLinks, c.entries.size) {
        GeneratorRules.ruleFor(c.entries.filter { it.id != id }, websitesForRules, packagesForRules)
    }

    fun currentRule(): GenRule = GenRule(
        mode = genMode,
        length = genLen,
        lower = genLower,
        upper = genUpper,
        digits = genNums,
        symbols = genSyms,
        noLookalike = genNoLookalike,
        words = genWords,
        separator = genSep,
        capitalize = genCap,
        addNumber = genNumber,
    )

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
        val tags = tagsText.split(",").map { it.trim() }.filter { it.isNotEmpty() }.distinct()
        c.saveEntry(
            Entry(
                id = existing?.id ?: UUID.randomUUID().toString(),
                kind = kind,
                title = t,
                username = if (kind == Entry.KIND_NOTE) "" else u,
                password = if (kind == Entry.KIND_NOTE) "" else password,
                url = url.trim(),
                urls = extraUrls.map { it.trim() }.filter { it.isNotEmpty() }.distinct(),
                appLinks = appLinks.map { it.trim().lowercase() }.filter { it.isNotEmpty() }.distinct(),
                customFields = customFields.map { it.copy(label = it.label.trim()) }.filter { it.label.isNotEmpty() || it.value.isNotEmpty() },
                tags = tags,
                folder = folder.trim(),
                favourite = favourite,
                trashedAt = existing?.trashedAt ?: 0L,
                notes = notes,
                totpSecret = if (kind == Entry.KIND_NOTE) "" else secret,
                totpDigits = digits,
                totpPeriod = period,
                totpAlgo = algo,
                pwUpdated = existing?.pwUpdated ?: 0L,
                gen = if (saveSiteRule) currentRule() else existing?.gen,
                passkey = existing?.passkey,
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
                // ---- item type ----
                Row(
                    Modifier.horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Entry.KINDS.forEach { (k, label) ->
                        if (kind == k) {
                            Button(onClick = {}, contentPadding = PaddingValues(horizontal = 14.dp)) { Text(label) }
                        } else {
                            OutlinedButton(onClick = { kind = k }, contentPadding = PaddingValues(horizontal = 14.dp)) { Text(label) }
                        }
                    }
                }
                Text(
                    when (kind) {
                        Entry.KIND_CARD -> "A card stores the number, holder, expiry and CVV as hidden fields."
                        Entry.KIND_IDENTITY -> "An identity stores a name plus any personal data as fields (passport, address...)."
                        Entry.KIND_WIFI -> "A Wi-Fi entry stores the network name (SSID) and its password."
                        Entry.KIND_SSHKEY -> "An SSH key entry stores the passphrase and the key material as fields."
                        Entry.KIND_NOTE -> "A secure note is just encrypted text - for recovery codes, seeds, anything."
                        else -> "A login stores a username, a password and optionally an authenticator code."
                    },
                    style = MaterialTheme.typography.bodySmall
                )
                PlainField("Title", title, { title = it })
                if (kind == Entry.KIND_NOTE) {
                    PlainField("Note", notes, { notes = it }, singleLine = false)
                } else {
                    PlainField(Entry.usernameLabel(kind), username, { username = it })
                    SecretField(password, { password = it }, Entry.passwordLabel(kind))
                    // ---- the upgraded generator ----
                    siteRule?.let { rule ->
                        val ruleDesc = buildString {
                            if (rule.mode == GenRule.MODE_WORDS) append("passphrase, ${rule.words} words")
                            else append("${rule.length} characters")
                            if (!rule.symbols) append(", no symbols")
                            if (rule.noLookalike) append(", no look-alikes")
                        }
                        Text(
                            "Site rule for this site: $ruleDesc",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.primary
                        )
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                        OutlinedButton(onClick = { genOut = PasswordGenerator.generate(currentRule()) }) {
                            Text("Generate")
                        }
                        TextButton(onClick = { showGen = !showGen }) { Text(if (showGen) "Hide options" else "Options") }
                    }
                    if (genOut.isNotBlank()) {
                        Text(
                            genOut,
                            style = MaterialTheme.typography.titleMedium,
                            fontFamily = FontFamily.Monospace,
                            modifier = Modifier.clickable { password = genOut },
                        )
                        Text("Tap the generated password to use it", style = MaterialTheme.typography.labelSmall)
                    }
                    if (showGen) {
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                            if (genMode == GenRule.MODE_CHARS) {
                                Button(onClick = {}, contentPadding = PaddingValues(horizontal = 14.dp)) { Text("Characters") }
                                OutlinedButton(
                                    onClick = { genMode = GenRule.MODE_WORDS },
                                    contentPadding = PaddingValues(horizontal = 14.dp),
                                ) { Text("Passphrase") }
                            } else {
                                OutlinedButton(
                                    onClick = { genMode = GenRule.MODE_CHARS },
                                    contentPadding = PaddingValues(horizontal = 14.dp),
                                ) { Text("Characters") }
                                Button(onClick = {}, contentPadding = PaddingValues(horizontal = 14.dp)) { Text("Passphrase") }
                            }
                        }
                        if (genMode == GenRule.MODE_CHARS) {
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
                            CheckRow("Exclude look-alikes (I l 1 O 0 B 8...)", genNoLookalike) { genNoLookalike = it }
                        } else {
                            Text("Words: $genWords (~${genWords * 13} bits of entropy)")
                            Slider(
                                value = genWords.toFloat(),
                                onValueChange = { genWords = it.roundToInt() },
                                valueRange = 3f..12f,
                                steps = 8,
                            )
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                listOf("-", ".", "_", " ").forEach { sep ->
                                    val label = if (sep == " ") "space" else sep
                                    if (genSep == sep) {
                                        Button(onClick = {}, contentPadding = PaddingValues(horizontal = 12.dp)) { Text(label) }
                                    } else {
                                        OutlinedButton(
                                            onClick = { genSep = sep },
                                            contentPadding = PaddingValues(horizontal = 12.dp),
                                        ) { Text(label) }
                                    }
                                }
                            }
                            CheckRow("Capitalize words", genCap) { genCap = it }
                            CheckRow("Add a 2-digit number", genNumber) { genNumber = it }
                        }
                        if (url.isNotBlank() || appLinks.isNotEmpty()) {
                            CheckRow(
                                "Save these options as the rule for this site",
                                saveSiteRule,
                            ) { saveSiteRule = it }
                        }
                    }
                    PlainField("Website", url, { url = it }, keyboardType = KeyboardType.Uri)
                    // ---- additional websites (multi-URL matching) ----
                    extraUrls.forEachIndexed { i, u ->
                        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            PlainField(
                                "Also works on (URL ${i + 1})",
                                u,
                                { v -> extraUrls = extraUrls.toMutableList().also { m -> m[i] = v } },
                                keyboardType = KeyboardType.Uri,
                                modifier = Modifier.weight(1f),
                            )
                            IconButton(onClick = { extraUrls = extraUrls.filterIndexed { j, _ -> j != i } }) {
                                Icon(Icons.Default.Close, "Remove URL")
                            }
                        }
                    }
                    OutlinedButton(onClick = { extraUrls = extraUrls + "" }, modifier = Modifier.fillMaxWidth()) {
                        Text("Add another website")
                    }
                    // ---- linked apps (manual app matching) ----
                    appLinks.forEachIndexed { i, pkg ->
                        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            PlainField(
                                "Linked app (package)",
                                pkg,
                                { v -> appLinks = appLinks.toMutableList().also { m -> m[i] = v } },
                                modifier = Modifier.weight(1f),
                            )
                            IconButton(onClick = { appLinks = appLinks.filterIndexed { j, _ -> j != i } }) {
                                Icon(Icons.Default.Close, "Remove app")
                            }
                        }
                    }
                    OutlinedButton(onClick = { appLinks = appLinks + "" }, modifier = Modifier.fillMaxWidth()) {
                        Text("Link an app to this entry (package name)")
                    }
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
                    // ---- custom fields ----
                    Text("Custom fields", style = MaterialTheme.typography.titleSmall)
                    customFields.forEachIndexed { i, f ->
                        Panel {
                            Column(Modifier.padding(8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                PlainField("Label", f.label, { v -> customFields = customFields.toMutableList().also { it[i] = f.copy(label = v) } })
                                if (f.hidden) {
                                    SecretField(f.value, { v -> customFields = customFields.toMutableList().also { it[i] = f.copy(value = v) } }, "Value")
                                } else {
                                    PlainField("Value", f.value, { v -> customFields = customFields.toMutableList().also { it[i] = f.copy(value = v) } })
                                }
                                Row(verticalAlignment = Alignment.CenterVertically) {
                                    CheckRow("Hidden (masked, e.g. CVV)", f.hidden) { h ->
                                        customFields = customFields.toMutableList().also { it[i] = f.copy(hidden = h) }
                                    }
                                    Spacer(Modifier.weight(1f))
                                    IconButton(onClick = { customFields = customFields.filterIndexed { j, _ -> j != i } }) {
                                        Icon(Icons.Default.Close, "Remove field")
                                    }
                                }
                            }
                        }
                    }
                    OutlinedButton(onClick = { customFields = customFields + CustomField() }, modifier = Modifier.fillMaxWidth()) {
                        Text("Add custom field")
                    }
                }
                // ---- organization: tags / folder / favourite ----
                PlainField("Tags (comma-separated)", tagsText, { tagsText = it })
                PlainField("Folder", folder, { folder = it })
                CheckRow("Favourite (pin in the Favourites filter)", favourite) { favourite = it }
                scanInfo?.let { Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.primary) }
                if (kind != Entry.KIND_NOTE) {
                    PlainField("Notes", notes, { notes = it }, singleLine = false)
                }
                err?.let { Text(it, color = MaterialTheme.colorScheme.error) }
                Button(onClick = { save() }, modifier = Modifier.fillMaxWidth()) { Text("Save") }
                TextButton(onClick = { c.back() }, modifier = Modifier.fillMaxWidth()) { Text("Cancel") }
            }
        }
    }
}

// ---------------------------------------------------------------- trash

@Composable
fun TrashScreen(c: VaultController) {
    var confirmEmpty by remember { mutableStateOf(false) }
    var confirmPurge by remember { mutableStateOf<Entry?>(null) }
    val trashed = c.entries.filter { it.isTrashed }.sortedBy { it.trashedAt }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("Trash") },
                navigationIcon = {
                    IconButton(onClick = { c.back() }) { Icon(Icons.AutoMirrored.Filled.ArrowBack, "Back") }
                },
                actions = {
                    if (trashed.isNotEmpty()) {
                        TextButton(onClick = { confirmEmpty = true }) { Text("Empty trash") }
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
                if (c.trashDays > 0) {
                    "Items stay here for ${c.trashDays} days, then they are permanently deleted " +
                        "(change this in Settings). Until then you can restore them."
                } else {
                    "Items stay here until you empty the trash - nothing is deleted automatically."
                },
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            if (trashed.isEmpty()) {
                Text("The trash is empty.")
            }
            trashed.forEach { e ->
                Panel {
                    Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Column(Modifier.weight(1f)) {
                                Text(e.title.ifBlank { "(untitled)" }, style = MaterialTheme.typography.titleMedium)
                                Text(
                                    "deleted " + java.text.DateFormat.getDateTimeInstance()
                                        .format(java.util.Date(e.trashedAt)),
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                            TextButton(onClick = { c.restoreEntry(e.id) }) { Text("Restore") }
                            TextButton(
                                onClick = { confirmPurge = e },
                                colors = ButtonDefaults.textButtonColors(contentColor = MaterialTheme.colorScheme.error),
                            ) { Text("Delete") }
                        }
                    }
                }
            }
        }
    }

    if (confirmEmpty) {
        AlertDialog(
            onDismissRequest = { confirmEmpty = false },
            title = { Text("Empty the trash?") },
            text = { Text("This permanently deletes all ${trashed.size} item(s) in the trash, including their history. There is no undo.") },
            confirmButton = {
                TextButton(onClick = { confirmEmpty = false; c.emptyTrash() }) { Text("Empty trash") }
            },
            dismissButton = { TextButton(onClick = { confirmEmpty = false }) { Text("Cancel") } }
        )
    }
    confirmPurge?.let { e ->
        AlertDialog(
            onDismissRequest = { confirmPurge = null },
            title = { Text("Delete \"${e.title.ifBlank { "this item" }}\" forever?") },
            text = { Text("This permanently deletes the item AND all of its history. There is no undo.") },
            confirmButton = {
                TextButton(onClick = { confirmPurge = null; c.purgeEntries(listOf(e.id)) }) { Text("Delete forever") }
            },
            dismissButton = { TextButton(onClick = { confirmPurge = null }) { Text("Cancel") } }
        )
    }
}

// ---------------------------------------------------------------- duplicates

@Composable
fun DuplicatesScreen(c: VaultController) {
    val groups = remember(c.entries.size) { Duplicates.find(c.entries) }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("Duplicates") },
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
            Text(
                "Entries that look like the same account. Merging keeps the newest password, unions every " +
                    "website, app link, tag and custom field, and keeps the newest entry's history - nothing is lost.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            if (groups.isEmpty()) {
                Text("No duplicates found. Everything looks unique.")
            }
            groups.forEach { group ->
                Panel {
                    Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text(
                            group.reasons.joinToString(" · "),
                            style = MaterialTheme.typography.labelMedium,
                            color = MaterialTheme.colorScheme.primary,
                        )
                        val keep = group.entries.maxByOrNull { it.pwUpdated } ?: group.entries.first()
                        group.entries.forEach { e ->
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Column(Modifier.weight(1f)) {
                                    Text(
                                        (if (e.id == keep.id) "★ " else "") + e.title.ifBlank { "(untitled)" },
                                        style = MaterialTheme.typography.titleSmall,
                                    )
                                    Text(
                                        e.username.ifBlank { "-"} + "  ·  " + e.url.ifBlank { "-" },
                                        style = MaterialTheme.typography.labelSmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    )
                                }
                                if (e.id != keep.id) {
                                    TextButton(onClick = { c.route = Route.Detail(e.id) }) { Text("Open") }
                                }
                            }
                        }
                        if (group.entries.size > 1) {
                            Button(
                                onClick = { c.mergeEntries(group.entries.map { it.id }, keep.id) },
                                modifier = Modifier.fillMaxWidth(),
                            ) { Text("Merge into \"${keep.title.ifBlank { "newest" }}\"") }
                        }
                    }
                }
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

    // hidden partition: create dialog / remove confirmation
    var showHiddenCreate by remember { mutableStateOf(false) }
    var h1 by remember { mutableStateOf("") }
    var h2 by remember { mutableStateOf("") }
    var herr by remember { mutableStateOf<String?>(null) }
    var showHiddenRemove by remember { mutableStateOf(false) }

    // burn code: set dialog / remove confirmation
    var showBurnSet by remember { mutableStateOf(false) }
    var b1 by remember { mutableStateOf("") }
    var b2 by remember { mutableStateOf("") }
    var berr by remember { mutableStateOf<String?>(null) }
    var showBurnRemove by remember { mutableStateOf(false) }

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
                .padding(horizontal = 16.dp, vertical = 8.dp)
                .verticalScroll(rememberScrollState()),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            EnvBanner(c)
            SectionLabel("Unlock")
            Panel {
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

            SectionLabel("Auto-lock")
            Panel {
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

            Panel {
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

            Panel {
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

            Panel {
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

            SectionLabel("Encryption")
            Panel {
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

            SectionLabel("Filling & passkeys")
            Panel {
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
                                "to attackers. Keep it off if you don't need it.",
                            style = MaterialTheme.typography.bodySmall
                        )
                    }
                }
            }

            SectionLabel("Vault")
            Panel {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Trash & organization", style = MaterialTheme.typography.titleMedium)
                    Text(
                        "Deleted items go to the trash first (with a badge on the home screen) and are permanently " +
                            "removed after this many days - or never, if you choose to empty it yourself. " +
                            "Use the duplicate finder to merge accidental double entries.",
                        style = MaterialTheme.typography.bodySmall
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        listOf(0, 7, 30, 90).forEach { d ->
                            val label = if (d == 0) "Never" else "${d}d"
                            if (c.trashDays == d) {
                                Button(
                                    onClick = { c.updateTrashDays(d) },
                                    contentPadding = PaddingValues(horizontal = 12.dp)
                                ) { Text(label) }
                            } else {
                                OutlinedButton(
                                    onClick = { c.updateTrashDays(d) },
                                    contentPadding = PaddingValues(horizontal = 12.dp)
                                ) { Text(label) }
                            }
                        }
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedButton(onClick = { c.route = Route.Trash }, modifier = Modifier.weight(1f)) {
                            Text("Open trash")
                        }
                        OutlinedButton(onClick = { c.route = Route.Duplicates }, modifier = Modifier.weight(1f)) {
                            Text("Find duplicates")
                        }
                    }
                }
            }

            SectionLabel("Hardware key")
            Panel {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Column(Modifier.weight(1f)) {
                            Text("YubiKey unlock", style = MaterialTheme.typography.titleMedium)
                            Text(
                                "Optional possession factor: hold a hardware key (YubiKey or any FIDO key " +
                                    "with an HMAC-SHA1 challenge-response slot 1) against the back of the phone " +
                                    "while the lock screen is up, and the vault opens. The key never replaces " +
                                    "your master password - it wraps a SECOND copy of the vault key, stored only " +
                                    "on this device. Needs NFC and a one-time setup tap.",
                                style = MaterialTheme.typography.bodySmall
                            )
                        }
                        Switch(
                            checked = c.yubiOn,
                            onCheckedChange = {
                                if (it) c.startYubiSetup() else c.requestGate(GateAction.DISABLE_YUBI)
                            },
                        )
                    }
                }
            }

            Panel {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Passkeys (Android 14+)", style = MaterialTheme.typography.titleMedium)
                    Text(
                        "IronVault is a Credential Manager passkey provider: sites and apps that offer " +
                            "passkeys can store their FIDO2 credentials in your vault (ES256, no attestation, " +
                            "private key encrypted inside the vault). Making IronVault the system-wide " +
                            "provider hands filling to it - keep your autofill provider if you prefer.",
                        style = MaterialTheme.typography.bodySmall
                    )
                    OutlinedButton(
                        onClick = {
                            try {
                                ctx.startActivity(
                                    android.content.Intent(
                                        android.provider.Settings.ACTION_SETTINGS
                                    )
                                )
                            } catch (e: Exception) {
                                c.toast("Open system settings > Passwords > IronVault")
                            }
                        },
                        modifier = Modifier.fillMaxWidth()
                    ) { Text("Open system settings to enable the provider") }
                }
            }

            SectionLabel("Advanced protection")
            Panel {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Hidden partitions", style = MaterialTheme.typography.titleMedium)
                    if (!CoreGateway.available) {
                        Text(
                            "The hidden partition needs the native Rust core, which is not " +
                                "available in this build.",
                            style = MaterialTheme.typography.bodySmall
                        )
                    } else {
                        Text(
                            "Adds independent encryption layers to this vault file. The STANDARD " +
                                "password keeps opening your normal vault; separate passwords open " +
                                "empty hidden vaults for high-security accounts. Every vault file " +
                                "carries two hidden slots ALL THE TIME - unused ones are filled with " +
                                "indistinguishable random material - so the file itself never reveals " +
                                "whether a hidden partition exists, or how many. Wrong passwords look " +
                                "identical for every layer.",
                            style = MaterialTheme.typography.bodySmall
                        )
                        if (c.activePartition == "hidden") {
                            Text(
                                "You are currently INSIDE hidden partition #" + c.activeSlotIndex + ".",
                                style = MaterialTheme.typography.labelMedium
                            )
                            OutlinedButton(
                                onClick = { showHiddenRemove = true },
                                colors = ButtonDefaults.outlinedButtonColors(
                                    contentColor = MaterialTheme.colorScheme.error
                                ),
                                modifier = Modifier.fillMaxWidth()
                            ) { Text("Remove THIS hidden partition (its entries are lost)") }
                            Text(
                                "Removing refills only this slot with random filler - it becomes " +
                                    "indistinguishable from a never-used slot. The decoy partition " +
                                    "and the other slot are untouched.",
                                style = MaterialTheme.typography.bodySmall
                            )
                        } else {
                            Button(
                                onClick = { h1 = ""; h2 = ""; herr = null; showHiddenCreate = true },
                                modifier = Modifier.fillMaxWidth()
                            ) { Text("Create hidden partition") }
                            Text(
                                "Warning: the file cannot say which slots are already in use (that " +
                                    "is the point). If a hidden partition you created earlier is still " +
                                    "in use, creating a new one replaces slot 1 and DESTROYS it. Only " +
                                    "create one if you do not have a hidden session to switch to.",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.error
                            )
                        }
                    }
                }
            }

            // ---------- burn code ----------
            Panel {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Burn code (duress passphrase)", style = MaterialTheme.typography.titleMedium)
                    if (!CoreGateway.available) {
                        Text(
                            "The burn code needs the native Rust core, which is not available in this build.",
                            style = MaterialTheme.typography.bodySmall
                        )
                    } else {
                        Text(
                            "A third, independent passphrase for coercion situations. Typing it at the " +
                                "lock screen does NOT open anything: it silently destroys every hidden " +
                                "partition (fresh random filler, unrecoverable), keeps the decoy vault " +
                                "untouched, and the app shows an ordinary wrong-password message - a " +
                                "coerced unlock reveals nothing, not even that a burn happened. The " +
                                "burn code must differ from every existing password and works without " +
                                "your Secret Key.",
                            style = MaterialTheme.typography.bodySmall
                        )
                        if (c.hasBurnCode) {
                            Text("A burn code is set.", style = MaterialTheme.typography.labelMedium)
                            OutlinedButton(
                                onClick = { showBurnRemove = true },
                                colors = ButtonDefaults.outlinedButtonColors(
                                    contentColor = MaterialTheme.colorScheme.error
                                ),
                                modifier = Modifier.fillMaxWidth()
                            ) { Text("Remove the burn code") }
                        } else {
                            Text("Not set up.", style = MaterialTheme.typography.labelMedium)
                        }
                        if (c.activePartition == "decoy") {
                            Button(
                                onClick = { b1 = ""; b2 = ""; berr = null; showBurnSet = true },
                                modifier = Modifier.fillMaxWidth()
                            ) { Text(if (c.hasBurnCode) "Replace the burn code" else "Set a burn code") }
                        }
                    }
                }
            }

            // ---------- panic + paranoid environment + batch-3 posture ----------
            SectionLabel("Panic & input")
            Panel {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Panic gestures", style = MaterialTheme.typography.titleMedium)
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Column(Modifier.weight(1f)) {
                            Text("Shake to panic-lock", style = MaterialTheme.typography.bodyMedium)
                            Text(
                                "Two hard shakes: clipboard wiped, vault locked, app closed. Nothing is deleted.",
                                style = MaterialTheme.typography.bodySmall
                            )
                        }
                        Switch(checked = c.panicShakeOn, onCheckedChange = { c.updatePanicShake(it) })
                    }
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Column(Modifier.weight(1f)) {
                            Text("Paranoid environment mode", style = MaterialTheme.typography.bodyMedium)
                            Text(
                                "Refuses to reveal secrets while a screen-reading accessibility service " +
                                    "is enabled (TalkBack users: leave this off). Warnings about USB " +
                                    "debugging, screen readers and third-party keyboards are always shown.",
                                style = MaterialTheme.typography.bodySmall
                            )
                        }
                        Switch(checked = c.paranoidOn, onCheckedChange = { c.updateParanoidEnv(it) })
                    }
                }
            }

            // ---------- batch 3: secure input + cold-boot + live integrity ----------
            Panel {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Secure input & runtime checks", style = MaterialTheme.typography.titleMedium)
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Column(Modifier.weight(1f)) {
                            Text("In-app secure keyboard", style = MaterialTheme.typography.bodyMedium)
                            Text(
                                "Master passwords are typed into a self-drawn key grid into a char " +
                                    "buffer - no keyboard app ever sees a keystroke. Keys shuffle once " +
                                    "per session in paranoid mode.",
                                style = MaterialTheme.typography.bodySmall
                            )
                        }
                        Switch(checked = c.secureKeyboardOn, onCheckedChange = { c.updateSecureKeyboard(it) })
                    }
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Column(Modifier.weight(1f)) {
                            Text("Lock when the screen goes off", style = MaterialTheme.typography.bodyMedium)
                            Text(
                                "Cold-boot defence: keys are wiped from RAM the moment the screen " +
                                    "turns off, not just when you leave the app.",
                                style = MaterialTheme.typography.bodySmall
                            )
                        }
                        Switch(checked = c.lockScreenOffOn, onCheckedChange = { c.updateLockScreenOff(it) })
                    }
                    val audit = c.auditNow()
                    Text(
                        "Live status:\n" +
                            "\u2022 Key-tamper watchdog: ${c.integrityNow()}\n" +
                            "\u2022 Vault key epoch (rotations): ${c.epochNow()}\n" +
                            "\u2022 Audit chain: ${when (audit) { null -> "n/a"; true -> "verified"; else -> "BROKEN" }}\n" +
                            "\u2022 Air gap (network permissions): ${if (c.airGapIntact()) "intact" else "BROKEN"}\n" +
                            "\u2022 App signature: ${if (c.signatureChanged) "CHANGED since first run" else "matches the pinned key"}",
                        style = MaterialTheme.typography.bodySmall
                    )
                }
            }

            SectionLabel("Keys & health")
            Panel {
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

            Panel {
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

            Panel {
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

            SectionLabel("Data")
            Panel {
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

    if (showHiddenCreate) {
        AlertDialog(
            onDismissRequest = { if (!c.busy) showHiddenCreate = false },
            title = { Text("Create the hidden partition") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        "Choose the password that opens the hidden vault. It must be different " +
                            "from your standard password, and the usual strength rules apply - a " +
                            "forced unlock reveals only this file's decoy accounts, so the hidden " +
                            "password is the only thing protecting that partition.",
                        style = MaterialTheme.typography.bodySmall
                    )
                    Text(
                        "If a hidden partition created earlier is still in use, this claim " +
                            "replaces slot 1 and destroys it. Open the hidden session instead " +
                            "if you need to manage an existing one.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.error
                    )
                    SecretField(h1, { h1 = it }, "Hidden password")
                    val st = if (h1.isBlank()) null else PasswordStrength.evaluate(h1)
                    st?.let {
                        Text(
                            "Strength: ${it.label}",
                            style = MaterialTheme.typography.bodySmall,
                            color = if (it.score >= PasswordStrength.REQUIRED_SCORE) MaterialTheme.colorScheme.primary
                            else MaterialTheme.colorScheme.error
                        )
                    }
                    SecretField(h2, { h2 = it }, "Confirm hidden password", ImeAction.Done)
                    herr?.let { Text(it, color = MaterialTheme.colorScheme.error) }
                }
            },
            confirmButton = {
                TextButton(
                    enabled = !c.busy && h1.isNotEmpty() && h2.isNotEmpty(),
                    onClick = {
                        herr = null
                        c.createHiddenPartition(h1, h2, c.maxArgon) { err ->
                            if (err == null) {
                                showHiddenCreate = false
                                h1 = ""; h2 = ""; herr = null
                            } else {
                                herr = err
                            }
                        }
                    }
                ) { Text(if (c.busy) "Working..." else "Create") }
            },
            dismissButton = {
                TextButton(enabled = !c.busy, onClick = { showHiddenCreate = false }) { Text("Cancel") }
            }
        )
    }

    if (showHiddenRemove) {
        AlertDialog(
            onDismissRequest = { showHiddenRemove = false },
            title = { Text("Remove this hidden partition?") },
            text = {
                Text(
                    "Every entry inside THIS hidden partition will be permanently deleted " +
                        "and its slot refilled with random filler - afterwards it is " +
                        "indistinguishable from a never-used slot. Your standard (decoy) " +
                        "vault, the other hidden slot and the decoy password are not touched.",
                    style = MaterialTheme.typography.bodySmall
                )
            },
            confirmButton = {
                TextButton(onClick = {
                    showHiddenRemove = false
                    c.removeHiddenPartition()?.let { c.toast(it) }
                }) { Text("Remove") }
            },
            dismissButton = { TextButton(onClick = { showHiddenRemove = false }) { Text("Cancel") } }
        )
    }

    if (showBurnSet) {
        AlertDialog(
            onDismissRequest = { if (!c.busy) showBurnSet = false },
            title = { Text("Set the burn code") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        "The burn code must NOT be your master password or a hidden password " +
                            "and is checked without your Secret Key. Remember it well: it " +
                            "destroys every hidden partition immediately and permanently, and " +
                            "the app shows an ordinary wrong-password message.",
                        style = MaterialTheme.typography.bodySmall
                    )
                    SecretField(b1, { b1 = it }, "Burn code")
                    SecretField(b2, { b2 = it }, "Confirm burn code", ImeAction.Done)
                    berr?.let { Text(it, color = MaterialTheme.colorScheme.error) }
                }
            },
            confirmButton = {
                TextButton(
                    enabled = !c.busy && b1.isNotEmpty() && b2.isNotEmpty(),
                    onClick = {
                        val err = c.setBurnCode(b1, b2)
                        if (err == null) {
                            showBurnSet = false
                            b1 = ""; b2 = ""; berr = null
                        } else {
                            berr = err
                        }
                    }
                ) { Text(if (c.busy) "Working..." else "Set") }
            },
            dismissButton = {
                TextButton(enabled = !c.busy, onClick = { showBurnSet = false }) { Text("Cancel") }
            }
        )
    }

    if (showBurnRemove) {
        AlertDialog(
            onDismissRequest = { showBurnRemove = false },
            title = { Text("Remove the burn code?") },
            text = {
                Text(
                    "Typing the old burn code at the lock screen will then be an ordinary " +
                        "wrong password. Nothing else changes.",
                    style = MaterialTheme.typography.bodySmall
                )
            },
            confirmButton = {
                TextButton(onClick = {
                    showBurnRemove = false
                    c.removeBurnCode()?.let { c.toast(it) }
                }) { Text("Remove") }
            },
            dismissButton = { TextButton(onClick = { showBurnRemove = false }) { Text("Cancel") } }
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
            Panel {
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
                Panel {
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
