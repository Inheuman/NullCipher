package com.ironvault.app

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.drawText
import androidx.compose.ui.text.rememberTextMeasurer
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import kotlin.random.Random

/**
 * The in-app secure text state (batch 3): the password is kept in a CHAR ARRAY that
 * is wiped on clear/submit - it never exists as a String on the heap, never passes
 * through an IME, never lands in an accessibility tree, a clipboard or a suggestion
 * history. This is the app-side counterpart of the Canvas-rendered reveal.
 *
 * The copy handed out by [SecureTextState.chars] is a snapshot; the caller must
 * zeroize it after use (the unlock flow does exactly that).
 */
class SecureTextState(maxLength: Int = 128) {
    private val buf = CharArray(maxLength)
    var length by mutableIntStateOf(0)
        private set

    fun append(c: Char) {
        if (length < buf.size) {
            buf[length++] = c
        }
    }

    fun backspace() {
        if (length > 0) {
            length--
            buf[length] = '\u0000'
        }
    }

    fun clear() {
        buf.fill('\u0000', 0, length)
        length = 0
    }

    /** Snapshot copy - the caller zeroizes it when done. */
    fun chars(): CharArray = buf.copyOf(length)
}

/**
 * Key material for the three keyboard pages, plus the (pure, unit-tested) per-session
 * shuffle that defeats shoulder-surfing / smudge attacks on key positions.
 */
object SecureKeyboardLayout {

    val LOWERCASE = "abcdefghijklmnopqrstuvwxyz".toCharArray()
    val DIGITS_COMMON = "0123456789+-*/=.,:;?!@#_&%$()[]{}<>".toCharArray()
    val EXTENDED = "\"'\\^~|€£¥§ÄÖÜäöüß¡¿«»°µÆØ".toCharArray()

    /** Key order for one page, optionally shuffled deterministically per session. */
    fun page(chars: CharArray, randomize: Boolean, seed: Long): List<Char> {
        val list = chars.toList()
        if (!randomize) return list
        val rng = Random(seed)
        return list.map { it to rng.nextInt() }.sortedBy { it.second }.map { it.first }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun SecureKey(
    label: String,
    onTap: () -> Unit,
    modifier: Modifier = Modifier,
) {
    Surface(
        modifier = modifier.padding(2.dp),
        shape = MaterialTheme.shapes.small,
        color = MaterialTheme.colorScheme.surfaceVariant,
        onClick = onTap,
    ) {
        Text(
            label,
            modifier = Modifier
                .fillMaxSize()
                .padding(vertical = 12.dp),
            textAlign = TextAlign.Center,
            style = MaterialTheme.typography.titleMedium,
        )
    }
}

/** Dot renderer: shows the LENGTH only, never the characters. */
@Composable
private fun SecureDots(count: Int, style: TextStyle = MaterialTheme.typography.titleLarge) {
    val measurer = rememberTextMeasurer()
    val dotStyle = style.copy(color = MaterialTheme.colorScheme.onSurface)
    Canvas(
        Modifier
            .fillMaxWidth()
            .height(40.dp)
    ) {
        if (count == 0) return@Canvas
        val text = "\u2022".repeat(count)
        val measured = measurer.measure(text, dotStyle)
        val step = (measured.size.width / count).coerceAtLeast(1)
        var x = 0f
        repeat(count) {
            drawText(measured, topLeft = Offset(x, size.height / 2f - measured.size.height / 2f))
            x += step
        }
    }
}

/**
 * The in-app keyboard (batch 3): a self-drawn key grid used instead of the system
 * IME for the master password / gate dialogs when "secure keyboard" is on. A
 * third-party keyboard never sees a single keystroke; the typed value lives only in
 * a [SecureTextState] char buffer.
 *
 * Layout: three pages (lowercase / digits+common / extended symbols), backspace,
 * space, and an optional per-session shuffle of the key order (paranoid posture).
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SecureSecretField(
    state: SecureTextState,
    label: String,
    modifier: Modifier = Modifier,
    randomizeOrder: Boolean = false,
    onDone: () -> Unit = {},
) {
    Surface(
        modifier = modifier.fillMaxWidth(),
        shape = MaterialTheme.shapes.medium,
        color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.4f),
    ) {
        Column(
            Modifier.padding(8.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            Row(
                Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(label, style = MaterialTheme.typography.labelMedium)
                Text(
                    "${state.length} characters",
                    style = MaterialTheme.typography.bodySmall,
                )
            }
            SecureDots(state.length)
            var page by remember { mutableIntStateOf(0) }
            val pages = listOf(
                SecureKeyboardLayout.LOWERCASE,
                SecureKeyboardLayout.DIGITS_COMMON,
                SecureKeyboardLayout.EXTENDED,
            )
            val seed = remember { System.nanoTime() }
            val keys = SecureKeyboardLayout.page(
                pages[page.coerceIn(0, pages.lastIndex)],
                randomizeOrder,
                seed + page,
            )
            keys.chunked(10).forEach { row ->
                Row(Modifier.fillMaxWidth()) {
                    row.forEach { c ->
                        SecureKey(
                            c.toString(),
                            onTap = { state.append(c) },
                            modifier = Modifier.weight(1f),
                        )
                    }
                    repeat(10 - row.size) {
                        Spacer(Modifier.weight(1f).padding(2.dp))
                    }
                }
            }
            Row(Modifier.fillMaxWidth()) {
                SecureKey("abc", onTap = { page = 0 }, modifier = Modifier.weight(1.4f))
                SecureKey("123+", onTap = { page = 1 }, modifier = Modifier.weight(1.4f))
                SecureKey("!@#", onTap = { page = 2 }, modifier = Modifier.weight(1.4f))
                SecureKey("space", onTap = { state.append(' ') }, modifier = Modifier.weight(1.4f))
                SecureKey("\u232b", onTap = { state.backspace() }, modifier = Modifier.weight(1.4f))
                OutlinedButton(
                    onClick = onDone,
                    enabled = state.length > 0,
                    modifier = Modifier
                        .weight(1.8f)
                        .padding(2.dp),
                ) { Text("Done") }
            }
        }
    }
}
