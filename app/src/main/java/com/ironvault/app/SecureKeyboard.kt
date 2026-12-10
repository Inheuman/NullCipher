package com.ironvault.app

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.ui.draw.clip
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.MaterialTheme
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
 * Key material for the keyboard pages, plus the (pure, unit-tested) per-session
 * shuffle that defeats shoulder-surfing / smudge attacks on key positions.
 */
object SecureKeyboardLayout {

    val LOWERCASE = "abcdefghijklmnopqrstuvwxyz".toCharArray()
    val DIGITS = "1234567890".toCharArray()
    val DIGITS_COMMON = "0123456789+-*/=.,:;?!@#_&%$()[]{}<>".toCharArray()
    val EXTENDED = "\"'\\^~|€£¥§ÄÖÜäöüß¡¿«»°µÆØ".toCharArray()

    /** The classic QWERTY letter rows. */
    val QWERTY = listOf("qwertyuiop", "asdfghjkl", "zxcvbnm")

    /** Key order for one page, optionally shuffled deterministically per session. */
    fun page(chars: CharArray, randomize: Boolean, seed: Long): List<Char> {
        val list = chars.toList()
        if (!randomize) return list
        val rng = Random(seed)
        return list.map { it to rng.nextInt() }.sortedBy { it.second }.map { it.first }
    }

    /** The three letter rows (10/9/7 keys): QWERTY, or all 26 letters shuffled. */
    fun letterRows(randomize: Boolean, seed: Long): List<List<Char>> {
        if (!randomize) return QWERTY.map { it.toList() }
        val all = page(LOWERCASE, true, seed)
        return listOf(all.subList(0, 10), all.subList(10, 19), all.subList(19, 26))
    }

    /** The number row, shuffled in paranoid mode. */
    fun numberRow(randomize: Boolean, seed: Long): List<Char> = page(DIGITS, randomize, seed + 7)

    /** What a letter key types for the current shift state. */
    fun typed(c: Char, shifted: Boolean): Char = if (shifted && c.isLetter()) c.uppercaseChar() else c
}

@Composable
private fun KeyCap(
    label: String,
    modifier: Modifier = Modifier,
    filled: Boolean = false,
    muted: Boolean = false,
    enabled: Boolean = true,
    onTap: () -> Unit,
) {
    val scheme = MaterialTheme.colorScheme
    val bg = when {
        filled -> scheme.primary
        muted -> scheme.outlineVariant
        else -> scheme.surfaceContainerHighest
    }
    val fg = if (filled) scheme.onPrimary else scheme.onSurface
    Box(
        modifier = modifier
            .padding(2.dp)
            .height(46.dp)
            .clip(RoundedCornerShape(10.dp))
            .background(if (enabled) bg else bg.copy(alpha = 0.4f))
            .clickable(enabled = enabled, onClick = onTap),
        contentAlignment = Alignment.Center,
    ) {
        Text(
            label,
            color = if (enabled) fg else fg.copy(alpha = 0.5f),
            style = MaterialTheme.typography.titleMedium,
            fontWeight = FontWeight.Medium,
            textAlign = TextAlign.Center,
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
            .height(36.dp)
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
 * The in-app keyboard: a self-drawn key grid used instead of the system IME for the
 * master password / gate dialogs when "secure keyboard" is on. A third-party keyboard
 * never sees a single keystroke; the typed value lives only in a [SecureTextState]
 * char buffer.
 *
 * Layout: a QWERTY letter page (number row on top, SHIFT for capitals - tap once for one
 * capital, again for caps lock), a symbols page and an extended-symbols page, backspace,
 * space and Done. With [randomizeOrder] (paranoid posture) the key positions are shuffled
 * per session.
 */
@Composable
fun SecureSecretField(
    state: SecureTextState,
    label: String,
    modifier: Modifier = Modifier,
    randomizeOrder: Boolean = false,
    onDone: () -> Unit = {},
) {
    var page by remember { mutableIntStateOf(0) }       // 0 letters, 1 symbols, 2 extended
    var shift by remember { mutableIntStateOf(0) }      // 0 off, 1 next letter, 2 caps lock
    val seed = remember { System.nanoTime() }

    fun type(c: Char) {
        state.append(SecureKeyboardLayout.typed(c, shift != 0))
        if (shift == 1) shift = 0
    }

    Surface(
        modifier = modifier.fillMaxWidth(),
        shape = MaterialTheme.shapes.large,
        color = MaterialTheme.colorScheme.surfaceContainerLow,
        border = androidx.compose.foundation.BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
    ) {
        Column(
            Modifier.padding(10.dp),
            verticalArrangement = Arrangement.spacedBy(2.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            Row(
                Modifier.fillMaxWidth().padding(horizontal = 4.dp),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(label, style = MaterialTheme.typography.labelLarge)
                Text(
                    "${state.length} characters",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            SecureDots(state.length)

            if (page == 0) {
                val numbers = SecureKeyboardLayout.numberRow(randomizeOrder, seed)
                val letters = SecureKeyboardLayout.letterRows(randomizeOrder, seed)
                val shown = shift != 0
                Row(Modifier.fillMaxWidth()) {
                    numbers.forEach { c ->
                        KeyCap(c.toString(), Modifier.weight(1f), onTap = { type(c) })
                    }
                }
                Row(Modifier.fillMaxWidth()) {
                    letters[0].forEach { c ->
                        KeyCap(if (shown) c.uppercase() else c.toString(), Modifier.weight(1f), onTap = { type(c) })
                    }
                }
                Row(Modifier.fillMaxWidth()) {
                    Spacer(Modifier.weight(0.5f))
                    letters[1].forEach { c ->
                        KeyCap(if (shown) c.uppercase() else c.toString(), Modifier.weight(1f), onTap = { type(c) })
                    }
                    Spacer(Modifier.weight(0.5f))
                }
                Row(Modifier.fillMaxWidth()) {
                    KeyCap(
                        if (shift == 2) "\u21E7\u21E7" else "\u21E7",
                        Modifier.weight(1.5f),
                        filled = shift != 0,
                        muted = shift == 0,
                        onTap = { shift = (shift + 1) % 3 },
                    )
                    letters[2].forEach { c ->
                        KeyCap(if (shown) c.uppercase() else c.toString(), Modifier.weight(1f), onTap = { type(c) })
                    }
                    KeyCap("\u232B", Modifier.weight(1.5f), muted = true, onTap = { state.backspace() })
                }
            } else {
                val keys = SecureKeyboardLayout.page(
                    if (page == 1) SecureKeyboardLayout.DIGITS_COMMON else SecureKeyboardLayout.EXTENDED,
                    randomizeOrder,
                    seed + page,
                )
                keys.chunked(10).forEach { row ->
                    Row(Modifier.fillMaxWidth()) {
                        row.forEach { c ->
                            KeyCap(c.toString(), Modifier.weight(1f), onTap = { state.append(c) })
                        }
                        repeat(10 - row.size) { Spacer(Modifier.weight(1f)) }
                    }
                }
            }

            Row(Modifier.fillMaxWidth()) {
                KeyCap(
                    if (page == 0) "?123" else "ABC",
                    Modifier.weight(1.5f),
                    muted = true,
                    onTap = { page = if (page == 0) 1 else 0 },
                )
                if (page != 0) {
                    KeyCap(
                        if (page == 1) "#+=" else "123",
                        Modifier.weight(1.2f),
                        muted = true,
                        onTap = { page = if (page == 1) 2 else 1 },
                    )
                    KeyCap("\u232B", Modifier.weight(1.2f), muted = true, onTap = { state.backspace() })
                }
                KeyCap("space", Modifier.weight(if (page == 0) 4f else 2.6f), onTap = { state.append(' ') })
                KeyCap(
                    "Done",
                    Modifier.weight(1.8f),
                    filled = true,
                    enabled = state.length > 0,
                    onTap = onDone,
                )
            }
        }
    }
}
