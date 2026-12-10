package com.ironvault.app

import android.content.Context
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.hasAnyDescendant
import androidx.compose.ui.test.hasScrollAction
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.hasContentDescription
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.isToggleable
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onFirst
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollToNode
import androidx.compose.ui.test.performTextInput
import androidx.compose.ui.test.printToString
import androidx.compose.ui.test.onRoot
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TestRule
import org.junit.runner.Description
import org.junit.runner.RunWith
import org.junit.runners.model.Statement
import java.io.File

/**
 * End-to-end Compose UI test on an emulator (CI runs it with connectedDebugAndroidTest):
 * create vault -> emergency kit -> add entry -> search/filter -> lock -> unlock ->
 * trash -> restore. This is the layer the 100+ JVM tests cannot cover: the actual
 * screens, navigation and the real Argon2/Keystore timing on a device.
 */
@RunWith(AndroidJUnit4::class)
class AppFlowTest {

    /** Wipes every piece of vault state BEFORE the activity launches (outermost rule). */
    // NOTE: must NOT be private - the public @get:Rule property below exposes this type,
    // and Kotlin rejects "public property exposes its private-in-class type" at compile
    // time (that exact error broke :app:compileDebugAndroidTestKotlin in CI).
    class CleanSlateRule : TestRule {
        override fun apply(base: Statement, description: Description): Statement = object : Statement() {
            override fun evaluate() {
                val ctx: Context = androidx.test.platform.app.InstrumentationRegistry
                    .getInstrumentation().targetContext
                File(ctx.filesDir, "vault.json").delete()
                File(ctx.filesDir, "vault.json.tmp").delete()
                File(ctx.filesDir, "secretkey.bin").delete()
                File(ctx.filesDir, "yubi.bin").delete()
                ctx.getSharedPreferences("ironvault_prefs", Context.MODE_PRIVATE)
                    .edit()
                    .clear()
                    // The in-app secure keyboard replaces the lock screen's text field with a
                    // self-drawn key grid (by design nothing is typeable there via an IME), so
                    // this end-to-end flow opts OUT to exercise the standard field path. The
                    // secure-keyboard UI itself is covered by unit tests of its layout/state.
                    .putBoolean("secure_kb", false)
                    // Deterministic runs: an emulator sensor glitch must not panic-close the app.
                    .putBoolean("panic_shake", false)
                    .commit()
                base.evaluate()
            }
        }
    }

    @get:Rule(order = 0)
    val cleanSlate = CleanSlateRule()

    @get:Rule(order = 1)
    val compose = createAndroidComposeRule<MainActivity>()

    private val masterPassword = "correct horse battery staple 42"

    private fun waitForText(text: String, timeoutMs: Long = 30_000) {
        compose.waitUntil(timeoutMillis = timeoutMs) {
            compose.onAllNodesWithText(text).fetchSemanticsNodes().isNotEmpty()
        }
    }

    /**
     * Types into the REAL editable field identified by its stable contentDescription
     * (see SecretField/PlainField in App.kt) plus the SetText semantics action.
     *
     * Matching by visible label text alone (onNodeWithText) is fragile: the Material
     * floating label merges into the field node only in some states, and any plain
     * Text carrying the same string (e.g. the secure-keyboard's label) matches too -
     * and a non-field node has no RequestFocus action, so performTextInput fails with
     * "Failed to perform text input. Failed to assert the following: (RequestFocus is
     * defined)". A node with SetText is always a genuine editable field.
     */
    private fun typeInto(label: String, text: String) {
        compose
            .onNode(hasContentDescription(label) and hasSetTextAction())
            .performTextInput(text)
    }

    /** Dumps the whole semantics tree (all windows) - used to diagnose failures on CI. */
    private fun dumpSemantics(tag: String) {
        println("======== SEMANTICS TREE ($tag) ========")
        println(compose.onRoot().printToString())
        println("======================================")
    }

    /**
     * Waits for [text] to exist, brings it into the visible window if the screen
     * laid it out below the fold, then asserts it is really displayed.
     *
     * Screens here keep off-screen rows inside a non-lazy Column(verticalScroll):
     * those nodes STAY in the semantics tree but fail assertIsDisplayed because
     * their bounds sit outside the window (the CI emulator ran a tiny 320x640
     * window, the smallest an AVD can be, so this actually happened in CI).
     * Scrolling the screen's first vertical scrollable into place fixes that and
     * is a no-op when the node is already visible. When the text is fixed chrome
     * like a top-bar title (not inside any scrollable) the scroll attempt fails
     * harmlessly and is swallowed - the title is displayed regardless.
     */
    private fun awaitDisplayed(text: String, timeoutMs: Long = 30_000) {
        compose.waitUntil(timeoutMillis = timeoutMs) {
            compose.onAllNodesWithText(text).fetchSemanticsNodes().isNotEmpty()
        }
        runCatching {
            compose.onAllNodes(hasScrollAction()).onFirst()
                .performScrollToNode(hasText(text))
        }
        compose.onAllNodesWithText(text).onFirst().assertIsDisplayed()
    }

    /**
     * Brings a control that sits below the fold on screen before clicking it.
     *
     * Several screens are taller than the window on small devices (and the old
     * CI emulator window was a tiny 320x640): the setup screen's "Create vault"
     * button, the kit screen's checkbox and "Continue", and the editor's "Save"
     * can all start off-screen. Clicking an off-screen node injects the touch
     * outside the window and silently does nothing, so scroll first. Each screen
     * can have MORE than one scrollable (the editor also has a horizontal
     * item-kind strip), so the scrollable column is identified by a [marker]
     * text only it contains.
     *
     * performScrollToNode scrolls the closest scrollable parent until the node
     * matching [text] is inside the viewport (it is a no-op when it already is).
     */
    private fun scrollToText(marker: String, text: String) {
        compose
            .onNode(hasScrollAction() and hasAnyDescendant(hasText(marker)))
            .performScrollToNode(hasText(text))
    }

    @Test
    fun fullVaultLifecycleThroughTheRealScreens() {
        try {
            fullVaultLifecycleBody()
        } catch (t: Throwable) {
            // CI runs this headless; without the tree, a semantics mismatch is
            // undebuggable. Print it, then rethrow so the test still fails.
            dumpSemantics("failure in fullVaultLifecycleThroughTheRealScreens")
            throw t
        }
    }

    private fun fullVaultLifecycleBody() {
        // ---- setup screen ----
        waitForText("Create your vault")
        typeInto("Master password", masterPassword)
        typeInto("Confirm master password", masterPassword)
        scrollToText(marker = "Master password", text = "Create vault")
        compose.onNodeWithText("Create vault").performClick()

        // ---- emergency kit screen (Argon2 runs on a worker thread; on the CI
        //      emulator pure-Kotlin Argon2id (64 MiB x 3) plus the first Keystore
        //      generation can take well over a minute, so allow a wide margin) ----
        waitForText("I've saved my Secret Key somewhere safe", timeoutMs = 120_000)
        scrollToText(marker = "Secret Key", text = "I've saved my Secret Key somewhere safe")
        compose.onAllNodes(isToggleable()).onFirst().performClick()
        scrollToText(marker = "I've saved my Secret Key somewhere safe", text = "Continue")
        compose.onNodeWithText("Continue").performClick()

        // ---- home: add an entry ("IronVault" is the home top bar title; the "+" FAB
        //      only has a content description, no text, so wait for the title instead)
        waitForText("IronVault")
        compose.onNodeWithContentDescription("Add item").performClick()
        awaitDisplayed("New item")
        typeInto("Title", "Example Site")
        typeInto("Username / email", "user@example.com")
        typeInto("Password", "xK9#mQ2\$vL8@pR4!")
        scrollToText(marker = "Title", text = "Save")
        compose.onNodeWithText("Save").performClick()

        // ---- detail screen shows the entry ----
        awaitDisplayed("Example Site")
        compose.onNodeWithContentDescription("Back").performClick()

        // ---- home list + filter chips ----
        waitForText("IronVault")
        awaitDisplayed("Example Site")
        compose.onNodeWithText("Favourites").performClick()
        waitForText("No matches.")
        compose.onNodeWithText("Favourites").performClick()

        // ---- lock, then unlock through the real lock screen ----
        compose.onNodeWithContentDescription("Lock now").performClick()
        waitForText("Unlock")
        typeInto("Master password", masterPassword)
        compose.onNodeWithText("Unlock").performClick()
        waitForText("IronVault")
        awaitDisplayed("Example Site")

        // ---- trash: delete, restore ----
        compose.onAllNodesWithText("Example Site").onFirst().performClick()
        compose.onNodeWithContentDescription("Delete").performClick()
        compose.onNodeWithText("Move to trash").performClick()
        // the deleted entry is now only in the trash (badge on the home screen)
        compose.onNodeWithContentDescription("More").performClick()
        compose.onNodeWithText("Trash").performClick()
        waitForText("Empty trash")
        awaitDisplayed("Example Site")
        compose.onNodeWithText("Restore").performClick()
        compose.onNodeWithContentDescription("Back").performClick()
        waitForText("IronVault")
        awaitDisplayed("Example Site")
    }
}
