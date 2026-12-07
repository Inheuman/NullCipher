package com.ironvault.app

import android.content.Context
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.isToggleable
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onFirst
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performTextInput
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
    private class CleanSlateRule : TestRule {
        override fun apply(base: Statement, description: Description): Statement = object : Statement() {
            override fun evaluate() {
                val ctx: Context = androidx.test.platform.app.InstrumentationRegistry
                    .getInstrumentation().targetContext
                File(ctx.filesDir, "vault.json").delete()
                File(ctx.filesDir, "vault.json.tmp").delete()
                File(ctx.filesDir, "secretkey.bin").delete()
                File(ctx.filesDir, "yubi.bin").delete()
                ctx.getSharedPreferences("ironvault_prefs", Context.MODE_PRIVATE)
                    .edit().clear().commit()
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

    @Test
    fun fullVaultLifecycleThroughTheRealScreens() {
        // ---- setup screen ----
        waitForText("Create your vault")
        compose.onNodeWithText("Master password").performTextInput(masterPassword)
        compose.onNodeWithText("Confirm master password").performTextInput(masterPassword)
        compose.onNodeWithText("Create vault").performClick()

        // ---- emergency kit screen (Argon2 runs on a worker thread) ----
        waitForText("I've saved my Secret Key somewhere safe", timeoutMs = 60_000)
        compose.onAllNodes(isToggleable()).onFirst().performClick()
        compose.onNodeWithText("Continue").performClick()

        // ---- home: add an entry ----
        waitForText("Add item")
        compose.onNodeWithContentDescription("Add item").performClick()
        compose.onNodeWithText("New item").assertIsDisplayed()
        compose.onNodeWithText("Title").performTextInput("Example Site")
        compose.onNodeWithText("Username / email").performTextInput("user@example.com")
        compose.onNodeWithText("Password").performTextInput("xK9#mQ2\$vL8@pR4!")
        compose.onNodeWithText("Save").performClick()

        // ---- detail screen shows the entry ----
        compose.onAllNodesWithText("Example Site").onFirst().assertIsDisplayed()
        compose.onNodeWithContentDescription("Back").performClick()

        // ---- home list + filter chips ----
        waitForText("IronVault")
        compose.onAllNodesWithText("Example Site").onFirst().assertIsDisplayed()
        compose.onNodeWithText("Favourites").performClick()
        waitForText("No matches.")
        compose.onNodeWithText("Favourites").performClick()

        // ---- lock, then unlock through the real lock screen ----
        compose.onNodeWithContentDescription("Lock now").performClick()
        waitForText("Unlock")
        compose.onNodeWithText("Master password").performTextInput(masterPassword)
        compose.onNodeWithText("Unlock").performClick()
        waitForText("Add item")
        compose.onAllNodesWithText("Example Site").onFirst().assertIsDisplayed()

        // ---- trash: delete, restore ----
        compose.onAllNodesWithText("Example Site").onFirst().performClick()
        compose.onNodeWithContentDescription("Delete").performClick()
        compose.onNodeWithText("Move to trash").performClick()
        // the deleted entry is now only in the trash (badge on the home screen)
        compose.onNodeWithContentDescription("Trash").performClick()
        waitForText("Empty trash")
        compose.onAllNodesWithText("Example Site").onFirst().assertIsDisplayed()
        compose.onNodeWithText("Restore").performClick()
        compose.onNodeWithContentDescription("Back").performClick()
        waitForText("IronVault")
        compose.onAllNodesWithText("Example Site").onFirst().assertIsDisplayed()
    }
}
