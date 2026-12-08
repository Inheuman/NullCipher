package com.ironvault.app

import android.accessibilityservice.AccessibilityServiceInfo
import android.content.Context
import android.content.pm.ApplicationInfo
import android.provider.Settings
import android.view.accessibility.AccessibilityManager

/**
 * Hostile-environment watch: the context checks the app can make WITHOUT any extra
 * permission, and the (pure, unit-tested) decision logic that turns them into on-screen
 * warnings.
 *
 * What it watches:
 *  - **USB debugging / developer options** (`Settings.Global.ADB_ENABLED` and
 *    `DEVELOPMENT_SETTINGS_ENABLED`): an attacker with 10 seconds of physical access
 *    and an already-paired computer can read the screen and inject input.
 *  - **Accessibility services that can read the window content** (no permission needed
 *    via `AccessibilityManager`): a hostile "screen reader" is the single most abused
 *    exfiltration channel on Android. TalkBack also has this capability, which is why
 *    the default posture is a WARNING; the optional "paranoid environment" setting
 *    additionally refuses reveals while such a service is enabled.
 *  - **A third-party keyboard as the active IME**: any keyboard can log every keystroke.
 *    The app's own fields use password-type keyboards (no learning, no sync) and the
 *    revealed values are drawn on a Canvas - but a hostile IME still sees the master
 *    password as it is typed, so it deserves a warning.
 *
 * All probes are best-effort: a failure degrades to "no warning", never to a crash.
 */
object EnvWatch {

    /** Everything the probes found. Pure - the UI logic is unit-tested against this. */
    data class Report(
        val adbEnabled: Boolean = false,
        val developerOptions: Boolean = false,
        /** Labels of enabled accessibility services that CAN retrieve window content. */
        val screenReaders: List<String> = emptyList(),
        /** True when the currently selected keyboard is not a (preloaded) system app. */
        val thirdPartyKeyboard: Boolean = false,
    ) {
        /**
         * The warnings to show, most important first. With `paranoid` on, the
         * screen-reader warning escalates in wording; the app separately refuses
         * reveals when paranoid mode is on AND screen readers are present.
         */
        fun warnings(paranoid: Boolean): List<String> = buildList {
            if (adbEnabled) {
                add("USB debugging (ADB) is on - a paired computer can record this screen and inject taps. Turn it off when you don't need it.")
            }
            if (screenReaders.isNotEmpty()) {
                val names = screenReaders.joinToString(", ")
                if (paranoid) {
                    add("Paranoid mode: accessibility apps can read the screen ($names) - revealing is blocked. Turn paranoid mode off if you rely on one of them.")
                } else {
                    add("Accessibility apps can read everything on screen ($names). If you don't use them, disable them in Android settings.")
                }
            }
            if (thirdPartyKeyboard) {
                add("A third-party keyboard is active - it sees what you type. Use a system keyboard for passwords.")
            }
            if (developerOptions && !adbEnabled) {
                add("Developer options are enabled on this device.")
            }
        }

        /** Paranoid mode + a screen reader = refuse to reveal secrets until resolved. */
        fun blocksReveal(paranoid: Boolean): Boolean = paranoid && screenReaders.isNotEmpty()
    }

    fun adbEnabled(cr: android.content.ContentResolver): Boolean = try {
        Settings.Global.getInt(cr, Settings.Global.ADB_ENABLED) == 1
    } catch (e: Exception) {
        false
    }

    fun developerOptions(cr: android.content.ContentResolver): Boolean = try {
        Settings.Global.getInt(cr, Settings.Global.DEVELOPMENT_SETTINGS_ENABLED) == 1
    } catch (e: Exception) {
        false
    }

    fun screenReaders(ctx: Context): List<String> = try {
        val am = ctx.getSystemService(Context.ACCESSIBILITY_SERVICE) as? AccessibilityManager
            ?: return emptyList()
        am.getEnabledAccessibilityServiceList(AccessibilityServiceInfo.FEEDBACK_ALL_MASK)
            .filter { (it.capabilities and AccessibilityServiceInfo.CAPABILITY_CAN_RETRIEVE_WINDOW_CONTENT) != 0L }
            .mapNotNull { it.resolveInfo?.loadLabel(ctx.packageManager)?.toString() }
            .distinct()
    } catch (e: Exception) {
        emptyList()
    }

    fun thirdPartyKeyboard(ctx: Context): Boolean = try {
        val ime = Settings.Secure.getString(ctx.contentResolver, Settings.Secure.DEFAULT_INPUT_METHOD)
            ?: return false
        // "com.pkg/.ImeService:id" -> "com.pkg"
        val pkg = ime.substringBefore('/').substringBefore(':')
        val app = ctx.packageManager.getApplicationInfo(pkg, 0)
        (app.flags and ApplicationInfo.FLAG_SYSTEM) == 0
    } catch (e: Exception) {
        false
    }

    fun report(ctx: Context): Report = Report(
        adbEnabled = adbEnabled(ctx.contentResolver),
        developerOptions = developerOptions(ctx.contentResolver),
        screenReaders = screenReaders(ctx),
        thirdPartyKeyboard = thirdPartyKeyboard(ctx),
    )
}
