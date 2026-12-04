package com.ironvault.app

import android.app.assist.AssistStructure
import android.net.Uri
import android.service.autofill.FillRequest
import android.service.autofill.SaveRequest
import android.view.View
import android.view.autofill.AutofillId

/**
 * Finds the username + password fields in another app's view structure, and identifies WHO
 * is asking (app package and, for browsers, the web domain) so autofill can offer only
 * matching entries. Only text fields with obvious username/email/password hints are used.
 */
object AutofillParser {

    // Known browser packages: only these get the URL-bar fallback, because a random app could
    // otherwise draw a text field named "url" and make us believe it is a bank's web page.
    private val KNOWN_BROWSERS = setOf(
        "com.android.chrome", "com.chrome.beta", "com.chrome.dev", "com.chrome.canary",
        "org.mozilla.firefox", "org.mozilla.firefox_beta", "org.mozilla.focus",
        "com.microsoft.emmx", "com.brave.browser", "com.opera.browser",
        "com.opera.mini.native", "com.duckduckgo.mobile.android", "com.vivaldi.browser",
        "com.kiwibrowser.browser", "com.sec.android.app.sbrowser",
        "com.google.android.googlequicksearchbox",
    )

    data class Fields(
        val usernameId: AutofillId?,
        val passwordId: AutofillId?,
        val usernameText: String?,
        val passwordText: String?,
        val appPackage: String,
        val webDomain: String?,
    ) {
        val fillable: Boolean get() = usernameId != null || passwordId != null
        val savable: Boolean get() = !usernameText.isNullOrBlank() && !passwordText.isNullOrBlank()
    }

    /** Extracts the fields and the requesting identity of the last fill context. */
    fun parse(request: FillRequest, ownPackage: String): Fields? {
        val context = request.fillContexts.lastOrNull() ?: return null
        return parseStructure(context.structure, ownPackage, webDomainOf(context))
    }

    fun parse(request: SaveRequest, ownPackage: String): Fields? {
        val context = request.fillContexts.lastOrNull() ?: return null
        return parseStructure(context.structure, ownPackage, webDomainOf(context))
    }

    /**
     * The web domain of the fill context (Android 14+ exposes FillContext.getWebDomain()).
     * Looked up by reflection so the code also runs on older SDKs.
     */
    private fun webDomainOf(context: android.service.autofill.FillContext): String? {
        return try {
            val method = context.javaClass.getMethod("getWebDomain")
            (method.invoke(context) as? Uri)?.host?.let { AutofillMatch.cleanWebDomain(it) }
        } catch (e: Throwable) {
            null
        }
    }

    private fun parseStructure(
        structure: AssistStructure,
        ownPackage: String,
        webDomainHint: String?,
    ): Fields? {
        val component = structure.activityComponent ?: return null
        val appPackage = component.packageName ?: return null
        // never offer to fill or save OUR OWN fields (the app excludes itself from autofill anyway)
        if (appPackage == ownPackage) return null

        var usernameId: AutofillId? = null
        var passwordId: AutofillId? = null
        var usernameText: String? = null
        var passwordText: String? = null
        var urlNodeText: String? = null

        fun consider(node: AssistStructure.ViewNode) {
            val isText = node.autofillType == View.AUTOFILL_TYPE_TEXT
            if (isText) {
                val hints = node.autofillHints?.toList() ?: emptyList()
                val hint = (node.hint ?: "").lowercase()
                val idEntry = (node.idEntry ?: "").lowercase()
                val value = node.autofillValue

                val passwordHint = hints.any {
                    it == View.AUTOFILL_HINT_PASSWORD
                } || hint.contains("password") || hint.contains("passwort") || idEntry.contains("password")

                val userHint = !passwordHint && (
                    hints.any {
                        it == View.AUTOFILL_HINT_USERNAME || it == View.AUTOFILL_HINT_EMAIL_ADDRESS ||
                            it == View.AUTOFILL_HINT_PHONE
                    } ||
                        hint.contains("user") || hint.contains("email") || hint.contains("login") ||
                        idEntry.contains("user") || idEntry.contains("email") || idEntry.contains("login")
                    )

                if (passwordHint && passwordId == null) {
                    passwordId = node.autofillId
                    passwordText = value?.textValue?.toString()
                } else if (userHint && usernameId == null) {
                    usernameId = node.autofillId
                    usernameText = value?.textValue?.toString()
                }

                // browsers on older Android versions don't expose a web domain; the omnibox
                // text node is only trusted for KNOWN browser packages
                if (urlNodeText == null && KNOWN_BROWSERS.contains(appPackage) &&
                    (idEntry == "url" || hint == "url" || idEntry.endsWith(":url"))
                ) {
                    urlNodeText = value?.textValue?.toString()
                }
            }
            for (i in 0 until node.childCount) {
                node.getChildAt(i)?.let { consider(it) }
            }
        }

        for (i in 0 until structure.windowNodeCount) {
            // getWindowNodeAt(int) is deprecated (API 26) but is the only indexed accessor AssistStructure has
            @Suppress("DEPRECATION") val node = structure.getWindowNodeAt(i)
            node?.rootViewNode?.let { consider(it) }
        }

        val webDomain = webDomainHint
            ?: urlNodeText?.let { AutofillMatch.cleanWebDomain(AutofillMatch.hostOf(it)) }

        if (usernameId == null && passwordId == null) return null
        return Fields(usernameId, passwordId, usernameText, passwordText, appPackage, webDomain)
    }
}

/** Extras passed between the service and the auth / save activities. */
object AutofillContract {
    const val EXTRA_USERNAME_ID = "ironvault.username_id"
    const val EXTRA_PASSWORD_ID = "ironvault.password_id"
    const val EXTRA_USERNAME = "ironvault.username"
    const val EXTRA_PASSWORD = "ironvault.password"
    const val EXTRA_APP = "ironvault.app"
    const val EXTRA_APP_PACKAGE = "ironvault.app_package"
    const val EXTRA_WEB_DOMAIN = "ironvault.web_domain"
}

/** Helper so the activities don't need SDK-33 deprecation dances. */
fun android.content.Intent.parcelableExtraCompat(key: String): android.os.Parcelable? =
    @Suppress("DEPRECATION") this.getParcelableExtra(key)
