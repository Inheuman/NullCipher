package com.ironvault.app

import android.app.AlarmManager
import android.app.PendingIntent
import android.appwidget.AppWidgetManager
import android.appwidget.AppWidgetProvider
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.os.SystemClock
import android.widget.RemoteViews
import java.util.concurrent.CopyOnWriteArrayList

/**
 * Live TOTP codes shared with the home-screen widget. The widget process cannot read the
 * vault (it is locked outside the app), so [VaultController] pushes the currently-visible
 * codes here while the vault is open; when the app locks, the bus is cleared and the
 * widget shows the locked state. Nothing sensitive lives here longer than one code period.
 */
object TotpWidgetBus {

    data class Row(
        val entryId: String,
        val title: String,
        val code: String,
        val expiresAtRealtime: Long, // SystemClock.elapsedRealtime() of the next period
        val periodSec: Int,
    )

    @Volatile
    var unlocked: Boolean = false
        private set

    private val rows = CopyOnWriteArrayList<Row>()

    /** Snapshot for the widget renderer. */
    fun snapshot(): List<Row> = if (unlocked) rows.toList() else emptyList()

    /** Called by the controller on unlock / entry changes. [codes] may be empty (locked TOTP). */
    fun push(unlockedNow: Boolean, codes: List<Row>) {
        unlocked = unlockedNow
        rows.clear()
        if (unlockedNow) rows.addAll(codes)
    }

    fun clear() {
        unlocked = false
        rows.clear()
    }
}

/**
 * The 2FA home-screen widget. Shows the unlocked authenticator codes (Google
 * Authenticator style) and a "Locked" hint otherwise; refreshes on every vault change
 * and via an alarm timed to the next code expiry.
 */
class TotpWidgetProvider : AppWidgetProvider() {

    companion object {
        const val ACTION_REFRESH = "com.ironvault.app.action.TOTP_WIDGET_REFRESH"

        /** Ask all widgets to redraw (cheap; reads [TotpWidgetBus]). */
        fun requestUpdate(context: Context) {
            try {
                context.sendBroadcast(Intent(context, TotpWidgetProvider::class.java).apply {
                    action = ACTION_REFRESH
                })
            } catch (e: Exception) {
                // widget manager missing (instrumented tests) - ignore
            }
        }

        /** Schedules a one-shot refresh shortly after the next code expires. */
        private fun scheduleNextExpiry(context: Context) {
            val next = TotpWidgetBus.snapshot().minOfOrNull { it.expiresAtRealtime } ?: return
            val delay = (next - SystemClock.elapsedRealtime()).coerceIn(250L, 3600_000L)
            val alarm = context.getSystemService(AlarmManager::class.java) ?: return
            val pi = PendingIntent.getBroadcast(
                context,
                0,
                Intent(context, TotpWidgetProvider::class.java).setAction(ACTION_REFRESH),
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
            )
            try {
                alarm.setAndAllowWhileIdle(AlarmManager.ELAPSED_REALTIME, SystemClock.elapsedRealtime() + delay, pi)
            } catch (e: Exception) {
                // exact/inexact alarms unavailable - the widget still refreshes on changes
            }
        }

        /** Forces the provider's onUpdate after widget layout changes. */
        fun kickWidgets(context: Context) {
            try {
                val ids = android.appwidget.AppWidgetManager.getInstance(context)
                    .getAppWidgetIds(ComponentName(context, TotpWidgetProvider::class.java))
                val intent = Intent(context, TotpWidgetProvider::class.java).apply {
                    action = android.appwidget.AppWidgetManager.ACTION_APPWIDGET_UPDATE
                    putExtra(android.appwidget.AppWidgetManager.EXTRA_APPWIDGET_IDS, ids)
                }
                context.sendBroadcast(intent)
            } catch (e: Exception) {
                // ignore
            }
        }
    }

    override fun onReceive(context: Context, intent: Intent) {
        // super dispatches ACTION_APPWIDGET_UPDATE (and friends) to onUpdate(); custom
        // refresh actions fall through to the direct render below.
        super.onReceive(context, intent)
        if (intent.action != AppWidgetManager.ACTION_APPWIDGET_UPDATE) {
            renderAll(context)
            scheduleNextExpiry(context)
        }
    }

    /** Called by the system when widgets are added / periodic update fires. */
    override fun onUpdate(context: Context, appWidgetManager: AppWidgetManager, appWidgetIds: IntArray) {
        renderAll(context)
        scheduleNextExpiry(context)
    }

    private fun renderAll(context: Context) {
        try {
            val mgr = android.appwidget.AppWidgetManager.getInstance(context) ?: return
            val ids = mgr.getAppWidgetIds(ComponentName(context, TotpWidgetProvider::class.java))
            for (id in ids) {
                mgr.updateAppWidget(id, buildViews(context))
            }
        } catch (e: Exception) {
            // best effort
        }
    }

    private fun buildViews(context: Context): RemoteViews {
        val views = RemoteViews(context.packageName, R.layout.totp_widget)
        views.removeAllViews(R.id.widget_rows)
        val rows = TotpWidgetBus.snapshot()
        if (!TotpWidgetBus.unlocked) {
            views.addView(R.id.widget_rows, hintRow(context, "Locked - open IronVault"))
            return views
        }
        if (rows.isEmpty()) {
            views.addView(R.id.widget_rows, hintRow(context, "No authenticator codes in the vault"))
            return views
        }
        val now = SystemClock.elapsedRealtime()
        for (row in rows.take(8)) {
            val rv = RemoteViews(context.packageName, R.layout.totp_widget_row)
            rv.setTextViewText(R.id.widget_row_title, row.title.ifBlank { "(untitled)" })
            rv.setTextViewText(R.id.widget_row_code, formatCode(row.code))
            rv.setTextViewText(
                R.id.widget_row_seconds,
                "${((row.expiresAtRealtime - now) / 1000).coerceAtLeast(0)}s",
            )
            views.addView(R.id.widget_rows, rv)
        }
        return views
    }

    private fun hintRow(context: Context, text: String): RemoteViews =
        RemoteViews(context.packageName, R.layout.totp_widget_row).apply {
            setTextViewText(R.id.widget_row_title, text)
            setTextViewText(R.id.widget_row_code, "")
            setTextViewText(R.id.widget_row_seconds, "")
        }
}
