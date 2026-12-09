package com.d3c0ix.guard.monitoring.alerts

import android.Manifest
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import com.d3c0ix.guard.MainActivity

enum class NotificationHealthState {
    ACTIVE,
    PERMISSION_REQUIRED,
    APP_NOTIFICATIONS_DISABLED,
    CHANNEL_DISABLED,
    LISTENER_DISCONNECTED,
    DELIVERY_FAILED,
    PAUSED_BY_USER,
    NOT_TESTED,
}

data class NotificationDiagnosticResult(
    val state: NotificationHealthState,
    val detail: String,
    val runtimePermissionGranted: Boolean,
    val appNotificationsEnabled: Boolean,
    val alertChannelEnabled: Boolean,
)

/**
 * Deduplicates security alerts using a per-key cooldown window so repeated
 * network packets or events never flood the user with notifications.
 */
class AlertDeduplicator(private val cooldownMs: Long = 60_000L) {
    private val lastAlertByKey = LinkedHashMap<String, Long>()

    @Synchronized
    fun shouldEmit(key: String, nowMs: Long = System.currentTimeMillis()): Boolean {
        val prev = lastAlertByKey[key]
        if (prev != null && (nowMs - prev) < cooldownMs) {
            return false
        }
        lastAlertByKey[key] = nowMs
        if (lastAlertByKey.size > 512) {
            val oldest = lastAlertByKey.keys.firstOrNull()
            if (oldest != null) lastAlertByKey.remove(oldest)
        }
        return true
    }
}

object AlertManager {
    const val ALERT_CHANNEL_ID = "d3c0ix_security_alerts"
    const val VPN_CHANNEL_ID = "d3c0ix_vpn_status"
    const val EXTRA_INCIDENT_KEY = "extra_incident_key"

    private val deduplicator = AlertDeduplicator(cooldownMs = 60_000L)

    fun ensureChannels(context: Context) {
        val mgr = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        mgr.createNotificationChannel(
            NotificationChannel(
                ALERT_CHANNEL_ID,
                "D3c0ix Security Alerts",
                NotificationManager.IMPORTANCE_HIGH,
            ).apply {
                description = "High-confidence local threat and IOC alerts"
            },
        )
        mgr.createNotificationChannel(
            NotificationChannel(
                VPN_CHANNEL_ID,
                "D3c0ix Network Monitor",
                NotificationManager.IMPORTANCE_LOW,
            ).apply {
                description = "Ongoing local VPN telemetry protection status"
            },
        )
    }

    fun diagnoseNotificationDelivery(context: Context): NotificationDiagnosticResult {
        val permGranted = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            ContextCompat.checkSelfPermission(
                context,
                Manifest.permission.POST_NOTIFICATIONS,
            ) == PackageManager.PERMISSION_GRANTED
        } else {
            true
        }
        if (!permGranted) {
            return NotificationDiagnosticResult(
                state = NotificationHealthState.PERMISSION_REQUIRED,
                detail = "POST_NOTIFICATIONS runtime permission not granted",
                runtimePermissionGranted = false,
                appNotificationsEnabled = false,
                alertChannelEnabled = false,
            )
        }

        ensureChannels(context)
        val compat = NotificationManagerCompat.from(context)
        val appEnabled = compat.areNotificationsEnabled()
        if (!appEnabled) {
            return NotificationDiagnosticResult(
                state = NotificationHealthState.APP_NOTIFICATIONS_DISABLED,
                detail = "Notifications are disabled for D3c0ix in Android App Settings",
                runtimePermissionGranted = true,
                appNotificationsEnabled = false,
                alertChannelEnabled = false,
            )
        }

        val mgr = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        val ch = mgr.getNotificationChannel(ALERT_CHANNEL_ID)
        val channelEnabled = ch == null || ch.importance != NotificationManager.IMPORTANCE_NONE
        if (!channelEnabled) {
            return NotificationDiagnosticResult(
                state = NotificationHealthState.CHANNEL_DISABLED,
                detail = "D3c0ix Security Alerts channel is muted/disabled in Android Settings",
                runtimePermissionGranted = true,
                appNotificationsEnabled = true,
                alertChannelEnabled = false,
            )
        }

        return NotificationDiagnosticResult(
            state = NotificationHealthState.ACTIVE,
            detail = "Notification permission, app toggle, and alert channel are active",
            runtimePermissionGranted = true,
            appNotificationsEnabled = true,
            alertChannelEnabled = true,
        )
    }

    fun notifySecurityAlert(
        context: Context,
        dedupKey: String,
        title: String,
        body: String,
        bypassCooldown: Boolean = false,
    ): Boolean {
        if (!bypassCooldown && !deduplicator.shouldEmit(dedupKey)) return false
        val diag = diagnoseNotificationDelivery(context)
        if (diag.state != NotificationHealthState.ACTIVE) return false

        val tapIntent = Intent(context, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
            putExtra(EXTRA_INCIDENT_KEY, dedupKey)
        }
        val pendingTap = PendingIntent.getActivity(
            context,
            dedupKey.hashCode(),
            tapIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )

        val notif = NotificationCompat.Builder(context, ALERT_CHANNEL_ID)
            .setSmallIcon(android.R.drawable.stat_sys_warning)
            .setContentTitle(title)
            .setContentText(body)
            .setStyle(NotificationCompat.BigTextStyle().bigText(body))
            .setContentIntent(pendingTap)
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setAutoCancel(true)
            .build()

        return runCatching {
            NotificationManagerCompat.from(context).notify(dedupKey.hashCode(), notif)
            true
        }.getOrDefault(false)
    }

    fun sendTestNotification(context: Context): Pair<Boolean, String> {
        val diag = diagnoseNotificationDelivery(context)
        if (diag.state != NotificationHealthState.ACTIVE) {
            return false to "${diag.state.name}: ${diag.detail}"
        }
        val ok = notifySecurityAlert(
            context = context,
            dedupKey = "diagnostic_test_${System.currentTimeMillis()}",
            title = "D3c0ix Diagnostic Alert",
            body = "Local security alert pipeline verified on this device.",
            bypassCooldown = true,
        )
        return if (ok) {
            true to "ACTIVE: Diagnostic notification posted via NotificationManager"
        } else {
            false to "DELIVERY_FAILED: NotificationManager rejected diagnostic notification"
        }
    }
}
