package com.d3c0ix.guard.monitoring.alerts

import android.Manifest
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat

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
            }
        )
        mgr.createNotificationChannel(
            NotificationChannel(
                VPN_CHANNEL_ID,
                "D3c0ix Network Monitor",
                NotificationManager.IMPORTANCE_LOW,
            ).apply {
                description = "Ongoing local VPN telemetry protection status"
            }
        )
    }

    fun notifySecurityAlert(
        context: Context,
        dedupKey: String,
        title: String,
        body: String,
    ): Boolean {
        if (!deduplicator.shouldEmit(dedupKey)) return false
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val granted = ContextCompat.checkSelfPermission(
                context,
                Manifest.permission.POST_NOTIFICATIONS,
            ) == PackageManager.PERMISSION_GRANTED
            if (!granted) return false
        }
        ensureChannels(context)
        val notif = NotificationCompat.Builder(context, ALERT_CHANNEL_ID)
            .setSmallIcon(android.R.drawable.stat_sys_warning)
            .setContentTitle(title)
            .setContentText(body)
            .setStyle(NotificationCompat.BigTextStyle().bigText(body))
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setAutoCancel(true)
            .build()
        NotificationManagerCompat.from(context).notify(dedupKey.hashCode(), notif)
        return true
    }
}

