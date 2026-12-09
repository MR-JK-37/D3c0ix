package com.d3c0ix.guard.monitoring.sensors

import android.content.Context
import android.service.notification.NotificationListenerService
import android.service.notification.StatusBarNotification
import androidx.core.app.NotificationManagerCompat
import com.d3c0ix.guard.monitoring.MonitoringEvent
import com.d3c0ix.guard.monitoring.MonitoringEventType
import com.d3c0ix.guard.monitoring.SensorHealthReport
import com.d3c0ix.guard.monitoring.SensorHealthStatus
import com.d3c0ix.guard.monitoring.persistence.MonitoringDatabase
import com.d3c0ix.guard.monitoring.persistence.MonitoringEventEntity
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch

/**
 * Optional metadata-only NotificationListenerService.
 *
 * Strictly records package name, category, channel, postTime, and flags.
 * Never reads or persists notification bodies, titles, OTPs, or message text.
 */
class NotificationSensorService : NotificationListenerService() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    override fun onNotificationPosted(sbn: StatusBarNotification?) {
        if (sbn == null) return
        val prefs = getSharedPreferences("d3c0ix_prefs", Context.MODE_PRIVATE)
        if (!prefs.getBoolean("sensor_notifications_enabled", false)) return
        val deviceId = prefs.getString("device_id", "local-android") ?: "local-android"

        val notif = sbn.notification
        val ev = MonitoringEvent(
            deviceId = deviceId,
            eventTs = sbn.postTime,
            eventType = MonitoringEventType.NOTIFICATION_SIGNAL,
            sensorId = "notification_metadata",
            collectionMethod = "NotificationListenerService.onNotificationPosted",
            coverageScope = "metadata_only_no_content",
            sourcePackage = sbn.packageName,
            sanitisedMetadata = "category=${notif.category ?: "none"};flags=${notif.flags}",
        )
        scope.launch {
            val dao = MonitoringDatabase.getInstance(applicationContext).monitoringEventDao()
            dao.insert(MonitoringEventEntity.fromDomain(ev))
            dao.pruneToBoundedQueue(2000)
        }
    }

    override fun onDestroy() {
        scope.cancel()
        super.onDestroy()
    }

    companion object {
        fun isListenerEnabled(context: Context): Boolean {
            return NotificationManagerCompat.getEnabledListenerPackages(context)
                .contains(context.packageName)
        }

        fun checkHealth(context: Context): SensorHealthReport {
            val prefs = context.getSharedPreferences("d3c0ix_prefs", Context.MODE_PRIVATE)
            val userEnabled = prefs.getBoolean("sensor_notifications_enabled", false)
            if (!isListenerEnabled(context)) {
                return SensorHealthReport(
                    sensorId = "notification_metadata",
                    displayName = "Notification Metadata (Optional)",
                    status = SensorHealthStatus.PERMISSION_REQUIRED,
                    detail = "Notification Listener permission not granted in Android Settings",
                )
            }
            if (!userEnabled) {
                return SensorHealthReport(
                    sensorId = "notification_metadata",
                    displayName = "Notification Metadata (Optional)",
                    status = SensorHealthStatus.STOPPED_BY_USER,
                    detail = "Permission granted, paused by user preference",
                )
            }
            return SensorHealthReport(
                sensorId = "notification_metadata",
                displayName = "Notification Metadata (Optional)",
                status = SensorHealthStatus.ACTIVE,
                detail = "Metadata-only listener active (no message content collected)",
            )
        }
    }
}

