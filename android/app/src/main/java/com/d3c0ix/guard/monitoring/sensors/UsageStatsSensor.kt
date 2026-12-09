package com.d3c0ix.guard.monitoring.sensors

import android.app.AppOpsManager
import android.app.usage.UsageEvents
import android.app.usage.UsageStatsManager
import android.content.Context
import android.os.Process
import com.d3c0ix.guard.monitoring.MonitoringEvent
import com.d3c0ix.guard.monitoring.MonitoringEventType
import com.d3c0ix.guard.monitoring.SensorHealthReport
import com.d3c0ix.guard.monitoring.SensorHealthStatus

object UsageStatsSensor {
    private const val PREF_NAME = "d3c0ix_usage_sensor"
    private const val KEY_WATERMARK_MS = "usage_watermark_ms"

    fun hasUsageAccess(context: Context): Boolean {
        val appOps = context.getSystemService(Context.APP_OPS_SERVICE) as AppOpsManager
        @Suppress("DEPRECATION")
        val mode = appOps.checkOpNoThrow(
            AppOpsManager.OPSTR_GET_USAGE_STATS,
            Process.myUid(),
            context.packageName,
        )
        return mode == AppOpsManager.MODE_ALLOWED
    }

    fun checkHealth(context: Context): SensorHealthReport {
        if (!hasUsageAccess(context)) {
            return SensorHealthReport(
                sensorId = "usage_stats",
                displayName = "Application Usage (UsageStats)",
                status = SensorHealthStatus.PERMISSION_REQUIRED,
                detail = "Grant Usage Access in Settings -> Special app access",
            )
        }
        return try {
            val usm = context.getSystemService(Context.USAGE_STATS_SERVICE) as UsageStatsManager
            val now = System.currentTimeMillis()
            usm.queryEvents(now - 60_000L, now)
            SensorHealthReport(
                sensorId = "usage_stats",
                displayName = "Application Usage (UsageStats)",
                status = SensorHealthStatus.ACTIVE,
                detail = "Incremental UsageStatsManager query verified",
            )
        } catch (t: Throwable) {
            SensorHealthReport(
                sensorId = "usage_stats",
                displayName = "Application Usage (UsageStats)",
                status = SensorHealthStatus.ERROR,
                detail = t.message ?: "UsageStatsManager query failed",
            )
        }
    }

    fun pollIncremental(context: Context, deviceId: String, maxEvents: Int = 100): List<MonitoringEvent> {
        if (!hasUsageAccess(context)) return emptyList()
        val prefs = context.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE)
        val now = System.currentTimeMillis()
        val lastWatermark = prefs.getLong(KEY_WATERMARK_MS, now - 5 * 60_000L)
        if (now <= lastWatermark) return emptyList()

        val usm = context.getSystemService(Context.USAGE_STATS_SERVICE) as UsageStatsManager
        val usageEvents = usm.queryEvents(lastWatermark, now)
        val ev = UsageEvents.Event()
        val out = mutableListOf<MonitoringEvent>()
        var newestTs = lastWatermark

        while (usageEvents.hasNextEvent() && out.size < maxEvents) {
            usageEvents.getNextEvent(ev)
            newestTs = maxOf(newestTs, ev.timeStamp)
            val mappedType = when (ev.eventType) {
                UsageEvents.Event.ACTIVITY_RESUMED -> MonitoringEventType.APP_USAGE_FOREGROUND
                UsageEvents.Event.ACTIVITY_PAUSED -> MonitoringEventType.APP_USAGE_BACKGROUND
                else -> null
            } ?: continue

            out.add(
                MonitoringEvent(
                    deviceId = deviceId,
                    eventTs = ev.timeStamp,
                    eventType = mappedType,
                    sensorId = "usage_stats",
                    collectionMethod = "UsageStatsManager.queryEvents",
                    coverageScope = "incremental_window",
                    sourcePackage = ev.packageName,
                    sanitisedMetadata = "class=${ev.className ?: ""}",
                )
            )
        }

        prefs.edit().putLong(KEY_WATERMARK_MS, newestTs).apply()
        return out
    }
}

