package com.d3c0ix.guard.receiver

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import com.d3c0ix.guard.monitoring.MonitoringEvent
import com.d3c0ix.guard.monitoring.MonitoringEventType
import com.d3c0ix.guard.monitoring.persistence.MonitoringDatabase
import com.d3c0ix.guard.monitoring.persistence.MonitoringEventEntity
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch

/**
 * Event-driven receiver for PACKAGE_ADDED / PACKAGE_REPLACED / PACKAGE_REMOVED.
 * Avoids background polling and records real package-change events into Room.
 */
class PackageInstallReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val pkg = intent.data?.schemeSpecificPart ?: return
        val eventType = when (intent.action) {
            Intent.ACTION_PACKAGE_ADDED -> if (intent.getBooleanExtra(Intent.EXTRA_REPLACING, false)) {
                MonitoringEventType.APP_UPDATED
            } else {
                MonitoringEventType.APP_INSTALLED
            }
            Intent.ACTION_PACKAGE_REPLACED -> MonitoringEventType.APP_UPDATED
            Intent.ACTION_PACKAGE_REMOVED -> MonitoringEventType.APP_REMOVED
            else -> return
        }
        val prefs = context.getSharedPreferences("d3c0ix_prefs", Context.MODE_PRIVATE)
        val deviceId = prefs.getString("device_id", "local-android") ?: "local-android"
        val pendingResult = goAsync()
        CoroutineScope(Dispatchers.IO).launch {
            try {
                val dao = MonitoringDatabase.getInstance(context.applicationContext).monitoringEventDao()
                dao.insert(
                    MonitoringEventEntity.fromDomain(
                        MonitoringEvent(
                            deviceId = deviceId,
                            eventType = eventType,
                            sensorId = "package_change_receiver",
                            collectionMethod = "BroadcastReceiver:${intent.action}",
                            coverageScope = "stock_android_broadcast",
                            sourcePackage = pkg,
                        )
                    )
                )
                dao.pruneToBoundedQueue(2000)
            } finally {
                pendingResult.finish()
            }
        }
    }
}
