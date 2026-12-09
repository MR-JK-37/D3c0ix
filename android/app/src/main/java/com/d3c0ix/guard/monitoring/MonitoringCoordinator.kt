package com.d3c0ix.guard.monitoring

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Build
import androidx.core.content.ContextCompat
import com.d3c0ix.guard.monitoring.engine.LocalDetectionEngine
import com.d3c0ix.guard.monitoring.persistence.MonitoringDatabase
import com.d3c0ix.guard.monitoring.persistence.MonitoringEventEntity
import com.d3c0ix.guard.monitoring.sensors.AppInventorySensor
import com.d3c0ix.guard.monitoring.sensors.DeviceStateSensor
import com.d3c0ix.guard.monitoring.sensors.NotificationSensorService
import com.d3c0ix.guard.monitoring.sensors.UsageStatsSensor
import com.d3c0ix.guard.monitoring.sync.TelemetrySyncWorker

object MonitoringCoordinator {
    fun checkAllSensorHealth(context: Context): List<SensorHealthReport> {
        val notifGranted = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) ==
                PackageManager.PERMISSION_GRANTED
        } else {
            true
        }
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        val vpnTransportActive = cm.getNetworkCapabilities(cm.activeNetwork)
            ?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
        val vpnPref = context.getSharedPreferences("d3c0ix_prefs", Context.MODE_PRIVATE)
            .getBoolean("vpn_active", false)

        val vpnStatus = when {
            vpnTransportActive && vpnPref -> SensorHealthStatus.ACTIVE
            vpnTransportActive && !vpnPref -> SensorHealthStatus.TEMPORARILY_UNAVAILABLE
            else -> SensorHealthStatus.PERMISSION_REQUIRED
        }

        return listOf(
            SensorHealthReport(
                sensorId = "notifications_permission",
                displayName = "Alert Notifications",
                status = if (notifGranted) SensorHealthStatus.ACTIVE else SensorHealthStatus.PERMISSION_REQUIRED,
                detail = if (notifGranted) "POST_NOTIFICATIONS granted" else "Grant notification permission for alerts",
            ),
            AppInventorySensor.checkHealth(context),
            UsageStatsSensor.checkHealth(context),
            SensorHealthReport(
                sensorId = "vpn_dns_monitor",
                displayName = "Local VPN DNS Monitor",
                status = vpnStatus,
                detail = when (vpnStatus) {
                    SensorHealthStatus.ACTIVE -> "D3c0ix TUN DNS monitor active"
                    SensorHealthStatus.TEMPORARILY_UNAVAILABLE -> "Another VPN is currently active on this device"
                    else -> "User consent required via VpnService.prepare()"
                },
            ),
            NotificationSensorService.checkHealth(context),
            DeviceStateSensor.checkHealth(context),
        )
    }

    suspend fun runIncrementalPoll(context: Context, deviceId: String): Int {
        val prefs = context.getSharedPreferences("d3c0ix_prefs", Context.MODE_PRIVATE)
        val cloudSync = prefs.getBoolean("cloud_sync_enabled", false)
        val uploadStatus = if (cloudSync) "PENDING_SYNC" else "LOCAL_ONLY"

        val dao = MonitoringDatabase.getInstance(context).monitoringEventDao()
        val rawEvents = mutableListOf<MonitoringEvent>()
        rawEvents.addAll(AppInventorySensor.diffAndPersist(context, deviceId))
        rawEvents.addAll(UsageStatsSensor.pollIncremental(context, deviceId))
        rawEvents.add(DeviceStateSensor.sampleState(context, deviceId))

        for (raw in rawEvents) {
            val ev = raw.copy(uploadStatus = uploadStatus)
            dao.insert(MonitoringEventEntity.fromDomain(ev))
            LocalDetectionEngine.evaluateAndAlert(context, ev)
        }
        dao.pruneToBoundedQueue(2000)
        if (cloudSync && rawEvents.isNotEmpty()) {
            TelemetrySyncWorker.enqueue(context)
        }
        return rawEvents.size
    }
}

