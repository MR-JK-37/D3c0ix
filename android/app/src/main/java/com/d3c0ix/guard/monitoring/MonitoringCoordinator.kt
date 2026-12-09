package com.d3c0ix.guard.monitoring

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import com.d3c0ix.guard.monitoring.alerts.AlertManager
import com.d3c0ix.guard.monitoring.alerts.NotificationHealthState
import com.d3c0ix.guard.monitoring.engine.LocalDetectionEngine
import com.d3c0ix.guard.monitoring.persistence.MonitoringDatabase
import com.d3c0ix.guard.monitoring.persistence.MonitoringEventEntity
import com.d3c0ix.guard.monitoring.sensors.AppInventorySensor
import com.d3c0ix.guard.monitoring.sensors.DeviceStateSensor
import com.d3c0ix.guard.monitoring.sensors.NotificationSensorService
import com.d3c0ix.guard.monitoring.sensors.UsageStatsSensor
import com.d3c0ix.guard.monitoring.services.D3c0ixVpnService
import com.d3c0ix.guard.monitoring.services.VpnState
import com.d3c0ix.guard.monitoring.sync.TelemetrySyncWorker

object MonitoringCoordinator {
    fun checkAllSensorHealth(context: Context): List<SensorHealthReport> {
        val notifDiag = AlertManager.diagnoseNotificationDelivery(context)
        val notifStatus = when (notifDiag.state) {
            NotificationHealthState.ACTIVE -> SensorHealthStatus.ACTIVE
            NotificationHealthState.PERMISSION_REQUIRED -> SensorHealthStatus.PERMISSION_REQUIRED
            NotificationHealthState.APP_NOTIFICATIONS_DISABLED,
            NotificationHealthState.CHANNEL_DISABLED,
            -> SensorHealthStatus.DEGRADED
            else -> SensorHealthStatus.ERROR
        }

        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        val vpnTransportActive = cm.getNetworkCapabilities(cm.activeNetwork)
            ?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
        val vpnSnap = D3c0ixVpnService.status.value

        val vpnStatus = when (vpnSnap.state) {
            VpnState.ACTIVE -> if (vpnTransportActive) SensorHealthStatus.ACTIVE else SensorHealthStatus.DEGRADED
            VpnState.DEGRADED,
            VpnState.NETWORK_UNAVAILABLE,
            -> SensorHealthStatus.DEGRADED
            VpnState.REVOKED,
            VpnState.ERROR,
            -> SensorHealthStatus.ERROR
            VpnState.STARTING,
            VpnState.ESTABLISHING,
            VpnState.STOPPING,
            -> SensorHealthStatus.TEMPORARILY_UNAVAILABLE
            VpnState.STOPPED,
            VpnState.WAITING_FOR_USER_CONSENT,
            -> if (vpnTransportActive) SensorHealthStatus.TEMPORARILY_UNAVAILABLE else SensorHealthStatus.PERMISSION_REQUIRED
        }

        val vpnDetail = when {
            vpnSnap.state == VpnState.STOPPED && vpnTransportActive ->
                "Another VPN is currently active on this device"
            else -> vpnSnap.detail
        }

        return listOf(
            SensorHealthReport(
                sensorId = "notifications_permission",
                displayName = "Alert Notifications",
                status = notifStatus,
                detail = notifDiag.detail,
            ),
            AppInventorySensor.checkHealth(context),
            UsageStatsSensor.checkHealth(context),
            SensorHealthReport(
                sensorId = "vpn_dns_monitor",
                displayName = "Local VPN DNS Monitor",
                status = vpnStatus,
                detail = vpnDetail,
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
