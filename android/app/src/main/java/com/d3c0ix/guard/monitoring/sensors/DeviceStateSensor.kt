package com.d3c0ix.guard.monitoring.sensors

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.BatteryManager
import android.os.PowerManager
import com.d3c0ix.guard.monitoring.MonitoringEvent
import com.d3c0ix.guard.monitoring.MonitoringEventType
import com.d3c0ix.guard.monitoring.SensorHealthReport
import com.d3c0ix.guard.monitoring.SensorHealthStatus

object DeviceStateSensor {
    fun checkHealth(context: Context): SensorHealthReport {
        return try {
            val ev = sampleState(context, "health-probe")
            SensorHealthReport(
                sensorId = "device_state",
                displayName = "Device Health & Network State",
                status = SensorHealthStatus.ACTIVE,
                detail = ev.sanitisedMetadata,
            )
        } catch (t: Throwable) {
            SensorHealthReport(
                sensorId = "device_state",
                displayName = "Device Health & Network State",
                status = SensorHealthStatus.ERROR,
                detail = t.message ?: "Device state probe failed",
            )
        }
    }

    fun sampleState(context: Context, deviceId: String): MonitoringEvent {
        val pm = context.getSystemService(Context.POWER_SERVICE) as PowerManager
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        val bm = context.getSystemService(Context.BATTERY_SERVICE) as BatteryManager

        val caps = cm.getNetworkCapabilities(cm.activeNetwork)
        val transport = when {
            caps == null -> "offline"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) -> "vpn"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "wifi"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "cellular"
            else -> "other"
        }
        val batteryPct = bm.getIntProperty(BatteryManager.BATTERY_PROPERTY_CAPACITY)
        val interactive = pm.isInteractive

        return MonitoringEvent(
            deviceId = deviceId,
            eventType = MonitoringEventType.DEVICE_STATE_CHANGED,
            sensorId = "device_state",
            collectionMethod = "PowerManager+ConnectivityManager+BatteryManager",
            coverageScope = "public_device_state",
            sanitisedMetadata = "transport=$transport;interactive=$interactive;battery_pct=$batteryPct",
        )
    }
}

