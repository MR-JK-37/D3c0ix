package com.d3c0ix.guard.monitoring

import org.json.JSONObject
import java.util.UUID

enum class SensorHealthStatus {
    ACTIVE,
    PERMISSION_REQUIRED,
    USER_DENIED,
    UNSUPPORTED,
    TEMPORARILY_UNAVAILABLE,
    ERROR,
    STOPPED_BY_USER,
    DEGRADED,
}

enum class MonitoringEventType {
    APP_INSTALLED,
    APP_UPDATED,
    APP_REMOVED,
    APP_USAGE_FOREGROUND,
    APP_USAGE_BACKGROUND,
    APP_PERMISSION_STATE_CHANGED,
    APK_DISCOVERED,
    APK_HASH_COMPUTED,
    NETWORK_FLOW,
    DNS_QUERY,
    VPN_CONNECTION_BLOCKED,
    NOTIFICATION_SIGNAL,
    DEVICE_STATE_CHANGED,
    SENSOR_HEALTH_CHANGED,
    SUSPICIOUS_BEHAVIOUR,
    SECURITY_ALERT,
    CLOUD_ANALYSIS_COMPLETED,
}

data class SensorHealthReport(
    val sensorId: String,
    val displayName: String,
    val status: SensorHealthStatus,
    val detail: String,
    val checkedAtMs: Long = System.currentTimeMillis(),
)

data class MonitoringEvent(
    val eventId: String = UUID.randomUUID().toString(),
    val deviceId: String,
    val eventTs: Long = System.currentTimeMillis(),
    val monotonicTs: Long = System.nanoTime(),
    val eventType: MonitoringEventType,
    val sensorId: String,
    val collectionMethod: String,
    val coverageScope: String,
    val sourcePackage: String? = null,
    val sourceUid: Int? = null,
    val destinationHost: String? = null,
    val destinationIp: String? = null,
    val destinationPort: Int? = null,
    val protocol: String? = null,
    val payloadHash: String? = null,
    val sanitisedMetadata: String = "",
    val evidenceRefs: String = "",
    val riskSignals: String = "",
    val detectionVersion: String = "local-v2",
    val sensorHealth: SensorHealthStatus = SensorHealthStatus.ACTIVE,
    val uploadStatus: String = "LOCAL_ONLY",
) {
    fun toJson(): JSONObject = JSONObject()
        .put("event_id", eventId)
        .put("device_id", deviceId)
        .put("event_ts", eventTs)
        .put("monotonic_ts", monotonicTs)
        .put("event_type", eventType.name)
        .put("sensor_id", sensorId)
        .put("collection_method", collectionMethod)
        .put("coverage_scope", coverageScope)
        .put("source_package", sourcePackage)
        .put("source_uid", sourceUid)
        .put("destination_host", destinationHost)
        .put("destination_ip", destinationIp)
        .put("destination_port", destinationPort)
        .put("protocol", protocol)
        .put("payload_hash", payloadHash)
        .put("sanitised_metadata", sanitisedMetadata)
        .put("evidence_refs", evidenceRefs)
        .put("risk_signals", riskSignals)
        .put("detection_version", detectionVersion)
        .put("sensor_health", sensorHealth.name)
}

