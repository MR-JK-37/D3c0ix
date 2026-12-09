package com.d3c0ix.guard.monitoring.engine

import android.content.Context
import com.d3c0ix.guard.monitoring.MonitoringEvent
import com.d3c0ix.guard.monitoring.MonitoringEventType
import com.d3c0ix.guard.monitoring.alerts.AlertManager

object LocalDetectionEngine {
    private val CONFIRMED_MALICIOUS_DOMAINS = setOf(
        "malware.example.test",
        "phish-fixture.invalid",
        "c2-test.example.invalid",
    )

    fun isConfirmedMaliciousDomain(domain: String): Boolean {
        val norm = domain.trim().lowercase().trimEnd('.')
        return CONFIRMED_MALICIOUS_DOMAINS.any { ioc -> norm == ioc || norm.endsWith(".$ioc") }
    }

    fun evaluateAndAlert(context: Context, event: MonitoringEvent): Boolean {
        val host = event.destinationHost
        if (host != null && isConfirmedMaliciousDomain(host)) {
            AlertManager.notifySecurityAlert(
                context = context,
                dedupKey = "ioc_domain:$host",
                title = "Blocked Confirmed Malicious Domain",
                body = "Host $host matched local IOC list (${event.sensorId}).",
            )
            return true
        }
        if (event.eventType == MonitoringEventType.APP_INSTALLED &&
            event.sanitisedMetadata.contains("installer=unknown")
        ) {
            val pkg = event.sourcePackage ?: "unknown.pkg"
            AlertManager.notifySecurityAlert(
                context = context,
                dedupKey = "sideload:$pkg",
                title = "New Sideloaded App Observed",
                body = "Package $pkg installed without Play Store attribution. Review in D3c0ix Guard.",
            )
            return true
        }
        return false
    }
}

