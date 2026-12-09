package com.d3c0ix.guard.monitoring.engine

import android.content.Context
import com.d3c0ix.guard.monitoring.MonitoringEvent
import com.d3c0ix.guard.monitoring.MonitoringEventType
import com.d3c0ix.guard.monitoring.alerts.AlertManager

data class ThreatIndicator(
    val value: String,
    val indicatorType: String,
    val source: String,
    val confidence: Double,
    val isTestFixture: Boolean,
)

object LocalDetectionEngine {
    // Test fixtures are explicitly marked isTestFixture=true and never claimed as live threat intel
    private val DOMAIN_INDICATORS = listOf(
        ThreatIndicator("malware.example.test", "domain", "D3c0ix-TestFixture", 1.0, isTestFixture = true),
        ThreatIndicator("phish-fixture.invalid", "domain", "D3c0ix-TestFixture", 1.0, isTestFixture = true),
        ThreatIndicator("c2-test.example.invalid", "domain", "D3c0ix-TestFixture", 1.0, isTestFixture = true),
    )

    fun matchDomainIndicator(domain: String): ThreatIndicator? {
        val norm = domain.trim().lowercase().trimEnd('.')
        return DOMAIN_INDICATORS.firstOrNull { ind ->
            norm == ind.value || norm.endsWith(".${ind.value}")
        }
    }

    fun isConfirmedMaliciousDomain(domain: String): Boolean = matchDomainIndicator(domain) != null

    fun evaluateAndAlert(context: Context, event: MonitoringEvent): Boolean {
        val host = event.destinationHost
        if (host != null) {
            val hit = matchDomainIndicator(host)
            if (hit != null) {
                AlertManager.notifySecurityAlert(
                    context = context,
                    dedupKey = "ioc_domain:$host",
                    title = "Blocked Confirmed Malicious Domain",
                    body = "Host $host matched ${hit.source} (${event.sensorId}).",
                )
                return true
            }
        }
        // Unknown installer is an observation; only alert when paired with suspicious metadata,
        // never treat ordinary installs as confirmed malware.
        return false
    }
}
