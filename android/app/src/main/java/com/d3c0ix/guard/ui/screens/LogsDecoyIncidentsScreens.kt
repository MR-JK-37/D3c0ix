package com.d3c0ix.guard.ui.screens

import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.ArrowBack
import androidx.compose.material.icons.rounded.BugReport
import androidx.compose.material.icons.rounded.Cloud
import androidx.compose.material.icons.rounded.CloudUpload
import androidx.compose.material.icons.rounded.DeleteOutline
import androidx.compose.material.icons.rounded.FileOpen
import androidx.compose.material.icons.rounded.Language
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.Timeline
import androidx.compose.material.icons.rounded.VerifiedUser
import androidx.compose.material.icons.rounded.WarningAmber
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.tooling.preview.Preview
import androidx.compose.ui.unit.dp
import com.d3c0ix.guard.data.ScanHistoryEntity
import com.d3c0ix.guard.monitoring.persistence.MonitoringEventEntity
import com.d3c0ix.guard.triage.TriageResult
import com.d3c0ix.guard.ui.DecoyServiceHealthItem
import com.d3c0ix.guard.ui.GuardUiState
import com.d3c0ix.guard.ui.components.D3CircularIconButton
import com.d3c0ix.guard.ui.components.D3EmptyState
import com.d3c0ix.guard.ui.components.D3GlassCard
import com.d3c0ix.guard.ui.components.D3MetricCard
import com.d3c0ix.guard.ui.components.D3PrimaryButton
import com.d3c0ix.guard.ui.components.D3SecondaryButton
import com.d3c0ix.guard.ui.components.D3SectionHeader
import com.d3c0ix.guard.ui.components.D3StatusChip
import com.d3c0ix.guard.ui.theme.D3Colors
import com.d3c0ix.guard.ui.theme.D3c0ixTheme

internal fun verdictColor(verdict: String): Color = when {
    verdict.contains("MALICIOUS") -> D3Colors.Critical
    verdict.contains("HIGH") -> D3Colors.HighSeverity
    verdict.contains("SUSPICIOUS") || verdict.contains("UNKNOWN") -> D3Colors.Warning
    verdict.contains("BENIGN") || verdict.contains("LOW") -> D3Colors.Success
    else -> D3Colors.Neutral
}

@Composable
fun DeviceLogsScreen(
    monitoringEvents: List<MonitoringEventEntity>,
    onRefreshLogs: () -> Unit,
) {
    val filters = listOf("All", "Apps", "Usage", "Network/DNS", "Notifications", "Alerts")
    var selectedFilter by remember { mutableStateOf("All") }
    var searchQuery by remember { mutableStateOf("") }

    val filtered = remember(monitoringEvents, selectedFilter, searchQuery) {
        monitoringEvents.filter { ev ->
            val matchesFilter = when (selectedFilter) {
                "Apps" -> ev.eventType.startsWith("APP_") && !ev.eventType.contains("USAGE")
                "Usage" -> ev.eventType.contains("USAGE")
                "Network/DNS" -> ev.eventType.contains("DNS") || ev.eventType.contains("NETWORK") || ev.eventType.contains("VPN")
                "Notifications" -> ev.eventType.contains("NOTIFICATION")
                "Alerts" -> ev.eventType.contains("ALERT") || ev.eventType.contains("SUSPICIOUS")
                else -> true
            }
            val q = searchQuery.trim().lowercase()
            val matchesSearch = q.isEmpty() ||
                ev.eventType.lowercase().contains(q) ||
                (ev.sourcePackage?.lowercase()?.contains(q) == true) ||
                (ev.destinationHost?.lowercase()?.contains(q) == true) ||
                ev.sanitisedMetadata.lowercase().contains(q)
            matchesFilter && matchesSearch
        }
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 12.dp, bottom = 104.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                D3SectionHeader(
                    title = "Device Live Logs",
                    subtitle = "Real telemetry emitted by on-device sensors (${filtered.size} shown)",
                    modifier = Modifier.weight(1f),
                )
                D3CircularIconButton(
                    icon = Icons.Rounded.Refresh,
                    contentDescription = "Poll sensors",
                    onClick = onRefreshLogs,
                )
            }
        }

        item {
            OutlinedTextField(
                value = searchQuery,
                onValueChange = { searchQuery = it },
                leadingIcon = {
                    Icon(
                        imageVector = Icons.Rounded.Search,
                        contentDescription = "Search logs",
                        tint = D3Colors.TextMuted,
                    )
                },
                placeholder = { Text("Search package, domain, or event...", color = D3Colors.TextMuted) },
                singleLine = true,
                shape = RoundedCornerShape(16.dp),
                colors = OutlinedTextFieldDefaults.colors(
                    focusedBorderColor = D3Colors.AccentPrimary,
                    unfocusedBorderColor = D3Colors.BorderSubtle,
                    focusedTextColor = D3Colors.TextPrimary,
                    unfocusedTextColor = D3Colors.TextPrimary,
                    focusedContainerColor = D3Colors.SurfaceBase,
                    unfocusedContainerColor = D3Colors.SurfaceBase,
                ),
                modifier = Modifier.fillMaxWidth(),
            )
        }

        item {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                filters.forEach { label ->
                    val selected = selectedFilter == label
                    FilterChip(
                        selected = selected,
                        onClick = { selectedFilter = label },
                        label = { Text(label, style = MaterialTheme.typography.labelMedium) },
                        shape = RoundedCornerShape(50),
                        colors = FilterChipDefaults.filterChipColors(
                            selectedContainerColor = D3Colors.AccentPrimary,
                            selectedLabelColor = D3Colors.Background,
                            containerColor = D3Colors.SurfaceElevated,
                            labelColor = D3Colors.TextSecondary,
                        ),
                        border = null,
                    )
                }
            }
        }

        if (filtered.isEmpty()) {
            item {
                D3EmptyState(
                    icon = Icons.Rounded.Timeline,
                    title = "No Device Events Recorded",
                    subtitle = "No device events recorded for this filter.",
                )
            }
        } else {
            items(filtered.take(100), key = { it.eventId }) { ev ->
                D3GlassCard {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                            modifier = Modifier.weight(1f),
                        ) {
                            Icon(
                                imageVector = iconForEventType(ev.eventType),
                                contentDescription = null,
                                tint = D3Colors.AccentSecondary,
                                modifier = Modifier.size(18.dp),
                            )
                            Text(
                                text = ev.eventType.replace('_', ' '),
                                style = MaterialTheme.typography.titleSmall,
                                color = D3Colors.TextPrimary,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        }
                        D3StatusChip(
                            text = ev.uploadStatus.replace('_', ' '),
                            color = if (ev.uploadStatus == "UPLOADED") D3Colors.Success else D3Colors.Neutral,
                        )
                    }
                    Spacer(Modifier.height(6.dp))
                    Text(
                        text = ev.sourcePackage ?: ev.destinationHost ?: ev.sensorId,
                        style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                        color = D3Colors.AccentSecondary,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                    if (ev.sanitisedMetadata.isNotBlank()) {
                        Spacer(Modifier.height(4.dp))
                        Text(
                            text = ev.sanitisedMetadata,
                            style = MaterialTheme.typography.bodySmall,
                            color = D3Colors.TextSecondary,
                            maxLines = 2,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                    Spacer(Modifier.height(4.dp))
                    Text(
                        text = "${ev.sensorId} • ${formatTimeShort(ev.eventTs)}",
                        style = MaterialTheme.typography.labelSmall,
                        color = D3Colors.TextMuted,
                    )
                }
            }
        }
    }
}

@Composable
fun DecoyTwinScreen(
    state: GuardUiState,
    onRefreshDecoyTwin: () -> Unit,
    onSendLinkToDecoyTwin: (String) -> Unit,
    onUrlInputChange: (String) -> Unit,
) {
    val activeServices = state.decoyServices.count { it.reachable }
    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 12.dp, bottom = 104.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                D3SectionHeader(
                    title = "Decoy Twin",
                    subtitle = "Cloud Deception Environment • $activeServices/${state.decoyServices.size} services reachable",
                    modifier = Modifier.weight(1f),
                )
                D3CircularIconButton(
                    icon = Icons.Rounded.Refresh,
                    contentDescription = "Refresh Decoy Twin",
                    onClick = onRefreshDecoyTwin,
                )
            }
        }

        item {
            D3GlassCard(highlighted = state.cloudLinkInspection != null) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.Language,
                            contentDescription = null,
                            tint = D3Colors.AccentSecondary,
                            modifier = Modifier.size(20.dp),
                        )
                        Text(
                            text = "Isolated Phishing Browser",
                            style = MaterialTheme.typography.titleMedium,
                            color = D3Colors.TextPrimary,
                        )
                    }
                    D3StatusChip(
                        text = if (state.cloudLinkInspection != null) "SESSION LIVE" else "IDLE",
                        color = if (state.cloudLinkInspection != null) D3Colors.Success else D3Colors.Neutral,
                    )
                }
                Spacer(Modifier.height(10.dp))

                OutlinedTextField(
                    value = state.urlInput,
                    onValueChange = onUrlInputChange,
                    placeholder = { Text("Submit URL to isolated Cloud Browser...", color = D3Colors.TextMuted) },
                    singleLine = true,
                    shape = RoundedCornerShape(16.dp),
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedBorderColor = D3Colors.AccentPrimary,
                        unfocusedBorderColor = D3Colors.BorderSubtle,
                        focusedTextColor = D3Colors.TextPrimary,
                        unfocusedTextColor = D3Colors.TextPrimary,
                        focusedContainerColor = D3Colors.SurfaceBase,
                        unfocusedContainerColor = D3Colors.SurfaceBase,
                    ),
                    modifier = Modifier.fillMaxWidth(),
                )
                Spacer(Modifier.height(10.dp))
                D3PrimaryButton(
                    text = "Open in Cloud Decoy Browser",
                    icon = Icons.Rounded.Cloud,
                    enabled = !state.isBusy && state.urlInput.isNotBlank(),
                    onClick = { onSendLinkToDecoyTwin(state.urlInput) },
                    modifier = Modifier.fillMaxWidth(),
                )

                Spacer(Modifier.height(12.dp))
                val liveBitmap = state.liveFrameBitmap
                val inspection = state.cloudLinkInspection
                if (liveBitmap != null) {
                    Image(
                        bitmap = liveBitmap.asImageBitmap(),
                        contentDescription = "Live Cloud Decoy Browser Screencast",
                        contentScale = ContentScale.FillWidth,
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(210.dp)
                            .clip(RoundedCornerShape(16.dp)),
                    )
                    if (inspection != null) {
                        Spacer(Modifier.height(8.dp))
                        Text(
                            text = "Session ${inspection.sessionId} • ${inspection.finalUrl}",
                            style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                            color = D3Colors.AccentSecondary,
                            maxLines = 2,
                            overflow = TextOverflow.Ellipsis,
                        )
                        if (inspection.loginFormDetected) {
                            Spacer(Modifier.height(4.dp))
                            Text(
                                text = "Login form detected • Synthetic honey user: ${inspection.honeyUsername ?: "issued"}",
                                style = MaterialTheme.typography.bodySmall,
                                color = D3Colors.Warning,
                            )
                        }
                    }
                } else {
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(110.dp)
                            .clip(RoundedCornerShape(16.dp))
                            .background(D3Colors.SurfaceBase),
                        contentAlignment = Alignment.Center,
                    ) {
                        Text(
                            text = "No active remote browser frame. Submit a URL above to stream isolated inspection frames.",
                            style = MaterialTheme.typography.bodySmall,
                            color = D3Colors.TextMuted,
                            modifier = Modifier.padding(16.dp),
                        )
                    }
                }
            }
        }

        item {
            D3SectionHeader(
                title = "Honeypot Operations",
                subtitle = "Live service health from backend",
            )
        }

        if (state.decoyServices.isEmpty()) {
            item {
                D3EmptyState(
                    icon = Icons.Rounded.BugReport,
                    title = "Honeypot Status Unavailable",
                    subtitle = "Tap Refresh once connected to the backend to inspect live decoy services.",
                )
            }
        } else {
            items(state.decoyServices, key = { it.service }) { item ->
                DecoyServiceCard(item = item)
            }
        }
    }
}

@Composable
private fun DecoyServiceCard(item: DecoyServiceHealthItem) {
    D3GlassCard {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = item.service,
                    style = MaterialTheme.typography.titleSmall,
                    color = D3Colors.TextPrimary,
                )
                Text(
                    text = item.description,
                    style = MaterialTheme.typography.bodySmall,
                    color = D3Colors.TextSecondary,
                )
            }
            D3StatusChip(
                text = item.status,
                color = if (item.reachable) D3Colors.Success else D3Colors.Warning,
            )
        }
        Spacer(Modifier.height(6.dp))
        Text(
            text = "Events: ${item.eventsProcessed} • ${item.detail}",
            style = MaterialTheme.typography.labelSmall,
            color = D3Colors.TextMuted,
            maxLines = 2,
            overflow = TextOverflow.Ellipsis,
        )
    }
}

@Composable
fun IncidentsScreen(
    historyFeed: List<ScanHistoryEntity>,
    onSelectScan: (ScanHistoryEntity) -> Unit,
    onPickApk: () -> Unit,
) {
    val highCount = historyFeed.count { it.riskScore >= 60 }
    val reviewCount = historyFeed.count { it.localVerdict.contains("UNKNOWN") || it.localVerdict.contains("SUSPICIOUS") }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 12.dp, bottom = 104.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                D3SectionHeader(
                    title = "Incidents & Scans",
                    subtitle = "Persistent Room history for URL & APK inspections",
                    modifier = Modifier.weight(1f),
                )
                D3CircularIconButton(
                    icon = Icons.Rounded.FileOpen,
                    contentDescription = "Scan APK",
                    onClick = onPickApk,
                )
            }
        }

        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                D3MetricCard(
                    label = "Total",
                    value = "${historyFeed.size}",
                    icon = Icons.Rounded.Shield,
                    modifier = Modifier.weight(1f),
                )
                D3MetricCard(
                    label = "High Risk",
                    value = "$highCount",
                    icon = Icons.Rounded.WarningAmber,
                    accent = if (highCount > 0) D3Colors.HighSeverity else D3Colors.AccentSecondary,
                    modifier = Modifier.weight(1f),
                )
                D3MetricCard(
                    label = "Review",
                    value = "$reviewCount",
                    icon = Icons.Rounded.VerifiedUser,
                    modifier = Modifier.weight(1f),
                )
            }
        }

        if (historyFeed.isEmpty()) {
            item {
                D3EmptyState(
                    icon = Icons.Rounded.Shield,
                    title = "No Scan Records Yet",
                    subtitle = "Triage a suspicious URL or APK from Home to inspect its verdict, evidence, and ATT&CK mapping.",
                )
            }
        } else {
            items(historyFeed, key = { it.scanId }) { item ->
                D3GlassCard(
                    modifier = Modifier.clickable { onSelectScan(item) },
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(
                            text = item.target,
                            style = MaterialTheme.typography.titleSmall,
                            color = D3Colors.TextPrimary,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                            modifier = Modifier.weight(1f),
                        )
                        Spacer(Modifier.width(8.dp))
                        D3StatusChip(
                            text = item.cloudVerdict ?: item.localVerdict,
                            color = verdictColor(item.cloudVerdict ?: item.localVerdict),
                        )
                    }
                    Spacer(Modifier.height(6.dp))
                    Text(
                        text = "${item.targetType.uppercase()} • Risk ${item.riskScore}/100 • Status: ${item.status}",
                        style = MaterialTheme.typography.bodySmall,
                        color = D3Colors.TextSecondary,
                    )
                    if (!item.sha256.isNullOrBlank()) {
                        Spacer(Modifier.height(4.dp))
                        Text(
                            text = "SHA-256: ${item.sha256.take(24)}...",
                            style = MaterialTheme.typography.labelSmall.copy(fontFamily = FontFamily.Monospace),
                            color = D3Colors.TextMuted,
                        )
                    }
                }
            }
        }
    }
}

@Composable
fun ScanDetailScreen(
    result: TriageResult?,
    pendingConsentAvailable: Boolean,
    backendValid: Boolean,
    onBack: () -> Unit,
    onRequestConsentUpload: () -> Unit,
    onGuidedUninstall: (String) -> Unit,
) {
    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 12.dp, bottom = 104.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        item {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                D3CircularIconButton(
                    icon = Icons.Rounded.ArrowBack,
                    contentDescription = "Back",
                    onClick = onBack,
                )
                Column {
                    Text(
                        text = "Incident Detail",
                        style = MaterialTheme.typography.headlineSmall,
                        color = D3Colors.TextPrimary,
                    )
                    Text(
                        text = result?.targetType?.uppercase() ?: "No scan selected",
                        style = MaterialTheme.typography.bodySmall,
                        color = D3Colors.TextSecondary,
                    )
                }
            }
        }

        if (result == null) {
            item {
                D3EmptyState(
                    icon = Icons.Rounded.Security,
                    title = "No Incident Selected",
                    subtitle = "Select a scan from Incidents or run a new URL/APK triage on Home.",
                )
            }
        } else {
            item {
                D3GlassCard(highlighted = result.riskScore >= 60) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(
                            text = result.targetLabel,
                            style = MaterialTheme.typography.titleMedium,
                            color = D3Colors.TextPrimary,
                            modifier = Modifier.weight(1f),
                        )
                        Spacer(Modifier.width(8.dp))
                        D3StatusChip(
                            text = result.verdict.name,
                            color = verdictColor(result.verdict.name),
                        )
                    }
                    Spacer(Modifier.height(10.dp))
                    Text(
                        text = "Risk Score: ${result.riskScore}/100 • Triage: ${result.durationMs} ms",
                        style = MaterialTheme.typography.titleSmall,
                        color = D3Colors.AccentSecondary,
                    )
                    Spacer(Modifier.height(4.dp))
                    Text(
                        text = result.provenance,
                        style = MaterialTheme.typography.bodySmall,
                        color = D3Colors.TextSecondary,
                    )
                    if (!result.sha256.isNullOrBlank()) {
                        Spacer(Modifier.height(6.dp))
                        Text(
                            text = "SHA-256: ${result.sha256}",
                            style = MaterialTheme.typography.labelSmall.copy(fontFamily = FontFamily.Monospace),
                            color = D3Colors.TextMuted,
                        )
                    }
                }
            }

            item {
                D3GlassCard {
                    D3SectionHeader(
                        title = "Evidence & Indicators",
                        subtitle = "${result.evidence.size} observed signals",
                    )
                    Spacer(Modifier.height(8.dp))
                    result.evidence.forEach { ev ->
                        Text(
                            text = "• $ev",
                            style = MaterialTheme.typography.bodySmall,
                            color = D3Colors.TextPrimary,
                            modifier = Modifier.padding(vertical = 2.dp),
                        )
                    }
                    if (result.attckTechniques.isNotEmpty()) {
                        Spacer(Modifier.height(10.dp))
                        Text(
                            text = "ATT&CK Mobile: ${result.attckTechniques.joinToString(", ")}",
                            style = MaterialTheme.typography.labelMedium,
                            color = D3Colors.AccentSecondary,
                        )
                    }
                }
            }

            item {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    if (pendingConsentAvailable) {
                        D3PrimaryButton(
                            text = "Upload to Sandbox",
                            icon = Icons.Rounded.CloudUpload,
                            enabled = backendValid,
                            onClick = onRequestConsentUpload,
                            modifier = Modifier.weight(1f),
                        )
                    }
                    if (result.targetType == "apk") {
                        D3SecondaryButton(
                            text = "Guided Uninstall",
                            icon = Icons.Rounded.DeleteOutline,
                            onClick = { onGuidedUninstall(result.targetLabel) },
                            modifier = Modifier.weight(1f),
                        )
                    }
                }
            }
        }
    }
}

@Preview(showBackground = true, backgroundColor = 0xFF100A07)
@Composable
private fun DecoyTwinPreview() {
    D3c0ixTheme {
        DecoyTwinScreen(
            state = GuardUiState(
                decoyServices = listOf(
                    DecoyServiceHealthItem("portal", "Decoy Login Portal", "ACTIVE", true, 12, "Listening"),
                    DecoyServiceHealthItem("phishing_browser", "Isolated Browser", "READY", true, 3, "Playwright worker"),
                ),
            ),
            onRefreshDecoyTwin = {},
            onSendLinkToDecoyTwin = {},
            onUrlInputChange = {},
        )
    }
}
