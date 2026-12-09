package com.d3c0ix.guard.ui.screens

import android.os.Build
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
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
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Apps
import androidx.compose.material.icons.rounded.BugReport
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.Cloud
import androidx.compose.material.icons.rounded.Dns
import androidx.compose.material.icons.rounded.FileOpen
import androidx.compose.material.icons.rounded.History
import androidx.compose.material.icons.rounded.Language
import androidx.compose.material.icons.rounded.Notifications
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.Timeline
import androidx.compose.material.icons.rounded.VerifiedUser
import androidx.compose.material.icons.rounded.VpnKey
import androidx.compose.material.icons.rounded.WarningAmber
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.tooling.preview.Preview
import androidx.compose.ui.unit.dp
import com.d3c0ix.guard.R
import com.d3c0ix.guard.data.ScanHistoryEntity
import com.d3c0ix.guard.monitoring.SensorHealthReport
import com.d3c0ix.guard.monitoring.SensorHealthStatus
import com.d3c0ix.guard.monitoring.persistence.MonitoringEventEntity
import com.d3c0ix.guard.network.BackendProfile
import com.d3c0ix.guard.network.BackendValidationResult
import com.d3c0ix.guard.ui.GuardTab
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
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

internal fun formatTimeShort(tsMs: Long?): String {
    if (tsMs == null || tsMs <= 0L) return "No data"
    return SimpleDateFormat("HH:mm:ss", Locale.US).format(Date(tsMs))
}

internal fun statusColorForSensor(status: SensorHealthStatus): Color = when (status) {
    SensorHealthStatus.ACTIVE -> D3Colors.Success
    SensorHealthStatus.PERMISSION_REQUIRED,
    SensorHealthStatus.DEGRADED,
    SensorHealthStatus.TEMPORARILY_UNAVAILABLE,
    -> D3Colors.Warning
    SensorHealthStatus.USER_DENIED,
    SensorHealthStatus.ERROR,
    -> D3Colors.Critical
    SensorHealthStatus.UNSUPPORTED,
    SensorHealthStatus.STOPPED_BY_USER,
    -> D3Colors.Neutral
}

@Composable
fun HomeScreen(
    state: GuardUiState,
    historyFeed: List<ScanHistoryEntity>,
    monitoringEvents: List<MonitoringEventEntity>,
    onNavigateTab: (GuardTab) -> Unit,
    onUrlInputChange: (String) -> Unit,
    onTriageUrl: (String) -> Unit,
    onSendLinkToDecoyTwin: (String) -> Unit,
    onPickApk: () -> Unit,
    onRefreshSensors: () -> Unit,
) {
    val activeSensors = state.sensorHealth.count { it.status == SensorHealthStatus.ACTIVE }
    val totalSensors = state.sensorHealth.size
    val openIncidents = historyFeed.count { it.riskScore >= 40 }
    val networkEvents = monitoringEvents.count {
        it.eventType == "DNS_QUERY" || it.eventType == "NETWORK_FLOW" || it.eventType == "VPN_CONNECTION_BLOCKED"
    }
    val latestEventTs = monitoringEvents.firstOrNull()?.eventTs
    val backendValid = state.backendValidation is BackendValidationResult.Valid
    val cloudLabel = when {
        state.diagnostic?.reachable == true -> "CONNECTED"
        !backendValid -> "INVALID URL"
        state.diagnostic != null -> state.diagnostic.errorCategory
        else -> "NOT CHECKED"
    }
    val cloudColor = when {
        state.diagnostic?.reachable == true -> D3Colors.Success
        !backendValid -> D3Colors.Critical
        else -> D3Colors.Warning
    }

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
                Row(
                    modifier = Modifier.weight(1f),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    Image(
                        painter = painterResource(id = R.drawable.ic_d3c0ix_logo),
                        contentDescription = "D3c0ix Logo",
                        contentScale = ContentScale.Crop,
                        modifier = Modifier
                            .size(38.dp)
                            .clip(RoundedCornerShape(10.dp)),
                    )
                    Column {
                        Text(
                            text = "D3c0ix",
                            style = MaterialTheme.typography.headlineLarge,
                            color = D3Colors.TextPrimary,
                        )
                        Text(
                            text = "${Build.MODEL} • Android ${Build.VERSION.RELEASE}",
                            style = MaterialTheme.typography.bodySmall,
                            color = D3Colors.TextSecondary,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    D3CircularIconButton(
                        icon = Icons.Rounded.Notifications,
                        contentDescription = "Device Live Logs",
                        onClick = { onNavigateTab(GuardTab.DEVICE_LOGS) },
                    )
                    D3CircularIconButton(
                        icon = Icons.Rounded.Settings,
                        contentDescription = "Backend Diagnostics",
                        onClick = { onNavigateTab(GuardTab.DIAGNOSTICS) },
                    )
                }
            }
        }

        item {
            D3GlassCard(highlighted = activeSensors > 0) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        Box(
                            modifier = Modifier
                                .size(40.dp)
                                .clip(CircleShape)
                                .background(D3Colors.AccentMuted),
                            contentAlignment = Alignment.Center,
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.Shield,
                                contentDescription = null,
                                tint = D3Colors.AccentSecondary,
                                modifier = Modifier.size(22.dp),
                            )
                        }
                        Column {
                            Text(
                                text = if (activeSensors > 0) "Local Defence Active" else "Monitoring Setup Needed",
                                style = MaterialTheme.typography.titleMedium,
                                color = D3Colors.TextPrimary,
                            )
                            Text(
                                text = "Last telemetry: ${formatTimeShort(latestEventTs)}",
                                style = MaterialTheme.typography.bodySmall,
                                color = D3Colors.TextSecondary,
                            )
                        }
                    }
                    D3StatusChip(
                        text = cloudLabel,
                        color = cloudColor,
                    )
                }

                Spacer(Modifier.height(10.dp))
                Text(
                    text = state.statusMessage,
                    style = MaterialTheme.typography.bodySmall,
                    color = D3Colors.TextSecondary,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                )
                Spacer(Modifier.height(12.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    D3PrimaryButton(
                        text = if (activeSensors > 0) "Open Monitor" else "Configure Sensors",
                        icon = Icons.Rounded.VerifiedUser,
                        onClick = { onNavigateTab(GuardTab.SENSORS) },
                        modifier = Modifier.weight(1f),
                    )
                    D3SecondaryButton(
                        text = "Refresh",
                        icon = Icons.Rounded.Refresh,
                        onClick = onRefreshSensors,
                    )
                }
            }
        }

        item {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    D3MetricCard(
                        label = "Active Sensors",
                        value = if (totalSensors > 0) "$activeSensors/$totalSensors" else "—",
                        icon = Icons.Rounded.VerifiedUser,
                        accent = if (activeSensors > 0) D3Colors.Success else D3Colors.AccentSecondary,
                        modifier = Modifier.weight(1f),
                    )
                    D3MetricCard(
                        label = "Device Events",
                        value = "${monitoringEvents.size}",
                        icon = Icons.Rounded.Timeline,
                        modifier = Modifier.weight(1f),
                    )
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    D3MetricCard(
                        label = "Flagged Scans",
                        value = "$openIncidents",
                        icon = Icons.Rounded.WarningAmber,
                        accent = if (openIncidents > 0) D3Colors.HighSeverity else D3Colors.AccentSecondary,
                        modifier = Modifier.weight(1f),
                    )
                    D3MetricCard(
                        label = "Network / DNS",
                        value = "$networkEvents",
                        icon = Icons.Rounded.Dns,
                        modifier = Modifier.weight(1f),
                    )
                }
            }
        }

        item {
            TelemetryActivityChartCard(monitoringEvents = monitoringEvents)
        }

        item {
            D3GlassCard {
                D3SectionHeader(
                    title = "URL & APK Triage",
                    subtitle = "On-device triage (<300 ms) or isolated Cloud Decoy Twin",
                )
                Spacer(Modifier.height(10.dp))
                OutlinedTextField(
                    value = state.urlInput,
                    onValueChange = onUrlInputChange,
                    placeholder = {
                        Text(
                            "https://suspicious-domain.example/login",
                            color = D3Colors.TextMuted,
                        )
                    },
                    singleLine = true,
                    shape = RoundedCornerShape(16.dp),
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedBorderColor = D3Colors.AccentPrimary,
                        unfocusedBorderColor = D3Colors.BorderSubtle,
                        focusedTextColor = D3Colors.TextPrimary,
                        unfocusedTextColor = D3Colors.TextPrimary,
                        cursorColor = D3Colors.AccentPrimary,
                        focusedContainerColor = D3Colors.SurfaceBase,
                        unfocusedContainerColor = D3Colors.SurfaceBase,
                    ),
                    modifier = Modifier.fillMaxWidth(),
                )
                if (state.isBusy) {
                    Spacer(Modifier.height(8.dp))
                    LinearProgressIndicator(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(4.dp)),
                        color = D3Colors.AccentPrimary,
                        trackColor = D3Colors.SurfaceHighlight,
                    )
                }
                Spacer(Modifier.height(10.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    D3PrimaryButton(
                        text = "Scan URL",
                        icon = Icons.Rounded.Language,
                        enabled = !state.isBusy && state.urlInput.isNotBlank(),
                        onClick = { onTriageUrl(state.urlInput) },
                        modifier = Modifier.weight(1f),
                    )
                    D3SecondaryButton(
                        text = "Decoy Browser",
                        icon = Icons.Rounded.Cloud,
                        enabled = !state.isBusy && backendValid && state.urlInput.isNotBlank(),
                        onClick = { onSendLinkToDecoyTwin(state.urlInput) },
                    )
                }
                Spacer(Modifier.height(8.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    D3SecondaryButton(
                        text = "Select APK File",
                        icon = Icons.Rounded.FileOpen,
                        enabled = !state.isBusy,
                        onClick = onPickApk,
                        modifier = Modifier.weight(1f),
                    )
                    D3SecondaryButton(
                        text = "Scan History",
                        icon = Icons.Rounded.History,
                        onClick = { onNavigateTab(GuardTab.SCAN_HISTORY) },
                    )
                }
            }
        }

        item {
            D3SectionHeader(
                title = "Quick Navigation",
                subtitle = "Direct access to telemetry & cloud deception",
            )
        }

        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                QuickTile(
                    icon = Icons.Rounded.Timeline,
                    label = "Device Logs",
                    onClick = { onNavigateTab(GuardTab.DEVICE_LOGS) },
                    modifier = Modifier.weight(1f),
                )
                QuickTile(
                    icon = Icons.Rounded.BugReport,
                    label = "Decoy Twin",
                    onClick = { onNavigateTab(GuardTab.DECOY_TWIN) },
                    modifier = Modifier.weight(1f),
                )
            }
        }

        item {
            D3SectionHeader(
                title = "Recent Device Activity",
                subtitle = if (monitoringEvents.isEmpty()) "No local telemetry yet" else "Latest ${minOf(5, monitoringEvents.size)} observed signals",
            )
        }

        if (monitoringEvents.isEmpty()) {
            item {
                D3EmptyState(
                    icon = Icons.Rounded.Security,
                    title = "No Device Events Recorded",
                    subtitle = "Enable sensors in Monitor to observe real package, usage, or VPN DNS events.",
                )
            }
        } else {
            items(monitoringEvents.take(5), key = { it.eventId }) { ev ->
                D3GlassCard {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Row(
                            modifier = Modifier.weight(1f),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(10.dp),
                        ) {
                            Icon(
                                imageVector = iconForEventType(ev.eventType),
                                contentDescription = null,
                                tint = D3Colors.AccentSecondary,
                                modifier = Modifier.size(20.dp),
                            )
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = ev.eventType.replace('_', ' '),
                                    style = MaterialTheme.typography.titleSmall,
                                    color = D3Colors.TextPrimary,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                                Text(
                                    text = ev.sourcePackage ?: ev.destinationHost ?: ev.sensorId,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = D3Colors.TextSecondary,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                            }
                        }
                        Text(
                            text = formatTimeShort(ev.eventTs),
                            style = MaterialTheme.typography.labelSmall,
                            color = D3Colors.TextMuted,
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun QuickTile(
    icon: ImageVector,
    label: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
) {
    D3GlassCard(
        modifier = modifier.clickable(onClick = onClick),
    ) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Box(
                modifier = Modifier
                    .size(34.dp)
                    .clip(CircleShape)
                    .background(D3Colors.AccentMuted),
                contentAlignment = Alignment.Center,
            ) {
                Icon(
                    imageVector = icon,
                    contentDescription = label,
                    tint = D3Colors.AccentSecondary,
                    modifier = Modifier.size(18.dp),
                )
            }
            Text(
                text = label,
                style = MaterialTheme.typography.titleSmall,
                color = D3Colors.TextPrimary,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        }
    }
}

@Composable
private fun TelemetryActivityChartCard(monitoringEvents: List<MonitoringEventEntity>) {
    D3GlassCard {
        D3SectionHeader(
            title = "Telemetry Activity",
            subtitle = "Real event distribution across recent buckets",
        )
        Spacer(Modifier.height(12.dp))
        if (monitoringEvents.isEmpty()) {
            Text(
                text = "No telemetry events recorded yet. Chart renders automatically once sensors emit real events.",
                style = MaterialTheme.typography.bodySmall,
                color = D3Colors.TextMuted,
            )
        } else {
            val buckets = remember(monitoringEvents) {
                val now = monitoringEvents.maxOf { it.eventTs }
                val windowMs = 60 * 60 * 1000L
                val bucketSize = windowMs / 6L
                val counts = IntArray(6)
                monitoringEvents.forEach { ev ->
                    val age = (now - ev.eventTs).coerceAtLeast(0L)
                    if (age <= windowMs) {
                        val idx = (5 - (age / bucketSize).toInt()).coerceIn(0, 5)
                        counts[idx]++
                    }
                }
                counts.toList()
            }
            val maxVal = (buckets.maxOrNull() ?: 1).coerceAtLeast(1)
            Canvas(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(84.dp),
            ) {
                val barCount = buckets.size
                val spacing = 12.dp.toPx()
                val barWidth = (size.width - spacing * (barCount - 1)) / barCount
                buckets.forEachIndexed { idx, value ->
                    val ratio = value.toFloat() / maxVal.toFloat()
                    val barHeight = (size.height * ratio).coerceAtLeast(6.dp.toPx())
                    val left = idx * (barWidth + spacing)
                    val top = size.height - barHeight
                    drawRoundRect(
                        brush = Brush.verticalGradient(
                            colors = listOf(D3Colors.AccentSecondary, D3Colors.AccentPrimary),
                        ),
                        topLeft = Offset(left, top),
                        size = Size(barWidth, barHeight),
                        cornerRadius = CornerRadius(10.dp.toPx(), 10.dp.toPx()),
                    )
                }
            }
            Spacer(Modifier.height(6.dp))
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Text("-60m", style = MaterialTheme.typography.labelSmall, color = D3Colors.TextMuted)
                Text("Peak: $maxVal events", style = MaterialTheme.typography.labelSmall, color = D3Colors.AccentSecondary)
                Text("Now", style = MaterialTheme.typography.labelSmall, color = D3Colors.TextMuted)
            }
        }
    }
}

internal fun iconForEventType(type: String): ImageVector = when {
    type.contains("DNS") || type.contains("NETWORK") || type.contains("VPN") -> Icons.Rounded.Dns
    type.contains("APP_") -> Icons.Rounded.Apps
    type.contains("NOTIFICATION") -> Icons.Rounded.Notifications
    type.contains("ALERT") || type.contains("SUSPICIOUS") -> Icons.Rounded.WarningAmber
    else -> Icons.Rounded.Security
}

@Composable
fun MonitorScreen(
    state: GuardUiState,
    monitoringEvents: List<MonitoringEventEntity>,
    onAcceptDisclosure: () -> Unit,
    onRequestNotificationsPermission: () -> Unit,
    onOpenUsageAccessSettings: () -> Unit,
    onStartVpnMonitoring: () -> Unit,
    onOpenNotificationListenerSettings: () -> Unit,
    onToggleNotificationSensor: (Boolean) -> Unit,
    onPollNow: () -> Unit,
    onVerifySensors: () -> Unit,
    onSendTestNotification: () -> Unit = {},
) {
    val activeCount = state.sensorHealth.count { it.status == SensorHealthStatus.ACTIVE }
    val networkLogs = remember(monitoringEvents) {
        monitoringEvents.filter {
            it.eventType == "DNS_QUERY" || it.eventType == "NETWORK_FLOW" || it.eventType == "VPN_CONNECTION_BLOCKED"
        }
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 12.dp, bottom = 104.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        item {
            D3SectionHeader(
                title = "Monitor",
                subtitle = "User-authorised Stock Android telemetry ($activeCount/${state.sensorHealth.size} active)",
            )
        }

        item {
            D3GlassCard(highlighted = !state.disclosureAccepted) {
                D3SectionHeader(
                    title = "Protection Setup Wizard",
                    subtitle = "Explicitly authorise each signal. No hidden surveillance or silent grants.",
                )
                Spacer(Modifier.height(10.dp))

                WizardStepRow(
                    step = "1",
                    title = "Monitoring Disclosure",
                    done = state.disclosureAccepted,
                    actionLabel = if (state.disclosureAccepted) "Accepted" else "Accept",
                    onAction = onAcceptDisclosure,
                )
                WizardStepRow(
                    step = "2",
                    title = "Alert Notifications",
                    done = false,
                    actionLabel = "Grant",
                    onAction = onRequestNotificationsPermission,
                )
                WizardStepRow(
                    step = "3",
                    title = "Usage Access (AppOps)",
                    done = state.sensorHealth.any { it.sensorId == "usage_stats" && it.status == SensorHealthStatus.ACTIVE },
                    actionLabel = "Settings",
                    onAction = onOpenUsageAccessSettings,
                )
                WizardStepRow(
                    step = "4",
                    title = "VPN DNS Monitor",
                    done = state.sensorHealth.any { it.sensorId == "vpn_dns_monitor" && it.status == SensorHealthStatus.ACTIVE },
                    actionLabel = "Start VPN",
                    onAction = onStartVpnMonitoring,
                )
                WizardStepRow(
                    step = "5",
                    title = "Notification Metadata",
                    done = state.notificationsSensorEnabled,
                    actionLabel = if (state.notificationsSensorEnabled) "Disable" else "Configure",
                    onAction = {
                        if (state.notificationsSensorEnabled) {
                            onToggleNotificationSensor(false)
                        } else {
                            onOpenNotificationListenerSettings()
                            onToggleNotificationSensor(true)
                        }
                    },
                )

                Spacer(Modifier.height(10.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    D3PrimaryButton(
                        text = "Collect Telemetry",
                        icon = Icons.Rounded.Refresh,
                        onClick = onPollNow,
                        modifier = Modifier.weight(1f),
                    )
                    D3SecondaryButton(
                        text = "Test Alert",
                        icon = Icons.Rounded.Notifications,
                        onClick = onSendTestNotification,
                    )
                    D3SecondaryButton(
                        text = "Verify",
                        icon = Icons.Rounded.VerifiedUser,
                        onClick = onVerifySensors,
                    )
                }
            }
        }

        item {
            D3SectionHeader(
                title = "Sensor Health",
                subtitle = "Real permission & query state per sensor",
            )
        }

        if (state.sensorHealth.isEmpty()) {
            item {
                D3EmptyState(
                    icon = Icons.Rounded.Security,
                    title = "No Sensor Reports Yet",
                    subtitle = "Tap Verify to probe Stock Android sensors on this device.",
                )
            }
        } else {
            items(state.sensorHealth, key = { it.sensorId }) { sensor ->
                SensorHealthCard(sensor = sensor)
            }
        }

        item {
            D3GlassCard {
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
                            imageVector = Icons.Rounded.VpnKey,
                            contentDescription = null,
                            tint = D3Colors.AccentSecondary,
                            modifier = Modifier.size(20.dp),
                        )
                        Text(
                            text = "Network Activity Summary",
                            style = MaterialTheme.typography.titleMedium,
                            color = D3Colors.TextPrimary,
                        )
                    }
                    D3StatusChip(
                        text = "DNS MONITORING",
                        color = D3Colors.AccentSecondary,
                    )
                }
                Spacer(Modifier.height(8.dp))
                if (networkLogs.isEmpty()) {
                    Text(
                        text = "No DNS or VPN flow events captured yet. Stock Android VPN provides DNS query metadata only when active.",
                        style = MaterialTheme.typography.bodySmall,
                        color = D3Colors.TextMuted,
                    )
                } else {
                    Text(
                        text = "Captured ${networkLogs.size} DNS/flow events. Latest destination: ${networkLogs.first().destinationHost ?: "Unknown"}",
                        style = MaterialTheme.typography.bodySmall,
                        color = D3Colors.TextSecondary,
                    )
                }
            }
        }
    }
}

@Composable
private fun WizardStepRow(
    step: String,
    title: String,
    done: Boolean,
    actionLabel: String,
    onAction: () -> Unit,
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 5.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Row(
            modifier = Modifier.weight(1f),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            if (done) {
                Icon(
                    imageVector = Icons.Rounded.CheckCircle,
                    contentDescription = "Completed",
                    tint = D3Colors.Success,
                    modifier = Modifier.size(20.dp),
                )
            } else {
                Box(
                    modifier = Modifier
                        .size(20.dp)
                        .clip(CircleShape)
                        .background(D3Colors.SurfaceHighlight),
                    contentAlignment = Alignment.Center,
                ) {
                    Text(
                        text = step,
                        style = MaterialTheme.typography.labelSmall,
                        color = D3Colors.TextSecondary,
                    )
                }
            }
            Text(
                text = title,
                style = MaterialTheme.typography.bodyMedium,
                color = D3Colors.TextPrimary,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        }
        D3SecondaryButton(
            text = actionLabel,
            onClick = onAction,
            enabled = !done || actionLabel == "Disable",
        )
    }
}

@Composable
private fun SensorHealthCard(sensor: SensorHealthReport) {
    val color = statusColorForSensor(sensor.status)
    D3GlassCard {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(
                text = sensor.displayName,
                style = MaterialTheme.typography.titleSmall,
                color = D3Colors.TextPrimary,
                modifier = Modifier.weight(1f),
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            Spacer(Modifier.width(8.dp))
            D3StatusChip(
                text = sensor.status.name.replace('_', ' '),
                color = color,
            )
        }
        Spacer(Modifier.height(6.dp))
        Text(
            text = sensor.detail,
            style = MaterialTheme.typography.bodySmall,
            color = D3Colors.TextSecondary,
        )
        Spacer(Modifier.height(4.dp))
        Text(
            text = "Checked: ${formatTimeShort(sensor.checkedAtMs)}",
            style = MaterialTheme.typography.labelSmall,
            color = D3Colors.TextMuted,
        )
    }
}

@Preview(showBackground = true, backgroundColor = 0xFF100A07)
@Composable
private fun HomeScreenPreview() {
    D3c0ixTheme {
        HomeScreen(
            state = GuardUiState(
                backendProfile = BackendProfile.USB_ADB_REVERSE,
                sensorHealth = listOf(
                    SensorHealthReport("app_inventory", "Application Inventory", SensorHealthStatus.ACTIVE, "142 packages visible"),
                    SensorHealthReport("network_vpn_dns", "VPN DNS Monitor", SensorHealthStatus.PERMISSION_REQUIRED, "Consent needed"),
                ),
            ),
            historyFeed = emptyList(),
            monitoringEvents = emptyList(),
            onNavigateTab = {},
            onUrlInputChange = {},
            onTriageUrl = {},
            onSendLinkToDecoyTwin = {},
            onPickApk = {},
            onRefreshSensors = {},
        )
    }
}
