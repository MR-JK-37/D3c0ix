package com.d3c0ix.guard.ui.screens

import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.ArrowBack
import androidx.compose.material.icons.rounded.ChevronRight
import androidx.compose.material.icons.rounded.CloudSync
import androidx.compose.material.icons.rounded.History
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.MonitorHeart
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material.icons.rounded.VerifiedUser
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.tooling.preview.Preview
import androidx.compose.ui.unit.dp
import com.d3c0ix.guard.network.BackendProfile
import com.d3c0ix.guard.network.BackendValidationResult
import com.d3c0ix.guard.privilege.TierProbeResult
import com.d3c0ix.guard.ui.GuardTab
import com.d3c0ix.guard.ui.GuardUiState
import com.d3c0ix.guard.ui.components.D3CircularIconButton
import com.d3c0ix.guard.ui.components.D3GlassCard
import com.d3c0ix.guard.ui.components.D3PrimaryButton
import com.d3c0ix.guard.ui.components.D3SectionHeader
import com.d3c0ix.guard.ui.components.D3StatusChip
import com.d3c0ix.guard.ui.theme.D3Colors
import com.d3c0ix.guard.ui.theme.D3c0ixTheme

@Composable
fun MoreMenuScreen(
    state: GuardUiState,
    onNavigateTab: (GuardTab) -> Unit,
    onToggleCloudSync: (Boolean) -> Unit,
) {
    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 12.dp, bottom = 104.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        item {
            D3SectionHeader(
                title = "More & Settings",
                subtitle = "Backend profiles, diagnostics, privileges & privacy",
            )
        }

        item {
            MoreNavRow(
                icon = Icons.Rounded.MonitorHeart,
                title = "Backend & Diagnostics",
                subtitle = "${state.backendProfile.label} • ${state.backendUrl.ifBlank { "Not configured" }}",
                onClick = { onNavigateTab(GuardTab.DIAGNOSTICS) },
            )
        }

        item {
            MoreNavRow(
                icon = Icons.Rounded.Security,
                title = "Privilege Tiers & Honest Limits",
                subtitle = "Tier 0–3 capability probes & stock Android boundaries",
                onClick = { onNavigateTab(GuardTab.PRIVILEGE_AND_LIMITS) },
            )
        }

        item {
            MoreNavRow(
                icon = Icons.Rounded.History,
                title = "Scan History",
                subtitle = "Manual URL & APK inspection records",
                onClick = { onNavigateTab(GuardTab.SCAN_HISTORY) },
            )
        }

        item {
            MoreNavRow(
                icon = Icons.Rounded.VerifiedUser,
                title = "Sensors & Setup Wizard",
                subtitle = "Usage Access, VPN DNS, Notification metadata",
                onClick = { onNavigateTab(GuardTab.SENSORS) },
            )
        }

        item {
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
                            imageVector = Icons.Rounded.CloudSync,
                            contentDescription = null,
                            tint = D3Colors.AccentSecondary,
                            modifier = Modifier.size(22.dp),
                        )
                        Column {
                            Text(
                                text = "Authorised Cloud Telemetry Sync",
                                style = MaterialTheme.typography.titleSmall,
                                color = D3Colors.TextPrimary,
                            )
                            Text(
                                text = "Sanitised metadata only; off by default until enabled.",
                                style = MaterialTheme.typography.bodySmall,
                                color = D3Colors.TextSecondary,
                            )
                        }
                    }
                    Switch(
                        checked = state.cloudSyncEnabled,
                        onCheckedChange = onToggleCloudSync,
                        colors = SwitchDefaults.colors(
                            checkedThumbColor = D3Colors.Background,
                            checkedTrackColor = D3Colors.AccentPrimary,
                            uncheckedThumbColor = D3Colors.TextMuted,
                            uncheckedTrackColor = D3Colors.SurfaceHighlight,
                        ),
                    )
                }
            }
        }

        item {
            D3GlassCard {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    Icon(
                        imageVector = Icons.Rounded.Lock,
                        contentDescription = null,
                        tint = D3Colors.Success,
                        modifier = Modifier.size(20.dp),
                    )
                    Column {
                        Text(
                            text = "Privacy & Data Retention",
                            style = MaterialTheme.typography.titleSmall,
                            color = D3Colors.TextPrimary,
                        )
                        Spacer(Modifier.height(4.dp))
                        Text(
                            text = "No keylogging, SMS body reading, or silent APK uploads. Every APK upload requires explicit per-file SHA-256 consent.",
                            style = MaterialTheme.typography.bodySmall,
                            color = D3Colors.TextSecondary,
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun MoreNavRow(
    icon: ImageVector,
    title: String,
    subtitle: String,
    onClick: () -> Unit,
) {
    D3GlassCard(modifier = Modifier.clickable(onClick = onClick)) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Row(
                modifier = Modifier.weight(1f),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Icon(
                    imageVector = icon,
                    contentDescription = null,
                    tint = D3Colors.AccentSecondary,
                    modifier = Modifier.size(22.dp),
                )
                Column {
                    Text(
                        text = title,
                        style = MaterialTheme.typography.titleSmall,
                        color = D3Colors.TextPrimary,
                    )
                    Text(
                        text = subtitle,
                        style = MaterialTheme.typography.bodySmall,
                        color = D3Colors.TextSecondary,
                    )
                }
            }
            Icon(
                imageVector = Icons.Rounded.ChevronRight,
                contentDescription = "Open",
                tint = D3Colors.TextMuted,
            )
        }
    }
}

@Composable
fun DiagnosticsScreen(
    state: GuardUiState,
    onBack: () -> Unit,
    onSelectProfile: (BackendProfile) -> Unit,
    onUpdateBackendUrl: (String) -> Unit,
    onRunDiagnostics: () -> Unit,
) {
    val validation = state.backendValidation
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
                        text = "Connection Diagnostics",
                        style = MaterialTheme.typography.headlineSmall,
                        color = D3Colors.TextPrimary,
                    )
                    Text(
                        text = "Configure USB ADB reverse, Emulator, LAN, or HTTPS",
                        style = MaterialTheme.typography.bodySmall,
                        color = D3Colors.TextSecondary,
                    )
                }
            }
        }

        item {
            D3GlassCard {
                Text(
                    text = "Backend Profile",
                    style = MaterialTheme.typography.titleSmall,
                    color = D3Colors.TextPrimary,
                )
                Spacer(Modifier.height(8.dp))
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    BackendProfile.entries.forEach { prof ->
                        FilterChip(
                            selected = state.backendProfile == prof,
                            onClick = { onSelectProfile(prof) },
                            label = { Text(prof.label, style = MaterialTheme.typography.labelMedium) },
                            shape = RoundedCornerShape(50),
                            colors = FilterChipDefaults.filterChipColors(
                                selectedContainerColor = D3Colors.AccentPrimary,
                                selectedLabelColor = D3Colors.Background,
                                containerColor = D3Colors.SurfaceHighlight,
                                labelColor = D3Colors.TextSecondary,
                            ),
                            border = null,
                        )
                    }
                }

                Spacer(Modifier.height(10.dp))
                OutlinedTextField(
                    value = state.backendUrl,
                    onValueChange = onUpdateBackendUrl,
                    label = { Text("Backend Base URL", color = D3Colors.TextSecondary) },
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
                Spacer(Modifier.height(8.dp))
                when (validation) {
                    is BackendValidationResult.Valid -> {
                        D3StatusChip(
                            text = "VALIDATED: ${validation.endpoint.baseUrlString}",
                            color = D3Colors.Success,
                        )
                    }
                    is BackendValidationResult.Invalid -> {
                        Text(
                            text = "${validation.errorCode}: ${validation.reason}",
                            style = MaterialTheme.typography.bodySmall,
                            color = D3Colors.Critical,
                        )
                    }
                }
                Spacer(Modifier.height(12.dp))
                D3PrimaryButton(
                    text = "Run Health Check",
                    icon = Icons.Rounded.Settings,
                    enabled = !state.isBusy && validation is BackendValidationResult.Valid,
                    onClick = onRunDiagnostics,
                    modifier = Modifier.fillMaxWidth(),
                )
            }
        }

        state.diagnostic?.let { diag ->
            item {
                D3GlassCard(highlighted = diag.reachable) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(
                            text = "Last Probe Result",
                            style = MaterialTheme.typography.titleSmall,
                            color = D3Colors.TextPrimary,
                        )
                        D3StatusChip(
                            text = if (diag.reachable) "REACHABLE" else diag.errorCategory,
                            color = if (diag.reachable) D3Colors.Success else D3Colors.Critical,
                        )
                    }
                    Spacer(Modifier.height(8.dp))
                    Text(
                        text = diag.detail,
                        style = MaterialTheme.typography.bodySmall,
                        color = D3Colors.TextSecondary,
                    )
                    Spacer(Modifier.height(4.dp))
                    Text(
                        text = "Target: ${diag.baseUrl} • TLS: ${if (diag.tlsActive) "Active" else "HTTP"} • ${formatTimeShort(diag.checkedAtMs)}",
                        style = MaterialTheme.typography.labelSmall.copy(fontFamily = FontFamily.Monospace),
                        color = D3Colors.TextMuted,
                    )
                }
            }
        }
    }
}

@Composable
fun PrivilegeAndLimitsScreen(
    tiers: List<TierProbeResult>,
    onBack: () -> Unit,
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
                        text = "Privileges & Platform Limits",
                        style = MaterialTheme.typography.headlineSmall,
                        color = D3Colors.TextPrimary,
                    )
                    Text(
                        text = "Honest capabilities on stock Android 16",
                        style = MaterialTheme.typography.bodySmall,
                        color = D3Colors.TextSecondary,
                    )
                }
            }
        }

        items(tiers, key = { it.tier.name }) { probe ->
            D3GlassCard(highlighted = probe.available) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        text = probe.tier.label,
                        style = MaterialTheme.typography.titleSmall,
                        color = D3Colors.TextPrimary,
                        modifier = Modifier.weight(1f),
                    )
                    D3StatusChip(
                        text = if (probe.available) "AVAILABLE" else "UNAVAILABLE",
                        color = if (probe.available) D3Colors.Success else D3Colors.Neutral,
                    )
                }
                Spacer(Modifier.height(6.dp))
                Text(
                    text = probe.detail,
                    style = MaterialTheme.typography.bodySmall,
                    color = D3Colors.TextSecondary,
                )
            }
        }

        item {
            D3GlassCard {
                Text(
                    text = "Stock Android Boundaries",
                    style = MaterialTheme.typography.titleMedium,
                    color = D3Colors.TextPrimary,
                )
                Spacer(Modifier.height(6.dp))
                Text(
                    text = "• Stock Android cannot silently uninstall third-party apps or migrate a live running process into the cloud.\n" +
                        "• APK analysis copies the file to the isolated Cloud Decoy Twin only after explicit per-file user consent.\n" +
                        "• Stock VPN monitoring inspects DNS query metadata locally without proxying all device traffic to a honeypot.",
                    style = MaterialTheme.typography.bodySmall,
                    color = D3Colors.TextSecondary,
                )
            }
        }
    }
}

@Preview(showBackground = true, backgroundColor = 0xFF100A07)
@Composable
private fun DiagnosticsPreview() {
    D3c0ixTheme {
        DiagnosticsScreen(
            state = GuardUiState(),
            onBack = {},
            onSelectProfile = {},
            onUpdateBackendUrl = {},
            onRunDiagnostics = {},
        )
    }
}

