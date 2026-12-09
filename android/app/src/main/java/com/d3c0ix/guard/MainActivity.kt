package com.d3c0ix.guard

import android.Manifest
import android.content.Intent
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.ScrollableTabRow
import androidx.compose.material3.Tab
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.d3c0ix.guard.data.ScanHistoryEntity
import com.d3c0ix.guard.monitoring.persistence.MonitoringEventEntity
import com.d3c0ix.guard.monitoring.services.D3c0ixVpnService
import com.d3c0ix.guard.network.BackendProfile
import com.d3c0ix.guard.network.BackendValidationResult
import com.d3c0ix.guard.network.CloudHashLookup
import com.d3c0ix.guard.privilege.PrivilegeManager
import com.d3c0ix.guard.triage.TriageResult
import com.d3c0ix.guard.triage.TriageVerdict
import com.d3c0ix.guard.ui.GuardTab
import com.d3c0ix.guard.ui.GuardUiState
import com.d3c0ix.guard.ui.GuardViewModel

class MainActivity : ComponentActivity() {
    private val viewModel: GuardViewModel by viewModels()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        handleIncomingIntent(intent)
        setContent {
            MaterialTheme(colorScheme = darkColorScheme()) {
                val uiState by viewModel.state.collectAsStateWithLifecycle()
                val history by viewModel.historyFeed.collectAsStateWithLifecycle()
                val monitoringEvents by viewModel.monitoringEvents.collectAsStateWithLifecycle()
                GuardApp(
                    uiState = uiState,
                    history = history,
                    monitoringEvents = monitoringEvents,
                    viewModel = viewModel,
                )
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handleIncomingIntent(intent)
    }

    private fun handleIncomingIntent(intent: Intent?) {
        if (intent == null) return
        when (intent.action) {
            Intent.ACTION_VIEW -> {
                intent.dataString?.let { viewModel.triageUrl(it) }
            }
            Intent.ACTION_SEND -> {
                val text = intent.getStringExtra(Intent.EXTRA_TEXT)
                if (!text.isNullOrBlank() && (text.startsWith("http://") || text.startsWith("https://"))) {
                    viewModel.triageUrl(text)
                }
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun GuardApp(
    uiState: GuardUiState,
    history: List<ScanHistoryEntity>,
    monitoringEvents: List<MonitoringEventEntity>,
    viewModel: GuardViewModel,
) {
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    DisposableEffect(lifecycleOwner) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_RESUME) {
                viewModel.refreshSensorHealth()
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
    }
    val apkPicker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri: Uri? ->
        if (uri != null) {
            val bytes = context.contentResolver.openInputStream(uri)?.use { it.readBytes() }
            if (bytes != null) {
                viewModel.triageApkBytes(uri.lastPathSegment ?: "selected.apk", bytes)
            }
        }
    }
    val notifPermLauncher = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) {
        viewModel.refreshSensorHealth()
    }
    val vpnConsentLauncher = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
        if (result.resultCode == android.app.Activity.RESULT_OK) {
            context.startForegroundService(Intent(context, D3c0ixVpnService::class.java))
        }
        viewModel.refreshSensorHealth()
    }

    if (uiState.showConsentDialog && uiState.pendingConsent != null) {
        val pending = uiState.pendingConsent
        AlertDialog(
            onDismissRequest = viewModel::dismissConsentDialog,
            title = { Text("Per-File Upload Consent") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text("File: ${pending.filename}", fontWeight = FontWeight.SemiBold)
                    Text("Size: ${pending.sizeBytes} bytes")
                    Text("SHA-256: ${pending.sha256}", fontFamily = FontFamily.Monospace)
                    Text("Destination: ${uiState.backendUrl}/apks/upload")
                    Text("Scope: Isolated static AXML/DEX analysis; dynamic sandbox only when available.")
                    Text("Retention: Stored in encrypted/quarantined backend storage; you may request deletion.")
                }
            },
            confirmButton = {
                Button(onClick = viewModel::confirmAndUploadPendingApk) {
                    Text("Consent & Upload")
                }
            },
            dismissButton = {
                TextButton(onClick = viewModel::dismissConsentDialog) {
                    Text("Cancel")
                }
            },
        )
    }

    Scaffold(
        topBar = {
            Column {
                TopAppBar(title = { Text("D3c0ix Guard") })
                ScrollableTabRow(selectedTabIndex = uiState.activeTab.ordinal) {
                    GuardTab.entries.forEach { tab ->
                        Tab(
                            selected = uiState.activeTab == tab,
                            onClick = { viewModel.selectTab(tab) },
                            text = { Text(tab.name.replace('_', ' ')) },
                        )
                    }
                }
            }
        },
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .padding(16.dp),
        ) {
            Text(
                text = uiState.statusMessage,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.primary,
            )
            Spacer(modifier = Modifier.height(12.dp))

            when (uiState.activeTab) {
                GuardTab.HOME -> HomeScreen(
                    uiState = uiState,
                    onProfileSelect = viewModel::selectProfile,
                    onUrlChange = viewModel::updateUrlInput,
                    onBackendChange = viewModel::updateBackendUrl,
                    onToggleCloudSync = { viewModel.setCloudSyncEnabled(!uiState.cloudSyncEnabled) },
                    onInspectUrl = { viewModel.triageUrl(uiState.urlInput) },
                    onPickApk = { apkPicker.launch(arrayOf("application/vnd.android.package-archive", "*/*")) },
                )
                GuardTab.SENSORS -> SensorsScreen(
                    uiState = uiState,
                    onAcceptDisclosure = viewModel::acceptMonitoringDisclosure,
                    onRequestNotifPerm = {
                        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                            notifPermLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
                        }
                    },
                    onOpenUsageSettings = {
                        context.startActivity(Intent(Settings.ACTION_USAGE_ACCESS_SETTINGS))
                    },
                    onStartVpn = {
                        val prep = VpnService.prepare(context)
                        if (prep != null) {
                            vpnConsentLauncher.launch(prep)
                        } else {
                            context.startForegroundService(Intent(context, D3c0ixVpnService::class.java))
                            viewModel.refreshSensorHealth()
                        }
                    },
                    onStopVpn = {
                        context.startService(
                            Intent(context, D3c0ixVpnService::class.java).setAction(D3c0ixVpnService.ACTION_STOP)
                        )
                        viewModel.refreshSensorHealth()
                    },
                    onOpenNotifListenerSettings = {
                        context.startActivity(Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS))
                    },
                    onToggleNotifSensor = { viewModel.setNotificationSensorEnabled(!uiState.notificationsSensorEnabled) },
                    onPollNow = viewModel::runSensorPollNow,
                    onRefreshHealth = viewModel::refreshSensorHealth,
                )
                GuardTab.DEVICE_LOGS -> DeviceLiveLogsScreen(monitoringEvents = monitoringEvents)
                GuardTab.SCAN_HISTORY -> FeedScreen(
                    items = history,
                    onSelect = viewModel::selectHistoryItem,
                )
                GuardTab.DECOY_TWIN -> DecoyTwinScreen(
                    uiState = uiState,
                    onRefreshDecoyStatus = viewModel::refreshDecoyTwinStatus,
                )
                GuardTab.DETAIL -> DetailScreen(
                    result = uiState.selectedResult,
                    hashLookup = uiState.hashLookup,
                    backendValid = uiState.backendValidation is BackendValidationResult.Valid,
                    onRedirectLink = { url -> viewModel.sendLinkToDecoyTwin(url) },
                    onRequestConsentUpload = viewModel::requestApkConsentDialog,
                )
                GuardTab.DIAGNOSTICS -> DiagnosticsScreen(
                    uiState = uiState,
                    onRunDiagnostics = viewModel::runDiagnostics,
                )
                GuardTab.PRIVILEGE_AND_LIMITS -> PrivilegeAndLimitsScreen(
                    selectedPkg = uiState.selectedResult?.targetLabel,
                    onGuidedUninstall = { pkg ->
                        if (!PrivilegeManager.isTargetPackageAllowed(pkg)) {
                            Toast.makeText(context, "Refused: protected or invalid package", Toast.LENGTH_SHORT).show()
                        } else {
                            val installed = runCatching {
                                context.packageManager.getPackageInfo(pkg, 0)
                                true
                            }.getOrDefault(false)
                            if (!installed) {
                                Toast.makeText(context, "Package $pkg is not installed on this device", Toast.LENGTH_SHORT).show()
                            } else {
                                context.startActivity(Intent(Intent.ACTION_DELETE, Uri.parse("package:$pkg")))
                            }
                        }
                    },
                )
            }
        }
    }
}

@Composable
private fun HomeScreen(
    uiState: GuardUiState,
    onProfileSelect: (BackendProfile) -> Unit,
    onUrlChange: (String) -> Unit,
    onBackendChange: (String) -> Unit,
    onToggleCloudSync: () -> Unit,
    onInspectUrl: () -> Unit,
    onPickApk: () -> Unit,
) {
    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
        Text("Backend Profile:", fontWeight = FontWeight.SemiBold)
        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            BackendProfile.entries.take(2).forEach { p ->
                OutlinedButton(onClick = { onProfileSelect(p) }) {
                    Text(if (p == uiState.backendProfile) "✓ ${p.name}" else p.name)
                }
            }
        }
        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            BackendProfile.entries.drop(2).forEach { p ->
                OutlinedButton(onClick = { onProfileSelect(p) }) {
                    Text(if (p == uiState.backendProfile) "✓ ${p.name}" else p.name)
                }
            }
        }
        OutlinedTextField(
            value = uiState.backendUrl,
            onValueChange = onBackendChange,
            label = { Text("Decoy Twin API URL (${uiState.backendProfile.label})") },
            isError = uiState.backendValidation is BackendValidationResult.Invalid,
            modifier = Modifier.fillMaxWidth(),
            singleLine = true,
        )
        if (uiState.backendValidation is BackendValidationResult.Invalid) {
            Text(
                text = "${uiState.backendValidation.errorCode}: ${uiState.backendValidation.reason}",
                color = MaterialTheme.colorScheme.error,
                style = MaterialTheme.typography.bodySmall,
            )
        }
        OutlinedTextField(
            value = uiState.urlInput,
            onValueChange = onUrlChange,
            label = { Text("Check suspicious URL (local offline triage first)") },
            modifier = Modifier.fillMaxWidth(),
            singleLine = true,
        )
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Button(onClick = onInspectUrl, enabled = !uiState.isBusy) {
                Text("Triage URL")
            }
            OutlinedButton(onClick = onPickApk, enabled = !uiState.isBusy) {
                Text("Scan Local APK")
            }
        }
        OutlinedButton(onClick = onToggleCloudSync) {
            Text(
                if (uiState.cloudSyncEnabled) {
                    "Cloud Telemetry Sync: ON (Metadata Only)"
                } else {
                    "Cloud Telemetry Sync: OFF (Local Only)"
                }
            )
        }
    }
}

@Composable
private fun FeedScreen(items: List<ScanHistoryEntity>, onSelect: (ScanHistoryEntity) -> Unit) {
    if (items.isEmpty()) {
        Text("No URL or APK scans recorded in Room history yet.")
        return
    }
    LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        items(items, key = { it.scanId }) { item ->
            Card(
                modifier = Modifier
                    .fillMaxWidth()
                    .clickable { onSelect(item) },
            ) {
                Column(modifier = Modifier.padding(12.dp)) {
                    Text(
                        "${item.localVerdict} (${item.riskScore}/100) — ${item.targetType.uppercase()}",
                        fontWeight = FontWeight.Bold,
                    )
                    Text(item.target, fontFamily = FontFamily.Monospace)
                    Text("Status: ${item.status}", style = MaterialTheme.typography.bodySmall)
                }
            }
        }
    }
}

@Composable
private fun DetailScreen(
    result: TriageResult?,
    hashLookup: CloudHashLookup?,
    backendValid: Boolean,
    onRedirectLink: (String) -> Unit,
    onRequestConsentUpload: () -> Unit,
) {
    if (result == null) {
        Text("Run a URL or APK scan first.")
        return
    }
    val tint = when (result.verdict) {
        TriageVerdict.MALICIOUS_CONFIRMED, TriageVerdict.HIGH_RISK -> Color(0xFF7F1D1D)
        TriageVerdict.SUSPICIOUS, TriageVerdict.UNKNOWN_REVIEW -> Color(0xFF78350F)
        TriageVerdict.LOW_RISK, TriageVerdict.BENIGN_WITH_EVIDENCE -> Color(0xFF14532D)
    }
    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
        Card(colors = CardDefaults.cardColors(containerColor = tint), modifier = Modifier.fillMaxWidth()) {
            Column(modifier = Modifier.padding(12.dp)) {
                Text("${result.verdict} — Score ${result.riskScore}/100", fontWeight = FontWeight.Bold)
                val confStr = result.confidence?.let { "%.2f".format(it) } ?: "uncalibrated"
                Text("Confidence: $confStr | ${result.durationMs} ms")
                Text(result.targetLabel, fontFamily = FontFamily.Monospace)
            }
        }
        Text("Local Evidence:", fontWeight = FontWeight.SemiBold)
        result.evidence.forEach { Text("• $it") }
        if (result.attckTechniques.isNotEmpty()) {
            Text("ATT&CK Mobile:", fontWeight = FontWeight.SemiBold)
            result.attckTechniques.forEach { Text("• $it") }
        }
        if (result.targetType == "url") {
            Button(onClick = { onRedirectLink(result.targetLabel) }, enabled = backendValid) {
                Text(if (backendValid) "Open in Cloud Decoy Browser" else "INVALID_BACKEND_URL")
            }
        } else {
            Text("SHA-256: ${result.sha256 ?: "—"}", fontFamily = FontFamily.Monospace)
            Text(
                "Cloud hash status: " + when {
                    !backendValid -> "Offline (INVALID_BACKEND_URL)"
                    hashLookup == null -> "Checking..."
                    hashLookup.known -> "Known (${hashLookup.latestStatus ?: "recorded"})"
                    else -> "Unknown"
                }
            )
            Button(onClick = onRequestConsentUpload, enabled = backendValid) {
                Text(if (backendValid) "Review Consent & Upload APK" else "INVALID_BACKEND_URL")
            }
        }
    }
}

@Composable
private fun DecoyTwinScreen(
    uiState: GuardUiState,
    onRefreshDecoyStatus: () -> Unit,
) {
    val inspection = uiState.cloudLinkInspection
    LazyColumn(verticalArrangement = Arrangement.spacedBy(10.dp)) {
        item {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Cloud Decoy Twin Services", fontWeight = FontWeight.Bold)
                OutlinedButton(onClick = onRefreshDecoyStatus, enabled = !uiState.isBusy) {
                    Text("Refresh")
                }
            }
        }
        if (uiState.decoyServices.isEmpty()) {
            item { Text("No decoy service status loaded yet. Verify backend connection in DIAGNOSTICS.") }
        } else {
            items(uiState.decoyServices) { svc ->
                Card(modifier = Modifier.fillMaxWidth()) {
                    Column(modifier = Modifier.padding(10.dp)) {
                        Text("${svc.service}: ${svc.status} (${svc.eventsProcessed} events)", fontWeight = FontWeight.SemiBold)
                        Text(svc.description, style = MaterialTheme.typography.bodySmall)
                        Text(svc.detail, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)
                    }
                }
            }
        }
        item {
            Text("Isolated Browser Live View", fontWeight = FontWeight.Bold)
        }
        if (inspection == null) {
            item { Text("No active Cloud Decoy Browser session.") }
        } else {
            item {
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text("Session: ${inspection.sessionId}", fontFamily = FontFamily.Monospace)
                    Text("Title: ${inspection.title} | Login form: ${inspection.loginFormDetected}")
                    Text("Honey credential used: ${inspection.honeyUsername ?: "none"}")
                    uiState.liveFrameBitmap?.let { bmp ->
                        Image(
                            bitmap = bmp.asImageBitmap(),
                            contentDescription = "Decoy Twin live browser frame",
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(420.dp)
                                .background(Color.Black),
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun DeviceLiveLogsScreen(monitoringEvents: List<MonitoringEventEntity>) {
    var filter by remember { mutableStateOf("ALL") }
    val filtered = remember(monitoringEvents, filter) {
        when (filter) {
            "APP" -> monitoringEvents.filter { it.eventType.startsWith("APP_INSTALLED") || it.eventType.startsWith("APP_UPDATED") || it.eventType.startsWith("APP_REMOVED") }
            "USAGE" -> monitoringEvents.filter { it.eventType.startsWith("APP_USAGE") }
            "DNS" -> monitoringEvents.filter { it.eventType.contains("DNS") || it.eventType.contains("VPN") }
            "NOTIF" -> monitoringEvents.filter { it.eventType == "NOTIFICATION_SIGNAL" }
            else -> monitoringEvents
        }
    }
    LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        item {
            Text("Device Live Logs (${filtered.size})", fontWeight = FontWeight.Bold)
        }
        item {
            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                listOf("ALL", "APP", "USAGE", "DNS", "NOTIF").forEach { tag ->
                    OutlinedButton(onClick = { filter = tag }) {
                        Text(if (filter == tag) "✓ $tag" else tag)
                    }
                }
            }
        }
        if (filtered.isEmpty()) {
            item { Text("No local device telemetry recorded for '$filter'.") }
        } else {
            items(filtered.take(100), key = { it.eventId }) { ev ->
                Card(modifier = Modifier.fillMaxWidth()) {
                    Column(modifier = Modifier.padding(10.dp)) {
                        Text("${ev.eventType} [${ev.sensorId}] • ${ev.uploadStatus}", fontWeight = FontWeight.SemiBold)
                        Text(
                            listOfNotNull(ev.sourcePackage, ev.destinationHost, ev.destinationIp).joinToString(" -> "),
                            fontFamily = FontFamily.Monospace,
                        )
                        if (ev.sanitisedMetadata.isNotBlank()) {
                            Text(ev.sanitisedMetadata, style = MaterialTheme.typography.bodySmall)
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun DiagnosticsScreen(
    uiState: GuardUiState,
    onRunDiagnostics: () -> Unit,
) {
    val diag = uiState.diagnostic
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Text("Backend Connection Diagnostics", fontWeight = FontWeight.Bold)
        Text("Profile: ${uiState.backendProfile.label}")
        Text("Base URL: ${uiState.backendUrl}", fontFamily = FontFamily.Monospace)
        Button(onClick = onRunDiagnostics, enabled = !uiState.isBusy) {
            Text("Test /health Connection")
        }
        if (diag != null) {
            Text("Reachable: ${diag.reachable}")
            Text("TLS Active: ${diag.tlsActive}")
            Text("Error Category: ${diag.errorCategory}")
            Text("Detail: ${diag.detail}")
        }
    }
}

@Composable
private fun PrivilegeAndLimitsScreen(
    selectedPkg: String?,
    onGuidedUninstall: (String) -> Unit,
) {
    val context = LocalContext.current
    val probes = PrivilegeManager.probeTiers(context)
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Text("Device Privilege Status & Honest Limits", fontWeight = FontWeight.Bold)
        probes.forEach { p ->
            Text("• Tier ${p.tier.level}: ${if (p.available) "AVAILABLE" else "UNAVAILABLE"} — ${p.detail}")
        }
        Text("Stock Android cannot silently uninstall or migrate another app's running process; samples are analysed in the isolated cloud Decoy Twin.")
        if (!selectedPkg.isNullOrBlank() && !selectedPkg.startsWith("http")) {
            Button(onClick = { onGuidedUninstall(selectedPkg) }) {
                Text("Guided Uninstall ($selectedPkg)")
            }
        }
    }
}

@Composable
private fun SensorsScreen(
    uiState: GuardUiState,
    onAcceptDisclosure: () -> Unit,
    onRequestNotifPerm: () -> Unit,
    onOpenUsageSettings: () -> Unit,
    onStartVpn: () -> Unit,
    onStopVpn: () -> Unit,
    onOpenNotifListenerSettings: () -> Unit,
    onToggleNotifSensor: () -> Unit,
    onPollNow: () -> Unit,
    onRefreshHealth: () -> Unit,
) {
    LazyColumn(verticalArrangement = Arrangement.spacedBy(10.dp)) {
        item {
            Text("D3c0ix Protection Setup Wizard & Sensor Health", fontWeight = FontWeight.Bold)
        }
        if (!uiState.disclosureAccepted) {
            item {
                Card(modifier = Modifier.fillMaxWidth()) {
                    Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Text("Step 1: Monitoring Disclosure", fontWeight = FontWeight.Bold)
                        Text("D3c0ix monitors only supported stock Android signals: app inventory, package changes, incremental usage transitions, optional metadata-only notifications, and local DNS queries via VPN (no TLS decryption).")
                        Text("Raw telemetry stays local by default; APKs require per-file consent.")
                        Button(onClick = onAcceptDisclosure) {
                            Text("Accept Monitoring Disclosure")
                        }
                    }
                }
            }
        }
        item {
            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                OutlinedButton(onClick = onRequestNotifPerm) { Text("Step 2: Alerts") }
                OutlinedButton(onClick = onOpenUsageSettings) { Text("Step 3: Usage") }
            }
        }
        item {
            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                Button(onClick = onStartVpn, enabled = uiState.disclosureAccepted) { Text("Step 4: Start VPN DNS") }
                OutlinedButton(onClick = onStopVpn) { Text("Stop VPN") }
            }
        }
        item {
            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                OutlinedButton(onClick = onOpenNotifListenerSettings) { Text("Step 5: Notif Listener") }
                OutlinedButton(onClick = onToggleNotifSensor) {
                    Text(if (uiState.notificationsSensorEnabled) "Disable Notif Meta" else "Enable Notif Meta")
                }
            }
        }
        item {
            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                Button(onClick = onPollNow, enabled = uiState.disclosureAccepted) { Text("Collect Telemetry Now") }
                OutlinedButton(onClick = onRefreshHealth) { Text("Re-Verify") }
            }
        }
        items(uiState.sensorHealth) { report ->
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(10.dp)) {
                    Text("${report.displayName}: ${report.status}", fontWeight = FontWeight.SemiBold)
                    Text(report.detail, style = MaterialTheme.typography.bodySmall)
                }
            }
        }
    }
}
