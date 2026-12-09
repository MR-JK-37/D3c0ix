package com.d3c0ix.guard

import android.Manifest
import android.app.Activity
import android.content.Intent
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.toArgb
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
import com.d3c0ix.guard.network.BackendValidationResult
import com.d3c0ix.guard.privilege.PrivilegeManager
import com.d3c0ix.guard.ui.GuardTab
import com.d3c0ix.guard.ui.GuardUiState
import com.d3c0ix.guard.ui.GuardViewModel
import com.d3c0ix.guard.ui.components.FloatingNavDock
import com.d3c0ix.guard.ui.components.PrimaryNavDestination
import com.d3c0ix.guard.ui.screens.DecoyTwinScreen
import com.d3c0ix.guard.ui.screens.DeviceLogsScreen
import com.d3c0ix.guard.ui.screens.DiagnosticsScreen
import com.d3c0ix.guard.ui.screens.HomeScreen
import com.d3c0ix.guard.ui.screens.IncidentsScreen
import com.d3c0ix.guard.ui.screens.MonitorScreen
import com.d3c0ix.guard.ui.screens.MoreMenuScreen
import com.d3c0ix.guard.ui.screens.PrivilegeAndLimitsScreen
import com.d3c0ix.guard.ui.screens.ScanDetailScreen
import com.d3c0ix.guard.ui.theme.D3Colors
import com.d3c0ix.guard.ui.theme.D3c0ixTheme

class MainActivity : ComponentActivity() {
    private val viewModel: GuardViewModel by viewModels()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge(
            statusBarStyle = SystemBarStyle.dark(D3Colors.Background.toArgb()),
            navigationBarStyle = SystemBarStyle.dark(D3Colors.Background.toArgb()),
        )
        handleIncomingIntent(intent)
        setContent {
            D3c0ixTheme {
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

@Composable
fun GuardApp(
    uiState: GuardUiState,
    history: List<ScanHistoryEntity>,
    monitoringEvents: List<MonitoringEventEntity>,
    viewModel: GuardViewModel,
) {
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    var showMoreMenu by remember { mutableStateOf(false) }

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
        if (result.resultCode == Activity.RESULT_OK) {
            context.startForegroundService(Intent(context, D3c0ixVpnService::class.java))
        }
        viewModel.refreshSensorHealth()
    }

    if (uiState.showConsentDialog && uiState.pendingConsent != null) {
        val pending = uiState.pendingConsent
        AlertDialog(
            onDismissRequest = viewModel::dismissConsentDialog,
            containerColor = D3Colors.SurfaceElevated,
            titleContentColor = D3Colors.TextPrimary,
            textContentColor = D3Colors.TextSecondary,
            shape = RoundedCornerShape(24.dp),
            title = {
                Text(
                    text = "Per-File Upload Consent",
                    style = MaterialTheme.typography.titleLarge,
                )
            },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text("File: ${pending.filename}", fontWeight = FontWeight.SemiBold, color = D3Colors.TextPrimary)
                    Text("Size: ${pending.sizeBytes} bytes")
                    Text("SHA-256: ${pending.sha256}", fontFamily = FontFamily.Monospace)
                    Text("Destination: ${uiState.backendUrl}/apks/upload")
                    Text("Scope: Isolated static AXML/DEX analysis; dynamic sandbox only when available.")
                    Text("Retention: Stored in quarantined backend storage; you may request deletion.")
                }
            },
            confirmButton = {
                Button(
                    onClick = viewModel::confirmAndUploadPendingApk,
                    colors = ButtonDefaults.buttonColors(
                        containerColor = D3Colors.AccentPrimary,
                        contentColor = D3Colors.Background,
                    ),
                ) {
                    Text("Consent & Upload")
                }
            },
            dismissButton = {
                TextButton(onClick = viewModel::dismissConsentDialog) {
                    Text("Cancel", color = D3Colors.TextSecondary)
                }
            },
        )
    }

    val activePrimary = when {
        showMoreMenu -> PrimaryNavDestination.MORE
        uiState.activeTab == GuardTab.HOME -> PrimaryNavDestination.HOME
        uiState.activeTab == GuardTab.SENSORS || uiState.activeTab == GuardTab.DEVICE_LOGS -> PrimaryNavDestination.MONITOR
        uiState.activeTab == GuardTab.DECOY_TWIN -> PrimaryNavDestination.DECOY_TWIN
        uiState.activeTab == GuardTab.SCAN_HISTORY || uiState.activeTab == GuardTab.DETAIL -> PrimaryNavDestination.INCIDENTS
        else -> PrimaryNavDestination.MORE
    }

    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(
                Brush.verticalGradient(
                    colors = listOf(
                        D3Colors.Background,
                        Color(0xFF160D09),
                        D3Colors.Background,
                    ),
                ),
            )
            .statusBarsPadding(),
    ) {
        if (showMoreMenu) {
            MoreMenuScreen(
                state = uiState,
                onNavigateTab = { tab ->
                    showMoreMenu = false
                    viewModel.selectTab(tab)
                },
                onToggleCloudSync = viewModel::setCloudSyncEnabled,
            )
        } else {
            when (uiState.activeTab) {
                GuardTab.HOME -> HomeScreen(
                    state = uiState,
                    historyFeed = history,
                    monitoringEvents = monitoringEvents,
                    onNavigateTab = { tab ->
                        showMoreMenu = false
                        viewModel.selectTab(tab)
                    },
                    onUrlInputChange = viewModel::updateUrlInput,
                    onTriageUrl = viewModel::triageUrl,
                    onSendLinkToDecoyTwin = viewModel::sendLinkToDecoyTwin,
                    onPickApk = { apkPicker.launch(arrayOf("application/vnd.android.package-archive", "*/*")) },
                    onRefreshSensors = viewModel::refreshSensorHealth,
                )

                GuardTab.SENSORS -> MonitorScreen(
                    state = uiState,
                    monitoringEvents = monitoringEvents,
                    onAcceptDisclosure = viewModel::acceptMonitoringDisclosure,
                    onRequestNotificationsPermission = {
                        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                            notifPermLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
                        } else {
                            viewModel.refreshSensorHealth()
                        }
                    },
                    onOpenUsageAccessSettings = {
                        context.startActivity(Intent(Settings.ACTION_USAGE_ACCESS_SETTINGS))
                    },
                    onStartVpnMonitoring = {
                        val prep = VpnService.prepare(context)
                        if (prep != null) {
                            vpnConsentLauncher.launch(prep)
                        } else {
                            context.startForegroundService(Intent(context, D3c0ixVpnService::class.java))
                            viewModel.refreshSensorHealth()
                        }
                    },
                    onOpenNotificationListenerSettings = {
                        context.startActivity(Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS))
                    },
                    onToggleNotificationSensor = viewModel::setNotificationSensorEnabled,
                    onPollNow = viewModel::runSensorPollNow,
                    onVerifySensors = viewModel::refreshSensorHealth,
                )

                GuardTab.DEVICE_LOGS -> DeviceLogsScreen(
                    monitoringEvents = monitoringEvents,
                    onRefreshLogs = viewModel::runSensorPollNow,
                )

                GuardTab.DECOY_TWIN -> DecoyTwinScreen(
                    state = uiState,
                    onRefreshDecoyTwin = viewModel::refreshDecoyTwinStatus,
                    onSendLinkToDecoyTwin = viewModel::sendLinkToDecoyTwin,
                    onUrlInputChange = viewModel::updateUrlInput,
                )

                GuardTab.SCAN_HISTORY -> IncidentsScreen(
                    historyFeed = history,
                    onSelectScan = viewModel::selectHistoryItem,
                    onPickApk = { apkPicker.launch(arrayOf("application/vnd.android.package-archive", "*/*")) },
                )

                GuardTab.DETAIL -> ScanDetailScreen(
                    result = uiState.selectedResult,
                    pendingConsentAvailable = uiState.pendingConsent != null,
                    backendValid = uiState.backendValidation is BackendValidationResult.Valid,
                    onBack = { viewModel.selectTab(GuardTab.SCAN_HISTORY) },
                    onRequestConsentUpload = viewModel::requestApkConsentDialog,
                    onGuidedUninstall = { pkg ->
                        if (PrivilegeManager.isTargetPackageAllowed(pkg)) {
                            val del = Intent(Intent.ACTION_DELETE, Uri.parse("package:$pkg"))
                            context.startActivity(del)
                        } else {
                            Toast.makeText(
                                context,
                                "Blocked: '$pkg' is not a valid non-protected package name.",
                                Toast.LENGTH_LONG,
                            ).show()
                        }
                    },
                )

                GuardTab.DIAGNOSTICS -> DiagnosticsScreen(
                    state = uiState,
                    onBack = { showMoreMenu = true },
                    onSelectProfile = viewModel::selectProfile,
                    onUpdateBackendUrl = viewModel::updateBackendUrl,
                    onRunDiagnostics = viewModel::runDiagnostics,
                )

                GuardTab.PRIVILEGE_AND_LIMITS -> PrivilegeAndLimitsScreen(
                    tiers = remember(context) { PrivilegeManager.probeTiers(context) },
                    onBack = { showMoreMenu = true },
                )
            }
        }

        FloatingNavDock(
            selected = activePrimary,
            onSelect = { dest ->
                when (dest) {
                    PrimaryNavDestination.HOME -> {
                        showMoreMenu = false
                        viewModel.selectTab(GuardTab.HOME)
                    }
                    PrimaryNavDestination.MONITOR -> {
                        showMoreMenu = false
                        viewModel.selectTab(GuardTab.SENSORS)
                    }
                    PrimaryNavDestination.DECOY_TWIN -> {
                        showMoreMenu = false
                        viewModel.selectTab(GuardTab.DECOY_TWIN)
                    }
                    PrimaryNavDestination.INCIDENTS -> {
                        showMoreMenu = false
                        viewModel.selectTab(GuardTab.SCAN_HISTORY)
                    }
                    PrimaryNavDestination.MORE -> {
                        showMoreMenu = true
                    }
                }
            },
            modifier = Modifier.align(Alignment.BottomCenter),
        )
    }
}
