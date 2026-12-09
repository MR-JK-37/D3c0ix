package com.d3c0ix.guard

import android.content.Intent
import android.net.Uri
import android.os.Bundle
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
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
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
                GuardApp(uiState = uiState, viewModel = viewModel)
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
                intent.dataString?.let { viewModel.triageAndRedirectUrl(it) }
            }
            Intent.ACTION_SEND -> {
                val text = intent.getStringExtra(Intent.EXTRA_TEXT)
                if (!text.isNullOrBlank() && (text.startsWith("http://") || text.startsWith("https://"))) {
                    viewModel.triageAndRedirectUrl(text)
                }
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun GuardApp(uiState: GuardUiState, viewModel: GuardViewModel) {
    val context = LocalContext.current
    val apkPicker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri: Uri? ->
        if (uri != null) {
            val bytes = context.contentResolver.openInputStream(uri)?.use { it.readBytes() }
            if (bytes != null) {
                viewModel.triageApkBytes(uri.lastPathSegment ?: "selected.apk", bytes)
            }
        }
    }

    Scaffold(
        topBar = {
            Column {
                TopAppBar(title = { Text("D3c0ix Guard — Tier 0") })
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
                    onUrlChange = viewModel::updateUrlInput,
                    onBackendChange = viewModel::updateBackendUrl,
                    onInspectUrl = { viewModel.triageAndRedirectUrl(uiState.urlInput) },
                    onPickApk = { apkPicker.launch(arrayOf("application/vnd.android.package-archive", "*/*")) },
                )
                GuardTab.FEED -> FeedScreen(
                    items = uiState.feed,
                    onSelect = { res ->
                        viewModel.triageAndRedirectUrl(res.targetLabel)
                    },
                )
                GuardTab.DETAIL -> DetailScreen(
                    result = uiState.selectedResult,
                    hashKnown = uiState.hashKnownInCloud,
                    onRedirectLink = { url -> viewModel.sendLinkToDecoyTwin(url) },
                    onConsentUploadApk = viewModel::uploadPendingApkWithConsent,
                )
                GuardTab.LIVE_VIEW -> LiveViewScreen(uiState = uiState)
                GuardTab.PRIVILEGE_AND_LIMITS -> PrivilegeAndLimitsScreen(
                    selectedPkg = uiState.selectedResult?.targetLabel,
                    onGuidedUninstall = { pkg ->
                        val intent = Intent(Intent.ACTION_DELETE, Uri.parse("package:$pkg"))
                        context.startActivity(intent)
                    },
                )
            }
        }
    }
}

@Composable
private fun HomeScreen(
    uiState: GuardUiState,
    onUrlChange: (String) -> Unit,
    onBackendChange: (String) -> Unit,
    onInspectUrl: () -> Unit,
    onPickApk: () -> Unit,
) {
    Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
        OutlinedTextField(
            value = uiState.backendUrl,
            onValueChange = onBackendChange,
            label = { Text("Decoy Twin API URL") },
            modifier = Modifier.fillMaxWidth(),
            singleLine = true,
        )
        OutlinedTextField(
            value = uiState.urlInput,
            onValueChange = onUrlChange,
            label = { Text("Check suspicious URL (blocked locally if risky)") },
            modifier = Modifier.fillMaxWidth(),
            singleLine = true,
        )
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Button(onClick = onInspectUrl, enabled = !uiState.isBusy) {
                Text("Triage & Redirect Link")
            }
            OutlinedButton(onClick = onPickApk, enabled = !uiState.isBusy) {
                Text("Scan Local APK")
            }
        }
    }
}

@Composable
private fun FeedScreen(items: List<TriageResult>, onSelect: (TriageResult) -> Unit) {
    if (items.isEmpty()) {
        Text("No URL or APK scans recorded yet.")
        return
    }
    LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        items(items) { item ->
            Card(
                modifier = Modifier
                    .fillMaxWidth()
                    .clickable { onSelect(item) },
            ) {
                Column(modifier = Modifier.padding(12.dp)) {
                    Text("${item.verdict} (${item.riskScore}/100) — ${item.targetType.uppercase()}", fontWeight = FontWeight.Bold)
                    Text(item.targetLabel, fontFamily = FontFamily.Monospace)
                    Text("Triage: ${item.durationMs} ms", style = MaterialTheme.typography.bodySmall)
                }
            }
        }
    }
}

@Composable
private fun DetailScreen(
    result: TriageResult?,
    hashKnown: Boolean?,
    onRedirectLink: (String) -> Unit,
    onConsentUploadApk: () -> Unit,
) {
    if (result == null) {
        Text("Run a URL or APK scan first.")
        return
    }
    val tint = when (result.verdict) {
        TriageVerdict.MALICIOUS -> Color(0xFF7F1D1D)
        TriageVerdict.SUSPICIOUS -> Color(0xFF78350F)
        TriageVerdict.BENIGN -> Color(0xFF14532D)
    }
    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
        Card(colors = CardDefaults.cardColors(containerColor = tint), modifier = Modifier.fillMaxWidth()) {
            Column(modifier = Modifier.padding(12.dp)) {
                Text("${result.verdict} — Score ${result.riskScore}/100", fontWeight = FontWeight.Bold)
                Text("Confidence: ${"%.2f".format(result.confidence)} | ${result.durationMs} ms")
                Text(result.targetLabel, fontFamily = FontFamily.Monospace)
            }
        }
        Text("Evidence:", fontWeight = FontWeight.SemiBold)
        result.evidence.forEach { Text("• $it") }
        if (result.attckTechniques.isNotEmpty()) {
            Text("ATT&CK Mobile:", fontWeight = FontWeight.SemiBold)
            result.attckTechniques.forEach { Text("• $it") }
        }
        if (result.targetType == "url") {
            Button(onClick = { onRedirectLink(result.targetLabel) }) {
                Text("Open in Cloud Decoy Twin")
            }
        } else {
            Text("SHA-256: ${result.sha256 ?: "—"}", fontFamily = FontFamily.Monospace)
            Text("Hash-first cloud status: ${hashKnown?.let { if (it) "Known" else "Unknown" } ?: "Checking..."}")
            Button(onClick = onConsentUploadApk) {
                Text("Consent & Upload APK to Decoy Twin")
            }
        }
    }
}

@Composable
private fun LiveViewScreen(uiState: GuardUiState) {
    val inspection = uiState.cloudLinkInspection
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        if (inspection == null) {
            Text("No active Decoy Twin browser session.")
            return
        }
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

@Composable
private fun PrivilegeAndLimitsScreen(
    selectedPkg: String?,
    onGuidedUninstall: (String) -> Unit,
) {
    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
        Text("Privilege Tiers & Honest Android Limits", fontWeight = FontWeight.Bold)
        Text("• Tier 0 (Active): On-device AXML/DEX triage, link/APK redirect, guided uninstall.")
        Text("• Tier 1 (Shizuku/ADB): Suspend, force-stop, permission revoke (planned P3).")
        Text("• Tier 2 (Device Owner) / Tier 3 (Root): Silent uninstall / eBPF (planned P3).")
        Text("Stock Android cannot silently uninstall or migrate another app's running process; samples are analysed in the isolated cloud Decoy Twin.")
        if (!selectedPkg.isNullOrBlank() && !selectedPkg.startsWith("http")) {
            Button(onClick = { onGuidedUninstall(selectedPkg) }) {
                Text("Guided Uninstall ($selectedPkg)")
            }
        }
    }
}

