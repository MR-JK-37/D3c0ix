package com.mrjk.pave

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            MaterialTheme(colorScheme = darkColorScheme()) {
                Surface(modifier = Modifier.fillMaxSize()) {
                    PaveCompanionScreen()
                }
            }
        }
    }
}

@Composable
fun PaveCompanionScreen() {
    var vpnActive by remember { mutableStateOf(false) }
    Column(modifier = Modifier.padding(20.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Text("PAVE — MR!JK! Android Companion", style = MaterialTheme.typography.headlineSmall)
        Text(
            "Lightweight APK static inspection, local VPN DNS filtering, and consent-gated cloud malware lab upload.",
            style = MaterialTheme.typography.bodyMedium
        )
        Card(modifier = Modifier.fillMaxWidth()) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Local VPN Shield", style = MaterialTheme.typography.titleMedium)
                Row(horizontalArrangement = Arrangement.SpaceBetween, modifier = Modifier.fillMaxWidth()) {
                    Text(if (vpnActive) "Active (Local DNS Filtering)" else "Inactive")
                    Switch(checked = vpnActive, onCheckedChange = { vpnActive = it })
                }
            }
        }
        Card(modifier = Modifier.fillMaxWidth()) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text("Platform Transparency", style = MaterialTheme.typography.titleMedium)
                Text(
                    "Standard Android apps cannot inspect arbitrary third-party process memory or migrate live processes. " +
                        "Suspicious APKs are copied and uploaded with user consent to the isolated Zone C Cloud Lab.",
                    style = MaterialTheme.typography.bodySmall
                )
            }
        }
    }
}

