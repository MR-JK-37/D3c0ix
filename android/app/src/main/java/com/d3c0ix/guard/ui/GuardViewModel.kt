package com.d3c0ix.guard.ui

import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.util.Base64
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.d3c0ix.guard.network.CloudLinkInspection
import com.d3c0ix.guard.network.DecoyApiClient
import com.d3c0ix.guard.parser.ApkInspector
import com.d3c0ix.guard.triage.OnDeviceTriageEngine
import com.d3c0ix.guard.triage.TriageResult
import com.d3c0ix.guard.triage.TriageVerdict
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import okhttp3.WebSocket

enum class GuardTab {
    HOME,
    FEED,
    DETAIL,
    LIVE_VIEW,
    PRIVILEGE_AND_LIMITS,
}

data class GuardUiState(
    val activeTab: GuardTab = GuardTab.HOME,
    val backendUrl: String = "http://10.0.2.2:8000",
    val urlInput: String = "",
    val feed: List<TriageResult> = emptyList(),
    val selectedResult: TriageResult? = null,
    val pendingApkBytes: ByteArray? = null,
    val pendingApkName: String? = null,
    val hashKnownInCloud: Boolean? = null,
    val cloudLinkInspection: CloudLinkInspection? = null,
    val liveFrameBitmap: Bitmap? = null,
    val statusMessage: String = "Ready — Tier 0 on-device triage active (<300 ms).",
    val isBusy: Boolean = false,
)

class GuardViewModel : ViewModel() {
    private val _state = MutableStateFlow(GuardUiState())
    val state: StateFlow<GuardUiState> = _state.asStateFlow()

    private var activeWs: WebSocket? = null

    fun selectTab(tab: GuardTab) {
        _state.update { it.copy(activeTab = tab) }
    }

    fun updateUrlInput(url: String) {
        _state.update { it.copy(urlInput = url) }
    }

    fun updateBackendUrl(url: String) {
        _state.update { it.copy(backendUrl = url) }
    }

    fun triageAndRedirectUrl(url: String) {
        val trimmed = url.trim()
        if (trimmed.isEmpty()) return
        val triage = OnDeviceTriageEngine.triageUrl(trimmed)
        _state.update {
            it.copy(
                urlInput = trimmed,
                feed = listOf(triage) + it.feed,
                selectedResult = triage,
                activeTab = GuardTab.DETAIL,
                statusMessage = if (triage.verdict == TriageVerdict.BENIGN) {
                    "Local triage BENIGN in ${triage.durationMs} ms."
                } else {
                    "Blocked locally (${triage.verdict}) in ${triage.durationMs} ms — redirecting to Decoy Twin."
                },
            )
        }
        if (triage.verdict != TriageVerdict.BENIGN) {
            sendLinkToDecoyTwin(trimmed)
        }
    }

    fun sendLinkToDecoyTwin(url: String) {
        val client = DecoyApiClient(_state.value.backendUrl)
        _state.update { it.copy(isBusy = true, statusMessage = "Opening link in isolated Decoy Twin...") }
        viewModelScope.launch {
            runCatching { client.submitLinkToDecoy(url) }
                .onSuccess { inspection ->
                    val bmp = inspection.lastFrameB64?.let(::decodeBase64Bitmap)
                    _state.update {
                        it.copy(
                            isBusy = false,
                            cloudLinkInspection = inspection,
                            liveFrameBitmap = bmp ?: it.liveFrameBitmap,
                            activeTab = GuardTab.LIVE_VIEW,
                            statusMessage = "Decoy Twin session ${inspection.sessionId.take(8)} active.",
                        )
                    }
                    subscribeToScreencast(client, inspection.sessionId)
                }
                .onFailure { err ->
                    _state.update {
                        it.copy(
                            isBusy = false,
                            statusMessage = "Decoy Twin unreachable: ${err.message}",
                        )
                    }
                }
        }
    }

    fun triageApkBytes(filename: String, bytes: ByteArray) {
        val features = ApkInspector.inspectBytes(bytes)
        val triage = OnDeviceTriageEngine.triageApk(features, filename)
        _state.update {
            it.copy(
                feed = listOf(triage) + it.feed,
                selectedResult = triage,
                pendingApkBytes = bytes,
                pendingApkName = filename,
                hashKnownInCloud = null,
                activeTab = GuardTab.DETAIL,
                statusMessage = "APK triaged locally in ${triage.durationMs} ms (${triage.verdict}). Checking hash-first...",
            )
        }
        val client = DecoyApiClient(_state.value.backendUrl)
        viewModelScope.launch {
            val known = runCatching { client.lookupHash(features.sha256) }.getOrDefault(false)
            _state.update {
                it.copy(
                    hashKnownInCloud = known,
                    statusMessage = if (known) {
                        "SHA-256 already known in Decoy Twin — no upload needed."
                    } else {
                        "Hash unknown. Per-file consent required to upload APK to Decoy Twin."
                    },
                )
            }
        }
    }

    fun uploadPendingApkWithConsent() {
        val bytes = _state.value.pendingApkBytes ?: return
        val name = _state.value.pendingApkName ?: "sample.apk"
        val client = DecoyApiClient(_state.value.backendUrl)
        _state.update { it.copy(isBusy = true, statusMessage = "Uploading APK with explicit user consent...") }
        viewModelScope.launch {
            runCatching { client.uploadApkWithConsent(name, bytes, consentGranted = true) }
                .onSuccess { res ->
                    _state.update {
                        it.copy(
                            isBusy = false,
                            statusMessage = "Uploaded to Decoy Twin (${res.status}, session=${res.sessionId.take(8)}).",
                        )
                    }
                }
                .onFailure { err ->
                    _state.update {
                        it.copy(isBusy = false, statusMessage = "APK upload failed: ${err.message}")
                    }
                }
        }
    }

    private fun subscribeToScreencast(client: DecoyApiClient, sessionId: String) {
        activeWs?.close(1000, "New session")
        activeWs = client.connectScreencast(
            sessionId = sessionId,
            onFrameB64 = { b64 ->
                decodeBase64Bitmap(b64)?.let { bmp ->
                    _state.update { it.copy(liveFrameBitmap = bmp) }
                }
            },
            onClosed = { },
        )
    }

    private fun decodeBase64Bitmap(b64: String): Bitmap? {
        return runCatching {
            val bytes = Base64.decode(b64, Base64.DEFAULT)
            BitmapFactory.decodeByteArray(bytes, 0, bytes.size)
        }.getOrNull()
    }

    override fun onCleared() {
        activeWs?.close(1000, "ViewModel cleared")
        super.onCleared()
    }
}

