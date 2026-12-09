package com.d3c0ix.guard.ui

import android.app.Application
import android.content.Context
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.util.Base64
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.d3c0ix.guard.data.GuardDatabase
import com.d3c0ix.guard.data.ScanHistoryEntity
import com.d3c0ix.guard.monitoring.MonitoringCoordinator
import com.d3c0ix.guard.monitoring.MonitoringEvent
import com.d3c0ix.guard.monitoring.MonitoringEventType
import com.d3c0ix.guard.monitoring.SensorHealthReport
import com.d3c0ix.guard.monitoring.alerts.AlertManager
import com.d3c0ix.guard.monitoring.persistence.MonitoringDatabase
import com.d3c0ix.guard.monitoring.persistence.MonitoringEventEntity
import com.d3c0ix.guard.monitoring.sync.PeriodicMonitoringWorker
import com.d3c0ix.guard.monitoring.sync.TelemetrySyncWorker
import com.d3c0ix.guard.network.BackendEndpoint
import com.d3c0ix.guard.network.BackendProfile
import com.d3c0ix.guard.network.BackendValidationResult
import com.d3c0ix.guard.network.CloudHashLookup
import com.d3c0ix.guard.network.CloudLinkInspection
import com.d3c0ix.guard.network.ConnectionDiagnostic
import com.d3c0ix.guard.network.DecoyApiClient
import com.d3c0ix.guard.parser.ApkInspector
import com.d3c0ix.guard.triage.OnDeviceTriageEngine
import com.d3c0ix.guard.triage.TriageResult
import com.d3c0ix.guard.triage.TriageVerdict
import kotlinx.coroutines.CoroutineExceptionHandler
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import okhttp3.WebSocket
import java.util.UUID

enum class GuardTab {
    HOME,
    SENSORS,
    DEVICE_LOGS,
    SCAN_HISTORY,
    DECOY_TWIN,
    DETAIL,
    DIAGNOSTICS,
    PRIVILEGE_AND_LIMITS,
}

data class DecoyServiceHealthItem(
    val service: String,
    val description: String,
    val status: String,
    val reachable: Boolean,
    val eventsProcessed: Int,
    val detail: String,
)

data class PendingApkConsent(
    val scanId: String,
    val filename: String,
    val sizeBytes: Long,
    val sha256: String,
    val bytes: ByteArray,
)

data class GuardUiState(
    val activeTab: GuardTab = GuardTab.HOME,
    val backendProfile: BackendProfile = BackendProfile.USB_ADB_REVERSE,
    val backendUrl: String = BackendProfile.USB_ADB_REVERSE.defaultUrl,
    val backendValidation: BackendValidationResult = BackendEndpoint.validate(
        BackendProfile.USB_ADB_REVERSE.defaultUrl,
        BackendProfile.USB_ADB_REVERSE,
    ),
    val urlInput: String = "",
    val selectedResult: TriageResult? = null,
    val selectedScanId: String? = null,
    val pendingConsent: PendingApkConsent? = null,
    val showConsentDialog: Boolean = false,
    val hashLookup: CloudHashLookup? = null,
    val cloudLinkInspection: CloudLinkInspection? = null,
    val liveFrameBitmap: Bitmap? = null,
    val diagnostic: ConnectionDiagnostic? = null,
    val sensorHealth: List<SensorHealthReport> = emptyList(),
    val disclosureAccepted: Boolean = false,
    val notificationsSensorEnabled: Boolean = false,
    val cloudSyncEnabled: Boolean = false,
    val decoyServices: List<DecoyServiceHealthItem> = emptyList(),
    val statusMessage: String = "Ready — Tier 0 offline-capable triage active (<300 ms).",
    val isBusy: Boolean = false,
)

class GuardViewModel(app: Application) : AndroidViewModel(app) {
    private val prefs = app.getSharedPreferences("d3c0ix_prefs", Context.MODE_PRIVATE)
    private val dao = GuardDatabase.getInstance(app).scanHistoryDao()
    private val monitoringDao = MonitoringDatabase.getInstance(app).monitoringEventDao()

    private val initialProfile = runCatching {
        BackendProfile.valueOf(
            prefs.getString("backend_profile", BackendProfile.USB_ADB_REVERSE.name)
                ?: BackendProfile.USB_ADB_REVERSE.name
        )
    }.getOrDefault(BackendProfile.USB_ADB_REVERSE)
    private val initialUrl = run {
        val saved = prefs.getString("backend_url", "")?.trim().orEmpty()
        if (saved.isNotEmpty() && BackendEndpoint.validate(saved, initialProfile) is BackendValidationResult.Valid) {
            saved
        } else if (initialProfile.defaultUrl.isNotEmpty()) {
            prefs.edit().putString("backend_url", initialProfile.defaultUrl).apply()
            initialProfile.defaultUrl
        } else {
            ""
        }
    }

    private val _state = MutableStateFlow(
        GuardUiState(
            backendProfile = initialProfile,
            backendUrl = initialUrl,
            backendValidation = BackendEndpoint.validate(initialUrl, initialProfile),
        )
    )
    val state: StateFlow<GuardUiState> = _state.asStateFlow()

    private val crashGuard = CoroutineExceptionHandler { _, throwable ->
        _state.update {
            it.copy(
                isBusy = false,
                statusMessage = "Handled async error safely: ${throwable.message ?: throwable::class.java.simpleName}",
            )
        }
    }

    val historyFeed: StateFlow<List<ScanHistoryEntity>> = dao.observeAll()
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

    val monitoringEvents: StateFlow<List<MonitoringEventEntity>> = monitoringDao.observeRecent()
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

    private var activeWs: WebSocket? = null

    fun refreshSensorHealth() {
        val reports = MonitoringCoordinator.checkAllSensorHealth(getApplication())
        val disc = prefs.getBoolean("disclosure_accepted", false)
        val notifOn = prefs.getBoolean("sensor_notifications_enabled", false)
        val syncOn = prefs.getBoolean("cloud_sync_enabled", false)
        _state.update {
            it.copy(
                sensorHealth = reports,
                disclosureAccepted = disc,
                notificationsSensorEnabled = notifOn,
                cloudSyncEnabled = syncOn,
            )
        }
    }

    fun setCloudSyncEnabled(enabled: Boolean) {
        prefs.edit().putBoolean("cloud_sync_enabled", enabled).apply()
        _state.update {
            it.copy(
                cloudSyncEnabled = enabled,
                statusMessage = if (enabled) {
                    "Cloud telemetry batch sync enabled (metadata only)."
                } else {
                    "Cloud telemetry sync disabled — all monitoring events stay local."
                },
            )
        }
        if (enabled) {
            TelemetrySyncWorker.enqueue(getApplication())
        }
    }

    fun refreshDecoyTwinStatus() {
        val client = DecoyApiClient(_state.value.backendUrl, _state.value.backendProfile)
        _state.update { it.copy(isBusy = true) }
        viewModelScope.launch(crashGuard) {
            runCatching { client.fetchDecoyTwinStatus() }
                .onSuccess { json ->
                    val arr = json.optJSONArray("services")
                    val list = buildList {
                        if (arr != null) {
                            for (i in 0 until arr.length()) {
                                val obj = arr.getJSONObject(i)
                                add(
                                    DecoyServiceHealthItem(
                                        service = obj.optString("service"),
                                        description = obj.optString("description"),
                                        status = obj.optString("status"),
                                        reachable = obj.optBoolean("reachable", false),
                                        eventsProcessed = obj.optInt("events_processed", 0),
                                        detail = obj.optString("detail"),
                                    )
                                )
                            }
                        }
                    }
                    _state.update {
                        it.copy(
                            isBusy = false,
                            decoyServices = list,
                            statusMessage = "Loaded ${list.size} Cloud Decoy Twin service statuses.",
                        )
                    }
                }
                .onFailure { err ->
                    _state.update {
                        it.copy(isBusy = false, statusMessage = "Decoy Twin status error: ${err.message}")
                    }
                }
        }
    }

    fun acceptMonitoringDisclosure() {
        prefs.edit().putBoolean("disclosure_accepted", true).apply()
        PeriodicMonitoringWorker.schedule(getApplication())
        _state.update {
            it.copy(
                disclosureAccepted = true,
                statusMessage = "Monitoring disclosure accepted. Running initial sensor baseline...",
            )
        }
        runSensorPollNow()
    }

    fun sendTestNotification() {
        val (ok, detail) = AlertManager.sendTestNotification(getApplication())
        val deviceId = prefs.getString("device_id", "local-android") ?: "local-android"
        viewModelScope.launch(crashGuard) {
            val ev = MonitoringEvent(
                deviceId = deviceId,
                eventType = MonitoringEventType.SECURITY_ALERT,
                sensorId = "self_test_notification",
                collectionMethod = "AlertManager.sendTestNotification",
                coverageScope = "SELF_TEST",
                sanitisedMetadata = "delivered=$ok;$detail",
                riskSignals = "SELF_TEST",
            )
            monitoringDao.insert(MonitoringEventEntity.fromDomain(ev))
            refreshSensorHealth()
            _state.update { it.copy(statusMessage = detail) }
        }
    }

    fun setNotificationSensorEnabled(enabled: Boolean) {
        prefs.edit().putBoolean("sensor_notifications_enabled", enabled).apply()
        if (!enabled) {
            viewModelScope.launch(crashGuard) {
                monitoringDao.deleteBySensor("notification_metadata")
            }
        }
        refreshSensorHealth()
    }

    fun runSensorPollNow() {
        val deviceId = prefs.getString("device_id", "local-android") ?: "local-android"
        viewModelScope.launch(crashGuard) {
            val count = MonitoringCoordinator.runIncrementalPoll(getApplication(), deviceId)
            refreshSensorHealth()
            _state.update { it.copy(statusMessage = "Collected $count telemetry event(s) locally.") }
        }
    }

    fun selectTab(tab: GuardTab) {
        if (tab == GuardTab.SENSORS) refreshSensorHealth()
        if (tab == GuardTab.DECOY_TWIN) refreshDecoyTwinStatus()
        _state.update { it.copy(activeTab = tab) }
    }

    fun selectProfile(profile: BackendProfile) {
        val validation = BackendEndpoint.validate(profile.defaultUrl, profile)
        prefs.edit()
            .putString("backend_profile", profile.name)
            .apply {
                if (validation is BackendValidationResult.Valid) {
                    putString("backend_url", validation.endpoint.baseUrlString)
                }
            }
            .apply()
        _state.update {
            it.copy(
                backendProfile = profile,
                backendUrl = profile.defaultUrl,
                backendValidation = validation,
                statusMessage = when (validation) {
                    is BackendValidationResult.Valid -> "Switched backend profile to ${profile.label}"
                    is BackendValidationResult.Invalid -> "${validation.errorCode}: ${validation.reason}"
                },
            )
        }
    }

    fun updateUrlInput(url: String) {
        _state.update { it.copy(urlInput = url) }
    }

    fun updateBackendUrl(url: String) {
        val profile = _state.value.backendProfile
        val validation = BackendEndpoint.validate(url, profile)
        if (validation is BackendValidationResult.Valid) {
            prefs.edit().putString("backend_url", validation.endpoint.baseUrlString).apply()
        }
        _state.update {
            it.copy(
                backendUrl = url,
                backendValidation = validation,
            )
        }
    }

    fun runDiagnostics() {
        val client = DecoyApiClient(_state.value.backendUrl, _state.value.backendProfile)
        _state.update { it.copy(isBusy = true, statusMessage = "Testing backend connection...") }
        viewModelScope.launch(crashGuard) {
            val diag = client.checkHealth()
            _state.update {
                it.copy(
                    isBusy = false,
                    diagnostic = diag,
                    statusMessage = if (diag.reachable) {
                        "Backend reachable (${diag.detail})"
                    } else {
                        "Backend unreachable [${diag.errorCategory}]: ${diag.detail}"
                    },
                )
            }
        }
    }

    fun triageUrl(url: String) {
        val trimmed = url.trim()
        if (trimmed.isEmpty()) return
        val triage = OnDeviceTriageEngine.triageUrl(trimmed)
        val scanId = UUID.randomUUID().toString()
        val now = System.currentTimeMillis()
        val localStatus = if (triage.verdict == TriageVerdict.BENIGN_WITH_EVIDENCE) {
            "assessed_locally_benign"
        } else {
            "local_${triage.verdict.name.lowercase()}"
        }

        viewModelScope.launch(crashGuard) {
            dao.upsert(
                ScanHistoryEntity(
                    scanId = scanId,
                    target = trimmed,
                    targetType = "url",
                    sha256 = null,
                    localVerdict = triage.verdict.name,
                    cloudVerdict = null,
                    localEvidence = triage.evidence.joinToString("; "),
                    cloudEvidence = null,
                    riskScore = triage.riskScore,
                    confidence = triage.confidence ?: 0.0,
                    jobId = null,
                    sessionId = null,
                    status = localStatus,
                    createdTsMs = now,
                    updatedTsMs = now,
                )
            )
        }

        _state.update {
            it.copy(
                urlInput = trimmed,
                selectedResult = triage,
                selectedScanId = scanId,
                activeTab = GuardTab.DETAIL,
                statusMessage = if (triage.verdict == TriageVerdict.BENIGN_WITH_EVIDENCE) {
                    "Assessed locally as BENIGN_WITH_EVIDENCE in ${triage.durationMs} ms — not submitted to cloud."
                } else {
                    "Local triage: ${triage.verdict} (${triage.durationMs} ms). Cloud Decoy Browser available if desired."
                },
            )
        }
    }

    fun sendLinkToDecoyTwin(url: String) {
        val client = DecoyApiClient(_state.value.backendUrl, _state.value.backendProfile)
        val scanId = _state.value.selectedScanId
        _state.update { it.copy(isBusy = true, statusMessage = "Submitting URL to isolated Decoy Browser...") }
        viewModelScope.launch(crashGuard) {
            runCatching { client.submitLinkToDecoy(url) }
                .onSuccess { inspection ->
                    val bmp = inspection.lastFrameB64?.let(::decodeBase64Bitmap)
                    if (scanId != null) {
                        dao.updateCloudResult(
                            scanId = scanId,
                            status = "cloud_inspected",
                            cloudVerdict = if (inspection.loginFormDetected) "phishing_login_form" else "inspected",
                            cloudEvidence = "title=${inspection.title}; final=${inspection.finalUrl}",
                            jobId = null,
                            sessionId = inspection.sessionId,
                            updatedTsMs = System.currentTimeMillis(),
                        )
                    }
                    _state.update {
                        it.copy(
                            isBusy = false,
                            cloudLinkInspection = inspection,
                            liveFrameBitmap = bmp ?: it.liveFrameBitmap,
                            activeTab = GuardTab.DECOY_TWIN,
                            statusMessage = "Decoy Browser session ${inspection.sessionId.take(8)} active.",
                        )
                    }
                    subscribeToScreencast(client, inspection.sessionId)
                }
                .onFailure { err ->
                    _state.update {
                        it.copy(
                            isBusy = false,
                            statusMessage = "Cloud Decoy Browser unavailable: ${err.message}",
                        )
                    }
                }
        }
    }

    fun triageApkBytes(filename: String, bytes: ByteArray) {
        val features = ApkInspector.inspectBytes(bytes)
        val triage = OnDeviceTriageEngine.triageApk(features, filename)
        val scanId = UUID.randomUUID().toString()
        val now = System.currentTimeMillis()
        val pending = PendingApkConsent(
            scanId = scanId,
            filename = filename,
            sizeBytes = bytes.size.toLong(),
            sha256 = features.sha256,
            bytes = bytes,
        )

        viewModelScope.launch(crashGuard) {
            dao.upsert(
                ScanHistoryEntity(
                    scanId = scanId,
                    target = triage.targetLabel,
                    targetType = "apk",
                    sha256 = features.sha256,
                    localVerdict = triage.verdict.name,
                    cloudVerdict = null,
                    localEvidence = triage.evidence.joinToString("; "),
                    cloudEvidence = null,
                    riskScore = triage.riskScore,
                    confidence = triage.confidence ?: 0.0,
                    jobId = null,
                    sessionId = null,
                    status = "awaiting_consent",
                    createdTsMs = now,
                    updatedTsMs = now,
                )
            )
        }

        _state.update {
            it.copy(
                selectedResult = triage,
                selectedScanId = scanId,
                pendingConsent = pending,
                showConsentDialog = false,
                hashLookup = null,
                activeTab = GuardTab.DETAIL,
                statusMessage = "APK triaged locally in ${triage.durationMs} ms (${triage.verdict}). Checking cloud hash registry...",
            )
        }

        val client = DecoyApiClient(_state.value.backendUrl, _state.value.backendProfile)
        viewModelScope.launch(crashGuard) {
            val lookup = runCatching { client.lookupHash(features.sha256) }
                .getOrDefault(CloudHashLookup(false, null, null))
            _state.update {
                it.copy(
                    hashLookup = lookup,
                    statusMessage = if (lookup.known) {
                        "SHA-256 already known in cloud registry (${lookup.latestStatus ?: "recorded"})."
                    } else {
                        "Hash unknown. Explicit per-file consent required before upload."
                    },
                )
            }
        }
    }

    fun requestApkConsentDialog() {
        if (_state.value.pendingConsent != null) {
            _state.update { it.copy(showConsentDialog = true) }
        }
    }

    fun dismissConsentDialog() {
        _state.update { it.copy(showConsentDialog = false, statusMessage = "Upload cancelled — APK kept local only.") }
    }

    fun confirmAndUploadPendingApk() {
        val pending = _state.value.pendingConsent ?: return
        val client = DecoyApiClient(_state.value.backendUrl, _state.value.backendProfile)
        _state.update {
            it.copy(
                showConsentDialog = false,
                isBusy = true,
                statusMessage = "Uploading ${pending.filename} with explicit user consent...",
            )
        }
        viewModelScope.launch(crashGuard) {
            runCatching { client.uploadApkWithConsent(pending.filename, pending.bytes, consentGranted = true) }
                .onSuccess { res ->
                    dao.updateCloudResult(
                        scanId = pending.scanId,
                        status = res.status,
                        cloudVerdict = null,
                        cloudEvidence = null,
                        jobId = res.jobId,
                        sessionId = res.sessionId,
                        updatedTsMs = System.currentTimeMillis(),
                    )
                    _state.update {
                        it.copy(
                            statusMessage = "Job ${res.jobId.take(8)} status: ${res.status}. Polling analysis...",
                        )
                    }
                    pollAnalysisJob(client, pending.scanId, res.jobId, res.sessionId)
                }
                .onFailure { err ->
                    _state.update {
                        it.copy(isBusy = false, statusMessage = "APK upload failed: ${err.message}")
                    }
                }
        }
    }

    private suspend fun pollAnalysisJob(
        client: DecoyApiClient,
        scanId: String,
        jobId: String,
        sessionId: String,
    ) {
        for (attempt in 0 until 15) {
            delay(1500)
            val job = runCatching { client.pollJobStatus(jobId) }.getOrNull() ?: continue
            dao.updateCloudResult(
                scanId = scanId,
                status = job.status,
                cloudVerdict = if (job.status == "completed") "static_analyzed" else null,
                cloudEvidence = job.indicators.joinToString("; ").ifEmpty { job.errorDetail },
                jobId = jobId,
                sessionId = sessionId,
                updatedTsMs = System.currentTimeMillis(),
            )
            if (job.status in setOf("completed", "failed", "skipped_sandbox_unavailable")) {
                _state.update {
                    it.copy(
                        isBusy = false,
                        statusMessage = "Cloud job ${job.jobId.take(8)} ${job.status}: ${job.indicators.joinToString(", ").ifEmpty { "done" }}",
                    )
                }
                return
            }
        }
        _state.update { it.copy(isBusy = false, statusMessage = "Job $jobId still running in background.") }
    }

    fun selectHistoryItem(item: ScanHistoryEntity) {
        val verdict = runCatching { TriageVerdict.valueOf(item.localVerdict) }
            .getOrDefault(TriageVerdict.SUSPICIOUS)
        val res = TriageResult(
            targetLabel = item.target,
            targetType = item.targetType,
            verdict = verdict,
            riskScore = item.riskScore,
            confidence = item.confidence,
            evidence = item.localEvidence.split("; ").filter { it.isNotBlank() },
            attckTechniques = emptyList(),
            durationMs = 0L,
            sha256 = item.sha256,
        )
        _state.update {
            it.copy(
                selectedResult = res,
                selectedScanId = item.scanId,
                activeTab = GuardTab.DETAIL,
            )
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
