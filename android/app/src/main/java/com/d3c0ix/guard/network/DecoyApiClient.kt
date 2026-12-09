package com.d3c0ix.guard.network

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.MultipartBody
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import org.json.JSONObject
import java.util.concurrent.TimeUnit

data class CloudLinkInspection(
    val sessionId: String,
    val finalUrl: String,
    val title: String,
    val loginFormDetected: Boolean,
    val honeyUsername: String?,
    val lastFrameB64: String?,
)

data class CloudApkUploadResult(
    val sampleId: String,
    val jobId: String,
    val sessionId: String,
    val sha256: String,
    val status: String,
    val duplicate: Boolean,
)

data class CloudJobStatus(
    val jobId: String,
    val status: String,
    val errorDetail: String,
    val indicators: List<String>,
)

data class CloudHashLookup(
    val known: Boolean,
    val latestJobId: String?,
    val latestStatus: String?,
)

class DecoyApiClient(
    private val rawBaseUrl: String,
    private val profile: BackendProfile = BackendProfile.USB_ADB_REVERSE,
) {
    private val http = OkHttpClient.Builder()
        .connectTimeout(10, TimeUnit.SECONDS)
        .readTimeout(30, TimeUnit.SECONDS)
        .build()

    private fun requireEndpoint(): BackendEndpoint {
        return when (val res = BackendEndpoint.validate(rawBaseUrl, profile)) {
            is BackendValidationResult.Valid -> res.endpoint
            is BackendValidationResult.Invalid ->
                throw IllegalStateException("${res.errorCode}: ${res.reason}")
        }
    }

    suspend fun checkHealth(): ConnectionDiagnostic = withContext(Dispatchers.IO) {
        val now = System.currentTimeMillis()
        try {
            val endpoint = when (val v = BackendEndpoint.validate(rawBaseUrl, profile)) {
                is BackendValidationResult.Valid -> v.endpoint
                is BackendValidationResult.Invalid -> {
                    return@withContext ConnectionDiagnostic(
                        baseUrl = rawBaseUrl,
                        profile = profile,
                        reachable = false,
                        tlsActive = false,
                        errorCategory = v.errorCode,
                        detail = v.reason,
                        checkedAtMs = now,
                    )
                }
            }
            val tls = endpoint.normalizedHttpUrl.isHttps
            val req = Request.Builder()
                .url(endpoint.buildEndpointUrl("health"))
                .get()
                .build()
            http.newCall(req).execute().use { resp ->
                if (resp.isSuccessful) {
                    ConnectionDiagnostic(
                        baseUrl = endpoint.baseUrlString,
                        profile = profile,
                        reachable = true,
                        tlsActive = tls,
                        errorCategory = "NONE",
                        detail = "HTTP ${resp.code} OK",
                        checkedAtMs = now,
                    )
                } else {
                    ConnectionDiagnostic(
                        baseUrl = endpoint.baseUrlString,
                        profile = profile,
                        reachable = false,
                        tlsActive = tls,
                        errorCategory = DiagnosticClassifier.classifyHttpStatus(resp.code),
                        detail = "Backend returned HTTP ${resp.code}",
                        checkedAtMs = now,
                    )
                }
            }
        } catch (ce: CancellationException) {
            throw ce
        } catch (t: Throwable) {
            val (cat, msg) = DiagnosticClassifier.classifyThrowable(t)
            ConnectionDiagnostic(
                baseUrl = rawBaseUrl,
                profile = profile,
                reachable = false,
                tlsActive = rawBaseUrl.trim().startsWith("https://"),
                errorCategory = cat,
                detail = msg,
                checkedAtMs = now,
            )
        }
    }

    suspend fun lookupHash(sha256: String): CloudHashLookup = withContext(Dispatchers.IO) {
        val endpoint = requireEndpoint()
        val req = Request.Builder()
            .url(endpoint.buildEndpointUrl("hashes", sha256))
            .get()
            .build()
        http.newCall(req).execute().use { resp ->
            if (!resp.isSuccessful) return@withContext CloudHashLookup(false, null, null)
            val json = JSONObject(resp.body?.string() ?: "{}")
            CloudHashLookup(
                known = json.optBoolean("known", false),
                latestJobId = json.optString("latest_job_id").takeIf { it.isNotEmpty() },
                latestStatus = json.optString("latest_status").takeIf { it.isNotEmpty() },
            )
        }
    }

    suspend fun pollJobStatus(jobId: String): CloudJobStatus = withContext(Dispatchers.IO) {
        val endpoint = requireEndpoint()
        val req = Request.Builder()
            .url(endpoint.buildEndpointUrl("jobs", jobId))
            .get()
            .build()
        http.newCall(req).execute().use { resp ->
            val raw = resp.body?.string() ?: "{}"
            if (!resp.isSuccessful) {
                throw IllegalStateException("Job lookup failed (${resp.code})")
            }
            val json = JSONObject(raw)
            val staticObj = json.optJSONObject("static_result")
            val indArr = staticObj?.optJSONArray("indicators")
            val indicators = buildList {
                if (indArr != null) {
                    for (i in 0 until indArr.length()) {
                        add(indArr.optString(i))
                    }
                }
            }
            CloudJobStatus(
                jobId = json.getString("job_id"),
                status = json.getString("status"),
                errorDetail = json.optString("error_detail", ""),
                indicators = indicators,
            )
        }
    }

    suspend fun submitLinkToDecoy(url: String): CloudLinkInspection = withContext(Dispatchers.IO) {
        val endpoint = requireEndpoint()
        val payload = JSONObject()
            .put("url", url)
            .put("source", "android-guard")
            .put("auto_submit_honey_creds", true)
            .toString()

        val req = Request.Builder()
            .url(endpoint.buildEndpointUrl("links", "submit"))
            .post(payload.toRequestBody("application/json".toMediaType()))
            .build()

        http.newCall(req).execute().use { resp ->
            val raw = resp.body?.string() ?: "{}"
            if (!resp.isSuccessful) {
                throw IllegalStateException("Decoy link submit failed (${resp.code}): $raw")
            }
            val json = JSONObject(raw)
            CloudLinkInspection(
                sessionId = json.getString("session_id"),
                finalUrl = json.optString("final_url", url),
                title = json.optString("title", ""),
                loginFormDetected = json.optBoolean("login_form_detected", false),
                honeyUsername = json.optString("honey_username").takeIf { it.isNotEmpty() },
                lastFrameB64 = json.optString("last_frame_b64").takeIf { it.isNotEmpty() },
            )
        }
    }

    suspend fun uploadApkWithConsent(
        filename: String,
        apkBytes: ByteArray,
        consentGranted: Boolean,
    ): CloudApkUploadResult = withContext(Dispatchers.IO) {
        require(consentGranted) { "Per-file user consent is required before uploading APK bytes." }
        val endpoint = requireEndpoint()
        val body = MultipartBody.Builder()
            .setType(MultipartBody.FORM)
            .addFormDataPart("consent_granted", "true")
            .addFormDataPart("source", "android-guard")
            .addFormDataPart(
                "file",
                filename,
                apkBytes.toRequestBody("application/vnd.android.package-archive".toMediaType()),
            )
            .build()

        val req = Request.Builder()
            .url(endpoint.buildEndpointUrl("apks", "upload"))
            .post(body)
            .build()

        http.newCall(req).execute().use { resp ->
            val raw = resp.body?.string() ?: "{}"
            if (!resp.isSuccessful) {
                throw IllegalStateException("APK upload failed (${resp.code}): $raw")
            }
            val json = JSONObject(raw)
            CloudApkUploadResult(
                sampleId = json.getString("sample_id"),
                jobId = json.getString("job_id"),
                sessionId = json.getString("session_id"),
                sha256 = json.getString("sha256"),
                status = json.getString("status"),
                duplicate = json.optBoolean("duplicate", false),
            )
        }
    }

    suspend fun sendDeviceEventsBatch(
        deviceId: String,
        deviceToken: String?,
        eventsJsonArray: String,
    ): Boolean = withContext(Dispatchers.IO) {
        val endpoint = requireEndpoint()
        val builder = Request.Builder()
            .url(endpoint.buildEndpointUrl("v1", "devices", deviceId, "events", "batch"))
            .post(eventsJsonArray.toRequestBody("application/json".toMediaType()))
        if (!deviceToken.isNullOrBlank()) {
            builder.header("Authorization", "Bearer $deviceToken")
        }
        http.newCall(builder.build()).execute().use { resp -> resp.isSuccessful }
    }

    fun connectScreencast(
        sessionId: String,
        onFrameB64: (String) -> Unit,
        onClosed: (String) -> Unit,
    ): WebSocket? {
        val endpoint = runCatching { requireEndpoint() }.getOrNull() ?: return null
        val wsUrl = endpoint.buildWebSocketUrl("ws", "phishing", sessionId)
        val req = Request.Builder().url(wsUrl).build()
        return http.newWebSocket(
            req,
            object : WebSocketListener() {
                override fun onMessage(webSocket: WebSocket, text: String) {
                    val json = JSONObject(text)
                    if (json.optString("type") == "frame") {
                        val data = json.optString("data")
                        if (data.isNotEmpty()) onFrameB64(data)
                    }
                }

                override fun onFailure(webSocket: WebSocket, t: Throwable, response: Response?) {
                    onClosed(t.message ?: "WebSocket error")
                }

                override fun onClosed(webSocket: WebSocket, code: Int, reason: String) {
                    onClosed(reason)
                }
            },
        )
    }
}
