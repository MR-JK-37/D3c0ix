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
import org.json.JSONException
import org.json.JSONObject
import java.util.concurrent.TimeUnit

class ApiCallException(
    val errorCategory: String,
    val httpStatus: Int? = null,
    val contentType: String? = null,
    val preview: String? = null,
    message: String,
) : IllegalStateException(message)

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
        .apply {
            if (profile != BackendProfile.PRODUCTION_HTTPS) {
                proxy(java.net.Proxy.NO_PROXY)
            }
        }
        .build()

    private fun requireEndpoint(): BackendEndpoint {
        return when (val res = BackendEndpoint.validate(rawBaseUrl, profile)) {
            is BackendValidationResult.Valid -> res.endpoint
            is BackendValidationResult.Invalid ->
                throw ApiCallException(
                    errorCategory = res.errorCode,
                    message = "${res.errorCode}: ${res.reason}",
                )
        }
    }

    internal fun parseJsonResponse(
        statusCode: Int,
        contentTypeHeader: String?,
        rawBody: String,
        operation: String,
        requiredKeys: List<String> = emptyList(),
    ): JSONObject {
        val ct = contentTypeHeader?.lowercase()?.trim() ?: ""
        val preview = rawBody.replace(Regex("\\s+"), " ").take(140)

        if (statusCode !in 200..299) {
            val category = when {
                statusCode == 401 -> "HTTP_UNAUTHORIZED"
                statusCode == 403 && (rawBody.contains("Offline mode", ignoreCase = true) ||
                    rawBody.contains("Blocked", ignoreCase = true)) -> "SSRF_POLICY_BLOCKED"
                statusCode == 403 -> "HTTP_FORBIDDEN"
                statusCode == 404 -> "HTTP_NOT_FOUND"
                statusCode == 429 -> "HTTP_RATE_LIMITED"
                statusCode in listOf(502, 503, 504) && operation == "links_submit" -> "BROWSER_WORKER_UNAVAILABLE"
                statusCode in 500..599 -> "HTTP_SERVER_ERROR"
                else -> "HTTP_ERROR_$statusCode"
            }
            throw ApiCallException(
                errorCategory = category,
                httpStatus = statusCode,
                contentType = ct,
                preview = preview,
                message = "$category (HTTP $statusCode): $preview",
            )
        }

        if (!ct.contains("application/json")) {
            val isChallenge = rawBody.contains("cf-browser-verification", ignoreCase = true) ||
                rawBody.contains("Just a moment", ignoreCase = true) ||
                rawBody.contains("Attention Required", ignoreCase = true)
            val category = if (isChallenge) "HTML_CHALLENGE_OR_INTERSTITIAL" else "UNEXPECTED_CONTENT_TYPE"
            throw ApiCallException(
                errorCategory = category,
                httpStatus = statusCode,
                contentType = ct,
                preview = preview,
                message = "$category: expected application/json, got '${ct.ifEmpty { "none" }}' ($preview)",
            )
        }

        val json = try {
            JSONObject(rawBody)
        } catch (je: JSONException) {
            throw ApiCallException(
                errorCategory = "INVALID_JSON_RESPONSE",
                httpStatus = statusCode,
                contentType = ct,
                preview = preview,
                message = "INVALID_JSON_RESPONSE: ${je.message}",
            )
        }

        for (key in requiredKeys) {
            if (!json.has(key) || json.isNull(key)) {
                throw ApiCallException(
                    errorCategory = "INVALID_API_RESPONSE_SCHEMA",
                    httpStatus = statusCode,
                    contentType = ct,
                    preview = preview,
                    message = "INVALID_API_RESPONSE_SCHEMA: missing required field '$key'",
                )
            }
        }
        return json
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
                val raw = resp.body?.string() ?: ""
                val json = parseJsonResponse(
                    statusCode = resp.code,
                    contentTypeHeader = resp.header("Content-Type"),
                    rawBody = raw,
                    operation = "health",
                    requiredKeys = listOf("status"),
                )
                ConnectionDiagnostic(
                    baseUrl = endpoint.baseUrlString,
                    profile = profile,
                    reachable = true,
                    tlsActive = tls,
                    errorCategory = "NONE",
                    detail = "HTTP ${resp.code} (${json.optString("status", "ok")})",
                    checkedAtMs = now,
                )
            }
        } catch (ce: CancellationException) {
            throw ce
        } catch (apiEx: ApiCallException) {
            ConnectionDiagnostic(
                baseUrl = rawBaseUrl,
                profile = profile,
                reachable = false,
                tlsActive = rawBaseUrl.trim().startsWith("https://"),
                errorCategory = apiEx.errorCategory,
                detail = apiEx.message ?: apiEx.errorCategory,
                checkedAtMs = now,
            )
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

    suspend fun fetchDecoyTwinStatus(): JSONObject = withContext(Dispatchers.IO) {
        val endpoint = requireEndpoint()
        val req = Request.Builder()
            .url(endpoint.buildEndpointUrl("decoys", "status"))
            .get()
            .build()
        http.newCall(req).execute().use { resp ->
            parseJsonResponse(
                statusCode = resp.code,
                contentTypeHeader = resp.header("Content-Type"),
                rawBody = resp.body?.string() ?: "",
                operation = "decoys_status",
                requiredKeys = listOf("services"),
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
            val json = parseJsonResponse(
                statusCode = resp.code,
                contentTypeHeader = resp.header("Content-Type"),
                rawBody = resp.body?.string() ?: "",
                operation = "hash_lookup",
                requiredKeys = listOf("known"),
            )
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
            val json = parseJsonResponse(
                statusCode = resp.code,
                contentTypeHeader = resp.header("Content-Type"),
                rawBody = resp.body?.string() ?: "",
                operation = "job_status",
                requiredKeys = listOf("job_id", "status"),
            )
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
            val json = parseJsonResponse(
                statusCode = resp.code,
                contentTypeHeader = resp.header("Content-Type"),
                rawBody = resp.body?.string() ?: "",
                operation = "links_submit",
                requiredKeys = listOf("session_id", "final_url"),
            )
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
            val json = parseJsonResponse(
                statusCode = resp.code,
                contentTypeHeader = resp.header("Content-Type"),
                rawBody = resp.body?.string() ?: "",
                operation = "apks_upload",
                requiredKeys = listOf("sample_id", "job_id", "session_id", "sha256", "status"),
            )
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

    suspend fun registerDevice(
        deviceName: String,
        androidVersion: String,
        privilegeTier: Int = 0,
    ): Pair<String, String> = withContext(Dispatchers.IO) {
        val endpoint = requireEndpoint()
        val payload = JSONObject()
            .put("device_name", deviceName)
            .put("android_version", androidVersion)
            .put("privilege_tier", privilegeTier)
            .put("response_mode", "OBSERVE")
            .toString()
        val req = Request.Builder()
            .url(endpoint.buildEndpointUrl("devices", "register"))
            .post(payload.toRequestBody("application/json".toMediaType()))
            .build()
        http.newCall(req).execute().use { resp ->
            val json = parseJsonResponse(
                statusCode = resp.code,
                contentTypeHeader = resp.header("Content-Type"),
                rawBody = resp.body?.string() ?: "",
                operation = "device_register",
                requiredKeys = listOf("device_id", "device_token"),
            )
            json.getString("device_id") to json.getString("device_token")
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
        http.newCall(builder.build()).execute().use { resp ->
            val json = parseJsonResponse(
                statusCode = resp.code,
                contentTypeHeader = resp.header("Content-Type"),
                rawBody = resp.body?.string() ?: "",
                operation = "device_events_batch",
                requiredKeys = listOf("accepted", "duplicates"),
            )
            json.optInt("accepted", 0) >= 0
        }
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
                    val json = runCatching { JSONObject(text) }.getOrNull() ?: return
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
