package com.d3c0ix.guard.network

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
    val sessionId: String,
    val sha256: String,
    val status: String,
)

class DecoyApiClient(
    private val baseUrl: String = "http://10.0.2.2:8000",
) {
    private val http = OkHttpClient.Builder()
        .connectTimeout(10, TimeUnit.SECONDS)
        .readTimeout(30, TimeUnit.SECONDS)
        .build()

    suspend fun lookupHash(sha256: String): Boolean = withContext(Dispatchers.IO) {
        val req = Request.Builder()
            .url("${baseUrl.trimEnd('/')}/hashes/$sha256")
            .get()
            .build()
        http.newCall(req).execute().use { resp ->
            if (!resp.isSuccessful) return@withContext false
            val json = JSONObject(resp.body?.string() ?: "{}")
            json.optBoolean("known", false)
        }
    }

    suspend fun submitLinkToDecoy(url: String): CloudLinkInspection = withContext(Dispatchers.IO) {
        val payload = JSONObject()
            .put("url", url)
            .put("source", "android-guard")
            .put("auto_submit_honey_creds", true)
            .toString()

        val req = Request.Builder()
            .url("${baseUrl.trimEnd('/')}/links/submit")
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
            .url("${baseUrl.trimEnd('/')}/apks/upload")
            .post(body)
            .build()

        http.newCall(req).execute().use { resp ->
            val raw = resp.body?.string() ?: "{}"
            if (!resp.isSuccessful) {
                throw IllegalStateException("APK upload failed (${resp.code}): $raw")
            }
            val json = JSONObject(raw)
            CloudApkUploadResult(
                sessionId = json.getString("session_id"),
                sha256 = json.getString("sha256"),
                status = json.getString("status"),
            )
        }
    }

    fun connectScreencast(
        sessionId: String,
        onFrameB64: (String) -> Unit,
        onClosed: (String) -> Unit,
    ): WebSocket {
        val wsBase = baseUrl.trimEnd('/')
            .replaceFirst("https://", "wss://")
            .replaceFirst("http://", "ws://")
        val req = Request.Builder()
            .url("$wsBase/ws/phishing/$sessionId")
            .build()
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

