package com.mrjk.pave.cloud

import android.content.Context
import androidx.work.CoroutineWorker
import androidx.work.WorkerParameters
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.MultipartBody
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.asRequestBody
import java.io.File

/**
 * Consent-gated background upload of suspicious APK evidence to Zone D/C Cloud Intake.
 */
class EvidenceUploadWorker(
    appContext: Context,
    params: WorkerParameters
) : CoroutineWorker(appContext, params) {

    private val client = OkHttpClient()

    override suspend fun doWork(): Result {
        val filePath = inputData.getString("file_path") ?: return Result.failure()
        val expectedSha256 = inputData.getString("sha256") ?: return Result.failure()
        val consentGranted = inputData.getBoolean("consent_granted", false)
        val cloudUrl = inputData.getString("cloud_url") ?: return Result.failure()
        val deviceId = inputData.getString("device_id") ?: "android-device"

        if (!consentGranted) return Result.failure()
        val file = File(filePath)
        if (!file.exists()) return Result.failure()

        val body = MultipartBody.Builder()
            .setType(MultipartBody.FORM)
            .addFormDataPart("consent_granted", "true")
            .addFormDataPart("expected_sha256", expectedSha256)
            .addFormDataPart("device_id", deviceId)
            .addFormDataPart("file", file.name, file.asRequestBody("application/vnd.android.package-archive".toMediaType()))
            .build()

        val req = Request.Builder()
            .url("${cloudUrl.trimEnd('/')}/api/malware/upload")
            .post(body)
            .build()

        return try {
            client.newCall(req).execute().use { resp ->
                if (resp.isSuccessful) Result.success() else Result.retry()
            }
        } catch (_: Exception) {
            Result.retry()
        }
    }
}

