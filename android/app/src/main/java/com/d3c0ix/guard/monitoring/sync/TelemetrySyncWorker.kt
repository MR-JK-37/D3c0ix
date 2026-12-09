package com.d3c0ix.guard.monitoring.sync

import android.content.Context
import android.os.Build
import androidx.work.BackoffPolicy
import androidx.work.Constraints
import androidx.work.CoroutineWorker
import androidx.work.ExistingWorkPolicy
import androidx.work.NetworkType
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import com.d3c0ix.guard.monitoring.persistence.MonitoringDatabase
import com.d3c0ix.guard.network.BackendEndpoint
import com.d3c0ix.guard.network.BackendProfile
import com.d3c0ix.guard.network.BackendValidationResult
import com.d3c0ix.guard.network.DecoyApiClient
import org.json.JSONArray
import java.util.concurrent.TimeUnit

/**
 * Durable WorkManager outbox worker that batches PENDING_SYNC monitoring
 * events to POST /v1/devices/{device_id}/events/batch and marks them
 * UPLOADED only after server acknowledgement.
 */
class TelemetrySyncWorker(
    appContext: Context,
    params: WorkerParameters,
) : CoroutineWorker(appContext, params) {

    override suspend fun doWork(): Result {
        val prefs = applicationContext.getSharedPreferences("d3c0ix_prefs", Context.MODE_PRIVATE)
        if (!prefs.getBoolean("cloud_sync_enabled", false)) {
            return Result.success()
        }

        val profile = runCatching {
            BackendProfile.valueOf(
                prefs.getString("backend_profile", BackendProfile.USB_ADB_REVERSE.name)
                    ?: BackendProfile.USB_ADB_REVERSE.name
            )
        }.getOrDefault(BackendProfile.USB_ADB_REVERSE)
        val rawUrl = prefs.getString("backend_url", "")?.trim().orEmpty()
        if (BackendEndpoint.validate(rawUrl, profile) !is BackendValidationResult.Valid) {
            return Result.failure()
        }

        val dao = MonitoringDatabase.getInstance(applicationContext).monitoringEventDao()
        val pending = dao.fetchPendingSync(limit = 50)
        if (pending.isEmpty()) return Result.success()

        val client = DecoyApiClient(rawUrl, profile)
        var deviceId = prefs.getString("registered_device_id", null)
        var deviceToken = prefs.getString("registered_device_token", null)

        if (deviceId.isNullOrBlank() || deviceToken.isNullOrBlank()) {
            val reg = runCatching {
                client.registerDevice(
                    deviceName = Build.MODEL ?: "AndroidDevice",
                    androidVersion = Build.VERSION.RELEASE ?: "16",
                    privilegeTier = 0,
                )
            }.getOrElse { return Result.retry() }
            deviceId = reg.first
            deviceToken = reg.second
            prefs.edit()
                .putString("registered_device_id", deviceId)
                .putString("registered_device_token", deviceToken)
                .apply()
        }

        val batchArray = JSONArray()
        for (entity in pending) {
            batchArray.put(entity.toDomain().toJson())
        }

        val ok = runCatching {
            client.sendDeviceEventsBatch(deviceId, deviceToken, batchArray.toString())
        }.getOrDefault(false)

        if (!ok) return Result.retry()

        dao.markUploaded(pending.map { it.eventId })
        prefs.edit().putLong("last_cloud_sync_ms", System.currentTimeMillis()).apply()
        return Result.success()
    }

    companion object {
        private const val WORK_NAME = "d3c0ix_telemetry_sync"

        fun enqueue(context: Context) {
            val constraints = Constraints.Builder()
                .setRequiredNetworkType(NetworkType.CONNECTED)
                .build()
            val req = OneTimeWorkRequestBuilder<TelemetrySyncWorker>()
                .setConstraints(constraints)
                .setBackoffCriteria(BackoffPolicy.EXPONENTIAL, 15, TimeUnit.SECONDS)
                .build()
            WorkManager.getInstance(context)
                .enqueueUniqueWork(WORK_NAME, ExistingWorkPolicy.KEEP, req)
        }
    }
}

