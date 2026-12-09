package com.d3c0ix.guard.monitoring.sync

import android.content.Context
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import com.d3c0ix.guard.monitoring.MonitoringCoordinator
import java.util.concurrent.TimeUnit

/**
 * Bounded periodic WorkManager collector for Stock Android Tier 0 sensors
 * (AppInventory diff, UsageStats incremental poll, DeviceState).
 * Runs only after user accepts the monitoring disclosure.
 */
class PeriodicMonitoringWorker(
    appContext: Context,
    params: WorkerParameters,
) : CoroutineWorker(appContext, params) {

    override suspend fun doWork(): Result {
        val prefs = applicationContext.getSharedPreferences("d3c0ix_prefs", Context.MODE_PRIVATE)
        if (!prefs.getBoolean("disclosure_accepted", false)) {
            return Result.success()
        }
        val deviceId = prefs.getString("device_id", "local-android") ?: "local-android"
        MonitoringCoordinator.runIncrementalPoll(applicationContext, deviceId)
        return Result.success()
    }

    companion object {
        private const val WORK_NAME = "d3c0ix_periodic_monitoring"

        fun schedule(context: Context) {
            val req = PeriodicWorkRequestBuilder<PeriodicMonitoringWorker>(15, TimeUnit.MINUTES)
                .build()
            WorkManager.getInstance(context).enqueueUniquePeriodicWork(
                WORK_NAME,
                ExistingPeriodicWorkPolicy.KEEP,
                req,
            )
        }
    }
}

