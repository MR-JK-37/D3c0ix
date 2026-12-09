package com.d3c0ix.guard.monitoring.sensors

import android.content.Context
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import com.d3c0ix.guard.monitoring.MonitoringEvent
import com.d3c0ix.guard.monitoring.MonitoringEventType
import com.d3c0ix.guard.monitoring.SensorHealthReport
import com.d3c0ix.guard.monitoring.SensorHealthStatus
import java.security.MessageDigest

data class InstalledAppSnapshot(
    val packageName: String,
    val versionCode: Long,
    val signingSha256: String?,
    val installerPackage: String?,
)

object AppInventorySensor {
    private const val PREF_NAME = "d3c0ix_app_inventory"

    fun checkHealth(context: Context): SensorHealthReport {
        return try {
            val count = snapshot(context).size
            SensorHealthReport(
                sensorId = "app_inventory",
                displayName = "Application Inventory",
                status = if (count > 0) SensorHealthStatus.ACTIVE else SensorHealthStatus.DEGRADED,
                detail = "$count visible packages enumerated via PackageManager",
            )
        } catch (t: Throwable) {
            SensorHealthReport(
                sensorId = "app_inventory",
                displayName = "Application Inventory",
                status = SensorHealthStatus.ERROR,
                detail = t.message ?: "PackageManager query failed",
            )
        }
    }

    @Suppress("DEPRECATION")
    fun snapshot(context: Context): Map<String, InstalledAppSnapshot> {
        val pm = context.packageManager
        val flags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            PackageManager.GET_SIGNING_CERTIFICATES
        } else {
            PackageManager.GET_SIGNATURES
        }
        val pkgs: List<PackageInfo> = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.getInstalledPackages(PackageManager.PackageInfoFlags.of(flags.toLong()))
        } else {
            pm.getInstalledPackages(flags)
        }

        val out = LinkedHashMap<String, InstalledAppSnapshot>(pkgs.size)
        for (pi in pkgs) {
            val vCode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                pi.longVersionCode
            } else {
                pi.versionCode.toLong()
            }
            val sigDigest = extractSigningSha256(pi)
            val installer = runCatching {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                    pm.getInstallSourceInfo(pi.packageName).installingPackageName
                } else {
                    pm.getInstallerPackageName(pi.packageName)
                }
            }.getOrNull()
            out[pi.packageName] = InstalledAppSnapshot(
                packageName = pi.packageName,
                versionCode = vCode,
                signingSha256 = sigDigest,
                installerPackage = installer,
            )
        }
        return out
    }

    fun diffAndPersist(context: Context, deviceId: String): List<MonitoringEvent> {
        val prefs = context.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE)
        val current = snapshot(context)
        val prevKeys = prefs.getStringSet("known_packages", emptySet()) ?: emptySet()
        val events = mutableListOf<MonitoringEvent>()

        if (prevKeys.isNotEmpty()) {
            for ((pkg, info) in current) {
                val prevVer = prefs.getLong("ver_$pkg", -1L)
                if (pkg !in prevKeys) {
                    events.add(
                        MonitoringEvent(
                            deviceId = deviceId,
                            eventType = MonitoringEventType.APP_INSTALLED,
                            sensorId = "app_inventory",
                            collectionMethod = "PackageManager.getInstalledPackages",
                            coverageScope = "visible_packages",
                            sourcePackage = pkg,
                            payloadHash = info.signingSha256,
                            sanitisedMetadata = "version=${info.versionCode};installer=${info.installerPackage ?: "unknown"}",
                        )
                    )
                } else if (prevVer >= 0L && info.versionCode != prevVer) {
                    events.add(
                        MonitoringEvent(
                            deviceId = deviceId,
                            eventType = MonitoringEventType.APP_UPDATED,
                            sensorId = "app_inventory",
                            collectionMethod = "PackageManager.getInstalledPackages",
                            coverageScope = "visible_packages",
                            sourcePackage = pkg,
                            payloadHash = info.signingSha256,
                            sanitisedMetadata = "old_ver=$prevVer;new_ver=${info.versionCode}",
                        )
                    )
                }
            }
            for (oldPkg in prevKeys) {
                if (oldPkg !in current) {
                    events.add(
                        MonitoringEvent(
                            deviceId = deviceId,
                            eventType = MonitoringEventType.APP_REMOVED,
                            sensorId = "app_inventory",
                            collectionMethod = "PackageManager.getInstalledPackages",
                            coverageScope = "visible_packages",
                            sourcePackage = oldPkg,
                        )
                    )
                }
            }
        }

        val editor = prefs.edit().putStringSet("known_packages", current.keys.toSet())
        for ((pkg, info) in current) {
            editor.putLong("ver_$pkg", info.versionCode)
        }
        editor.apply()
        return events
    }

    @Suppress("DEPRECATION")
    private fun extractSigningSha256(pi: PackageInfo): String? {
        val certBytes: ByteArray? = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            pi.signingInfo?.apkContentsSigners?.firstOrNull()?.toByteArray()
        } else {
            pi.signatures?.firstOrNull()?.toByteArray()
        }
        if (certBytes == null) return null
        return MessageDigest.getInstance("SHA-256")
            .digest(certBytes)
            .joinToString("") { "%02x".format(it) }
    }
}

