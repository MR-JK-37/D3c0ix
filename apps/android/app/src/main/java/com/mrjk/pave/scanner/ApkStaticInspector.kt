package com.mrjk.pave.scanner

import android.content.Context
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import java.io.File
import java.security.MessageDigest
import java.util.zip.ZipFile

data class ApkInspectionResult(
    val packageName: String,
    val versionName: String,
    val sha256: String,
    val signingCertSha256: String?,
    val permissions: List<String>,
    val exportedComponents: List<String>,
    val dexCount: Int,
    val nativeLibs: List<String>,
    val suspiciousIndicators: List<String>,
    val riskScore: Float,
    val verdict: String
)

/**
 * Lightweight on-device APK metadata & static inspector (Section 6.3).
 * Never claims a single permission alone is proof of RAT behaviour.
 */
object ApkStaticInspector {
    private val sensitivePermissions = setOf(
        "android.permission.BIND_ACCESSIBILITY_SERVICE",
        "android.permission.SYSTEM_ALERT_WINDOW",
        "android.permission.RECEIVE_BOOT_COMPLETED",
        "android.permission.READ_SMS",
        "android.permission.RECORD_AUDIO",
        "android.permission.CAMERA",
        "android.permission.REQUEST_INSTALL_PACKAGES"
    )

    fun inspectApkFile(context: Context, apkFile: File): ApkInspectionResult {
        val pm = context.packageManager
        val flags = PackageManager.GET_PERMISSIONS or
            PackageManager.GET_ACTIVITIES or
            PackageManager.GET_SERVICES or
            PackageManager.GET_RECEIVERS or
            PackageManager.GET_SIGNING_CERTIFICATES

        val pkgInfo: PackageInfo? = pm.getPackageArchiveInfo(apkFile.absolutePath, flags)
        val sha256 = sha256File(apkFile)

        val perms = pkgInfo?.requestedPermissions?.toList().orEmpty()
        val exported = buildList {
            pkgInfo?.services?.filter { it.exported }?.forEach { add("service:${it.name}") }
            pkgInfo?.receivers?.filter { it.exported }?.forEach { add("receiver:${it.name}") }
            pkgInfo?.activities?.filter { it.exported }?.forEach { add("activity:${it.name}") }
        }

        val certSha = pkgInfo?.signingInfo?.apkContentsSigners?.firstOrNull()?.let {
            MessageDigest.getInstance("SHA-256").digest(it.toByteArray()).joinToString("") { b -> "%02x".format(b) }
        }

        var dexCount = 0
        val nativeLibs = mutableListOf<String>()
        val indicators = mutableListOf<String>()

        ZipFile(apkFile).use { zip ->
            val entries = zip.entries()
            while (entries.hasMoreElements()) {
                val entry = entries.nextElement()
                if (entry.name.endsWith(".dex")) dexCount++
                if (entry.name.startsWith("lib/") && entry.name.endsWith(".so")) nativeLibs.add(entry.name)
            }
        }

        val matchedSensitive = perms.filter { it in sensitivePermissions }
        if (matchedSensitive.size >= 3) {
            indicators.add("Multiple high-privilege permissions (${matchedSensitive.size})")
        }
        if (exported.isNotEmpty()) {
            indicators.add("Exported components: ${exported.size}")
        }
        if (dexCount > 1) {
            indicators.add("Multi-DEX archive ($dexCount DEX files)")
        }

        val score = (matchedSensitive.size * 0.12f + (if (exported.isNotEmpty()) 0.15f else 0f) + (if (nativeLibs.isNotEmpty()) 0.10f else 0f))
            .coerceAtMost(1.0f)
        val verdict = when {
            score >= 0.65f -> "suspicious_upload_recommended"
            score >= 0.35f -> "review_recommended"
            else -> "low_risk_metadata"
        }

        return ApkInspectionResult(
            packageName = pkgInfo?.packageName ?: "unknown",
            versionName = pkgInfo?.versionName ?: "unknown",
            sha256 = sha256,
            signingCertSha256 = certSha,
            permissions = perms,
            exportedComponents = exported,
            dexCount = dexCount,
            nativeLibs = nativeLibs,
            suspiciousIndicators = indicators,
            riskScore = score,
            verdict = verdict
        )
    }

    private fun sha256File(file: File): String {
        val md = MessageDigest.getInstance("SHA-256")
        file.inputStream().use { input ->
            val buf = ByteArray(8192)
            while (true) {
                val n = input.read(buf)
                if (n <= 0) break
                md.update(buf, 0, n)
            }
        }
        return md.digest().joinToString("") { "%02x".format(it) }
    }
}

