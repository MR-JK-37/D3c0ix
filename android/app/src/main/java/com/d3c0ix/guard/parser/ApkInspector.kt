package com.d3c0ix.guard.parser

import java.io.ByteArrayInputStream
import java.io.InputStream
import java.security.MessageDigest
import java.util.zip.ZipInputStream

data class ApkFeatures(
    val sha256: String,
    val packageName: String?,
    val permissions: List<String>,
    val urls: List<String>,
    val hasDynamicCodeLoading: Boolean,
    val hasRuntimeExec: Boolean,
    val hasSmsApi: Boolean,
    val hasAccessibilityAbuse: Boolean,
    val dangerousPermissionCount: Int,
)

object ApkInspector {
    private val DANGEROUS_PERMS = setOf(
        "android.permission.READ_SMS",
        "android.permission.RECEIVE_SMS",
        "android.permission.SEND_SMS",
        "android.permission.READ_CONTACTS",
        "android.permission.ACCESS_FINE_LOCATION",
        "android.permission.RECORD_AUDIO",
        "android.permission.CAMERA",
        "android.permission.REQUEST_INSTALL_PACKAGES",
        "android.permission.SYSTEM_ALERT_WINDOW",
    )

    fun inspectBytes(apkBytes: ByteArray): ApkFeatures {
        val sha256 = MessageDigest.getInstance("SHA-256")
            .digest(apkBytes)
            .joinToString("") { "%02x".format(it) }

        var manifest = ParsedManifest(null, emptyList(), emptyList(), false, false)
        val urls = LinkedHashSet<String>()
        var dexDcl = false
        var dexExec = false
        var dexSms = false
        var dexAcc = false

        ZipInputStream(ByteArrayInputStream(apkBytes)).use { zis ->
            var entry = zis.nextEntry
            while (entry != null) {
                val name = entry.name
                if (name == "AndroidManifest.xml") {
                    manifest = AxmlParser.parse(zis.readBytes())
                } else if (name.startsWith("classes") && name.endsWith(".dex")) {
                    val dex = DexStringParser.parseIndicators(zis.readBytes())
                    urls.addAll(dex.urls)
                    dexDcl = dexDcl || dex.hasDynamicCodeLoading
                    dexExec = dexExec || dex.hasRuntimeExec
                    dexSms = dexSms || dex.hasSmsApi
                    dexAcc = dexAcc || dex.hasAccessibilityApi
                }
                zis.closeEntry()
                entry = zis.nextEntry
            }
        }

        val dangerousCount = manifest.permissions.count { it in DANGEROUS_PERMS }

        return ApkFeatures(
            sha256 = sha256,
            packageName = manifest.packageName,
            permissions = manifest.permissions,
            urls = urls.toList(),
            hasDynamicCodeLoading = dexDcl,
            hasRuntimeExec = dexExec,
            hasSmsApi = dexSms,
            hasAccessibilityAbuse = manifest.hasAccessibilityBind || dexAcc,
            dangerousPermissionCount = dangerousCount,
        )
    }

    fun inspectStream(input: InputStream): ApkFeatures = inspectBytes(input.readBytes())
}

