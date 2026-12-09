package com.d3c0ix.guard.privilege

import android.app.admin.DevicePolicyManager
import android.content.Context
import android.content.pm.PackageManager
import java.io.File
import java.nio.charset.StandardCharsets
import java.security.KeyFactory
import java.security.Signature
import java.security.spec.X509EncodedKeySpec
import java.util.Base64

enum class PrivilegeTier(val level: Int, val label: String) {
    TIER_0_STANDARD(0, "Standard (Scan, Alert, VPN Block, Guided Uninstall)"),
    TIER_1_SHIZUKU_ADB(1, "Shizuku / ADB (Suspend, Force-Stop, Permission Revoke)"),
    TIER_2_DEVICE_OWNER(2, "Device Owner (Silent Uninstall, Hide Package)"),
    TIER_3_ROOT(3, "Root (Per-UID Redirect, Cgroup Freezer, Artifact Capture)"),
}

enum class ResponseMode {
    OBSERVE,
    CONTAIN,
    EVICT,
}

data class TierProbeResult(
    val tier: PrivilegeTier,
    val available: Boolean,
    val detail: String,
)

data class SignedCloudCommand(
    val action: String,
    val targetPackage: String,
    val responseMode: String,
    val nonce: String,
    val expTs: Long,
    val signatureB64: String,
) {
    fun canonicalBytes(): ByteArray {
        val msg = "$action|$targetPackage|$responseMode|$nonce|$expTs"
        return msg.toByteArray(StandardCharsets.UTF_8)
    }
}

object PrivilegeManager {
    private val ALLOWED_ACTIONS = setOf(
        "OBSERVE",
        "CONTAIN_SUSPEND",
        "CONTAIN_REVOKE_PERMS",
        "EVICT_UNINSTALL",
    )

    private val PROTECTED_PREFIXES = listOf(
        "android",
        "com.android.",
        "com.google.android.",
        "com.d3c0ix.guard",
    )

    private val PACKAGE_REGEX = Regex("^[a-zA-Z][a-zA-Z0-9_]*(\\.[a-zA-Z0-9_]+)+$")

    fun probeTiers(context: Context): List<TierProbeResult> {
        val shizukuInstalled = runCatching {
            context.packageManager.getPackageInfo("moe.shizuku.privileged.api", 0)
            true
        }.getOrDefault(false)

        val dpm = context.getSystemService(Context.DEVICE_POLICY_SERVICE) as? DevicePolicyManager
        val isDeviceOwner = runCatching {
            dpm?.isDeviceOwnerApp(context.packageName) ?: false
        }.getOrDefault(false)

        val hasRootBinary = listOf("/system/bin/su", "/system/xbin/su", "/sbin/su")
            .any { File(it).exists() }

        return listOf(
            TierProbeResult(PrivilegeTier.TIER_0_STANDARD, true, "Active on stock Android"),
            TierProbeResult(
                PrivilegeTier.TIER_1_SHIZUKU_ADB,
                shizukuInstalled,
                if (shizukuInstalled) "Shizuku service detected" else "Shizuku not installed",
            ),
            TierProbeResult(
                PrivilegeTier.TIER_2_DEVICE_OWNER,
                isDeviceOwner,
                if (isDeviceOwner) "App is Device Owner" else "Not provisioned as Device Owner",
            ),
            TierProbeResult(
                PrivilegeTier.TIER_3_ROOT,
                hasRootBinary,
                if (hasRootBinary) "su binary present" else "No root binary detected",
            ),
        )
    }

    fun isTargetPackageAllowed(packageName: String): Boolean {
        if (!PACKAGE_REGEX.matches(packageName)) return false
        return PROTECTED_PREFIXES.none { prefix ->
            packageName == prefix || packageName.startsWith(prefix)
        }
    }

    fun verifySignedCommand(
        cmd: SignedCloudCommand,
        publicKeySpkiB64: String,
        seenNonces: MutableSet<String>,
        nowEpochSeconds: Long = System.currentTimeMillis() / 1000L,
    ): Pair<Boolean, String> {
        if (cmd.action !in ALLOWED_ACTIONS) return false to "action_not_allowlisted"
        if (!isTargetPackageAllowed(cmd.targetPackage)) return false to "protected_or_invalid_package"
        if (cmd.expTs < nowEpochSeconds) return false to "command_expired"
        if (cmd.nonce in seenNonces) return false to "nonce_replayed"

        return try {
            val keyBytes = Base64.getDecoder().decode(publicKeySpkiB64)
            val sigBytes = Base64.getDecoder().decode(cmd.signatureB64)
            val keySpec = X509EncodedKeySpec(keyBytes)
            val pubKey = KeyFactory.getInstance("Ed25519").generatePublic(keySpec)
            val verifier = Signature.getInstance("Ed25519")
            verifier.initVerify(pubKey)
            verifier.update(cmd.canonicalBytes())
            val ok = verifier.verify(sigBytes)
            if (ok) {
                seenNonces.add(cmd.nonce)
                true to "ok"
            } else {
                false to "invalid_signature"
            }
        } catch (e: Exception) {
            false to (e.message ?: "verification_error")
        }
    }
}

