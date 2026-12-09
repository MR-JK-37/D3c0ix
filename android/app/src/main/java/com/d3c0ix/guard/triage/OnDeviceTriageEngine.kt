package com.d3c0ix.guard.triage

import com.d3c0ix.guard.parser.ApkFeatures
import kotlin.math.exp

enum class TriageVerdict {
    BENIGN,
    SUSPICIOUS,
    MALICIOUS,
}

data class TriageResult(
    val targetLabel: String,
    val targetType: String, // "url" or "apk"
    val verdict: TriageVerdict,
    val riskScore: Int,
    val confidence: Double,
    val evidence: List<String>,
    val attckTechniques: List<String>,
    val durationMs: Long,
    val sha256: String? = null,
)

/**
 * Pure-Kotlin linear logistic model for on-device APK/URL triage.
 * Keeps the release APK tiny without requiring TFLite native libraries.
 */
data class LinearModelWeights(
    val bias: Double,
    val weights: DoubleArray,
) {
    fun predictProbability(features: DoubleArray): Double {
        var z = bias
        val n = minOf(weights.size, features.size)
        for (i in 0 until n) {
            z += weights[i] * features[i]
        }
        return 1.0 / (1.0 + exp(-z))
    }
}

object OnDeviceTriageEngine {
    private val SUSPICIOUS_TLDS = setOf(".xyz", ".top", ".tk", ".ml", ".ga", ".cf", ".gq", ".zip", ".mov")
    private val PHISHING_KEYWORDS = listOf("login", "verify", "update-bank", "kyc", "signin", "wallet", "otp", "secure-account")
    private val RAW_IP_URL = Regex("""^https?://\d{1,3}(\.\d{1,3}){3}(:\d+)?(/.*)?$""")

    // Exported from ml/exported_apk_model.json (d3c0ix_apk_linear_v1)
    val APK_LINEAR_MODEL = LinearModelWeights(
        bias = -7.772067723630132,
        weights = doubleArrayOf(
            2.9920776871273733,
            1.1652815134568903,
            0.6163541402952618,
            0.6226947552636709,
            0.42472005869508567,
            1.5025189111268744,
        ),
    )

    // Exported from ml/exported_url_model.json (d3c0ix_url_linear_v1)
    val URL_LINEAR_MODEL = LinearModelWeights(
        bias = -4.042919029041402,
        weights = doubleArrayOf(
            1.1827734846321187,
            1.3982450047976158,
            4.36762440058943,
            0.9836852232661494,
            1.00963598360018,
        ),
    )

    private val BLOCKED_SHA256 = setOf(
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", // empty-file sentinel
    )

    fun triageUrl(url: String): TriageResult {
        val startNs = System.nanoTime()
        val lower = url.trim().lowercase()
        val evidence = mutableListOf<String>()
        val techniques = LinkedHashSet<String>()

        val isRawIp = if (RAW_IP_URL.matches(lower)) {
            evidence.add("Raw IPv4 host in URL (no domain)")
            techniques.add("T1660 (Phishing)")
            1.0
        } else 0.0

        val hasSuspiciousTld = if (SUSPICIOUS_TLDS.any { lower.contains("$it/") || lower.endsWith(it) }) {
            evidence.add("High-risk TLD detected")
            techniques.add("T1660 (Phishing)")
            1.0
        } else 0.0

        val keywordHits = PHISHING_KEYWORDS.count { lower.contains(it) }
        if (keywordHits > 0) {
            evidence.add("Credential/phishing keywords ($keywordHits)")
            techniques.add("T1417 (Input Capture)")
        }

        val isCleartext = if (lower.startsWith("http://")) {
            evidence.add("Unencrypted HTTP transport")
            1.0
        } else 0.0

        val hasObfuscation = if (lower.contains("@") || lower.length > 90) {
            evidence.add("Obfuscated or abnormally long URL")
            techniques.add("T1660 (Phishing)")
            1.0
        } else 0.0

        val prob = URL_LINEAR_MODEL.predictProbability(
            doubleArrayOf(isRawIp, hasSuspiciousTld, keywordHits.toDouble(), isCleartext, hasObfuscation)
        )
        val riskScore = (prob * 100.0).toInt().coerceIn(0, 100)
        val verdict = when {
            riskScore >= 70 -> TriageVerdict.MALICIOUS
            riskScore >= 40 -> TriageVerdict.SUSPICIOUS
            else -> TriageVerdict.BENIGN
        }
        val elapsedMs = ((System.nanoTime() - startNs) / 1_000_000L).coerceAtLeast(1L)

        return TriageResult(
            targetLabel = url,
            targetType = "url",
            verdict = verdict,
            riskScore = riskScore,
            confidence = prob,
            evidence = if (evidence.isEmpty()) listOf("No local phishing indicators") else evidence,
            attckTechniques = techniques.toList(),
            durationMs = elapsedMs,
        )
    }

    fun triageApk(features: ApkFeatures, displayName: String): TriageResult {
        val startNs = System.nanoTime()
        val evidence = mutableListOf<String>()
        val techniques = LinkedHashSet<String>()

        if (features.sha256 in BLOCKED_SHA256) {
            evidence.add("Matched local IOC SHA-256 blocklist")
        }
        if (features.dangerousPermissionCount > 0) {
            evidence.add("Dangerous permissions: ${features.dangerousPermissionCount}")
        }
        if (features.hasDynamicCodeLoading) {
            evidence.add("Dynamic code loading (DexClassLoader)")
            techniques.add("T1407 (Download New Code at Runtime)")
        }
        if (features.hasRuntimeExec) {
            evidence.add("Process/shell execution API (Runtime.exec)")
            techniques.add("T1623 (Command and Scripting Interpreter)")
        }
        if (features.hasSmsApi) {
            evidence.add("SMS interception/sending API (SmsManager)")
            techniques.add("T1582 (SMS Control)")
        }
        if (features.hasAccessibilityAbuse) {
            evidence.add("AccessibilityService binding/API detected")
            techniques.add("T1453 (Accessibility Services)")
        }
        if (features.urls.isNotEmpty()) {
            evidence.add("Embedded URLs in DEX: ${features.urls.size}")
            techniques.add("T1437 (Application Layer Protocol)")
        }

        val prob = APK_LINEAR_MODEL.predictProbability(
            doubleArrayOf(
                features.dangerousPermissionCount.toDouble(),
                if (features.hasDynamicCodeLoading) 1.0 else 0.0,
                if (features.hasRuntimeExec) 1.0 else 0.0,
                if (features.hasSmsApi) 1.0 else 0.0,
                if (features.hasAccessibilityAbuse) 1.0 else 0.0,
                features.urls.size.coerceAtMost(5).toDouble(),
            )
        )
        val riskScore = (prob * 100.0).toInt().coerceIn(0, 100)
        val verdict = when {
            features.sha256 in BLOCKED_SHA256 || riskScore >= 70 -> TriageVerdict.MALICIOUS
            riskScore >= 40 -> TriageVerdict.SUSPICIOUS
            else -> TriageVerdict.BENIGN
        }
        val elapsedMs = ((System.nanoTime() - startNs) / 1_000_000L).coerceAtLeast(1L)

        return TriageResult(
            targetLabel = features.packageName ?: displayName,
            targetType = "apk",
            verdict = verdict,
            riskScore = riskScore,
            confidence = prob,
            evidence = if (evidence.isEmpty()) listOf("Clean local AXML/DEX triage") else evidence,
            attckTechniques = techniques.toList(),
            durationMs = elapsedMs,
            sha256 = features.sha256,
        )
    }
}

