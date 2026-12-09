package com.d3c0ix.guard.triage

import com.d3c0ix.guard.parser.ApkFeatures
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import java.net.IDN
import kotlin.math.exp

enum class TriageVerdict {
    BENIGN_WITH_EVIDENCE,
    LOW_RISK,
    SUSPICIOUS,
    HIGH_RISK,
    MALICIOUS_CONFIRMED,
    UNKNOWN_REVIEW,
}

data class TriageResult(
    val targetLabel: String,
    val targetType: String, // "url" or "apk"
    val verdict: TriageVerdict,
    val riskScore: Int,
    val confidence: Double?,
    val evidence: List<String>,
    val attckTechniques: List<String>,
    val durationMs: Long,
    val sha256: String? = null,
    val provenance: String = "Local heuristic + capability engine (no cloud reputation)",
)

/**
 * Compact linear model kept ONLY for development/parity reference.
 * Not used as the sole final verdict in production decisioning.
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
    private val RAW_IP_HOST = Regex("""^\d{1,3}(\.\d{1,3}){3}$""")

    // Verified benign allowlist domains (exact/suffix) for offline positive evidence
    private val VERIFIED_BENIGN_DOMAINS = setOf("example.org", "developer.android.com", "github.com")

    // Confirmed local IOC SHA-256 hashes with provenance
    private val CONFIRMED_MALICIOUS_SHA256 = mapOf(
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" to "LocalIOC-Sentinel (empty-file test fixture)",
    )

    // Development-only linear model exported from ml/exported_apk_model.json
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

    fun triageUrl(rawUrl: String): TriageResult {
        val startNs = System.nanoTime()
        val trimmed = rawUrl.trim()
        val parsed = trimmed.toHttpUrlOrNull()
        if (parsed == null) {
            val elapsed = ((System.nanoTime() - startNs) / 1_000_000L).coerceAtLeast(1L)
            return TriageResult(
                targetLabel = trimmed,
                targetType = "url",
                verdict = TriageVerdict.UNKNOWN_REVIEW,
                riskScore = 0,
                confidence = null,
                evidence = listOf("Invalid or unparseable HTTP/HTTPS URL"),
                attckTechniques = emptyList(),
                durationMs = elapsed,
            )
        }

        val host = parsed.host.lowercase()
        val asciiHost = runCatching { IDN.toASCII(host) }.getOrDefault(host)
        val fullLower = parsed.toString().lowercase()
        val evidence = mutableListOf<String>()
        val techniques = LinkedHashSet<String>()
        var score = 0

        if (RAW_IP_HOST.matches(host)) {
            evidence.add("Raw IPv4 host in URL ($host)")
            techniques.add("T1660 (Phishing)")
            score += 35
        }
        if (asciiHost.contains("xn--")) {
            evidence.add("IDN/Punycode domain detected ($asciiHost)")
            techniques.add("T1660 (Phishing)")
            score += 20
        }
        if (SUSPICIOUS_TLDS.any { host.endsWith(it) }) {
            evidence.add("High-risk TLD on host ($host)")
            techniques.add("T1660 (Phishing)")
            score += 20
        }
        val keywordHits = PHISHING_KEYWORDS.count { fullLower.contains(it) }
        if (keywordHits > 0) {
            evidence.add("Credential/phishing path keywords ($keywordHits)")
            techniques.add("T1417 (Input Capture)")
            score += minOf(35, keywordHits * 15)
        }
        if (!parsed.isHttps) {
            evidence.add("Unencrypted HTTP transport")
            score += 15
        }
        if (parsed.username.isNotEmpty() || fullLower.length > 100) {
            evidence.add("URL obfuscation or unusually long query/path")
            techniques.add("T1660 (Phishing)")
            score += 15
        }

        val riskScore = score.coerceIn(0, 100)
        val verdict = when {
            riskScore >= 65 -> TriageVerdict.HIGH_RISK
            riskScore >= 35 -> TriageVerdict.SUSPICIOUS
            evidence.isEmpty() && VERIFIED_BENIGN_DOMAINS.any { host == it || host.endsWith(".$it") } ->
                TriageVerdict.BENIGN_WITH_EVIDENCE
            else -> TriageVerdict.UNKNOWN_REVIEW
        }

        val finalEvidence = if (evidence.isEmpty()) {
            if (verdict == TriageVerdict.BENIGN_WITH_EVIDENCE) {
                listOf("Matched local verified domain allowlist ($host)")
            } else {
                listOf("No local phishing indicators, but destination reputation is unverified")
            }
        } else {
            evidence
        }

        val elapsedMs = ((System.nanoTime() - startNs) / 1_000_000L).coerceAtLeast(1L)
        return TriageResult(
            targetLabel = parsed.toString(),
            targetType = "url",
            verdict = verdict,
            riskScore = riskScore,
            confidence = null,
            evidence = finalEvidence,
            attckTechniques = techniques.toList(),
            durationMs = elapsedMs,
        )
    }

    fun triageApk(features: ApkFeatures, displayName: String): TriageResult {
        val startNs = System.nanoTime()
        val evidence = mutableListOf<String>()
        val techniques = LinkedHashSet<String>()

        val iocMatch = CONFIRMED_MALICIOUS_SHA256[features.sha256]
        if (iocMatch != null) {
            evidence.add("Confirmed malicious SHA-256 IOC: $iocMatch")
            val elapsedMs = ((System.nanoTime() - startNs) / 1_000_000L).coerceAtLeast(1L)
            return TriageResult(
                targetLabel = features.packageName ?: displayName,
                targetType = "apk",
                verdict = TriageVerdict.MALICIOUS_CONFIRMED,
                riskScore = 100,
                confidence = 1.0,
                evidence = evidence,
                attckTechniques = emptyList(),
                durationMs = elapsedMs,
                sha256 = features.sha256,
                provenance = iocMatch,
            )
        }

        // Layered capability signals: permissions alone never prove malware
        var capabilitySignals = 0
        if (features.dangerousPermissionCount > 0) {
            evidence.add("Dangerous permissions requested (${features.dangerousPermissionCount}) — observation only, not malware proof")
        }
        if (features.hasDynamicCodeLoading) {
            evidence.add("Dynamic code loading API (DexClassLoader)")
            techniques.add("T1407 (Download New Code at Runtime)")
            capabilitySignals++
        }
        if (features.hasRuntimeExec) {
            evidence.add("Process/shell execution API (Runtime.exec)")
            techniques.add("T1623 (Command and Scripting Interpreter)")
            capabilitySignals++
        }
        if (features.hasSmsApi) {
            evidence.add("SMS API usage (SmsManager)")
            techniques.add("T1582 (SMS Control)")
            capabilitySignals++
        }
        if (features.hasAccessibilityAbuse) {
            evidence.add("AccessibilityService binding/API detected")
            techniques.add("T1453 (Accessibility Services)")
            capabilitySignals++
        }
        if (features.urls.isNotEmpty()) {
            evidence.add("Embedded URLs in DEX (${features.urls.size})")
            techniques.add("T1437 (Application Layer Protocol)")
        }

        val permissionPoints = minOf(20, features.dangerousPermissionCount * 4)
        val capabilityPoints = capabilitySignals * 20 + (if (features.urls.isNotEmpty()) 10 else 0)
        val riskScore = (permissionPoints + capabilityPoints).coerceIn(0, 95)

        val verdict = when {
            capabilitySignals >= 3 -> TriageVerdict.HIGH_RISK
            capabilitySignals == 2 -> TriageVerdict.SUSPICIOUS
            capabilitySignals == 1 -> TriageVerdict.UNKNOWN_REVIEW
            features.dangerousPermissionCount > 0 -> TriageVerdict.LOW_RISK
            else -> TriageVerdict.BENIGN_WITH_EVIDENCE
        }

        val elapsedMs = ((System.nanoTime() - startNs) / 1_000_000L).coerceAtLeast(1L)
        return TriageResult(
            targetLabel = features.packageName ?: displayName,
            targetType = "apk",
            verdict = verdict,
            riskScore = riskScore,
            confidence = null,
            evidence = if (evidence.isEmpty()) listOf("No risky AXML/DEX capabilities observed") else evidence,
            attckTechniques = techniques.toList(),
            durationMs = elapsedMs,
            sha256 = features.sha256,
        )
    }
}
