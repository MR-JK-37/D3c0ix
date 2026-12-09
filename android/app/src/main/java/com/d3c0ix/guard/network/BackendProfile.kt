package com.d3c0ix.guard.network

import okhttp3.HttpUrl
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import java.net.ConnectException
import java.net.SocketTimeoutException
import java.net.UnknownHostException
import javax.net.ssl.SSLException

enum class BackendProfile(val label: String, val defaultUrl: String) {
    USB_ADB_REVERSE("USB (adb reverse tcp:8000)", "http://127.0.0.1:8000"),
    EMULATOR("Android Emulator", "http://10.0.2.2:8000"),
    LAN_DEVICE("Physical Phone (LAN)", ""),
    PRODUCTION_HTTPS("Production HTTPS", ""),
}

sealed class BackendValidationResult {
    data class Valid(val endpoint: BackendEndpoint) : BackendValidationResult()
    data class Invalid(val errorCode: String, val reason: String) : BackendValidationResult()
}

data class BackendEndpoint(
    val normalizedHttpUrl: HttpUrl,
    val profile: BackendProfile,
) {
    val baseUrlString: String
        get() = normalizedHttpUrl.toString().trimEnd('/')

    fun buildEndpointUrl(vararg pathSegments: String): HttpUrl {
        val builder = normalizedHttpUrl.newBuilder()
        for (seg in pathSegments) {
            if (seg.isNotEmpty()) builder.addPathSegment(seg)
        }
        return builder.build()
    }

    fun buildWebSocketUrl(vararg pathSegments: String): String {
        val httpUrl = buildEndpointUrl(*pathSegments).toString()
        return when {
            httpUrl.startsWith("https://") -> "wss://" + httpUrl.removePrefix("https://")
            httpUrl.startsWith("http://") -> "ws://" + httpUrl.removePrefix("http://")
            else -> httpUrl
        }
    }

    companion object {
        private val PLACEHOLDER_HOSTS = setOf("example.com", "api.d3c0ix.example.com", "localhost.localdomain")

        fun validate(rawUrl: String, profile: BackendProfile): BackendValidationResult {
            val trimmed = rawUrl.trim()
            if (trimmed.isEmpty()) {
                return BackendValidationResult.Invalid(
                    "INVALID_BACKEND_URL",
                    "Backend URL is empty. Enter a valid URL for ${profile.label}.",
                )
            }
            if (trimmed.any { it.isWhitespace() }) {
                return BackendValidationResult.Invalid(
                    "INVALID_BACKEND_URL",
                    "Backend URL must not contain whitespace.",
                )
            }
            val parsed = trimmed.toHttpUrlOrNull()
                ?: return BackendValidationResult.Invalid(
                    "INVALID_BACKEND_URL",
                    "Malformed URL '$trimmed'. Expected http:// or https:// with a valid host and port.",
                )

            if (parsed.username.isNotEmpty() || parsed.password.isNotEmpty()) {
                return BackendValidationResult.Invalid(
                    "INVALID_BACKEND_URL",
                    "URL must not contain embedded user credentials.",
                )
            }
            if (parsed.host.isBlank()) {
                return BackendValidationResult.Invalid(
                    "INVALID_BACKEND_URL",
                    "URL host is missing.",
                )
            }
            if (parsed.port !in 1..65535) {
                return BackendValidationResult.Invalid(
                    "INVALID_BACKEND_URL",
                    "Invalid TCP port: ${parsed.port}.",
                )
            }
            if (profile == BackendProfile.PRODUCTION_HTTPS) {
                if (!parsed.isHttps) {
                    return BackendValidationResult.Invalid(
                        "INVALID_BACKEND_URL",
                        "Production profile requires HTTPS.",
                    )
                }
                val h = parsed.host.lowercase()
                if (h in PLACEHOLDER_HOSTS || h.endsWith(".example.com") || h.endsWith(".invalid")) {
                    return BackendValidationResult.Invalid(
                        "INVALID_BACKEND_URL",
                        "Production host '$h' is a placeholder domain.",
                    )
                }
            }
            // Strip query/fragment while preserving any reverse-proxy base path cleanly
            val clean = parsed.newBuilder()
                .query(null)
                .fragment(null)
                .build()
            return BackendValidationResult.Valid(BackendEndpoint(clean, profile))
        }
    }
}

data class ConnectionDiagnostic(
    val baseUrl: String,
    val profile: BackendProfile,
    val reachable: Boolean,
    val tlsActive: Boolean,
    val errorCategory: String,
    val detail: String,
    val checkedAtMs: Long,
)

object DiagnosticClassifier {
    fun classifyThrowable(err: Throwable): Pair<String, String> {
        return when (err) {
            is UnknownHostException -> "DNS_FAILURE" to "Could not resolve backend host: ${err.message}"
            is ConnectException -> "TCP_CONNECTION_REFUSED" to "TCP connection refused: ${err.message}"
            is SocketTimeoutException -> "TIMEOUT" to "Connection timed out: ${err.message}"
            is SSLException -> "TLS_CERTIFICATE_ERROR" to "TLS handshake failed: ${err.message}"
            else -> "NETWORK_ERROR" to (err.message ?: err::class.java.simpleName)
        }
    }

    fun classifyHttpStatus(code: Int): String {
        return when (code) {
            401, 403 -> "HTTP_AUTH_DENIED ($code)"
            404 -> "HTTP_NOT_FOUND (404)"
            413 -> "UPLOAD_TOO_LARGE (413)"
            429 -> "RATE_LIMITED (429)"
            in 500..599 -> "SERVER_ERROR ($code)"
            else -> "HTTP_ERROR ($code)"
        }
    }
}
