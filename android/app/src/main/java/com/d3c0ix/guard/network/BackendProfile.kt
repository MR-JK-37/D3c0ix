package com.d3c0ix.guard.network

import java.net.ConnectException
import java.net.SocketTimeoutException
import java.net.UnknownHostException
import javax.net.ssl.SSLException

enum class BackendProfile(val label: String, val defaultUrl: String) {
    USB_ADB_REVERSE("USB (adb reverse tcp:8000)", "http://127.0.0.1:8000"),
    EMULATOR("Android Emulator", "http://10.0.2.2:8000"),
    LAN_DEVICE("Physical Phone (LAN)", "http://192.168.1.100:8000"),
    PRODUCTION_HTTPS("Production HTTPS", "https://api.d3c0ix.example.com"),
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

