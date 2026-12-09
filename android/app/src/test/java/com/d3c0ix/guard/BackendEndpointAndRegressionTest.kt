package com.d3c0ix.guard

import com.d3c0ix.guard.network.ApiCallException
import com.d3c0ix.guard.network.BackendEndpoint
import com.d3c0ix.guard.network.BackendProfile
import com.d3c0ix.guard.network.BackendValidationResult
import com.d3c0ix.guard.network.DecoyApiClient
import com.d3c0ix.guard.parser.ApkFeatures
import com.d3c0ix.guard.triage.OnDeviceTriageEngine
import com.d3c0ix.guard.triage.TriageVerdict
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class BackendEndpointAndRegressionTest {

    @Test
    fun backendEndpointValidationCoversAllEdgeCases() {
        assertTrue(BackendEndpoint.validate("", BackendProfile.LAN_DEVICE) is BackendValidationResult.Invalid)
        assertTrue(BackendEndpoint.validate("127.0.0.1:8000", BackendProfile.USB_ADB_REVERSE) is BackendValidationResult.Invalid)
        assertTrue(BackendEndpoint.validate("ftp://127.0.0.1:8000", BackendProfile.USB_ADB_REVERSE) is BackendValidationResult.Invalid)
        assertTrue(BackendEndpoint.validate("http://127.0.0.1:99999", BackendProfile.USB_ADB_REVERSE) is BackendValidationResult.Invalid)
        assertTrue(BackendEndpoint.validate("http://user:pass@127.0.0.1:8000", BackendProfile.USB_ADB_REVERSE) is BackendValidationResult.Invalid)
        assertTrue(BackendEndpoint.validate("http://api.d3c0ix.example.com", BackendProfile.PRODUCTION_HTTPS) is BackendValidationResult.Invalid)
        assertTrue(BackendEndpoint.validate("https://api.d3c0ix.example.com", BackendProfile.PRODUCTION_HTTPS) is BackendValidationResult.Invalid)

        assertTrue(BackendEndpoint.validate("http://127.0.0.1:8000/", BackendProfile.USB_ADB_REVERSE) is BackendValidationResult.Valid)
        assertTrue(BackendEndpoint.validate("http://10.0.2.2:8000", BackendProfile.EMULATOR) is BackendValidationResult.Valid)
        assertTrue(BackendEndpoint.validate("http://192.168.1.50:8000", BackendProfile.LAN_DEVICE) is BackendValidationResult.Valid)
        assertTrue(BackendEndpoint.validate("https://guard.mydomain.in/api", BackendProfile.PRODUCTION_HTTPS) is BackendValidationResult.Valid)
    }

    @Test
    fun diagnosticsCheckHealthNeverThrowsOnEmptyOrMalformedUrl() = runBlocking {
        for (bad in listOf("", "   ", "not-a-url", "ftp://127.0.0.1:8000", "http://:8000")) {
            val client = DecoyApiClient(bad, BackendProfile.LAN_DEVICE)
            val diag = client.checkHealth()
            assertFalse(diag.reachable)
            assertEquals("INVALID_BACKEND_URL", diag.errorCategory)
        }
    }

    @Test
    fun benignTaskReminderWithDangerousPermissionsIsNotMalicious() {
        val taskReminder = ApkFeatures(
            sha256 = "a".repeat(64),
            packageName = "com.example.taskreminder",
            permissions = listOf(
                "android.permission.READ_CONTACTS",
                "android.permission.ACCESS_FINE_LOCATION",
                "android.permission.RECORD_AUDIO",
            ),
            urls = emptyList(),
            hasDynamicCodeLoading = false,
            hasRuntimeExec = false,
            hasSmsApi = false,
            hasAccessibilityAbuse = false,
            dangerousPermissionCount = 3,
        )
        val res = OnDeviceTriageEngine.triageApk(taskReminder, "task-reminder.apk")
        assertEquals(TriageVerdict.LOW_RISK, res.verdict)
    }

    @Test
    fun cloudflareHostedAndUnverifiedUrlsAreNotFalselyMarkedMaliciousOrVerifiedBenign() {
        val cfSite = OnDeviceTriageEngine.triageUrl("https://my-notes.pages.dev/home")
        assertEquals(TriageVerdict.UNKNOWN_REVIEW, cfSite.verdict)

        val unknownSite = OnDeviceTriageEngine.triageUrl("https://some-unknown-site.net/app")
        assertEquals(TriageVerdict.UNKNOWN_REVIEW, unknownSite.verdict)
    }

    @Test
    fun htmlAndMalformedJsonResponsesAreRejectedWithTypedErrors() {
        val client = DecoyApiClient("http://127.0.0.1:8000", BackendProfile.USB_ADB_REVERSE)

        val htmlErr = runCatching {
            client.parseJsonResponse(200, "text/html; charset=utf-8", "<!DOCTYPE html><html></html>", "links_submit")
        }.exceptionOrNull() as ApiCallException
        assertEquals("UNEXPECTED_CONTENT_TYPE", htmlErr.errorCategory)

        val jsonErr = runCatching {
            client.parseJsonResponse(200, "application/json", "{not-json", "links_submit")
        }.exceptionOrNull() as ApiCallException
        assertEquals("INVALID_JSON_RESPONSE", jsonErr.errorCategory)

        val schemaErr = runCatching {
            client.parseJsonResponse(200, "application/json", """{"ok":true}""", "links_submit", listOf("session_id"))
        }.exceptionOrNull() as ApiCallException
        assertEquals("INVALID_API_RESPONSE_SCHEMA", schemaErr.errorCategory)

        val workerErr = runCatching {
            client.parseJsonResponse(502, "text/plain", "bad gateway", "links_submit")
        }.exceptionOrNull() as ApiCallException
        assertEquals("BROWSER_WORKER_UNAVAILABLE", workerErr.errorCategory)

        val ssrfErr = runCatching {
            client.parseJsonResponse(403, "application/json", """{"detail":"Offline mode blocks external"}""", "links_submit")
        }.exceptionOrNull() as ApiCallException
        assertEquals("SSRF_POLICY_BLOCKED", ssrfErr.errorCategory)
    }
}

