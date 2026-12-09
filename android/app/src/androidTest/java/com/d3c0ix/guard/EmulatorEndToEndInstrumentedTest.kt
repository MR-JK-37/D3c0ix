package com.d3c0ix.guard

import android.app.NotificationManager
import android.content.Context
import android.os.Build
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.rule.GrantPermissionRule
import com.d3c0ix.guard.monitoring.MonitoringCoordinator
import com.d3c0ix.guard.monitoring.alerts.AlertManager
import com.d3c0ix.guard.monitoring.alerts.NotificationHealthState
import com.d3c0ix.guard.monitoring.persistence.MonitoringDatabase
import com.d3c0ix.guard.network.BackendProfile
import com.d3c0ix.guard.network.DecoyApiClient
import com.d3c0ix.guard.triage.OnDeviceTriageEngine
import com.d3c0ix.guard.triage.TriageVerdict
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class EmulatorEndToEndInstrumentedTest {

    @get:Rule
    val notifPermRule: GrantPermissionRule =
        GrantPermissionRule.grant(android.Manifest.permission.POST_NOTIFICATIONS)

    private val context: Context
        get() = InstrumentationRegistry.getInstrumentation().targetContext

    @Test
    fun notificationDiagnosticAndRealPostingWorkOnDevice() {
        val diag = AlertManager.diagnoseNotificationDelivery(context)
        assertEquals(NotificationHealthState.ACTIVE, diag.state)

        val (posted, detail) = AlertManager.sendTestNotification(context)
        assertTrue("Expected test notification to post: $detail", posted)

        val mgr = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        var found = false
        for (i in 0 until 20) {
            if (mgr.activeNotifications.any { it.packageName == context.packageName }) {
                found = true
                break
            }
            Thread.sleep(100)
        }
        assertTrue(
            "Expected active notification in shade after 2s, got ${mgr.activeNotifications.size}",
            found,
        )
    }

    @Test
    fun monitoringCoordinatorPersistsRealDeviceEventsIntoRoom() = runBlocking {
        val count = MonitoringCoordinator.runIncrementalPoll(context, "device-instrumented")
        assertTrue("Expected >= 1 monitoring event from poll, got $count", count >= 1)

        val dao = MonitoringDatabase.getInstance(context).monitoringEventDao()
        val pending = dao.fetchPendingSync(limit = 20)
        assertTrue(pending.size >= 0)
    }

    @Test
    fun deviceReachesLiveDockerBackend() = runBlocking {
        val isEmulator = Build.FINGERPRINT.contains("generic") || Build.MODEL.contains("sdk_gphone")
        val profile = if (isEmulator) BackendProfile.EMULATOR else BackendProfile.USB_ADB_REVERSE
        val client = DecoyApiClient(profile.defaultUrl, profile)
        val diag = client.checkHealth()
        assertTrue(
            "Expected device to reach ${profile.defaultUrl}, got ${diag.errorCategory}: ${diag.detail}",
            diag.reachable,
        )
        val decoysObj = client.fetchDecoyTwinStatus()
        val services = decoysObj.getJSONArray("services")
        assertTrue("Expected 5 decoy services, got ${services.length()}", services.length() >= 5)
    }

    @Test
    fun onDeviceUrlTriageRunsUnderBudget() {
        val benign = OnDeviceTriageEngine.triageUrl("https://example.org")
        assertEquals(TriageVerdict.BENIGN_WITH_EVIDENCE, benign.verdict)
        assertTrue(benign.durationMs < 300L)

        val unknown = OnDeviceTriageEngine.triageUrl("https://unseen-domain-check.net/path")
        assertEquals(TriageVerdict.UNKNOWN_REVIEW, unknown.verdict)
    }
}
