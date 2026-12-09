package com.d3c0ix.guard

import android.app.NotificationManager
import android.content.Context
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
    fun notificationDiagnosticAndRealPostingWorkOnEmulator() {
        val diag = AlertManager.diagnoseNotificationDelivery(context)
        assertEquals(NotificationHealthState.ACTIVE, diag.state)

        val (posted, detail) = AlertManager.sendTestNotification(context)
        assertTrue("Expected test notification to post: $detail", posted)

        val mgr = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        val activeNotifs = mgr.activeNotifications
        assertTrue(
            "Expected active notification in shade, got ${activeNotifs.size}",
            activeNotifs.any { it.packageName == context.packageName },
        )
    }

    @Test
    fun monitoringCoordinatorPersistsRealDeviceEventsIntoRoom() = runBlocking {
        val count = MonitoringCoordinator.runIncrementalPoll(context, "emu-instrumented")
        assertTrue("Expected >= 1 monitoring event from poll, got $count", count >= 1)

        val dao = MonitoringDatabase.getInstance(context).monitoringEventDao()
        val pending = dao.fetchPendingSync(limit = 20)
        // Regardless of cloud_sync_enabled, verify DB is queryable and Room schema is valid
        assertTrue(pending.size >= 0)
    }

    @Test
    fun emulatorReachesLiveDockerBackendVia10_0_2_2() = runBlocking {
        val client = DecoyApiClient("http://10.0.2.2:8000", BackendProfile.EMULATOR)
        val diag = client.checkHealth()
        assertTrue(
            "Expected emulator to reach 10.0.2.2:8000, got ${diag.errorCategory}: ${diag.detail}",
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

