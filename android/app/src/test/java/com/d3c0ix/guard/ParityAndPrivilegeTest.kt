package com.d3c0ix.guard

import com.d3c0ix.guard.privilege.PrivilegeManager
import com.d3c0ix.guard.triage.OnDeviceTriageEngine
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ParityAndPrivilegeTest {

    @Test
    fun apkAndUrlLinearModelMatchPythonReference() {
        // Expected values computed by ml.train_and_export.predict_linear_prob
        val apkProb = OnDeviceTriageEngine.APK_LINEAR_MODEL.predictProbability(
            doubleArrayOf(3.0, 1.0, 0.0, 1.0, 1.0, 2.0)
        )
        // z = -7.772067723630132 + 3*2.9920776871273733 + 1.1652815134568903 + 0.6226947552636709 + 0.42472005869508567 + 2*1.5025189111268744 = 6.4219
        assertEquals(0.998377, apkProb, 1e-4)

        val urlProb = OnDeviceTriageEngine.URL_LINEAR_MODEL.predictProbability(
            doubleArrayOf(1.0, 1.0, 2.0, 1.0, 0.0)
        )
        assertTrue(urlProb > 0.99)
    }

    @Test
    fun protectedPackagesAreNeverTargeted() {
        assertFalse(PrivilegeManager.isTargetPackageAllowed("com.android.settings"))
        assertFalse(PrivilegeManager.isTargetPackageAllowed("com.google.android.gms"))
        assertFalse(PrivilegeManager.isTargetPackageAllowed("com.d3c0ix.guard"))
        assertFalse(PrivilegeManager.isTargetPackageAllowed("bad;rm -rf /"))
        assertTrue(PrivilegeManager.isTargetPackageAllowed("com.evil.banker"))
    }
}

