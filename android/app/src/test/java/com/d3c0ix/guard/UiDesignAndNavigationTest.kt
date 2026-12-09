package com.d3c0ix.guard

import androidx.compose.ui.graphics.toArgb
import com.d3c0ix.guard.ui.GuardTab
import com.d3c0ix.guard.ui.components.PrimaryNavDestination
import com.d3c0ix.guard.ui.theme.D3Colors
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class UiDesignAndNavigationTest {

    @Test
    fun `primary navigation dock exposes five distinct destinations`() {
        val entries = PrimaryNavDestination.entries
        assertEquals(5, entries.size)
        assertEquals(
            listOf("Home", "Monitor", "Decoy", "Incidents", "More"),
            entries.map { it.label },
        )
    }

    @Test
    fun `guard tab enum preserves all core workflows`() {
        val names = GuardTab.entries.map { it.name }.toSet()
        assertTrue(names.contains("HOME"))
        assertTrue(names.contains("SENSORS"))
        assertTrue(names.contains("DEVICE_LOGS"))
        assertTrue(names.contains("SCAN_HISTORY"))
        assertTrue(names.contains("DECOY_TWIN"))
        assertTrue(names.contains("DETAIL"))
        assertTrue(names.contains("DIAGNOSTICS"))
        assertTrue(names.contains("PRIVILEGE_AND_LIMITS"))
    }

    @Test
    fun `color tokens match dark chocolate glassmorphic palette`() {
        assertEquals(0xFF100A07.toInt(), D3Colors.Background.toArgb())
        assertEquals(0xFFF07827.toInt(), D3Colors.AccentPrimary.toArgb())
        assertEquals(0xFFFF9B50.toInt(), D3Colors.AccentSecondary.toArgb())
    }

    @Test
    fun `ui source files contain zero emojis or checkmark glyphs`() {
        val uiRoot = File("src/main/java/com/d3c0ix/guard")
        val ktFiles = uiRoot.walkTopDown().filter { it.isFile && it.extension == "kt" }.toList()
        assertTrue("Expected Kotlin source files under ${uiRoot.path}", ktFiles.isNotEmpty())

        for (file in ktFiles) {
            val content = file.readText()
            assertFalse("Found checkmark glyph in ${file.name}", content.contains('\u2713'))
            val hasEmojiSurrogate = content.any { ch ->
                val type = Character.getType(ch)
                type == Character.SURROGATE.toInt()
            }
            assertFalse("Found emoji surrogate character in ${file.name}", hasEmojiSurrogate)
        }
    }
}

