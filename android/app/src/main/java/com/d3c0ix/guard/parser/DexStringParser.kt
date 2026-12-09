package com.d3c0ix.guard.parser

import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets

data class DexIndicators(
    val stringCount: Int,
    val urls: List<String>,
    val hasDynamicCodeLoading: Boolean,
    val hasRuntimeExec: Boolean,
    val hasSmsApi: Boolean,
    val hasAccessibilityApi: Boolean,
)

/**
 * In-house DEX string_ids table parser.
 *
 * Reads the standard DEX header (magic `dex\n035\0` .. `039\0`), locates
 * `string_ids_size` (offset 56) and `string_ids_off` (offset 60), and scans
 * ULEB128-prefixed MUTF-8 strings for URLs and sensitive APIs.
 */
object DexStringParser {
    private val URL_REGEX = Regex("""https?://[^\s"'<>]+""")

    fun parseIndicators(bytes: ByteArray, maxStringsToScan: Int = 25000): DexIndicators {
        if (bytes.size < 112) {
            return DexIndicators(0, emptyList(), false, false, false, false)
        }
        if (bytes[0] != 'd'.code.toByte() || bytes[1] != 'e'.code.toByte() || bytes[2] != 'x'.code.toByte()) {
            return DexIndicators(0, emptyList(), false, false, false, false)
        }

        val buf = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        val stringIdsSize = buf.getInt(56)
        val stringIdsOff = buf.getInt(60)
        if (stringIdsSize <= 0 || stringIdsOff < 112 || stringIdsOff + 4 > bytes.size) {
            return DexIndicators(0, emptyList(), false, false, false, false)
        }

        val urls = LinkedHashSet<String>()
        var hasDexClassLoader = false
        var hasRuntimeExec = false
        var hasSmsApi = false
        var hasAccessibility = false

        val count = stringIdsSize.coerceAtMost(maxStringsToScan)
        for (i in 0 until count) {
            val idPos = stringIdsOff + i * 4
            if (idPos + 4 > bytes.size) break
            val dataOff = buf.getInt(idPos)
            if (dataOff <= 0 || dataOff >= bytes.size) continue

            val s = readDexString(bytes, dataOff) ?: continue
            if (s.contains("http://") || s.contains("https://")) {
                URL_REGEX.findAll(s).forEach { m ->
                    if (urls.size < 50) urls.add(m.value)
                }
            }
            if (!hasDexClassLoader && (s.contains("DexClassLoader") || s.contains("PathClassLoader"))) {
                hasDexClassLoader = true
            }
            if (!hasRuntimeExec && (s.contains("getRuntime") || s.contains("ProcessBuilder"))) {
                hasRuntimeExec = true
            }
            if (!hasSmsApi && (s.contains("SmsManager") || s.contains("sendTextMessage"))) {
                hasSmsApi = true
            }
            if (!hasAccessibility && s.contains("AccessibilityService")) {
                hasAccessibility = true
            }
        }

        return DexIndicators(
            stringCount = stringIdsSize,
            urls = urls.toList(),
            hasDynamicCodeLoading = hasDexClassLoader,
            hasRuntimeExec = hasRuntimeExec,
            hasSmsApi = hasSmsApi,
            hasAccessibilityApi = hasAccessibility,
        )
    }

    private fun readDexString(bytes: ByteArray, offset: Int): String? {
        var pos = offset
        // Skip ULEB128 UTF-16 length prefix
        for (step in 0 until 5) {
            if (pos >= bytes.size) return null
            val b = bytes[pos++].toInt() and 0xFF
            if ((b and 0x80) == 0) break
        }
        val start = pos
        while (pos < bytes.size && bytes[pos] != 0.toByte() && (pos - start) < 512) {
            pos++
        }
        if (pos <= start) return null
        return String(bytes, start, pos - start, StandardCharsets.UTF_8)
    }
}

