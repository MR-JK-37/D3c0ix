package com.d3c0ix.guard.parser

import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets

data class ParsedManifest(
    val packageName: String?,
    val permissions: List<String>,
    val strings: List<String>,
    val hasAccessibilityBind: Boolean,
    val hasDeviceAdminBind: Boolean,
)

/**
 * In-house binary AndroidManifest.xml (AXML) parser.
 *
 * Parses the ResXMLTree header, ResStringPool chunk (UTF-8 and UTF-16LE),
 * and extracts package/permission/service strings without external libraries.
 */
object AxmlParser {
    private const val RES_STRING_POOL_TYPE = 0x0001
    private const val RES_XML_TYPE = 0x0003
    private const val UTF8_FLAG = 1 shl 8

    fun parse(bytes: ByteArray): ParsedManifest {
        if (bytes.size < 8) {
            return ParsedManifest(null, emptyList(), emptyList(), false, false)
        }
        val buf = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        val rootType = buf.getShort(0).toInt() and 0xFFFF
        if (rootType != RES_XML_TYPE) {
            return ParsedManifest(null, emptyList(), emptyList(), false, false)
        }
        val rootHeaderSize = buf.getShort(2).toInt() and 0xFFFF
        var offset = rootHeaderSize
        val strings = mutableListOf<String>()

        while (offset + 8 <= bytes.size) {
            val chunkType = buf.getShort(offset).toInt() and 0xFFFF
            val chunkHeaderSize = buf.getShort(offset + 2).toInt() and 0xFFFF
            val chunkSize = buf.getInt(offset + 4)
            if (chunkSize <= 0 || offset + chunkSize > bytes.size) break

            if (chunkType == RES_STRING_POOL_TYPE && chunkHeaderSize >= 28) {
                strings.addAll(parseStringPool(bytes, offset, chunkSize))
                break
            }
            offset += chunkSize
        }

        val permissions = strings.filter { it.startsWith("android.permission.") }.distinct()
        val pkg = strings.firstOrNull { candidate ->
            candidate.contains('.') &&
                !candidate.startsWith("android.") &&
                !candidate.startsWith("http") &&
                candidate.matches(Regex("^[a-zA-Z][a-zA-Z0-9_]*(\\.[a-zA-Z0-9_]+)+$"))
        }
        val hasAcc = strings.any { it.contains("BIND_ACCESSIBILITY_SERVICE") || it.contains("AccessibilityService") }
        val hasAdmin = strings.any { it.contains("BIND_DEVICE_ADMIN") }

        return ParsedManifest(
            packageName = pkg,
            permissions = permissions,
            strings = strings,
            hasAccessibilityBind = hasAcc,
            hasDeviceAdminBind = hasAdmin,
        )
    }

    private fun parseStringPool(bytes: ByteArray, chunkStart: Int, chunkSize: Int): List<String> {
        val buf = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        val stringCount = buf.getInt(chunkStart + 8)
        val flags = buf.getInt(chunkStart + 16)
        val stringsStart = buf.getInt(chunkStart + 20)
        val isUtf8 = (flags and UTF8_FLAG) != 0

        val offsetsBase = chunkStart + 28
        val dataBase = chunkStart + stringsStart
        val chunkEnd = chunkStart + chunkSize
        if (stringCount <= 0 || dataBase > chunkEnd) return emptyList()

        val result = ArrayList<String>(stringCount.coerceAtMost(4096))
        for (i in 0 until stringCount) {
            val entryOffsetPos = offsetsBase + i * 4
            if (entryOffsetPos + 4 > chunkEnd) break
            val relOffset = buf.getInt(entryOffsetPos)
            val strPos = dataBase + relOffset
            if (strPos < dataBase || strPos >= chunkEnd) continue

            val decoded = if (isUtf8) {
                readUtf8String(bytes, strPos, chunkEnd)
            } else {
                readUtf16String(bytes, strPos, chunkEnd)
            }
            if (decoded != null) {
                result.add(decoded)
            }
        }
        return result
    }

    private fun readUtf8String(bytes: ByteArray, start: Int, limit: Int): String? {
        var pos = start
        if (pos >= limit) return null
        // Skip char count (1 or 2 bytes)
        val c1 = bytes[pos++].toInt() and 0xFF
        if ((c1 and 0x80) != 0 && pos < limit) pos++
        if (pos >= limit) return null
        // Read byte length (1 or 2 bytes)
        var byteLen = bytes[pos++].toInt() and 0xFF
        if ((byteLen and 0x80) != 0 && pos < limit) {
            byteLen = ((byteLen and 0x7F) shl 8) or (bytes[pos++].toInt() and 0xFF)
        }
        if (pos + byteLen > limit || byteLen < 0) return null
        return String(bytes, pos, byteLen, StandardCharsets.UTF_8)
    }

    private fun readUtf16String(bytes: ByteArray, start: Int, limit: Int): String? {
        if (start + 2 > limit) return null
        val buf = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        var pos = start
        var charLen = buf.getShort(pos).toInt() and 0xFFFF
        pos += 2
        if ((charLen and 0x8000) != 0 && pos + 2 <= limit) {
            charLen = ((charLen and 0x7FFF) shl 16) or (buf.getShort(pos).toInt() and 0xFFFF)
            pos += 2
        }
        val byteLen = charLen * 2
        if (pos + byteLen > limit || byteLen < 0) return null
        return String(bytes, pos, byteLen, StandardCharsets.UTF_16LE)
    }
}

