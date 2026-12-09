package com.d3c0ix.guard

import com.d3c0ix.guard.parser.AxmlParser
import com.d3c0ix.guard.parser.DexStringParser
import com.d3c0ix.guard.parser.ApkInspector
import com.d3c0ix.guard.triage.OnDeviceTriageEngine
import com.d3c0ix.guard.triage.TriageVerdict
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class TriageAndParserTest {

    private fun buildTestAxml(strings: List<String>): ByteArray {
        val stringData = ByteArrayOutputStream()
        val offsets = IntArray(strings.size)
        for (i in strings.indices) {
            offsets[i] = stringData.size()
            val utf8 = strings[i].toByteArray(StandardCharsets.UTF_8)
            stringData.write(strings[i].length and 0x7F)
            stringData.write(utf8.size and 0x7F)
            stringData.write(utf8)
            stringData.write(0)
        }
        val poolHeaderSize = 28
        val stringsStart = poolHeaderSize + strings.size * 4
        val rawData = stringData.toByteArray()
        val poolSize = stringsStart + rawData.size
        val totalSize = 8 + poolSize

        val buf = ByteBuffer.allocate(totalSize).order(ByteOrder.LITTLE_ENDIAN)
        // ResXMLTree header
        buf.putShort(0x0003) // RES_XML_TYPE
        buf.putShort(8)
        buf.putInt(totalSize)
        // ResStringPool header
        buf.putShort(0x0001) // RES_STRING_POOL_TYPE
        buf.putShort(poolHeaderSize.toShort())
        buf.putInt(poolSize)
        buf.putInt(strings.size)
        buf.putInt(0) // styleCount
        buf.putInt(1 shl 8) // UTF8_FLAG
        buf.putInt(stringsStart)
        buf.putInt(0) // stylesStart
        for (off in offsets) buf.putInt(off)
        buf.put(rawData)
        return buf.array()
    }

    private fun buildTestDex(strings: List<String>): ByteArray {
        val headerSize = 112
        val stringIdsOff = headerSize
        val dataStart = stringIdsOff + strings.size * 4
        val dataBuf = ByteArrayOutputStream()
        val offsets = IntArray(strings.size)
        for (i in strings.indices) {
            offsets[i] = dataStart + dataBuf.size()
            val utf8 = strings[i].toByteArray(StandardCharsets.UTF_8)
            dataBuf.write(strings[i].length and 0x7F)
            dataBuf.write(utf8)
            dataBuf.write(0)
        }
        val rawData = dataBuf.toByteArray()
        val out = ByteBuffer.allocate(dataStart + rawData.size).order(ByteOrder.LITTLE_ENDIAN)
        out.put("dex\n035\u0000".toByteArray(StandardCharsets.US_ASCII))
        out.position(56)
        out.putInt(strings.size)
        out.putInt(stringIdsOff)
        out.position(stringIdsOff)
        for (off in offsets) out.putInt(off)
        out.put(rawData)
        return out.array()
    }

    @Test
    fun axmlParserExtractsPackagePermissionsAndAccessibility() {
        val axml = buildTestAxml(
            listOf(
                "com.evil.banker",
                "android.permission.READ_SMS",
                "android.permission.BIND_ACCESSIBILITY_SERVICE",
            )
        )
        val parsed = AxmlParser.parse(axml)
        assertEquals("com.evil.banker", parsed.packageName)
        assertTrue(parsed.permissions.contains("android.permission.READ_SMS"))
        assertTrue(parsed.hasAccessibilityBind)
    }

    @Test
    fun dexStringParserDetectsUrlsAndSensitiveApis() {
        val dex = buildTestDex(
            listOf(
                "https://evil.example.xyz/login",
                "dalvik.system.DexClassLoader",
                "android.telephony.SmsManager",
            )
        )
        val ind = DexStringParser.parseIndicators(dex)
        assertEquals(3, ind.stringCount)
        assertTrue(ind.urls.contains("https://evil.example.xyz/login"))
        assertTrue(ind.hasDynamicCodeLoading)
        assertTrue(ind.hasSmsApi)
    }

    @Test
    fun triageEngineScoresPhishingUrlAndMaliciousApkUnder300Ms() {
        val badUrl = OnDeviceTriageEngine.triageUrl("http://192.168.1.55/verify-login.xyz")
        assertEquals(TriageVerdict.HIGH_RISK, badUrl.verdict)
        assertTrue(badUrl.durationMs < 300)

        val goodUrl = OnDeviceTriageEngine.triageUrl("https://example.org/docs")
        assertEquals(TriageVerdict.BENIGN_WITH_EVIDENCE, goodUrl.verdict)

        val apkOut = ByteArrayOutputStream()
        ZipOutputStream(apkOut).use { zos ->
            zos.putNextEntry(ZipEntry("AndroidManifest.xml"))
            zos.write(
                buildTestAxml(
                    listOf(
                        "com.evil.rat",
                        "android.permission.READ_SMS",
                        "android.permission.SEND_SMS",
                        "android.permission.BIND_ACCESSIBILITY_SERVICE",
                    )
                )
            )
            zos.closeEntry()
            zos.putNextEntry(ZipEntry("classes.dex"))
            zos.write(buildTestDex(listOf("https://10.0.0.5/c2", "DexClassLoader", "SmsManager")))
            zos.closeEntry()
        }
        val features = ApkInspector.inspectBytes(apkOut.toByteArray())
        val apkVerdict = OnDeviceTriageEngine.triageApk(features, "fixture.apk")
        assertEquals(TriageVerdict.HIGH_RISK, apkVerdict.verdict)
        assertTrue(apkVerdict.durationMs < 300)
        assertTrue(apkVerdict.attckTechniques.isNotEmpty())
    }
}

