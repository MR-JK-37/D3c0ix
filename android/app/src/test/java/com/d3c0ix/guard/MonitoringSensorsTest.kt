package com.d3c0ix.guard

import com.d3c0ix.guard.monitoring.alerts.AlertDeduplicator
import com.d3c0ix.guard.monitoring.engine.LocalDetectionEngine
import com.d3c0ix.guard.monitoring.services.IpPacketParser
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.ByteBuffer

class MonitoringSensorsTest {

    @Test
    fun ipPacketParserExtractsIpv4UdpDnsQname() {
        // Build DNS query payload for "malware.example.test"
        val dns = byteArrayOf(
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            7, 'm'.code.toByte(), 'a'.code.toByte(), 'l'.code.toByte(), 'w'.code.toByte(), 'a'.code.toByte(), 'r'.code.toByte(), 'e'.code.toByte(),
            7, 'e'.code.toByte(), 'x'.code.toByte(), 'a'.code.toByte(), 'm'.code.toByte(), 'p'.code.toByte(), 'l'.code.toByte(), 'e'.code.toByte(),
            4, 't'.code.toByte(), 'e'.code.toByte(), 's'.code.toByte(), 't'.code.toByte(),
            0x00, 0x00, 0x01, 0x00, 0x01,
        )
        val pkt = IpPacketParser.buildIpv4UdpReply(
            srcIp = byteArrayOf(10, 215.toByte(), 173.toByte(), 1),
            dstIp = byteArrayOf(1, 1, 1, 1),
            srcPort = 54321,
            dstPort = 53,
            udpPayload = dns,
        )
        val parsed = IpPacketParser.parse(pkt, pkt.size)
        assertNotNull(parsed)
        assertEquals(4, parsed!!.ipVersion)
        assertEquals("UDP", parsed.protocol)
        assertEquals("1.1.1.1", parsed.dstIp)
        assertEquals(53, parsed.dstPort)
        assertEquals("malware.example.test", parsed.dnsQueryName)
        assertTrue(LocalDetectionEngine.isConfirmedMaliciousDomain(parsed.dnsQueryName!!))
    }

    @Test
    fun ipPacketParserHandlesIpv6TcpHeader() {
        val buf = ByteBuffer.allocate(60)
        buf.put(0x60.toByte()) // IPv6
        buf.position(6)
        buf.put(6.toByte()) // TCP
        buf.position(8)
        buf.put(ByteArray(16) { if (it == 15) 1 else 0 }) // ::1
        buf.put(ByteArray(16) { if (it == 15) 2 else 0 }) // ::2
        buf.putShort(44444.toShort())
        buf.putShort(443.toShort())

        val parsed = IpPacketParser.parse(buf.array(), 60)
        assertNotNull(parsed)
        assertEquals(6, parsed!!.ipVersion)
        assertEquals("TCP", parsed.protocol)
        assertEquals(443, parsed.dstPort)
    }

    @Test
    fun alertDeduplicatorSuppressesRepeatedAlertsWithinCooldown() {
        val dedup = AlertDeduplicator(cooldownMs = 60_000L)
        assertTrue(dedup.shouldEmit("ioc:bad.test", nowMs = 1000L))
        assertFalse(dedup.shouldEmit("ioc:bad.test", nowMs = 2000L))
        assertTrue(dedup.shouldEmit("ioc:bad.test", nowMs = 62_000L))
    }
}

