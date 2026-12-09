package com.d3c0ix.guard

import com.d3c0ix.guard.monitoring.services.IpPacketParser
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.InetAddress

class IpPacketParserTest {

    private fun buildDnsQuery(qname: String): ByteArray {
        val labels = qname.split(".").flatMap { label ->
            val b = label.toByteArray(Charsets.US_ASCII)
            listOf(b.size.toByte()) + b.toList()
        } + listOf(0.toByte())
        val header = byteArrayOf(
            0x12, 0x34, // ID
            0x01, 0x00, // Standard query
            0x00, 0x01, // QDCOUNT=1
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        )
        val qtypeQclass = byteArrayOf(0x00, 0x01, 0x00, 0x01)
        return header + labels.toByteArray() + qtypeQclass
    }

    @Test
    fun `parses ipv4 udp dns query and builds valid reply checksum`() {
        val dns = buildDnsQuery("example.com")
        val pkt = IpPacketParser.buildIpv4UdpReply(
            srcIp = InetAddress.getByName("10.215.173.1").address,
            dstIp = InetAddress.getByName("1.1.1.1").address,
            srcPort = 54321,
            dstPort = 53,
            udpPayload = dns,
        )
        val meta = IpPacketParser.parse(pkt, pkt.size)
        assertNotNull(meta)
        assertEquals(4, meta!!.ipVersion)
        assertEquals("UDP", meta.protocol)
        assertEquals(53, meta.dstPort)
        assertEquals("example.com", meta.dnsQueryName)
        // Verify non-zero UDP checksum at bytes 26..27
        val udpChecksum = ((pkt[26].toInt() and 0xFF) shl 8) or (pkt[27].toInt() and 0xFF)
        assertTrue("UDP checksum should be non-zero", udpChecksum != 0)
    }

    @Test
    fun `parses ipv6 udp dns query with hop-by-hop extension header`() {
        val dns = buildDnsQuery("ipv6.test.org")
        val udpLen = 8 + dns.size
        val hopByHop = byteArrayOf(
            17.toByte(), // next header = UDP
            0x00,        // hdr ext len = 0 -> 8 bytes total
            0x01, 0x04, 0x00, 0x00, 0x00, 0x00,
        )
        val payloadLen = hopByHop.size + udpLen
        val pkt = ByteArray(40 + payloadLen)
        pkt[0] = 0x60
        pkt[4] = ((payloadLen ushr 8) and 0xFF).toByte()
        pkt[5] = (payloadLen and 0xFF).toByte()
        pkt[6] = 0 // Hop-by-Hop extension header
        pkt[7] = 64
        System.arraycopy(InetAddress.getByName("fd00:d3c0:1::1").address, 0, pkt, 8, 16)
        System.arraycopy(InetAddress.getByName("2606:4700:4700::1111").address, 0, pkt, 24, 16)
        System.arraycopy(hopByHop, 0, pkt, 40, hopByHop.size)
        val udpOff = 40 + hopByHop.size
        pkt[udpOff] = 0xD4.toByte()
        pkt[udpOff + 1] = 0x31
        pkt[udpOff + 2] = 0x00
        pkt[udpOff + 3] = 53
        pkt[udpOff + 4] = ((udpLen ushr 8) and 0xFF).toByte()
        pkt[udpOff + 5] = (udpLen and 0xFF).toByte()
        System.arraycopy(dns, 0, pkt, udpOff + 8, dns.size)

        val meta = IpPacketParser.parse(pkt, pkt.size)
        assertNotNull(meta)
        assertEquals(6, meta!!.ipVersion)
        assertEquals("UDP", meta.protocol)
        assertEquals("ipv6.test.org", meta.dnsQueryName)
    }

    @Test
    fun `builds ipv6 udp reply with mandatory non-zero checksum`() {
        val dns = buildDnsQuery("safe.example")
        val nx = IpPacketParser.buildDnsErrorReply(dns, rcode = 3)
        assertEquals(0x80, nx[2].toInt() and 0x80)
        assertEquals(3, nx[3].toInt() and 0x0F)

        val reply = IpPacketParser.buildIpv6UdpReply(
            srcIp = InetAddress.getByName("2606:4700:4700::1111").address,
            dstIp = InetAddress.getByName("fd00:d3c0:1::1").address,
            srcPort = 53,
            dstPort = 54321,
            udpPayload = nx,
        )
        val udpChecksum = ((reply[46].toInt() and 0xFF) shl 8) or (reply[47].toInt() and 0xFF)
        assertTrue("IPv6 UDP checksum must be non-zero", udpChecksum != 0)
    }

    @Test
    fun `rejects truncated packets and dns compression pointer loops`() {
        assertNull(IpPacketParser.parse(byteArrayOf(0x45, 0x00, 0x00), 3))
        // Self-referential DNS pointer loop at offset 12 -> 12
        val loopDns = ByteArray(16)
        loopDns[12] = 0xC0.toByte()
        loopDns[13] = 12.toByte()
        assertNull(IpPacketParser.parseDnsQname(loopDns, 12, loopDns.size, dnsStartOffset = 0))
    }
}

