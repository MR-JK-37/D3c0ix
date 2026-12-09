package com.d3c0ix.guard.monitoring.services

import java.net.InetAddress
import java.nio.ByteBuffer

data class ParsedPacketMeta(
    val ipVersion: Int,
    val protocol: String, // "TCP", "UDP", or "OTHER"
    val srcIp: String,
    val dstIp: String,
    val srcPort: Int?,
    val dstPort: Int?,
    val payloadOffset: Int,
    val dnsQueryName: String?,
    val totalBytes: Int,
)

/**
 * Pure-Kotlin IPv4/IPv6 + TCP/UDP + DNS QNAME header parser.
 * Never touches TLS payloads; extracts only network-layer and DNS metadata.
 */
object IpPacketParser {
    fun parse(packet: ByteArray, length: Int = packet.size): ParsedPacketMeta? {
        if (length < 20 || length > packet.size) return null
        val version = (packet[0].toInt() ushr 4) and 0x0F
        return when (version) {
            4 -> parseIpv4(packet, length)
            6 -> parseIpv6(packet, length)
            else -> null
        }
    }

    private fun parseIpv4(packet: ByteArray, length: Int): ParsedPacketMeta? {
        val ihl = (packet[0].toInt() and 0x0F) * 4
        if (ihl < 20 || length < ihl) return null
        val protoNum = packet[9].toInt() and 0xFF
        val srcIp = InetAddress.getByAddress(packet.copyOfRange(12, 16)).hostAddress ?: ""
        val dstIp = InetAddress.getByAddress(packet.copyOfRange(16, 20)).hostAddress ?: ""
        return parseTransport(4, protoNum, srcIp, dstIp, packet, ihl, length)
    }

    private fun parseIpv6(packet: ByteArray, length: Int): ParsedPacketMeta? {
        if (length < 40) return null
        val nextHeader = packet[6].toInt() and 0xFF
        val srcIp = InetAddress.getByAddress(packet.copyOfRange(8, 24)).hostAddress ?: ""
        val dstIp = InetAddress.getByAddress(packet.copyOfRange(24, 40)).hostAddress ?: ""
        return parseTransport(6, nextHeader, srcIp, dstIp, packet, 40, length)
    }

    private fun parseTransport(
        ipVersion: Int,
        protoNum: Int,
        srcIp: String,
        dstIp: String,
        packet: ByteArray,
        offset: Int,
        length: Int,
    ): ParsedPacketMeta {
        val protocol = when (protoNum) {
            6 -> "TCP"
            17 -> "UDP"
            else -> "OTHER($protoNum)"
        }
        var srcPort: Int? = null
        var dstPort: Int? = null
        var payloadOffset = offset
        var dnsName: String? = null

        if ((protoNum == 6 || protoNum == 17) && offset + 4 <= length) {
            srcPort = ((packet[offset].toInt() and 0xFF) shl 8) or (packet[offset + 1].toInt() and 0xFF)
            dstPort = ((packet[offset + 2].toInt() and 0xFF) shl 8) or (packet[offset + 3].toInt() and 0xFF)
            payloadOffset = if (protoNum == 17) offset + 8 else offset + 20
            if (protoNum == 17 && dstPort == 53 && payloadOffset + 12 < length) {
                dnsName = parseDnsQname(packet, payloadOffset + 12, length)
            }
        }

        return ParsedPacketMeta(
            ipVersion = ipVersion,
            protocol = protocol,
            srcIp = srcIp,
            dstIp = dstIp,
            srcPort = srcPort,
            dstPort = dstPort,
            payloadOffset = payloadOffset,
            dnsQueryName = dnsName,
            totalBytes = length,
        )
    }

    fun parseDnsQname(packet: ByteArray, start: Int, limit: Int): String? {
        var pos = start
        val labels = mutableListOf<String>()
        while (pos < limit) {
            val len = packet[pos++].toInt() and 0xFF
            if (len == 0) break
            if ((len and 0xC0) != 0 || pos + len > limit) return null
            labels.add(String(packet, pos, len, Charsets.US_ASCII))
            pos += len
        }
        return if (labels.isEmpty()) null else labels.joinToString(".")
    }

    /**
     * Build a minimal IPv4 + UDP response packet to write back into the TUN interface
     * when returning a forwarded DNS reply or local NXDOMAIN block.
     */
    fun buildIpv4UdpReply(
        srcIp: ByteArray,
        dstIp: ByteArray,
        srcPort: Int,
        dstPort: Int,
        udpPayload: ByteArray,
    ): ByteArray {
        val udpLen = 8 + udpPayload.size
        val totalLen = 20 + udpLen
        val buf = ByteBuffer.allocate(totalLen)

        // IPv4 Header
        buf.put(0x45.toByte()) // Version 4, IHL 5
        buf.put(0x00.toByte())
        buf.putShort(totalLen.toShort())
        buf.putShort(0) // ID
        buf.putShort(0x4000.toShort()) // Don't fragment
        buf.put(64.toByte()) // TTL
        buf.put(17.toByte()) // UDP
        buf.putShort(0) // Header checksum placeholder
        buf.put(srcIp)
        buf.put(dstIp)

        // Compute IPv4 header checksum
        val arr = buf.array()
        var sum = 0
        for (i in 0 until 20 step 2) {
            sum += ((arr[i].toInt() and 0xFF) shl 8) or (arr[i + 1].toInt() and 0xFF)
        }
        while ((sum ushr 16) != 0) {
            sum = (sum and 0xFFFF) + (sum ushr 16)
        }
        val checksum = sum.inv() and 0xFFFF
        arr[10] = (checksum ushr 8).toByte()
        arr[11] = (checksum and 0xFF).toByte()

        // UDP Header (checksum 0 allowed for IPv4)
        buf.putShort(srcPort.toShort())
        buf.putShort(dstPort.toShort())
        buf.putShort(udpLen.toShort())
        buf.putShort(0)
        buf.put(udpPayload)
        return arr
    }
}

