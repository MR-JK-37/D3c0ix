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
    val isFragmented: Boolean = false,
)

/**
 * Pure-Kotlin IPv4/IPv6 + TCP/UDP + DNS QNAME header parser & reply packet builder.
 * Never touches TLS payloads; extracts only network-layer and DNS metadata.
 */
object IpPacketParser {
    private val IPV6_EXT_HEADERS = setOf(0, 43, 44, 51, 60)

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
        val ipTotalLen = ((packet[2].toInt() and 0xFF) shl 8) or (packet[3].toInt() and 0xFF)
        val effectiveLen = minOf(length, if (ipTotalLen in ihl..length) ipTotalLen else length)
        val flagsAndOffset = ((packet[6].toInt() and 0xFF) shl 8) or (packet[7].toInt() and 0xFF)
        val moreFragments = (flagsAndOffset and 0x2000) != 0
        val fragOffset = flagsAndOffset and 0x1FFF
        val isFragmented = moreFragments || fragOffset != 0

        val protoNum = packet[9].toInt() and 0xFF
        val srcIp = InetAddress.getByAddress(packet.copyOfRange(12, 16)).hostAddress ?: ""
        val dstIp = InetAddress.getByAddress(packet.copyOfRange(16, 20)).hostAddress ?: ""
        return parseTransport(4, protoNum, srcIp, dstIp, packet, ihl, effectiveLen, isFragmented)
    }

    private fun parseIpv6(packet: ByteArray, length: Int): ParsedPacketMeta? {
        if (length < 40) return null
        var nextHeader = packet[6].toInt() and 0xFF
        val srcIp = InetAddress.getByAddress(packet.copyOfRange(8, 24)).hostAddress ?: ""
        val dstIp = InetAddress.getByAddress(packet.copyOfRange(24, 40)).hostAddress ?: ""

        var offset = 40
        var hops = 0
        var isFragmented = false
        while (nextHeader in IPV6_EXT_HEADERS && hops < 8) {
            hops++
            if (nextHeader == 44) {
                if (offset + 8 > length) return null
                val next = packet[offset].toInt() and 0xFF
                isFragmented = true
                offset += 8
                nextHeader = next
            } else if (nextHeader == 51) {
                if (offset + 2 > length) return null
                val next = packet[offset].toInt() and 0xFF
                val ahLen = ((packet[offset + 1].toInt() and 0xFF) + 2) * 4
                if (ahLen < 8 || offset + ahLen > length) return null
                offset += ahLen
                nextHeader = next
            } else {
                if (offset + 2 > length) return null
                val next = packet[offset].toInt() and 0xFF
                val extLen = ((packet[offset + 1].toInt() and 0xFF) + 1) * 8
                if (extLen < 8 || offset + extLen > length) return null
                offset += extLen
                nextHeader = next
            }
        }

        return parseTransport(6, nextHeader, srcIp, dstIp, packet, offset, length, isFragmented)
    }

    private fun parseTransport(
        ipVersion: Int,
        protoNum: Int,
        srcIp: String,
        dstIp: String,
        packet: ByteArray,
        offset: Int,
        length: Int,
        isFragmented: Boolean,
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

        if (!isFragmented && (protoNum == 6 || protoNum == 17) && offset + 4 <= length) {
            srcPort = ((packet[offset].toInt() and 0xFF) shl 8) or (packet[offset + 1].toInt() and 0xFF)
            dstPort = ((packet[offset + 2].toInt() and 0xFF) shl 8) or (packet[offset + 3].toInt() and 0xFF)
            payloadOffset = if (protoNum == 17) {
                offset + 8
            } else {
                val tcpHeaderWords = if (offset + 12 < length) ((packet[offset + 12].toInt() ushr 4) and 0x0F) else 5
                offset + (tcpHeaderWords.coerceAtLeast(5) * 4)
            }
            if (protoNum == 17 && dstPort == 53 && payloadOffset + 12 < length) {
                dnsName = parseDnsQname(packet, payloadOffset + 12, length, dnsStartOffset = payloadOffset)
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
            isFragmented = isFragmented,
        )
    }

    fun parseDnsQname(
        packet: ByteArray,
        start: Int,
        limit: Int,
        dnsStartOffset: Int = 0,
    ): String? {
        if (start < 0 || start >= limit || limit > packet.size) return null
        var pos = start
        val labels = mutableListOf<String>()
        val visitedPointers = mutableSetOf<Int>()
        var jumps = 0

        while (pos < limit && labels.size < 128) {
            val len = packet[pos].toInt() and 0xFF
            if (len == 0) break
            if ((len and 0xC0) == 0xC0) {
                if (pos + 1 >= limit) return null
                val ptrOffset = (((len and 0x3F) shl 8) or (packet[pos + 1].toInt() and 0xFF))
                val target = dnsStartOffset + ptrOffset
                if (target < dnsStartOffset || target >= limit || target in visitedPointers || jumps >= 16) {
                    return null
                }
                visitedPointers.add(target)
                pos = target
                jumps++
                continue
            }
            if ((len and 0xC0) != 0) return null
            pos++
            if (pos + len > limit) return null
            labels.add(String(packet, pos, len, Charsets.US_ASCII))
            pos += len
        }
        return if (labels.isEmpty()) null else labels.joinToString(".")
    }

    fun buildDnsErrorReply(query: ByteArray, rcode: Int): ByteArray {
        val resp = query.copyOf()
        if (resp.size >= 4) {
            resp[2] = (resp[2].toInt() or 0x80).toByte() // QR=1
            resp[3] = ((resp[3].toInt() and 0xF0) or (rcode and 0x0F)).toByte()
        }
        return resp
    }

    /**
     * Build an IPv4 + UDP response packet with valid IPv4 header and UDP checksums.
     */
    fun buildIpv4UdpReply(
        srcIp: ByteArray,
        dstIp: ByteArray,
        srcPort: Int,
        dstPort: Int,
        udpPayload: ByteArray,
    ): ByteArray {
        require(srcIp.size == 4 && dstIp.size == 4) { "IPv4 addresses must be 4 bytes" }
        val udpLen = 8 + udpPayload.size
        val totalLen = 20 + udpLen
        val buf = ByteBuffer.allocate(totalLen)

        buf.put(0x45.toByte())
        buf.put(0x00.toByte())
        buf.putShort(totalLen.toShort())
        buf.putShort(0)
        buf.putShort(0x4000.toShort())
        buf.put(64.toByte())
        buf.put(17.toByte())
        buf.putShort(0)
        buf.put(srcIp)
        buf.put(dstIp)

        val arr = buf.array()
        val ipChecksum = onesComplementChecksum(arr, 0, 20)
        arr[10] = (ipChecksum ushr 8).toByte()
        arr[11] = (ipChecksum and 0xFF).toByte()

        buf.putShort(srcPort.toShort())
        buf.putShort(dstPort.toShort())
        buf.putShort(udpLen.toShort())
        buf.putShort(0)
        buf.put(udpPayload)

        val udpChecksum = computeUdpChecksum(
            srcIp = srcIp,
            dstIp = dstIp,
            protocol = 17,
            udpSegment = arr,
            udpOffset = 20,
            udpLength = udpLen,
        )
        arr[26] = (udpChecksum ushr 8).toByte()
        arr[27] = (udpChecksum and 0xFF).toByte()
        return arr
    }

    /**
     * Build an IPv6 + UDP response packet with mandatory non-zero UDP checksum.
     */
    fun buildIpv6UdpReply(
        srcIp: ByteArray,
        dstIp: ByteArray,
        srcPort: Int,
        dstPort: Int,
        udpPayload: ByteArray,
    ): ByteArray {
        require(srcIp.size == 16 && dstIp.size == 16) { "IPv6 addresses must be 16 bytes" }
        val udpLen = 8 + udpPayload.size
        val totalLen = 40 + udpLen
        val buf = ByteBuffer.allocate(totalLen)

        buf.putInt(0x60000000) // Version 6, Traffic Class 0, Flow Label 0
        buf.putShort(udpLen.toShort())
        buf.put(17.toByte()) // Next Header = UDP
        buf.put(64.toByte()) // Hop Limit
        buf.put(srcIp)
        buf.put(dstIp)

        buf.putShort(srcPort.toShort())
        buf.putShort(dstPort.toShort())
        buf.putShort(udpLen.toShort())
        buf.putShort(0)
        buf.put(udpPayload)

        val arr = buf.array()
        val udpChecksum = computeUdpChecksum(
            srcIp = srcIp,
            dstIp = dstIp,
            protocol = 17,
            udpSegment = arr,
            udpOffset = 40,
            udpLength = udpLen,
        )
        arr[46] = (udpChecksum ushr 8).toByte()
        arr[47] = (udpChecksum and 0xFF).toByte()
        return arr
    }

    private fun computeUdpChecksum(
        srcIp: ByteArray,
        dstIp: ByteArray,
        protocol: Int,
        udpSegment: ByteArray,
        udpOffset: Int,
        udpLength: Int,
    ): Int {
        var sum = 0L
        for (i in srcIp.indices step 2) {
            sum += ((srcIp[i].toInt() and 0xFF) shl 8) or (srcIp[i + 1].toInt() and 0xFF)
        }
        for (i in dstIp.indices step 2) {
            sum += ((dstIp[i].toInt() and 0xFF) shl 8) or (dstIp[i + 1].toInt() and 0xFF)
        }
        sum += protocol.toLong()
        sum += udpLength.toLong()

        var i = 0
        while (i + 1 < udpLength) {
            val hi = udpSegment[udpOffset + i].toInt() and 0xFF
            val lo = udpSegment[udpOffset + i + 1].toInt() and 0xFF
            sum += (hi shl 8) or lo
            i += 2
        }
        if (i < udpLength) {
            sum += (udpSegment[udpOffset + i].toInt() and 0xFF) shl 8
        }
        while ((sum ushr 16) != 0L) {
            sum = (sum and 0xFFFFL) + (sum ushr 16)
        }
        val res = (sum.inv() and 0xFFFFL).toInt()
        return if (res == 0) 0xFFFF else res
    }

    private fun onesComplementChecksum(data: ByteArray, offset: Int, length: Int): Int {
        var sum = 0L
        var i = 0
        while (i + 1 < length) {
            val hi = data[offset + i].toInt() and 0xFF
            val lo = data[offset + i + 1].toInt() and 0xFF
            sum += (hi shl 8) or lo
            i += 2
        }
        if (i < length) {
            sum += (data[offset + i].toInt() and 0xFF) shl 8
        }
        while ((sum ushr 16) != 0L) {
            sum = (sum and 0xFFFFL) + (sum ushr 16)
        }
        return (sum.inv() and 0xFFFFL).toInt()
    }
}
