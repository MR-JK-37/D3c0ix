package com.d3c0ix.guard.monitoring.services

import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import com.d3c0ix.guard.monitoring.MonitoringEvent
import com.d3c0ix.guard.monitoring.MonitoringEventType
import com.d3c0ix.guard.monitoring.alerts.AlertManager
import com.d3c0ix.guard.monitoring.engine.LocalDetectionEngine
import com.d3c0ix.guard.monitoring.persistence.MonitoringDatabase
import com.d3c0ix.guard.monitoring.persistence.MonitoringEventEntity
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress

/**
 * User-consented local VPN DNS monitor & IOC blocker.
 *
 * Routes DNS resolver traffic through the TUN interface so DNS queries can
 * be inspected locally and forwarded over a `protect()`ed UDP socket without
 * interfering with normal TCP/HTTPS/QUIC connectivity or decrypting TLS.
 */
class D3c0ixVpnService : VpnService() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var tunInterface: ParcelFileDescriptor? = null

    @Volatile
    var isInterfaceEstablished: Boolean = false
        private set

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopVpn()
            return START_NOT_STICKY
        }
        startForegroundNotification()
        establishVpn()
        return START_STICKY
    }

    private fun startForegroundNotification() {
        AlertManager.ensureChannels(this)
        val notif = NotificationCompat.Builder(this, AlertManager.VPN_CHANNEL_ID)
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentTitle("D3c0ix Local DNS Monitor Active")
            .setContentText("Inspecting DNS metadata locally (no TLS decryption)")
            .setOngoing(true)
            .build()
        startForeground(VPN_NOTIF_ID, notif)
    }

    private fun establishVpn() {
        if (tunInterface != null) return
        val builder = Builder()
            .setSession("D3c0ix Guard DNS Monitor")
            .setMtu(1500)
            .addAddress("10.215.173.1", 32)
            .addDnsServer(UPSTREAM_DNS)
            .addRoute(UPSTREAM_DNS, 32)
        runCatching { builder.addDisallowedApplication(packageName) }

        val pfd = builder.establish()
        if (pfd == null) {
            stopSelf()
            return
        }
        tunInterface = pfd
        isInterfaceEstablished = true
        setVpnActivePref(true)

        scope.launch { runTunLoop(pfd) }
    }

    private suspend fun runTunLoop(pfd: ParcelFileDescriptor) {
        val input = FileInputStream(pfd.fileDescriptor)
        val output = FileOutputStream(pfd.fileDescriptor)
        val buffer = ByteArray(2048)
        val prefs = getSharedPreferences("d3c0ix_prefs", Context.MODE_PRIVATE)
        val deviceId = prefs.getString("device_id", "local-android") ?: "local-android"
        val dao = MonitoringDatabase.getInstance(applicationContext).monitoringEventDao()

        while (scope.isActive && isInterfaceEstablished) {
            val len = runCatching { input.read(buffer) }.getOrElse { -1 }
            if (len <= 0) break

            val meta = IpPacketParser.parse(buffer, len) ?: continue
            val qname = meta.dnsQueryName
            if (meta.protocol == "UDP" && meta.dstPort == 53 && meta.payloadOffset < len) {
                val dnsPayload = buffer.copyOfRange(meta.payloadOffset, len)
                val blocked = qname != null && LocalDetectionEngine.isConfirmedMaliciousDomain(qname)

                val ev = MonitoringEvent(
                    deviceId = deviceId,
                    eventType = if (blocked) MonitoringEventType.VPN_CONNECTION_BLOCKED else MonitoringEventType.DNS_QUERY,
                    sensorId = "vpn_dns_monitor",
                    collectionMethod = "VpnService.TUN",
                    coverageScope = "dns_metadata_no_tls_mitm",
                    destinationHost = qname,
                    destinationIp = meta.dstIp,
                    destinationPort = meta.dstPort,
                    protocol = "UDP",
                    sanitisedMetadata = "bytes=$len;blocked=$blocked",
                )
                dao.insert(MonitoringEventEntity.fromDomain(ev))
                dao.pruneToBoundedQueue(2000)

                if (blocked && qname != null) {
                    LocalDetectionEngine.evaluateAndAlert(applicationContext, ev)
                    val nxReply = buildNxdomainDns(dnsPayload)
                    val replyPkt = IpPacketParser.buildIpv4UdpReply(
                        srcIp = InetAddress.getByName(meta.dstIp).address,
                        dstIp = InetAddress.getByName(meta.srcIp).address,
                        srcPort = 53,
                        dstPort = meta.srcPort ?: 53000,
                        udpPayload = nxReply,
                    )
                    output.write(replyPkt)
                } else {
                    forwardDnsUdp(dnsPayload)?.let { upstreamReply ->
                        val replyPkt = IpPacketParser.buildIpv4UdpReply(
                            srcIp = InetAddress.getByName(meta.dstIp).address,
                            dstIp = InetAddress.getByName(meta.srcIp).address,
                            srcPort = 53,
                            dstPort = meta.srcPort ?: 53000,
                            udpPayload = upstreamReply,
                        )
                        output.write(replyPkt)
                    }
                }
            }
        }
    }

    private fun forwardDnsUdp(queryPayload: ByteArray): ByteArray? {
        return runCatching {
            DatagramSocket().use { sock ->
                protect(sock)
                sock.soTimeout = 3000
                val addr = InetAddress.getByName(UPSTREAM_DNS)
                sock.send(DatagramPacket(queryPayload, queryPayload.size, addr, 53))
                val respBuf = ByteArray(1500)
                val respPkt = DatagramPacket(respBuf, respBuf.size)
                sock.receive(respPkt)
                respBuf.copyOfRange(0, respPkt.length)
            }
        }.getOrNull()
    }

    private fun buildNxdomainDns(query: ByteArray): ByteArray {
        val resp = query.copyOf()
        if (resp.size >= 4) {
            resp[2] = (resp[2].toInt() or 0x80).toByte() // QR=1
            resp[3] = ((resp[3].toInt() and 0xF0) or 0x03).toByte() // RCODE=3 (NXDOMAIN)
        }
        return resp
    }

    private fun stopVpn() {
        isInterfaceEstablished = false
        setVpnActivePref(false)
        runCatching { tunInterface?.close() }
        tunInterface = null
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    private fun setVpnActivePref(active: Boolean) {
        getSharedPreferences("d3c0ix_prefs", Context.MODE_PRIVATE)
            .edit()
            .putBoolean("vpn_active", active)
            .apply()
    }

    override fun onRevoke() {
        stopVpn()
        super.onRevoke()
    }

    override fun onDestroy() {
        stopVpn()
        scope.cancel()
        super.onDestroy()
    }

    companion object {
        const val ACTION_STOP = "com.d3c0ix.guard.STOP_VPN"
        private const val VPN_NOTIF_ID = 3011
        private const val UPSTREAM_DNS = "1.1.1.1"
    }
}

