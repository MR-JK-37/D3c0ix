package com.d3c0ix.guard.monitoring.services

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import com.d3c0ix.guard.MainActivity
import com.d3c0ix.guard.monitoring.MonitoringEvent
import com.d3c0ix.guard.monitoring.MonitoringEventType
import com.d3c0ix.guard.monitoring.alerts.AlertManager
import com.d3c0ix.guard.monitoring.engine.LocalDetectionEngine
import com.d3c0ix.guard.monitoring.persistence.MonitoringDatabase
import com.d3c0ix.guard.monitoring.persistence.MonitoringEventEntity
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress

enum class VpnState {
    STOPPED,
    STARTING,
    WAITING_FOR_USER_CONSENT,
    ESTABLISHING,
    ACTIVE,
    DEGRADED,
    NETWORK_UNAVAILABLE,
    REVOKED,
    STOPPING,
    ERROR,
}

data class VpnStatusSnapshot(
    val state: VpnState = VpnState.STOPPED,
    val detail: String = "VPN DNS monitor stopped",
    val consecutiveFailures: Int = 0,
    val queriesProcessed: Long = 0L,
    val queriesBlocked: Long = 0L,
    val lastUpdatedMs: Long = System.currentTimeMillis(),
)

/**
 * User-consented local Virtual-DNS VPN monitor & IOC blocker (Mode A: DNS-only).
 *
 * Configures virtual DNS resolvers (`10.215.173.2` IPv4, `fd00:d3c0:1::2` IPv6)
 * and routes ONLY those virtual resolver IPs into the TUN interface. Normal
 * TCP, HTTPS, QUIC, and public resolver traffic never enter the TUN interface,
 * preventing accidental blackholing of device connectivity.
 */
class D3c0ixVpnService : VpnService() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var tunInterface: ParcelFileDescriptor? = null
    private var tunJob: Job? = null
    private var networkCallback: ConnectivityManager.NetworkCallback? = null

    @Volatile
    private var hasUnderlyingNetwork: Boolean = true

    @Volatile
    private var activeUnderlyingNetwork: Network? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopVpn(finalState = VpnState.STOPPED, reason = "Stopped by user")
            return START_NOT_STICKY
        }
        if (tunInterface != null && tunJob?.isActive == true) {
            return START_STICKY
        }
        updateSnapshot(VpnState.STARTING, "Starting virtual-DNS local monitor")
        startForegroundNotification("Starting DNS-only monitor...")
        registerNetworkCallback()
        establishVpn()
        return START_STICKY
    }

    private fun startForegroundNotification(contentText: String) {
        AlertManager.ensureChannels(this)
        val openIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val stopIntent = PendingIntent.getService(
            this,
            1,
            Intent(this, D3c0ixVpnService::class.java).apply { action = ACTION_STOP },
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val notif = NotificationCompat.Builder(this, AlertManager.VPN_CHANNEL_ID)
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentTitle("D3c0ix Virtual-DNS Monitor")
            .setContentText(contentText)
            .setContentIntent(openIntent)
            .addAction(android.R.drawable.ic_menu_close_clear_cancel, "Stop VPN", stopIntent)
            .setOngoing(true)
            .build()
        startForeground(VPN_NOTIF_ID, notif)
    }

    private fun registerNetworkCallback() {
        if (networkCallback != null) return
        val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        val activeNet = cm.activeNetwork
        if (activeNet != null && cm.getNetworkCapabilities(activeNet)
                ?.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) == true
        ) {
            activeUnderlyingNetwork = activeNet
        }
        val req = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                activeUnderlyingNetwork = network
                hasUnderlyingNetwork = true
                if (_status.value.state == VpnState.NETWORK_UNAVAILABLE && tunInterface != null) {
                    updateSnapshot(VpnState.ACTIVE, "Underlying network restored")
                    startForegroundNotification("DNS-only mode (no TLS MITM)")
                }
            }

            override fun onLost(network: Network) {
                if (activeUnderlyingNetwork == network) {
                    activeUnderlyingNetwork = null
                }
                hasUnderlyingNetwork = activeUnderlyingNetwork != null
                if (!hasUnderlyingNetwork && tunInterface != null) {
                    updateSnapshot(VpnState.NETWORK_UNAVAILABLE, "Waiting for Wi-Fi or cellular connectivity")
                    startForegroundNotification("Network unavailable — waiting for connectivity")
                }
            }
        }
        runCatching {
            cm.registerNetworkCallback(req, cb)
            networkCallback = cb
        }
    }

    private fun unregisterNetworkCallback() {
        val cb = networkCallback ?: return
        val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        runCatching { cm.unregisterNetworkCallback(cb) }
        networkCallback = null
    }

    private fun establishVpn() {
        updateSnapshot(VpnState.ESTABLISHING, "Establishing virtual-DNS TUN interface")
        val builder = Builder()
            .setSession("D3c0ix Virtual-DNS Monitor")
            .setMtu(1500)
            .addAddress(LOCAL_TUN_V4, 32)
            .addAddress(LOCAL_TUN_V6, 128)
            .addDnsServer(VIRTUAL_DNS_V4)
            .addDnsServer(VIRTUAL_DNS_V6)
            .addRoute(VIRTUAL_DNS_V4, 32)
            .addRoute(VIRTUAL_DNS_V6, 128)
        runCatching { builder.addDisallowedApplication(packageName) }

        val pfd = runCatching { builder.establish() }.getOrNull()
        if (pfd == null) {
            updateSnapshot(VpnState.ERROR, "VpnService.Builder.establish() returned null (consent or OS conflict)")
            stopVpn(finalState = VpnState.ERROR, reason = "Failed to establish TUN interface")
            return
        }
        tunInterface = pfd
        updateSnapshot(VpnState.ACTIVE, "Virtual-DNS TUN active (10.215.173.2 / fd00:d3c0:1::2)")
        startForegroundNotification("DNS-only mode (no TLS MITM)")

        tunJob = scope.launch { runTunLoop(pfd) }
    }

    private suspend fun runTunLoop(pfd: ParcelFileDescriptor) {
        val input = FileInputStream(pfd.fileDescriptor)
        val output = FileOutputStream(pfd.fileDescriptor)
        val buffer = ByteArray(2048)
        val prefs = getSharedPreferences("d3c0ix_prefs", Context.MODE_PRIVATE)
        val deviceId = prefs.getString("device_id", "local-android") ?: "local-android"
        val dao = MonitoringDatabase.getInstance(applicationContext).monitoringEventDao()

        while (scope.isActive && tunInterface != null) {
            val len = runCatching { input.read(buffer) }.getOrElse { -1 }
            if (len <= 0) break

            val meta = IpPacketParser.parse(buffer, len) ?: continue
            if (meta.isFragmented || meta.protocol != "UDP" || meta.dstPort != 53 || meta.payloadOffset >= len) {
                continue
            }

            val dnsPayload = buffer.copyOfRange(meta.payloadOffset, len)
            val qname = meta.dnsQueryName
            val blocked = qname != null && LocalDetectionEngine.isConfirmedMaliciousDomain(qname)

            val ev = MonitoringEvent(
                deviceId = deviceId,
                eventType = if (blocked) MonitoringEventType.VPN_CONNECTION_BLOCKED else MonitoringEventType.DNS_QUERY,
                sensorId = "vpn_dns_monitor",
                collectionMethod = "VpnService.VirtualDNS",
                coverageScope = "dns_metadata_no_tls_mitm",
                destinationHost = qname,
                destinationIp = meta.dstIp,
                destinationPort = meta.dstPort,
                protocol = "UDP/IPv${meta.ipVersion}",
                sanitisedMetadata = "bytes=$len;blocked=$blocked",
            )
            dao.insert(MonitoringEventEntity.fromDomain(ev))
            dao.pruneToBoundedQueue(2000)

            val replyDns: ByteArray
            if (blocked && qname != null) {
                LocalDetectionEngine.evaluateAndAlert(applicationContext, ev)
                replyDns = IpPacketParser.buildDnsErrorReply(dnsPayload, rcode = 3)
                incrementCounters(blocked = true, failed = false)
            } else {
                val upstreamReply = forwardDnsUdpWithFallback(dnsPayload, meta.ipVersion)
                if (upstreamReply != null) {
                    replyDns = upstreamReply
                    incrementCounters(blocked = false, failed = false)
                } else {
                    replyDns = IpPacketParser.buildDnsErrorReply(dnsPayload, rcode = 2)
                    incrementCounters(blocked = false, failed = true)
                }
            }

            writeReplyPacket(output, meta, replyDns)
        }
    }

    private fun writeReplyPacket(
        output: FileOutputStream,
        meta: ParsedPacketMeta,
        dnsReply: ByteArray,
    ) {
        runCatching {
            val srcAddr = InetAddress.getByName(meta.dstIp).address
            val dstAddr = InetAddress.getByName(meta.srcIp).address
            val replyPkt = if (meta.ipVersion == 6) {
                IpPacketParser.buildIpv6UdpReply(
                    srcIp = srcAddr,
                    dstIp = dstAddr,
                    srcPort = 53,
                    dstPort = meta.srcPort ?: 53000,
                    udpPayload = dnsReply,
                )
            } else {
                IpPacketParser.buildIpv4UdpReply(
                    srcIp = srcAddr,
                    dstIp = dstAddr,
                    srcPort = 53,
                    dstPort = meta.srcPort ?: 53000,
                    udpPayload = dnsReply,
                )
            }
            output.write(replyPkt)
        }
    }

    private fun forwardDnsUdpWithFallback(queryPayload: ByteArray, ipVersion: Int): ByteArray? {
        if (!hasUnderlyingNetwork) return null
        val targets = if (ipVersion == 6) {
            UPSTREAM_RESOLVERS_V6 + UPSTREAM_RESOLVERS_V4
        } else {
            UPSTREAM_RESOLVERS_V4
        }
        for (upstreamIp in targets) {
            val result = runCatching {
                DatagramSocket().use { sock ->
                    if (!protect(sock)) {
                        throw IllegalStateException("VpnService.protect() failed")
                    }
                    activeUnderlyingNetwork?.let { net ->
                        runCatching { net.bindSocket(sock) }
                    }
                    sock.soTimeout = 2000
                    val addr = InetAddress.getByName(upstreamIp)
                    sock.send(DatagramPacket(queryPayload, queryPayload.size, addr, 53))
                    val respBuf = ByteArray(1500)
                    val respPkt = DatagramPacket(respBuf, respBuf.size)
                    sock.receive(respPkt)
                    respBuf.copyOfRange(0, respPkt.length)
                }
            }.getOrNull()
            if (result != null) return result
        }
        return null
    }

    private fun incrementCounters(blocked: Boolean, failed: Boolean) {
        val cur = _status.value
        val nextFailures = if (failed) cur.consecutiveFailures + 1 else 0
        val nextState = when {
            !hasUnderlyingNetwork -> VpnState.NETWORK_UNAVAILABLE
            nextFailures >= DEGRADED_FAILURE_THRESHOLD -> VpnState.DEGRADED
            cur.state == VpnState.DEGRADED && !failed -> VpnState.ACTIVE
            else -> cur.state
        }
        val nextDetail = when (nextState) {
            VpnState.DEGRADED -> "Upstream DNS forwarding failed $nextFailures times consecutively"
            VpnState.ACTIVE -> "Virtual-DNS TUN active (${cur.queriesProcessed + 1} queries)"
            else -> cur.detail
        }
        if (nextState != cur.state && nextState == VpnState.DEGRADED) {
            startForegroundNotification("DEGRADED: Upstream DNS unreachable ($nextFailures failures)")
        } else if (nextState != cur.state && nextState == VpnState.ACTIVE) {
            startForegroundNotification("DNS-only mode (no TLS MITM)")
        }
        _status.value = cur.copy(
            state = nextState,
            detail = nextDetail,
            consecutiveFailures = nextFailures,
            queriesProcessed = cur.queriesProcessed + 1L,
            queriesBlocked = cur.queriesBlocked + if (blocked) 1L else 0L,
            lastUpdatedMs = System.currentTimeMillis(),
        )
    }

    private fun stopVpn(finalState: VpnState, reason: String) {
        updateSnapshot(VpnState.STOPPING, reason)
        tunJob?.cancel()
        tunJob = null
        unregisterNetworkCallback()
        runCatching { tunInterface?.close() }
        tunInterface = null
        updateSnapshot(finalState, reason)
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    override fun onRevoke() {
        stopVpn(finalState = VpnState.REVOKED, reason = "VPN permission revoked by system or another VPN")
        super.onRevoke()
    }

    override fun onDestroy() {
        val curState = _status.value.state
        if (curState != VpnState.REVOKED && curState != VpnState.ERROR) {
            stopVpn(finalState = VpnState.STOPPED, reason = "VPN service destroyed")
        }
        scope.cancel()
        super.onDestroy()
    }

    companion object {
        const val ACTION_STOP = "com.d3c0ix.guard.STOP_VPN"
        private const val VPN_NOTIF_ID = 3011
        private const val LOCAL_TUN_V4 = "10.215.173.1"
        private const val VIRTUAL_DNS_V4 = "10.215.173.2"
        private const val LOCAL_TUN_V6 = "fd00:d3c0:1::1"
        private const val VIRTUAL_DNS_V6 = "fd00:d3c0:1::2"
        private val UPSTREAM_RESOLVERS_V4 = listOf("1.1.1.1", "8.8.8.8", "10.0.2.3")
        private val UPSTREAM_RESOLVERS_V6 = listOf("2606:4700:4700::1111", "2001:4860:4860::8888")
        private const val DEGRADED_FAILURE_THRESHOLD = 3

        private val _status = MutableStateFlow(VpnStatusSnapshot())
        val status: StateFlow<VpnStatusSnapshot> = _status.asStateFlow()

        internal fun updateSnapshot(state: VpnState, detail: String) {
            _status.value = _status.value.copy(
                state = state,
                detail = detail,
                lastUpdatedMs = System.currentTimeMillis(),
            )
        }
    }
}
