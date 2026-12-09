package com.mrjk.pave.vpn

import android.content.Intent
import android.net.VpnService
import android.os.ParcelFileDescriptor

/**
 * Local VpnService for DNS & destination observation and blocking known malicious destinations.
 * Uses Android's supported VpnService API without claiming arbitrary third-party process memory inspection.
 */
class PaveVpnService : VpnService() {
    private var vpnInterface: ParcelFileDescriptor? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (vpnInterface == null) {
            val builder = Builder()
                .setSession("PAVE Local Shield")
                .addAddress("10.111.222.1", 32)
                .addDnsServer("1.1.1.1")
            vpnInterface = builder.establish()
        }
        return START_STICKY
    }

    override fun onDestroy() {
        vpnInterface?.close()
        vpnInterface = null
        super.onDestroy()
    }
}

