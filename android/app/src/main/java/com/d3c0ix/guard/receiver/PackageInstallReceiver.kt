package com.d3c0ix.guard.receiver

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.util.Log

/**
 * Event-driven receiver for PACKAGE_ADDED / PACKAGE_REPLACED.
 * Avoids background polling and keeps idle battery impact near zero.
 */
class PackageInstallReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val pkg = intent.data?.schemeSpecificPart ?: return
        Log.i("D3c0ixGuard", "Observed package event ${intent.action} for $pkg")
    }
}

