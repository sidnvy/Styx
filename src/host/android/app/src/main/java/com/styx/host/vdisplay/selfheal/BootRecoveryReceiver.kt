package com.styx.host.vdisplay.selfheal

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent

/** Triggers Tier 2 `styx-vdisplay` self-recovery after device reboot or package upgrade. */
class BootRecoveryReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        val action = intent?.action ?: return
        if (action == Intent.ACTION_BOOT_COMPLETED ||
            action == Intent.ACTION_LOCKED_BOOT_COMPLETED ||
            action == Intent.ACTION_MY_PACKAGE_REPLACED
        ) {
            VDisplaySelfHealCoordinator.get(context).requestRecoveryAsync(action)
        }
    }
}
