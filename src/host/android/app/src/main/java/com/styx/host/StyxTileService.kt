package com.styx.host

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import android.os.SystemClock

/** Quick Settings tile for 1-tap Main Screen Co-Pilot pause/resume or Host start from anywhere. */
class StyxTileService : TileService() {

    private val listener: (HostRuntimeState.Snapshot) -> Unit = { snap ->
        renderTile(snap)
    }

    override fun onStartListening() {
        super.onStartListening()
        HostRuntimeState.addListener(notifyImmediately = true, listener)
    }

    override fun onStopListening() {
        HostRuntimeState.removeListener(listener)
        super.onStopListening()
    }

    override fun onClick() {
        super.onClick()
        val snap = HostRuntimeState.snapshot()
        val paired = CredentialStore(applicationContext).exists()
        when {
            !paired -> {
                val intent = Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                if (Build.VERSION.SDK_INT >= 34) {
                    val pi = android.app.PendingIntent.getActivity(
                        this, 31, intent,
                        android.app.PendingIntent.FLAG_IMMUTABLE or android.app.PendingIntent.FLAG_UPDATE_CURRENT,
                    )
                    startActivityAndCollapse(pi)
                } else {
                    @Suppress("DEPRECATION")
                    startActivityAndCollapse(intent)
                }
            }
            !snap.isHostActive() -> {
                startForegroundService(Intent(this, HostService::class.java))
            }
            else -> {
                HostRuntimeState.toggleMainScreenPaused()
            }
        }
        renderTile(HostRuntimeState.snapshot())
    }

    private fun renderTile(snap: HostRuntimeState.Snapshot) {
        val tile = qsTile ?: return
        val paired = CredentialStore(applicationContext).exists()
        val now = SystemClock.elapsedRealtime()
        val activeBg = snap.activeBackgroundDisplays(now)
        tile.label = "Styx Co-Pilot"
        when {
            !paired -> {
                tile.state = Tile.STATE_UNAVAILABLE
                tile.subtitle = "Not paired"
            }
            !snap.isHostActive() -> {
                tile.state = Tile.STATE_INACTIVE
                tile.subtitle = "Stopped · Tap to start"
            }
            snap.activeIntervention?.status == "pending" -> {
                tile.state = Tile.STATE_ACTIVE
                tile.subtitle = "Action · D${snap.activeIntervention.displayId}"
            }
            snap.mainScreenPausedManual -> {
                tile.state = Tile.STATE_INACTIVE
                tile.subtitle = if (activeBg.isNotEmpty()) "Main Off · Bg D${activeBg.first().displayId}" else "Main Paused"
            }
            activeBg.isNotEmpty() -> {
                tile.state = Tile.STATE_ACTIVE
                tile.subtitle = "Bg · D${activeBg.first().displayId} live"
            }
            snap.hostState == "connected" -> {
                tile.state = Tile.STATE_ACTIVE
                tile.subtitle = "Ready · ${snap.networkTransport}"
            }
            else -> {
                tile.state = Tile.STATE_ACTIVE
                tile.subtitle = snap.statusChipText(now)
            }
        }
        tile.updateTile()
    }

    companion object {
        fun requestRefresh(context: Context) {
            runCatching {
                requestListeningState(context, ComponentName(context, StyxTileService::class.java))
            }
        }
    }
}
