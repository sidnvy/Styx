package com.styx.host

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.graphics.Color
import android.os.Build
import android.os.Bundle
import android.os.IBinder
import org.json.JSONObject
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

/** Android owns service lifetime, OS network callbacks and Live Notifications; Rust owns the authenticated Host link. */
class HostService : Service() {
    private val worker = Executors.newSingleThreadExecutor()
    private val stopping = AtomicBoolean(false)
    private lateinit var platform: AndroidPlatform
    private lateinit var notifManager: NotificationManager
    private lateinit var connectivity: ConnectivityManager

    private var networkCallbackRegistered = false
    private var activeNetworkHandle: Long? = null
    private var activeNetworkValidated = false
    private var lastNotificationSignature = ""
    private var lastAlertInterventionId: String? = null

    private val runtimeListener: (HostRuntimeState.Snapshot) -> Unit = { snap ->
        if (!stopping.get()) {
            updateNotifications(snap)
        }
    }

    private val networkCallback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            val caps = connectivity.getNetworkCapabilities(network)
            val transport = describeTransport(caps)
            val validated = caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) == true
            val prevHandle = activeNetworkHandle
            activeNetworkHandle = network.networkHandle
            activeNetworkValidated = validated
            val switched = prevHandle != null && prevHandle != network.networkHandle
            HostRuntimeState.updateNetworkState(
                transport = transport,
                validated = validated,
                switchedNote = if (switched) "Network switched to $transport" else null,
            )
            if (!stopping.get()) {
                worker.execute { runCatching { NativeHost.notifyNetworkChanged(switched) } }
                if (caps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true) {
                    com.styx.host.vdisplay.selfheal.VDisplaySelfHealCoordinator
                        .get(applicationContext)
                        .requestRecoveryAsync("wifi_available")
                }
            }
        }

        override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
            if (activeNetworkHandle != null && activeNetworkHandle != network.networkHandle) return
            val transport = describeTransport(caps)
            val validated = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
            val becameValidated = !activeNetworkValidated && validated
            activeNetworkHandle = network.networkHandle
            activeNetworkValidated = validated
            HostRuntimeState.updateNetworkState(transport, validated)
            if (becameValidated && !stopping.get()) {
                worker.execute { runCatching { NativeHost.notifyNetworkChanged(false) } }
            }
        }

        override fun onLost(network: Network) {
            if (activeNetworkHandle == network.networkHandle) {
                activeNetworkHandle = null
                activeNetworkValidated = false
                HostRuntimeState.updateNetworkState("Offline", validated = false, switchedNote = "Network connection lost")
                if (!stopping.get()) {
                    worker.execute { runCatching { NativeHost.notifyNetworkChanged(true) } }
                }
            }
        }
    }

    override fun onCreate() {
        super.onCreate()
        platform = AndroidPlatform(applicationContext)
        notifManager = getSystemService(NotificationManager::class.java)
        connectivity = getSystemService(ConnectivityManager::class.java)

        val idleChannel = NotificationChannel(
            IDLE_CHANNEL,
            "Styx Host Background",
            NotificationManager.IMPORTANCE_LOW,
        ).apply {
            description = "Quiet connection indicator while Styx Host is idle"
            setShowBadge(false)
            setSound(null, null)
            enableVibration(false)
            lockscreenVisibility = Notification.VISIBILITY_PUBLIC
        }
        val liveChannel = NotificationChannel(
            CHANNEL,
            "Styx Active Tasks (Live)",
            NotificationManager.IMPORTANCE_DEFAULT,
        ).apply {
            description = "Live capsule shown only while an agent is actively running a task or needs attention"
            setShowBadge(false)
            setSound(null, null)
            enableVibration(false)
            lockscreenVisibility = Notification.VISIBILITY_PUBLIC
        }
        val alertChannel = NotificationChannel(
            ALERT_CHANNEL,
            "Styx Manual Intervention",
            NotificationManager.IMPORTANCE_HIGH,
        ).apply {
            description = "Alerts when an agent task needs manual user verification or login"
            enableVibration(true)
            lockscreenVisibility = Notification.VISIBILITY_PUBLIC
        }
        runCatching { notifManager.deleteNotificationChannel("styx-host") }
        notifManager.createNotificationChannels(listOf(idleChannel, liveChannel, alertChannel))
        registerNetworkMonitor()
        HostRuntimeState.addListener(notifyImmediately = false, runtimeListener)
        com.styx.host.vdisplay.selfheal.VDisplaySelfHealCoordinator
            .get(applicationContext)
            .requestRecoveryAsync("host_service_create")
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            STOP -> {
                if (stopping.compareAndSet(false, true)) {
                    StyxAccessibilityService.instance?.clearObservation()
                    notifManager.cancel(ALERT_NOTIFICATION_ID)
                    worker.execute {
                        NativeHost.stop()
                        stopForeground(STOP_FOREGROUND_REMOVE)
                        stopSelf()
                    }
                }
                return START_NOT_STICKY
            }
            ACTION_RECONNECT -> {
                if (!stopping.get()) {
                    worker.execute {
                        val sig = runCatching { JSONObject(NativeHost.notifyNetworkChanged(true)) }.getOrNull()
                        if (sig?.optBoolean("signaled", false) != true) {
                            startNativeIfNeeded()
                        }
                    }
                }
                return START_STICKY
            }
            ACTION_TOGGLE_MAIN -> {
                HostRuntimeState.toggleMainScreenPaused()
                return START_STICKY
            }
            ACTION_RESOLVE_INTERVENTION -> {
                val id = intent.getStringExtra(EXTRA_INTERVENTION_ID)
                HostRuntimeState.resolveActiveIntervention(id)
                return START_STICKY
            }
        }

        stopping.set(false)
        val initialSnap = HostRuntimeState.snapshot()
        promoteForeground(buildLiveNotification(initialSnap))
        worker.execute { startNativeIfNeeded() }
        return START_STICKY
    }

    private fun startNativeIfNeeded() {
        if (stopping.get()) return
        val label = getSharedPreferences("settings", MODE_PRIVATE)
            .getString("device_label", Build.MODEL).orEmpty().ifBlank { Build.MODEL }
        val config = JSONObject()
            .put("files_dir", filesDir.absolutePath)
            .put("device_label", label)
        val result = NativeHost.start(config.toString(), platform)
        if (!stopping.get()) {
            HostRuntimeState.onRustStatusJson(result)
        }
    }

    override fun onDestroy() {
        HostRuntimeState.removeListener(runtimeListener)
        unregisterNetworkMonitor()
        notifManager.cancel(ALERT_NOTIFICATION_ID)
        if (stopping.compareAndSet(false, true)) {
            StyxAccessibilityService.instance?.clearObservation()
            worker.execute { NativeHost.stop() }
        }
        worker.shutdown()
        try {
            worker.awaitTermination(5, TimeUnit.SECONDS)
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
        }
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    private fun registerNetworkMonitor() {
        if (networkCallbackRegistered) return
        val active = connectivity.activeNetwork
        val caps = active?.let { connectivity.getNetworkCapabilities(it) }
        activeNetworkHandle = active?.networkHandle
        activeNetworkValidated = caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) == true
        HostRuntimeState.updateNetworkState(
            transport = if (active == null) "Offline" else describeTransport(caps),
            validated = activeNetworkValidated,
        )
        runCatching {
            connectivity.registerDefaultNetworkCallback(networkCallback)
            networkCallbackRegistered = true
        }
    }

    private fun unregisterNetworkMonitor() {
        if (!networkCallbackRegistered) return
        networkCallbackRegistered = false
        runCatching { connectivity.unregisterNetworkCallback(networkCallback) }
    }

    private fun describeTransport(caps: NetworkCapabilities?): String = when {
        caps == null -> "Offline"
        caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "Wi-Fi"
        caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "Cellular"
        caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "Ethernet"
        caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) -> "VPN"
        else -> "Online"
    }

    private fun promoteForeground(notification: Notification) {
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(NOTIFICATION_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    private fun updateNotifications(snap: HostRuntimeState.Snapshot) {
        val promoted = snap.shouldPromoteLiveCapsule()
        val activeBgId = snap.activeBackgroundDisplays().firstOrNull()?.displayId ?: -1
        val chip = snap.statusChipText()
        val title = snap.friendlyTitle()
        val detail = snap.friendlyDetail()
        val sig = "$promoted|$activeBgId|$chip|$title|$detail|${snap.mainScreenPausedManual}|${snap.hostState}|${snap.activeIntervention?.id}:${snap.activeIntervention?.status}"
        if (sig != lastNotificationSignature) {
            lastNotificationSignature = sig
            notifManager.notify(NOTIFICATION_ID, buildLiveNotification(snap))
            StyxTileService.requestRefresh(this)
        }

        val pending = snap.activeIntervention?.takeIf { it.status == "pending" }
        if (pending != null) {
            if (lastAlertInterventionId != pending.id) {
                lastAlertInterventionId = pending.id
                notifManager.notify(ALERT_NOTIFICATION_ID, buildInterventionNotification(pending))
            }
        } else if (lastAlertInterventionId != null) {
            lastAlertInterventionId = null
            notifManager.cancel(ALERT_NOTIFICATION_ID)
        }
    }

    private fun buildLiveNotification(snap: HostRuntimeState.Snapshot): Notification {
        val promoted = snap.shouldPromoteLiveCapsule()
        val chip = snap.statusChipText()
        val title = snap.friendlyTitle()
        val detail = snap.friendlyDetail()
        val pending = snap.activeIntervention?.takeIf { it.status == "pending" }
        val activeBg = snap.activeBackgroundDisplays().firstOrNull()
        val peekDisplayId = when {
            pending != null && pending.displayId > 0 -> pending.displayId
            activeBg != null -> activeBg.displayId
            else -> -1
        }

        val openIntent = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
            if (peekDisplayId > 0) {
                putExtra(DynamicPillOverlay.EXTRA_PEEK_DISPLAY_ID, peekDisplayId)
            }
        }
        val openPending = PendingIntent.getActivity(
            this, 10, openIntent,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val stopPending = PendingIntent.getService(
            this, 11, Intent(this, HostService::class.java).setAction(STOP),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )

        val channelId = if (promoted) CHANNEL else IDLE_CHANNEL
        val builder = Notification.Builder(this, channelId)
            .setSmallIcon(R.drawable.ic_stat_styx)
            .setContentTitle(title)
            .setContentText(detail)
            .setVisibility(Notification.VISIBILITY_PUBLIC)
            .setContentIntent(openPending)
            .setOnlyAlertOnce(true)
            .setOngoing(true)

        if (Build.VERSION.SDK_INT >= 31) {
            builder.setForegroundServiceBehavior(Notification.FOREGROUND_SERVICE_IMMEDIATE)
        }
        if (promoted && Build.VERSION.SDK_INT >= 36) {
            val accent = when {
                pending != null -> Color.parseColor("#F59E0B")
                snap.hostState in setOf("reconnecting", "disconnected") -> Color.parseColor("#F59E0B")
                snap.hostState in setOf("revoked", "failed") -> Color.parseColor("#EF4444")
                else -> Color.parseColor("#22C55E")
            }
            val progressStyle = Notification.ProgressStyle()
                .setStyledByProgress(false)
                .addProgressSegment(Notification.ProgressStyle.Segment(100).setColor(accent))
            when {
                pending != null -> progressStyle.setProgress(85)
                snap.hostState in setOf("reconnecting", "disconnected") ->
                    progressStyle.setProgressIndeterminate(true)
                else -> progressStyle.setProgress(65)
            }
            builder.setCategory(Notification.CATEGORY_PROGRESS)
            builder.setColor(accent)
            builder.setStyle(progressStyle)
            builder.setShortCriticalText(chip)
            val extras = Bundle().apply { putBoolean("android.requestPromotedOngoing", true) }
            builder.addExtras(extras)
            runCatching {
                builder.javaClass.getMethod("setRequestPromotedOngoing", Boolean::class.javaPrimitiveType)
                    .invoke(builder, true)
            }
        } else {
            builder.setCategory(Notification.CATEGORY_SERVICE)
            builder.setStyle(Notification.BigTextStyle().bigText(detail))
        }

        if (pending != null) {
            val doneIntent = Intent(this, HostService::class.java)
                .setAction(ACTION_RESOLVE_INTERVENTION)
                .putExtra(EXTRA_INTERVENTION_ID, pending.id)
            val donePending = PendingIntent.getService(
                this, 12, doneIntent,
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
            )
            if (pending.displayId > 0) {
                builder.addAction(Notification.Action.Builder(null, "Open Screen", openPending).build())
            }
            builder.addAction(Notification.Action.Builder(null, "Mark Done", donePending).build())
        } else if (snap.hostState in setOf("reconnecting", "disconnected", "failed")) {
            val reconnPending = PendingIntent.getService(
                this, 13, Intent(this, HostService::class.java).setAction(ACTION_RECONNECT),
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
            )
            builder.addAction(Notification.Action.Builder(null, "Reconnect", reconnPending).build())
        } else if (snap.hostState == "connected" && activeBg != null) {
            builder.addAction(Notification.Action.Builder(null, "View D${activeBg.displayId}", openPending).build())
        } else if (snap.hostState == "connected") {
            val toggleLabel = if (snap.mainScreenPausedManual) "Resume Main" else "Pause Main"
            val togglePending = PendingIntent.getService(
                this, 14, Intent(this, HostService::class.java).setAction(ACTION_TOGGLE_MAIN),
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
            )
            builder.addAction(Notification.Action.Builder(null, toggleLabel, togglePending).build())
        }
        builder.addAction(Notification.Action.Builder(null, "Stop", stopPending).build())
        return builder.build()
    }

    private fun buildInterventionNotification(pending: HostRuntimeState.Intervention): Notification {
        val targetLabel = if (pending.displayId == 0) "Main Screen" else "Virtual Display ${pending.displayId}"
        val openIntent = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
            if (pending.displayId > 0) {
                putExtra(DynamicPillOverlay.EXTRA_PEEK_DISPLAY_ID, pending.displayId)
            }
        }
        val openPending = PendingIntent.getActivity(
            this, 20, openIntent,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val donePending = PendingIntent.getService(
            this, 21,
            Intent(this, HostService::class.java)
                .setAction(ACTION_RESOLVE_INTERVENTION)
                .putExtra(EXTRA_INTERVENTION_ID, pending.id),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val builder = Notification.Builder(this, ALERT_CHANNEL)
            .setSmallIcon(R.drawable.ic_stat_styx)
            .setContentTitle("Action Required · $targetLabel")
            .setContentText(pending.reason)
            .setStyle(Notification.BigTextStyle().bigText(pending.reason))
            .setCategory(Notification.CATEGORY_STATUS)
            .setVisibility(Notification.VISIBILITY_PUBLIC)
            .setContentIntent(openPending)
            .setAutoCancel(false)
        if (pending.displayId > 0) {
            builder.addAction(Notification.Action.Builder(null, "Open Screen", openPending).build())
        }
        builder.addAction(Notification.Action.Builder(null, "Mark Done", donePending).build())
        return builder.build()
    }

    companion object {
        const val STOP = "com.styx.host.STOP"
        const val ACTION_RECONNECT = "com.styx.host.RECONNECT"
        const val ACTION_TOGGLE_MAIN = "com.styx.host.TOGGLE_MAIN"
        const val ACTION_RESOLVE_INTERVENTION = "com.styx.host.RESOLVE_INTERVENTION"
        const val EXTRA_INTERVENTION_ID = "com.styx.host.EXTRA_INTERVENTION_ID"
        private const val IDLE_CHANNEL = "styx-host-idle"
        private const val CHANNEL = "styx-host-live"
        private const val ALERT_CHANNEL = "styx-host-alert"
        private const val NOTIFICATION_ID = 1
        private const val ALERT_NOTIFICATION_ID = 2
    }
}
