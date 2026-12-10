package com.styx.host.vdisplay.selfheal

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.RemoteInput
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import com.styx.host.R
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicInteger

/**
 * Posts a notification with RemoteInput so the user can enter the 6-digit Wireless Debugging
 * pairing code directly from the notification shade without leaving Android's pairing dialog.
 */
object AdbPairingNotification {
    const val ACTION_SUBMIT_CODE = "com.styx.host.action.ADB_PAIRING_SUBMIT"
    const val ACTION_CANCEL = "com.styx.host.action.ADB_PAIRING_CANCEL"
    const val KEY_PAIRING_CODE = "adb_pairing_code"

    private const val CHANNEL_ID = "styx_adb_pairing"
    private const val NOTIF_ID = 4108

    private val worker = Executors.newSingleThreadExecutor()
    private val discoveredPairingPort = AtomicInteger(0)

    private fun ensureChannel(nm: NotificationManager) {
        val channel = NotificationChannel(
            CHANNEL_ID,
            "Wireless Debugging Pairing",
            NotificationManager.IMPORTANCE_HIGH,
        ).apply {
            description = "One-time loopback pairing for zero-computer Tier 2 display recovery"
            setShowBadge(false)
        }
        nm.createNotificationChannel(channel)
    }

    /** Starts listening for `_adb-tls-pairing._tcp.` and posts the RemoteInput prompt notification. */
    fun startPairingSession(context: Context) {
        val appContext = context.applicationContext
        val nm = appContext.getSystemService(NotificationManager::class.java) ?: return
        ensureChannel(nm)
        discoveredPairingPort.set(0)

        postStatusNotification(
            appContext,
            title = "Waiting for Wireless Debugging pairing dialog",
            text = "Open Developer options → Wireless debugging → Pair device with pairing code.",
            withInput = true,
        )

        worker.execute {
            val port = AdbNsdWatcher.awaitLocalServicePort(
                appContext,
                AdbNsdWatcher.SERVICE_PAIRING,
                timeoutMs = 120_000L,
            )
            if (port != null && port > 0) {
                discoveredPairingPort.set(port)
                postStatusNotification(
                    appContext,
                    title = "Pairing service found (port $port)",
                    text = "Tap Enter Code below and type the 6-digit pairing code.",
                    withInput = true,
                )
            }
        }
    }

    internal fun handleSubmittedCode(context: Context, rawCode: String) {
        val appContext = context.applicationContext
        val code = rawCode.trim()
        if (code.length != 6 || !code.all { it.isDigit() }) {
            postStatusNotification(
                appContext,
                title = "Invalid pairing code",
                text = "Please enter the exact 6-digit pairing code shown on screen.",
                withInput = true,
            )
            return
        }

        postStatusNotification(
            appContext,
            title = "Pairing with local Wireless Debugging…",
            text = "Performing loopback SPAKE2 handshake…",
            withInput = false,
        )

        worker.execute {
            var port = discoveredPairingPort.get()
            if (port <= 0) {
                port = AdbNsdWatcher.awaitLocalServicePort(
                    appContext,
                    AdbNsdWatcher.SERVICE_PAIRING,
                    timeoutMs = 5_000L,
                ) ?: 0
            }
            if (port <= 0) {
                postStatusNotification(
                    appContext,
                    title = "Pairing port not found",
                    text = "Keep the 'Pair device with pairing code' dialog open and try again.",
                    withInput = true,
                )
                return@execute
            }

            val coordinator = VDisplaySelfHealCoordinator.get(appContext)
            val pairResult = coordinator.pairOnPortBlocking(port, code)
            if (!pairResult.ok) {
                postStatusNotification(
                    appContext,
                    title = "Loopback ADB pairing failed",
                    text = "${pairResult.code}${if (pairResult.detail.isNotBlank()) ": ${pairResult.detail}" else ""}",
                    withInput = true,
                )
                return@execute
            }

            val recoverResult = coordinator.recoverBlocking("post_pair_verify")
            if (recoverResult.ok) {
                postStatusNotification(
                    appContext,
                    title = "On-device auto-recovery ready",
                    text = "Paired on port $port and Tier 2 Virtual Display Helper is online.",
                    withInput = false,
                )
            } else {
                postStatusNotification(
                    appContext,
                    title = "Loopback pairing saved",
                    text = "Paired on port $port (helper status: ${recoverResult.code}).",
                    withInput = false,
                )
            }
        }
    }

    fun cancel(context: Context) {
        discoveredPairingPort.set(0)
        context.applicationContext.getSystemService(NotificationManager::class.java)?.cancel(NOTIF_ID)
    }

    private fun postStatusNotification(
        context: Context,
        title: String,
        text: String,
        withInput: Boolean,
    ) {
        val nm = context.getSystemService(NotificationManager::class.java) ?: return
        ensureChannel(nm)

        val builder = Notification.Builder(context, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_stat_styx)
            .setContentTitle(title)
            .setContentText(text)
            .setStyle(Notification.BigTextStyle().bigText(text))
            .setOnlyAlertOnce(true)
            .setAutoCancel(!withInput)

        if (withInput) {
            val remoteInput = RemoteInput.Builder(KEY_PAIRING_CODE)
                .setLabel("6-digit pairing code")
                .build()
            val replyIntent = Intent(context, AdbPairingReceiver::class.java).apply {
                action = ACTION_SUBMIT_CODE
            }
            val replyPending = PendingIntent.getBroadcast(
                context,
                4108,
                replyIntent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_MUTABLE,
            )
            val replyAction = Notification.Action.Builder(
                null,
                "Enter Code",
                replyPending,
            )
                .addRemoteInput(remoteInput)
                .build()

            val cancelIntent = Intent(context, AdbPairingReceiver::class.java).apply {
                action = ACTION_CANCEL
            }
            val cancelPending = PendingIntent.getBroadcast(
                context,
                4109,
                cancelIntent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
            )
            builder
                .setOngoing(true)
                .addAction(replyAction)
                .addAction(Notification.Action.Builder(null, "Cancel", cancelPending).build())
        }

        nm.notify(NOTIF_ID, builder.build())
    }
}

class AdbPairingReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        when (intent?.action) {
            AdbPairingNotification.ACTION_SUBMIT_CODE -> {
                val bundle = RemoteInput.getResultsFromIntent(intent)
                val code = bundle?.getCharSequence(AdbPairingNotification.KEY_PAIRING_CODE)?.toString().orEmpty()
                AdbPairingNotification.handleSubmittedCode(context, code)
            }
            AdbPairingNotification.ACTION_CANCEL -> {
                AdbPairingNotification.cancel(context)
            }
        }
    }
}
