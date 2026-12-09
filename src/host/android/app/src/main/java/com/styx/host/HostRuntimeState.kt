package com.styx.host

import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import org.json.JSONObject
import java.text.SimpleDateFormat
import java.util.ArrayDeque
import java.util.Date
import java.util.Locale
import java.util.UUID
import java.util.concurrent.CopyOnWriteArraySet
import java.util.concurrent.atomic.AtomicInteger

object HostRuntimeState {
    const val TOUCH_PREEMPT_COOLDOWN_MS = 4_000L
    const val MAIN_GUIDING_VISIBLE_MS = 7_500L
    const val BG_ACTIVE_VISIBLE_MS = 12_000L
    private const val MAX_RECENT_EVENTS = 12

    data class DisplaySummary(
        val displayId: Int,
        val packageName: String?,
        val lastAction: String,
        val updatedAtElapsedMs: Long,
    )

    data class ActivityItem(
        val timeLabel: String,
        val tag: String,
        val summary: String,
    )

    data class Intervention(
        val id: String,
        val displayId: Int,
        val reason: String,
        val packageName: String?,
        val createdAtElapsedMs: Long,
        val status: String,
    )

    data class Snapshot(
        val hostState: String,
        val errorCode: String?,
        val environmentId: String,
        val attempt: Int,
        val backoffMs: Long?,
        val networkTransport: String,
        val networkValidated: Boolean,
        val mainScreenPausedManual: Boolean,
        val lastUserTouchElapsedMs: Long,
        val lastMainBlockedElapsedMs: Long,
        val mainDisplayActivity: DisplaySummary?,
        val displayActivities: Map<Int, DisplaySummary>,
        val recentActivity: List<ActivityItem>,
        val activeIntervention: Intervention?,
    ) {
        fun isHostActive(): Boolean =
            hostState in setOf("starting", "running", "connecting", "connected", "reconnecting", "disconnected")

        fun isTouchPreempted(nowMs: Long = SystemClock.elapsedRealtime()): Boolean =
            lastUserTouchElapsedMs > 0L && (nowMs - lastUserTouchElapsedMs) in 0 until TOUCH_PREEMPT_COOLDOWN_MS

        fun isMainGuidingActive(nowMs: Long = SystemClock.elapsedRealtime()): Boolean =
            mainDisplayActivity != null && (nowMs - mainDisplayActivity.updatedAtElapsedMs) in 0..MAIN_GUIDING_VISIBLE_MS

        fun activeBackgroundDisplays(nowMs: Long = SystemClock.elapsedRealtime()): List<DisplaySummary> =
            displayActivities.values.filter {
                it.displayId > 0 && (nowMs - it.updatedAtElapsedMs) in 0..BG_ACTIVE_VISIBLE_MS
            }.sortedByDescending { it.updatedAtElapsedMs }

        fun shouldPromoteLiveCapsule(nowMs: Long = SystemClock.elapsedRealtime()): Boolean =
            activeIntervention?.status == "pending" ||
                isMainGuidingActive(nowMs) ||
                activeBackgroundDisplays(nowMs).isNotEmpty() ||
                hostState in setOf("reconnecting", "disconnected", "revoked", "failed")

        fun statusChipText(nowMs: Long = SystemClock.elapsedRealtime()): String = when {
            activeIntervention?.status == "pending" -> "Action!"
            hostState in setOf("reconnecting", "disconnected") -> if (attempt > 0) "Retry #$attempt" else "Retry"
            hostState in setOf("starting", "connecting") -> "Linking"
            hostState in setOf("revoked", "failed") -> "Alert"
            hostState != "connected" -> "Stopped"
            isMainGuidingActive(nowMs) && mainScreenPausedManual -> "Paused"
            isMainGuidingActive(nowMs) && isTouchPreempted(nowMs) -> "Yielded"
            isMainGuidingActive(nowMs) -> "Guiding"
            activeBackgroundDisplays(nowMs).isNotEmpty() -> {
                val bg = activeBackgroundDisplays(nowMs)
                if (bg.size == 1) "Bg · D${bg.first().displayId}" else "Bg · ${bg.size}"
            }
            mainScreenPausedManual -> "Main Off"
            else -> "Ready"
        }

        fun friendlyTitle(): String = when {
            activeIntervention?.status == "pending" -> "Action Required · Display ${activeIntervention.displayId}"
            hostState == "connected" -> "Connected · $networkTransport"
            hostState in setOf("reconnecting", "disconnected") ->
                if (attempt > 0) "Reconnecting (#$attempt) · $networkTransport" else "Reconnecting · $networkTransport"
            hostState in setOf("starting", "connecting", "running") -> "Connecting · $networkTransport"
            hostState == "revoked" -> "Pairing Revoked"
            hostState == "failed" -> "Connection Stopped"
            hostState == "stopping" -> "Stopping Host…"
            else -> "Host Stopped"
        }

        fun friendlyDetail(nowMs: Long = SystemClock.elapsedRealtime()): String {
            activeIntervention?.takeIf { it.status == "pending" }?.let { return it.reason }
            if (hostState in setOf("reconnecting", "disconnected")) {
                val waitTxt = backoffMs?.takeIf { it >= 500 }?.let {
                    String.format(Locale.US, "retry in %.1fs", it / 1000.0)
                } ?: "retrying now"
                return when (errorCode) {
                    "network_changed" -> "Switched to $networkTransport — rebinding session"
                    "gateway_wss_unavailable" -> "Gateway unavailable ($waitTxt)"
                    "gateway_connect_timeout", "gateway_transport_deadline" -> "Network timeout ($waitTxt)"
                    else -> if (!networkValidated) "Waiting for internet on $networkTransport" else "Connection interrupted ($waitTxt)"
                }
            }
            if (hostState == "revoked") return "Device access revoked on Gateway. Open Styx to re-pair."
            if (hostState == "failed") return errorCode?.let { "Stopped ($it) — tap Reconnect to retry" } ?: "Tap Start Host to connect."
            if (hostState != "connected") return "Tap Start Host to connect to your paired Gateway."
            if (isMainGuidingActive(nowMs)) {
                val act = mainDisplayActivity?.lastAction ?: "Active on main screen"
                return when {
                    mainScreenPausedManual -> "Main screen paused · $act"
                    isTouchPreempted(nowMs) -> "Yielded while you touch the screen"
                    else -> "Main screen · $act"
                }
            }
            val bg = activeBackgroundDisplays(nowMs)
            if (bg.isNotEmpty()) {
                val first = bg.first()
                val app = first.packageName?.substringAfterLast('.') ?: "app"
                return "Virtual D${first.displayId} ($app) · ${first.lastAction}"
            }
            return if (mainScreenPausedManual) "Idle · Main screen paused (virtual displays ready)"
            else "Idle · Co-Pilot & virtual displays ready"
        }
    }

    private val lock = Object()
    private val mainHandler = Handler(Looper.getMainLooper())
    private val listeners = CopyOnWriteArraySet<(Snapshot) -> Unit>()
    private var dispatchScheduled = false
    private val agentMainGestureDepth = AtomicInteger(0)
    @Volatile private var lastAgentMainGestureEndMs = 0L

    private var hostState = "stopped"
    private var errorCode: String? = null
    private var environmentId = ""
    private var attempt = 0
    private var backoffMs: Long? = null
    private var networkTransport = "Online"
    private var networkValidated = true
    private var mainScreenPausedManual = false
    private var lastUserTouchElapsedMs = 0L
    private var lastMainBlockedElapsedMs = 0L
    private val displayActivities = linkedMapOf<Int, DisplaySummary>()
    private val recentEvents = ArrayDeque<ActivityItem>()
    private var currentIntervention: Intervention? = null

    fun snapshot(): Snapshot = synchronized(lock) { buildSnapshotLocked() }

    private fun buildSnapshotLocked(): Snapshot = Snapshot(
        hostState = hostState,
        errorCode = errorCode,
        environmentId = environmentId,
        attempt = attempt,
        backoffMs = backoffMs,
        networkTransport = networkTransport,
        networkValidated = networkValidated,
        mainScreenPausedManual = mainScreenPausedManual,
        lastUserTouchElapsedMs = lastUserTouchElapsedMs,
        lastMainBlockedElapsedMs = lastMainBlockedElapsedMs,
        mainDisplayActivity = displayActivities[0],
        displayActivities = LinkedHashMap(displayActivities),
        recentActivity = recentEvents.toList(),
        activeIntervention = currentIntervention,
    )

    fun addListener(notifyImmediately: Boolean = true, listener: (Snapshot) -> Unit) {
        listeners.add(listener)
        if (notifyImmediately) {
            val snap = snapshot()
            mainHandler.post { listener(snap) }
        }
    }

    fun removeListener(listener: (Snapshot) -> Unit) {
        listeners.remove(listener)
    }

    fun notifyPlatformStateChanged() {
        synchronized(lock) { scheduleNotifyLocked() }
    }

    private fun scheduleNotifyLocked() {
        if (dispatchScheduled) return
        dispatchScheduled = true
        mainHandler.post {
            val snap = synchronized(lock) {
                dispatchScheduled = false
                buildSnapshotLocked()
            }
            for (l in listeners) runCatching { l(snap) }
        }
    }

    private fun pushActivityLocked(tag: String, summary: String) {
        val stamp = SimpleDateFormat("HH:mm:ss", Locale.US).format(Date())
        recentEvents.addFirst(ActivityItem(stamp, tag, summary))
        while (recentEvents.size > MAX_RECENT_EVENTS) recentEvents.removeLast()
    }

    fun onRustStatusJson(rawJson: String) {
        val json = runCatching { JSONObject(rawJson) }.getOrNull() ?: return
        synchronized(lock) {
            val prev = hostState
            val next = json.optString("state", hostState).ifBlank { hostState }
            hostState = next
            val rawCode = json.optString("code", "").takeIf { it.isNotBlank() && it != "null" }
            errorCode = rawCode
            val env = json.optString("environment_id", "")
            if (env.isNotBlank() && env != "null") environmentId = env
            attempt = if (json.has("attempt") && !json.isNull("attempt")) json.optInt("attempt", 0) else 0
            backoffMs = if (json.has("backoff_ms") && !json.isNull("backoff_ms")) json.optLong("backoff_ms") else null
            if (next != prev) {
                when (next) {
                    "connected" -> pushActivityLocked("Net", "Connected to Gateway ($networkTransport)")
                    "disconnected" -> if (rawCode != null) pushActivityLocked("Net", "Disconnected ($rawCode)")
                    "revoked" -> pushActivityLocked("Auth", "Gateway pairing revoked")
                    "stopped" -> pushActivityLocked("Host", "Host service stopped")
                }
            }
            lock.notifyAll()
            scheduleNotifyLocked()
        }
    }

    fun updateNetworkState(transport: String, validated: Boolean, switchedNote: String? = null) {
        synchronized(lock) {
            networkTransport = transport
            networkValidated = validated
            if (switchedNote != null) pushActivityLocked("Net", switchedNote)
            scheduleNotifyLocked()
        }
    }

    fun setMainScreenPaused(paused: Boolean) {
        synchronized(lock) {
            if (mainScreenPausedManual == paused) return
            mainScreenPausedManual = paused
            if (!paused) {
                lastUserTouchElapsedMs = 0L
                lastMainBlockedElapsedMs = 0L
            }
            pushActivityLocked("Main", if (paused) "Main screen Co-Pilot paused" else "Main screen Co-Pilot resumed")
            scheduleNotifyLocked()
        }
    }

    fun toggleMainScreenPaused(): Boolean = synchronized(lock) {
        val next = !mainScreenPausedManual
        mainScreenPausedManual = next
        if (!next) {
            lastUserTouchElapsedMs = 0L
            lastMainBlockedElapsedMs = 0L
        }
        pushActivityLocked("Main", if (next) "Main screen Co-Pilot paused" else "Main screen Co-Pilot resumed")
        scheduleNotifyLocked()
        next
    }

    fun resumeMainScreenNow() {
        synchronized(lock) {
            mainScreenPausedManual = false
            lastUserTouchElapsedMs = 0L
            lastMainBlockedElapsedMs = 0L
            pushActivityLocked("Main", "Main screen Co-Pilot resumed")
            scheduleNotifyLocked()
        }
    }

    fun beginAgentMainGesture() { agentMainGestureDepth.incrementAndGet() }

    fun endAgentMainGesture() {
        lastAgentMainGestureEndMs = SystemClock.elapsedRealtime()
        agentMainGestureDepth.updateAndGet { if (it > 0) it - 1 else 0 }
    }

    fun recordUserPhysicalTouch() {
        val now = SystemClock.elapsedRealtime()
        if (agentMainGestureDepth.get() > 0 || (now - lastAgentMainGestureEndMs) in 0..180L) return
        synchronized(lock) {
            val wasPreempted = lastUserTouchElapsedMs > 0L && (now - lastUserTouchElapsedMs) in 0 until TOUCH_PREEMPT_COOLDOWN_MS
            lastUserTouchElapsedMs = now
            val wasGuiding = displayActivities[0]?.let { (now - it.updatedAtElapsedMs) <= MAIN_GUIDING_VISIBLE_MS } == true
            if (wasGuiding && !wasPreempted) pushActivityLocked("Main", "Yielded main screen to your touch")
            if (wasGuiding || !wasPreempted) scheduleNotifyLocked()
        }
        mainHandler.postDelayed({ synchronized(lock) { scheduleNotifyLocked() } }, TOUCH_PREEMPT_COOLDOWN_MS + 80L)
    }

    fun checkMainScreenMutationGate(): Pair<String, String>? {
        val now = SystemClock.elapsedRealtime()
        synchronized(lock) {
            if (mainScreenPausedManual) {
                lastMainBlockedElapsedMs = now
                scheduleNotifyLocked()
                return "main_screen_paused" to "Main screen Co-Pilot is paused by the user. Tap Resume on the phone or target a virtual display."
            }
            if (lastUserTouchElapsedMs > 0L && (now - lastUserTouchElapsedMs) in 0 until TOUCH_PREEMPT_COOLDOWN_MS) {
                val rem = ((TOUCH_PREEMPT_COOLDOWN_MS - (now - lastUserTouchElapsedMs) + 999L) / 1000L).coerceAtLeast(1L)
                lastMainBlockedElapsedMs = now
                scheduleNotifyLocked()
                return "main_screen_user_touching" to "User is touching the physical screen; Co-Pilot yielded (${rem}s cooldown) to prevent input collision."
            }
            return null
        }
    }

    fun recordAgentActivity(displayId: Int, packageName: String?, actionSummary: String, logToFeed: Boolean = true) {
        val now = SystemClock.elapsedRealtime()
        synchronized(lock) {
            val prevPkg = displayActivities[displayId]?.packageName
            val pkg = packageName ?: prevPkg
            displayActivities[displayId] = DisplaySummary(displayId, pkg, actionSummary, now)
            if (logToFeed) {
                val suffix = pkg?.substringAfterLast('.')?.let { " · $it" }.orEmpty()
                pushActivityLocked("D$displayId", "$actionSummary$suffix")
            }
            scheduleNotifyLocked()
        }
        val delayMs = if (displayId == 0) MAIN_GUIDING_VISIBLE_MS + 100L else BG_ACTIVE_VISIBLE_MS + 100L
        mainHandler.postDelayed({ synchronized(lock) { scheduleNotifyLocked() } }, delayMs)
    }

    fun requestIntervention(displayId: Int, reason: String, packageName: String?, waitSeconds: Int): JSONObject {
        val id = "int-" + UUID.randomUUID().toString().substring(0, 8)
        val created = Intervention(id, displayId, reason.trim(), packageName, SystemClock.elapsedRealtime(), "pending")
        synchronized(lock) {
            currentIntervention = created
            pushActivityLocked("Alert", "Action required on D$displayId: ${created.reason}")
            lock.notifyAll()
            scheduleNotifyLocked()
            if (waitSeconds > 0) waitLocked(id, waitSeconds.coerceIn(0, 25) * 1000L)
            return interventionJsonLocked(id)
        }
    }

    fun queryOrCancelIntervention(interventionId: String?, action: String, waitSeconds: Int): JSONObject = synchronized(lock) {
        val cur = currentIntervention
        if (cur == null || (interventionId != null && cur.id != interventionId)) {
            return JSONObject().put("ok", true).put("status", "none")
        }
        if (action == "cancel") {
            if (cur.status == "pending") {
                currentIntervention = cur.copy(status = "cancelled")
                pushActivityLocked("Alert", "Intervention cancelled (${cur.id})")
                lock.notifyAll()
                scheduleNotifyLocked()
            }
            return interventionJsonLocked(cur.id)
        }
        if (waitSeconds > 0 && cur.status == "pending") waitLocked(cur.id, waitSeconds.coerceIn(0, 25) * 1000L)
        return interventionJsonLocked(cur.id)
    }

    fun resolveActiveIntervention(interventionId: String? = null): Boolean = synchronized(lock) {
        val cur = currentIntervention ?: return false
        if (interventionId != null && cur.id != interventionId || cur.status != "pending") return false
        currentIntervention = cur.copy(status = "resolved")
        if (cur.displayId == 0) lastUserTouchElapsedMs = 0L
        pushActivityLocked("Alert", "Marked D${cur.displayId} intervention done")
        lock.notifyAll()
        scheduleNotifyLocked()
        true
    }

    private fun waitLocked(id: String, timeoutMs: Long) {
        val deadline = SystemClock.elapsedRealtime() + timeoutMs
        while (true) {
            val cur = currentIntervention
            if (cur == null || cur.id != id || cur.status != "pending") return
            val rem = deadline - SystemClock.elapsedRealtime()
            if (rem <= 0L) return
            try { lock.wait(rem) } catch (_: InterruptedException) { Thread.currentThread().interrupt(); return }
        }
    }

    private fun interventionJsonLocked(id: String): JSONObject {
        val cur = currentIntervention
        if (cur == null || cur.id != id) return JSONObject().put("ok", true).put("intervention_id", id).put("status", "none")
        return JSONObject()
            .put("ok", true)
            .put("intervention_id", cur.id)
            .put("display_id", cur.displayId)
            .put("reason", cur.reason)
            .put("package_name", cur.packageName ?: JSONObject.NULL)
            .put("status", cur.status)
    }
}
