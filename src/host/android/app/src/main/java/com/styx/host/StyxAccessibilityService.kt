package com.styx.host

import android.accessibilityservice.AccessibilityService
import android.accessibilityservice.GestureDescription
import android.app.ActivityOptions
import android.app.KeyguardManager
import android.content.Intent
import android.content.res.Configuration
import android.hardware.display.DisplayManager
import android.graphics.Point
import android.graphics.Bitmap
import android.graphics.Path
import android.graphics.Rect
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.util.Base64
import android.util.DisplayMetrics
import android.view.Display
import android.view.KeyEvent
import android.view.accessibility.AccessibilityEvent
import android.view.accessibility.AccessibilityNodeInfo
import android.view.accessibility.AccessibilityWindowInfo
import com.styx.host.vdisplay.VDisplayClient
import org.json.JSONArray
import org.json.JSONException
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.util.ArrayDeque
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlin.math.max
import kotlin.math.roundToInt

/** A platform adapter only: no socket, pairing key, Gateway session, or alternate authorization. */
class StyxAccessibilityService : AccessibilityService() {
    private val main = Handler(Looper.getMainLooper())
    private var pillOverlay: DynamicPillOverlay? = null
    private data class ObservationKey(val caller: String, val displayId: Int)
    private val observations = ConcurrentHashMap<ObservationKey, Observation>()

    private class DisplayEventState {
        val lock = java.lang.Object()
        var sequence = 0L
        var lastEventAt = 0L
    }

    private val screenEventsByDisplay = ConcurrentHashMap<Int, DisplayEventState>()
    private fun eventState(displayId: Int): DisplayEventState =
        screenEventsByDisplay.computeIfAbsent(displayId) { DisplayEventState() }

    // Constructor-owned identity copies stay immutable. Dropping an observation releases
    // its references; recycling a copy could race an action that still references it.
    private data class Target(val path: List<Int>, val viewId: String?, val className: String?,
                              val text: String?, val description: String?, val identity: AccessibilityNodeInfo)
    private data class Observation(val id: String, val displayId: Int, val windowId: Int, val packageName: String?,
                                   val width: Int, val height: Int, val targets: Map<String, Target>)

    override fun onServiceConnected() {
        instance = this
        HostRuntimeState.notifyPlatformStateChanged()
        StyxTileService.requestRefresh(this)
        main.post {
            if (pillOverlay == null && instance === this) {
                pillOverlay = DynamicPillOverlay(this).also { it.attach() }
            }
        }
    }
    override fun onAccessibilityEvent(event: AccessibilityEvent?) {
        val kind = event?.eventType ?: return
        if (kind != AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED &&
            kind != AccessibilityEvent.TYPE_WINDOWS_CHANGED &&
            kind != AccessibilityEvent.TYPE_WINDOW_CONTENT_CHANGED) return
        val sourceDisplayId = event.source?.let { src ->
            try { src.window?.displayId } catch (_: Throwable) { null } finally { src.recycle() }
        }
        val displayId = sourceDisplayId ?: run {
            val windowId = event.windowId
            if (windowId >= 0 && screenEventsByDisplay.isNotEmpty()) {
                val all = windowsOnAllDisplays
                var found: Int? = null
                for (i in 0 until all.size()) {
                    if (all.valueAt(i).any { it.id == windowId }) {
                        found = all.keyAt(i)
                        break
                    }
                }
                found
            } else {
                null
            }
        }
        val targets = if (displayId != null) {
            listOf(eventState(displayId))
        } else {
            screenEventsByDisplay.values.toList()
        }
        val now = SystemClock.elapsedRealtime()
        for (state in targets) {
            synchronized(state.lock) {
                state.sequence++
                state.lastEventAt = now
                state.lock.notifyAll()
            }
        }
    }

    // Actions acknowledge dispatch, not that the next Activity or view is ready.
    // Wait for real Accessibility changes and a short quiet interval, never replay input.
    private fun awaitScreenUpdate(displayId: Int, afterSequence: Long) {
        val state = eventState(displayId)
        val deadline = SystemClock.elapsedRealtime() + 900L
        synchronized(state.lock) {
            while (true) {
                val now = SystemClock.elapsedRealtime()
                val remaining = deadline - now
                if (remaining <= 0) return
                val seenChange = state.sequence > afterSequence
                val quietRemaining = state.lastEventAt + 90L - now
                if (seenChange && quietRemaining <= 0) return
                val waitMs = if (seenChange) minOf(remaining, quietRemaining) else remaining
                try {
                    state.lock.wait(waitMs.coerceAtLeast(1L))
                } catch (_: InterruptedException) {
                    Thread.currentThread().interrupt()
                    return
                }
            }
        }
    }
    override fun onConfigurationChanged(newConfig: Configuration) {
        super.onConfigurationChanged(newConfig)
        pillOverlay?.onDisplayMetricsChanged()
    }

    override fun onInterrupt() { clearObservation() }
    override fun onDestroy() {
        if (instance === this) {
            instance = null
        }
        val overlay = pillOverlay
        pillOverlay = null
        main.post { overlay?.detach() }
        clearObservation()
        HostRuntimeState.notifyPlatformStateChanged()
        StyxTileService.requestRefresh(this)
        super.onDestroy()
    }
    fun clearObservation() { observations.clear() }
    fun releaseCaller(caller: String) { observations.keys.removeIf { it.caller == caller } }

    private fun observation(caller: String, id: String): Observation? =
        observations.entries.firstOrNull { it.key.caller == caller && it.value.id == id }?.value

    private fun display(displayId: Int): Display? =
        getSystemService(DisplayManager::class.java).getDisplay(displayId)

    private fun displaySize(target: Display): Point = Point().also { target.getRealSize(it) }

    // Windows belong to their own displays. rootInActiveWindow may point at a different
    // display after a remote agent switches focus, so it is not safe for display routing.
    // Prefer the focused/active application or system overlay window (e.g. NotificationShade,
    // Quick Settings, permission dialogs) before falling back to any application window on
    // unfocused secondary displays.
    private fun rootOnDisplay(displayId: Int): AccessibilityNodeInfo? {
        val windows = windowsOnAllDisplays[displayId] ?: return null
        val interactive = windows.filter {
            it.type == AccessibilityWindowInfo.TYPE_APPLICATION ||
                it.type == AccessibilityWindowInfo.TYPE_SYSTEM
        }
        // 1. Focused or active window (handles both foreground apps and active system overlays
        //    such as NotificationShade / Quick Settings while skipping passive status/task bars).
        for (window in interactive) {
            if (window.isFocused || window.isActive) {
                window.root?.let { return it }
            }
        }
        // 2. Application window (covers unfocused secondary displays).
        for (window in interactive) {
            if (window.type == AccessibilityWindowInfo.TYPE_APPLICATION) {
                window.root?.let { return it }
            }
        }
        // 3. Largest system window as last resort if a ROM omits focus flags on a modal overlay.
        val bounds = Rect()
        val byArea = interactive
            .filter { it.type == AccessibilityWindowInfo.TYPE_SYSTEM }
            .sortedByDescending {
                it.getBoundsInScreen(bounds)
                bounds.width().toLong() * bounds.height().toLong()
            }
        for (window in byArea) {
            window.root?.let { return it }
        }
        return null
    }

    fun execute(method: String, params: JSONObject): JSONObject {
        check(Looper.myLooper() != Looper.getMainLooper()) { "Platform requests must run off the main thread" }
        if (method == "clear") { clearObservation(); return ok() }
        val caller = params.getString("__caller_id")
        if (method == "release_caller") { releaseCaller(caller); return ok() }
        return when (method) {
            "android_list_displays" -> listDisplays()
            "android_create_display" -> createDisplay(params)
            "android_destroy_display" -> destroyDisplay(params)
            "android_launch_app" -> launchApp(params)
            "android_observe" -> observe(caller, params)
            "android_act" -> act(caller, params.getString("observation_id"), params.getJSONObject("action"),
                if (params.has("display_id")) params.getInt("display_id") else null)
            "android_run_steps" -> runSteps(caller, params)
            else -> fail("unsupported_method", "Unknown Android operation.")
        }
    }

    private fun listDisplays(): JSONObject {
        if (getSystemService(KeyguardManager::class.java).isKeyguardLocked)
            return fail("device_locked", "Unlock the phone before inspecting its displays.")
        val helperConnected = VDisplayClient.isConnected
        val managedIds = if (helperConnected) VDisplayClient.listManagedDisplayIds() else emptySet()
        val displays = JSONArray()
        val allWindows = windowsOnAllDisplays
        for (target in getSystemService(DisplayManager::class.java).displays) {
            val size = displaySize(target)
            val metrics = DisplayMetrics().also { target.getRealMetrics(it) }
            val windows = JSONArray()
            for (window in allWindows[target.displayId].orEmpty()) {
                val isApp = window.type == AccessibilityWindowInfo.TYPE_APPLICATION
                val isActiveSystem = window.type == AccessibilityWindowInfo.TYPE_SYSTEM &&
                    (window.isFocused || window.isActive)
                if (!isApp && !isActiveSystem) continue
                val root = window.root
                val packageName = try { root?.packageName?.toString() } finally { root?.recycle() }
                val bounds = Rect().also { window.getBoundsInScreen(it) }
                windows.put(JSONObject().put("window_id", window.id)
                    .put("type", if (isApp) "application" else "system")
                    .put("bounds", JSONArray(listOf(bounds.left, bounds.top, bounds.right, bounds.bottom)))
                    .put("package_name", packageName ?: JSONObject.NULL)
                    .put("title", window.title?.toString() ?: JSONObject.NULL)
                    .put("focused", window.isFocused).put("active", window.isActive))
            }
            displays.put(JSONObject().put("display_id", target.displayId)
                .put("name", target.name)
                .put("width", size.x).put("height", size.y)
                .put("density", metrics.density)
                .put("managed", target.displayId in managedIds)
                .put("windows", windows))
        }
        return ok().put("vdisplay_helper_connected", helperConnected).put("displays", displays)
    }

    private fun createDisplay(params: JSONObject): JSONObject {
        if (getSystemService(KeyguardManager::class.java).isKeyguardLocked)
            return fail("device_locked", "Unlock the phone before creating a virtual display.")
        val name = params.optString("name", "styx-agent").ifBlank { "styx-agent" }
        val width = params.optInt("width", 1080)
        val height = params.optInt("height", 2340)
        val densityDpi = params.optInt("density_dpi", 420)
        return VDisplayClient.createDisplay(name, width, height, densityDpi)
    }

    private fun destroyDisplay(params: JSONObject): JSONObject {
        if (getSystemService(KeyguardManager::class.java).isKeyguardLocked)
            return fail("device_locked", "Unlock the phone before destroying a virtual display.")
        val displayId = params.getInt("display_id")
        if (displayId <= 0) return fail("invalid_arguments", "display_id must be positive.")
        val result = VDisplayClient.destroyDisplay(displayId)
        if (result.optBoolean("ok", false)) {
            observations.keys.removeIf { it.displayId == displayId }
            screenEventsByDisplay.remove(displayId)
        }
        return result
    }

    private fun launchApp(params: JSONObject): JSONObject {
        if (getSystemService(KeyguardManager::class.java).isKeyguardLocked)
            return fail("device_locked", "Unlock the phone before launching apps.")
        val pkg = params.optString("package_name", "")
        if (pkg.isBlank()) return fail("invalid_arguments", "package_name is required.")
        val displayId = params.optInt("display_id", Display.DEFAULT_DISPLAY)
        if (displayId < 0) return fail("invalid_arguments", "display_id must be nonnegative.")
        if (displayId == Display.DEFAULT_DISPLAY) {
            HostRuntimeState.checkMainScreenMutationGate()?.let { (code, msg) -> return fail(code, msg) }
        }
        if (display(displayId) == null) {
            return fail("display_not_found", "The selected Android display no longer exists.")
        }
        val activity = if (params.has("activity")) params.optString("activity").takeIf { it.isNotBlank() } else null
        val clearTask = params.optBoolean("clear_task", false)
        val state = eventState(displayId)
        val seq = synchronized(state.lock) { state.sequence }
        val result = if (VDisplayClient.isConnected) {
            VDisplayClient.launchApp(pkg, activity, displayId, clearTask)
        } else {
            val launchIntent = if (activity != null) {
                val cls = when {
                    activity.contains('/') -> activity.substringAfter('/')
                    activity.startsWith(".") -> "$pkg$activity"
                    activity.contains('.') -> activity
                    else -> "$pkg.$activity"
                }
                Intent(Intent.ACTION_MAIN).setClassName(pkg, cls)
            } else {
                packageManager.getLaunchIntentForPackage(pkg)
            } ?: return fail("package_not_launchable", "No launchable launcher activity found for $pkg.")
            launchIntent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or if (clearTask) Intent.FLAG_ACTIVITY_CLEAR_TASK else 0)
            val options = ActivityOptions.makeBasic().setLaunchDisplayId(displayId).toBundle()
            try {
                startActivity(launchIntent, options)
                ok().put("package_name", pkg).put("display_id", displayId).put("launched", true)
            } catch (error: SecurityException) {
                fail("vdisplay_helper_unavailable", "Launching apps on this display requires Styx vdisplay helper.")
            } catch (error: Exception) {
                fail("launch_failed", "Android could not launch $pkg on display $displayId.")
            }
        }
        if (result.optBoolean("ok", false)) {
            HostRuntimeState.recordAgentActivity(displayId, pkg, "Launch ${pkg.substringAfterLast('.')}")
            awaitScreenUpdate(displayId, seq)
        }
        return result
    }

    private fun observe(caller: String, params: JSONObject): JSONObject {
        val started = SystemClock.elapsedRealtime()
        val readiness = AndroidPlatform.readiness(this)
        if (readiness.getBoolean("device_locked")) {
            releaseCaller(caller)
            return fail("device_locked", "Unlock the phone before observing or controlling its apps.").put("permission_state", readiness)
        }
        val displayId = params.optInt("display_id", Display.DEFAULT_DISPLAY)
        if (displayId < 0) return fail("invalid_arguments", "display_id must be nonnegative.")
        val targetDisplay = display(displayId)
            ?: return fail("display_not_found", "The selected Android display no longer exists.")
        val maxNodes = params.optInt("max_nodes", 500)
        val maxDimension = params.optInt("max_dimension", 1280)
        if (maxNodes < 1 || maxDimension < 1) return fail("invalid_arguments", "max_nodes and max_dimension must be positive.")
        // Content-change events can arrive after an action returns. Fetch this observation
        // from current views instead of reusing the previous tree's cached nodes.
        val refreshNodes = Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU
        if (!refreshNodes) clearCache()
        val root = rootOnDisplay(displayId) ?: return fail("no_active_window", "The selected display has no accessible app window.")
        val size = displaySize(targetDisplay)
        val metrics = DisplayMetrics().also { targetDisplay.getRealMetrics(it) }
        val id = UUID.randomUUID().toString()
        val targets = linkedMapOf<String, Target>()
        val nodes = JSONArray()
        val queue = ArrayDeque<Pair<AccessibilityNodeInfo, List<Int>>>()
        queue.add(root to emptyList())
        var truncated = false
        val windowId = root.windowId
        val packageName = root.packageName?.toString()
        while (queue.isNotEmpty()) {
            val (node, path) = queue.removeFirst()
            try {
                if (targets.size >= maxNodes) { truncated = true; continue }
                if (refreshNodes && !node.refresh()) continue
                val bounds = Rect().also { node.getBoundsInScreen(it) }
                val nodeId = "n${targets.size}"
                val text = if (node.isPassword) null else node.text?.toString()
                val description = if (node.isPassword) null else node.contentDescription?.toString()
                targets[nodeId] = Target(path, node.viewIdResourceName, node.className?.toString(), text, description, AccessibilityNodeInfo(node))
                nodes.put(JSONObject()
                    .put("node_id", nodeId)
                    .put("view_id", node.viewIdResourceName ?: JSONObject.NULL)
                    .put("class_name", node.className?.toString() ?: JSONObject.NULL)
                    .put("text", text ?: JSONObject.NULL)
                    .put("description", description ?: JSONObject.NULL)
                    .put("bounds", JSONArray(listOf(bounds.left, bounds.top, bounds.right, bounds.bottom)))
                    .put("clickable", node.isClickable).put("long_clickable", node.isLongClickable)
                    .put("editable", node.isEditable).put("scrollable", node.isScrollable)
                    .put("enabled", node.isEnabled).put("visible", node.isVisibleToUser)
                    .put("focused", node.isFocused).put("password", node.isPassword))
                for (index in 0 until node.childCount) {
                    node.getChild(index)?.let { queue.add(it to (path + index)) }
                }
            } finally { node.recycle() }
        }
        val current = Observation(id, displayId, windowId, packageName, size.x, size.y, targets)
        observations[ObservationKey(caller, displayId)] = current
        if (displayId > 0) {
            HostRuntimeState.recordAgentActivity(displayId, packageName, "Observe screen", logToFeed = false)
        }
        val result = ok().put("observation_id", id).put("display_id", displayId).put("package_name", packageName ?: JSONObject.NULL)
            .put("window_id", windowId).put("permission_state", readiness)
            .put("display", JSONObject().put("width", size.x).put("height", size.y)
                .put("density", metrics.density))
            .put("truncated", truncated)
        if (params.optBoolean("include_tree", true)) result.put("nodes", nodes)
        if (params.optBoolean("screenshot", false)) {
            val helperCapture = if (VDisplayClient.isManagedDisplay(displayId)) {
                VDisplayClient.captureDisplay(displayId, maxDimension).takeIf { it.optBoolean("ok", false) }
            } else {
                null
            }
            val capture = helperCapture ?: screenshot(displayId, maxDimension)
            if (capture.optBoolean("ok", false)) result.put("screenshot", capture.getJSONObject("screenshot"))
            else result.put("screenshot_error", capture.getJSONObject("error"))
        }
        return result.put("duration_ms", SystemClock.elapsedRealtime() - started)
    }

    private fun act(caller: String, observationId: String, action: JSONObject, requestedDisplayId: Int? = null): JSONObject {
        if (getSystemService(KeyguardManager::class.java).isKeyguardLocked) return fail("device_locked", "Unlock the phone before controlling its apps.")
        val observed = observation(caller, observationId)
            ?: return fail("stale_observation", "Observe the current screen before acting.")
        if (requestedDisplayId != null && requestedDisplayId != observed.displayId)
            return fail("stale_observation", "The observation belongs to a different display.")
        if (observed.displayId == Display.DEFAULT_DISPLAY) {
            HostRuntimeState.checkMainScreenMutationGate()?.let { (code, msg) -> return fail(code, msg) }
        }
        val root = rootOnDisplay(observed.displayId)
            ?: return fail("no_active_window", "The observed display has no accessible app window.")
        try {
            if (root.windowId != observed.windowId || root.packageName?.toString() != observed.packageName) {
                return fail("stale_observation", "The active window changed; observe it before acting.")
            }
            val actionType = action.getString("type")
            val summary = summarizeAction(observed, actionType, action)
            val outcome = when (actionType) {
                "back", "home", "recents" -> {
                    if (observed.displayId != Display.DEFAULT_DISPLAY) {
                        if (!VDisplayClient.isConnected) {
                            fail("unsupported_action", "Global navigation on secondary displays requires Styx vdisplay helper.")
                        } else {
                            val keyCode = when (action.getString("type")) {
                                "back" -> KeyEvent.KEYCODE_BACK
                                "home" -> KeyEvent.KEYCODE_HOME
                                else -> KeyEvent.KEYCODE_APP_SWITCH
                            }
                            VDisplayClient.injectKey(observed.displayId, keyCode)
                        }
                    } else when (action.getString("type")) {
                        "back" -> globalAction(GLOBAL_ACTION_BACK)
                        "home" -> globalAction(GLOBAL_ACTION_HOME)
                        else -> globalAction(GLOBAL_ACTION_RECENTS)
                    }
                }
                "tap", "swipe" -> gesture(caller, observed, action)
                "click", "long_click", "set_text", "scroll_forward", "scroll_backward" -> nodeAction(root, observed, action)
                else -> fail("unsupported_action", "Unknown Android action.")
            }
            if (outcome.optBoolean("ok", false)) {
                HostRuntimeState.recordAgentActivity(observed.displayId, observed.packageName, summary)
            }
            return outcome
        } finally { root.recycle() }
    }

    private fun nodeAction(root: AccessibilityNodeInfo, observed: Observation, action: JSONObject): JSONObject {
        val target = observed.targets[action.getString("node_id")]
            ?: return fail("unknown_node", "The node does not belong to this observation.")
        var node = AccessibilityNodeInfo.obtain(root)
        try {
            for (index in target.path) {
                val child = node.getChild(index) ?: return fail("stale_node", "The observed node is no longer present.")
                node.recycle(); node = child
            }
            if (!node.refresh()) return fail("stale_node", "The observed node is no longer present.")
            val text = if (node.isPassword) null else node.text?.toString()
            val description = if (node.isPassword) null else node.contentDescription?.toString()
            if (node != target.identity || node.viewIdResourceName != target.viewId ||
                node.className?.toString() != target.className || text != target.text || description != target.description) {
                return fail("stale_node", "The observed node changed; observe it before acting.")
            }
            if (!node.isVisibleToUser || !node.isEnabled) return fail("node_not_ready", "The observed node is not visible and enabled.")
            val arguments = Bundle()
            val actionId = when (action.getString("type")) {
                "click" -> AccessibilityNodeInfo.ACTION_CLICK
                "long_click" -> AccessibilityNodeInfo.ACTION_LONG_CLICK
                "set_text" -> {
                    if (!node.isEditable) return fail("node_not_editable", "The observed node does not support text entry.")
                    arguments.putCharSequence(AccessibilityNodeInfo.ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE, action.getString("text"))
                    AccessibilityNodeInfo.ACTION_SET_TEXT
                }
                "scroll_forward" -> AccessibilityNodeInfo.ACTION_SCROLL_FORWARD
                "scroll_backward" -> AccessibilityNodeInfo.ACTION_SCROLL_BACKWARD
                else -> return fail("unsupported_action", "Unknown node action.")
            }
            return if (node.performAction(actionId, arguments)) ok().put("performed", true)
                else fail("action_not_performed", "Android did not perform the requested node action.")
        } finally { node.recycle() }
    }

    private fun globalAction(action: Int): JSONObject = if (performGlobalAction(action)) ok().put("performed", true)
        else fail("action_not_performed", "Android did not perform the navigation action.")

    private fun gesture(caller: String, observed: Observation, action: JSONObject): JSONObject {
        val size = display(observed.displayId)?.let(::displaySize)
        if (size == null || size.x != observed.width || size.y != observed.height) {
            return fail("stale_observation", "The display dimensions changed; observe before tapping.")
        }
        val x = action.getDouble("x").toFloat()
        val y = action.getDouble("y").toFloat()
        val swipe = action.getString("type") == "swipe"
        val endX = if (swipe) action.getDouble("end_x").toFloat() else x
        val endY = if (swipe) action.getDouble("end_y").toFloat() else y
        if (!x.isFinite() || !y.isFinite() || !endX.isFinite() || !endY.isFinite() ||
            x < 0 || x >= observed.width || y < 0 || y >= observed.height ||
            endX < 0 || endX >= observed.width || endY < 0 || endY >= observed.height) {
            return fail("invalid_arguments", "Gesture points must be inside the observed display.")
        }
        val duration = action.optLong("duration_ms", if (swipe) 300 else 50)
        if (duration <= 0 || duration > GestureDescription.getMaxGestureDuration()) return fail("invalid_arguments", "Unsupported gesture duration.")
        if (observed.displayId != Display.DEFAULT_DISPLAY && VDisplayClient.isConnected) {
            return VDisplayClient.injectTouch(observed.displayId, x, y, endX, endY, duration)
        }
        val path = Path().apply { moveTo(x, y); if (swipe) lineTo(endX, endY) }
        val gesture = GestureDescription.Builder().setDisplayId(observed.displayId)
            .addStroke(GestureDescription.StrokeDescription(path, 0, duration)).build()
        val done = CountDownLatch(1)
        var result: JSONObject? = null
        val onMainDisplay = observed.displayId == Display.DEFAULT_DISPLAY
        main.post {
            if (observations[ObservationKey(caller, observed.displayId)]?.id != observed.id) {
                result = fail("stale_observation", "The observation was released before gesture dispatch.")
                done.countDown()
                return@post
            }
            if (onMainDisplay) HostRuntimeState.beginAgentMainGesture()
            val accepted = dispatchGesture(gesture, object : GestureResultCallback() {
                override fun onCompleted(gestureDescription: GestureDescription?) {
                    if (onMainDisplay) HostRuntimeState.endAgentMainGesture()
                    result = ok().put("performed", true)
                    done.countDown()
                }
                override fun onCancelled(gestureDescription: GestureDescription?) {
                    if (onMainDisplay) HostRuntimeState.endAgentMainGesture()
                    result = fail("gesture_cancelled", "Android cancelled the gesture; observe its effect.", true)
                    done.countDown()
                }
            }, main)
            if (!accepted) {
                if (onMainDisplay) HostRuntimeState.endAgentMainGesture()
                result = fail("action_not_performed", "Android did not accept the gesture.")
                done.countDown()
            }
        }
        return if (done.await(duration + 5000, TimeUnit.MILLISECONDS)) result!!
            else fail("operation_timeout", "The gesture outcome is unknown; observe before continuing.", true)
    }

    private fun screenshot(displayId: Int, maxDimension: Int): JSONObject {
        val done = CountDownLatch(1)
        var result: JSONObject? = null
        takeScreenshot(displayId, { runnable -> runnable.run() }, object : TakeScreenshotCallback {
            override fun onSuccess(screenshot: ScreenshotResult) {
                val buffer = screenshot.hardwareBuffer
                try {
                    val hardware = Bitmap.wrapHardwareBuffer(buffer, screenshot.colorSpace)
                        ?: throw IllegalStateException("No screenshot bitmap")
                    val bitmap = hardware.copy(Bitmap.Config.ARGB_8888, false)
                    hardware.recycle()
                    val scale = minOf(1.0, maxDimension.toDouble() / max(bitmap.width, bitmap.height))
                    val output = if (scale < 1) Bitmap.createScaledBitmap(bitmap, max(1, (bitmap.width * scale).roundToInt()), max(1, (bitmap.height * scale).roundToInt()), true) else bitmap
                    val bytes = ByteArrayOutputStream().also { output.compress(Bitmap.CompressFormat.JPEG, 80, it) }.toByteArray()
                    result = ok().put("screenshot", JSONObject().put("mime_type", "image/jpeg")
                        .put("data", Base64.encodeToString(bytes, Base64.NO_WRAP)).put("width", output.width).put("height", output.height))
                    if (output !== bitmap) output.recycle()
                    bitmap.recycle()
                } catch (error: Exception) {
                    result = fail("screenshot_failed", "Android could not encode the screenshot.")
                } finally { buffer.close(); done.countDown() }
            }
            override fun onFailure(errorCode: Int) {
                val code = when (errorCode) {
                    ERROR_TAKE_SCREENSHOT_SECURE_WINDOW -> "secure_window"
                    ERROR_TAKE_SCREENSHOT_INTERVAL_TIME_SHORT -> "screenshot_rate_limited"
                    ERROR_TAKE_SCREENSHOT_NO_ACCESSIBILITY_ACCESS -> "permission_not_ready"
                    else -> "screenshot_failed"
                }
                result = fail(code, "Android screenshot request failed (code $errorCode).")
                done.countDown()
            }
        })
        return if (done.await(5, TimeUnit.SECONDS)) result!! else fail("screenshot_timeout", "Android did not return a screenshot.")
    }

    private fun runSteps(caller: String, params: JSONObject): JSONObject {
        val id = params.getString("observation_id")
        val observed = observation(caller, id)
            ?: return fail("stale_observation", "Observe the current screen before acting.")
        val displayId = if (params.has("display_id")) params.getInt("display_id") else observed.displayId
        if (displayId != observed.displayId)
            return fail("stale_observation", "The observation belongs to a different display.")
        val steps = params.getJSONArray("steps")
        val observeAfter = params.optBoolean("observe_after", false)
        val results = JSONArray()
        var completed = 0
        var failure: JSONObject? = null
        var lastActionEventSequence: Long? = null
        val displayEvents = eventState(displayId)
        for (index in 0 until steps.length()) {
            val result = try {
                val step = steps.getJSONObject(index)
                if (observeAfter && index == steps.length() - 1 &&
                    step.optString("type") in setOf("click", "long_click", "back", "home", "recents")) {
                    lastActionEventSequence = synchronized(displayEvents.lock) { displayEvents.sequence }
                }
                act(caller, id, step, displayId)
            } catch (error: JSONException) {
                fail("invalid_arguments", "Invalid Android step.")
            } catch (error: InterruptedException) {
                Thread.currentThread().interrupt()
                fail("operation_interrupted", "Android operation was interrupted; observe before issuing another action.", true)
            } catch (error: Exception) {
                fail("android_operation_failed", "Android could not complete this step; observe the current state.", true)
            }
            results.put(result)
            if (!result.optBoolean("ok", false)) { failure = result.getJSONObject("error"); break }
            completed++
        }
        val response = JSONObject().put("ok", failure == null).put("completed_steps", completed).put("results", results)
        if (failure != null) response.put("error", failure).put("failed_step", completed)
        if (observeAfter) {
            if (failure == null) lastActionEventSequence?.let { awaitScreenUpdate(displayId, it) }
            response.put("observation", observe(caller, JSONObject().put("display_id", displayId)))
        }
        return response
    }

    private fun summarizeAction(observed: Observation, type: String, action: JSONObject): String {
        return when (type) {
            "click", "long_click" -> {
                val target = observed.targets[action.optString("node_id")]
                val rawLabel = target?.text ?: target?.description
                val clean = rawLabel?.trim()?.replace(Regex("\\s+"), " ")?.takeIf { it.isNotEmpty() }
                val verb = if (type == "long_click") "Hold" else "Tap"
                if (clean != null) "$verb \"${clean.take(22)}\"" else verb
            }
            "set_text" -> "Enter text"
            "scroll_forward", "scroll_backward" -> "Scroll"
            "tap" -> "Tap (${action.optDouble("x", 0.0).toInt()}, ${action.optDouble("y", 0.0).toInt()})"
            "swipe" -> "Swipe"
            "back" -> "Navigate Back"
            "home" -> "Navigate Home"
            "recents" -> "Open Recents"
            else -> type
        }
    }

    fun inspectDisplaysForUi(): JSONObject {
        val helperConnected = VDisplayClient.isConnected
        val managedIds = if (helperConnected) VDisplayClient.listManagedDisplayIds() else emptySet()
        val displays = JSONArray()
        val allWindows = runCatching { windowsOnAllDisplays }.getOrNull()
        for (target in getSystemService(DisplayManager::class.java).displays) {
            val size = displaySize(target)
            var activePkg: String? = null
            for (w in allWindows?.get(target.displayId).orEmpty()) {
                if (w.type == AccessibilityWindowInfo.TYPE_APPLICATION) {
                    val root = w.root
                    val pkg = try { root?.packageName?.toString() } finally { root?.recycle() }
                    if (pkg != null && (w.isFocused || w.isActive || activePkg == null)) {
                        activePkg = pkg
                        if (w.isFocused || w.isActive) break
                    }
                }
            }
            displays.put(
                JSONObject()
                    .put("display_id", target.displayId)
                    .put("name", target.name ?: "Display ${target.displayId}")
                    .put("width", size.x)
                    .put("height", size.y)
                    .put("managed", target.displayId in managedIds)
                    .put("package_name", activePkg ?: JSONObject.NULL)
            )
        }
        return JSONObject()
            .put("ok", true)
            .put("vdisplay_helper_connected", helperConnected)
            .put("displays", displays)
    }

    fun capturePreviewFrame(displayId: Int, maxDimension: Int = 960): Triple<Bitmap?, Point?, String?> {
        val target = display(displayId) ?: return Triple(null, null, "Display $displayId is no longer available.")
        val nativeSize = displaySize(target)
        val helperCapture = if (VDisplayClient.isManagedDisplay(displayId)) {
            VDisplayClient.captureDisplay(displayId, maxDimension).takeIf { it.optBoolean("ok", false) }
        } else {
            null
        }
        val capture = helperCapture ?: screenshot(displayId, maxDimension)
        if (!capture.optBoolean("ok", false)) {
            val msg = capture.optJSONObject("error")?.optString("message") ?: "Screen capture unavailable."
            return Triple(null, nativeSize, msg)
        }
        val b64 = capture.optJSONObject("screenshot")?.optString("data").orEmpty()
        if (b64.isEmpty()) return Triple(null, nativeSize, "Empty screen frame.")
        return try {
            val bytes = Base64.decode(b64, Base64.DEFAULT)
            val bmp = android.graphics.BitmapFactory.decodeByteArray(bytes, 0, bytes.size)
            if (bmp != null) Triple(bmp, nativeSize, null) else Triple(null, nativeSize, "Could not decode frame.")
        } catch (_: Exception) {
            Triple(null, nativeSize, "Frame decode error.")
        }
    }

    fun injectViewerGesture(
        displayId: Int,
        x: Float,
        y: Float,
        endX: Float,
        endY: Float,
        durationMs: Long,
    ): Boolean {
        val target = display(displayId) ?: return false
        val size = displaySize(target)
        val cx = x.coerceIn(0f, (size.x - 1).coerceAtLeast(1).toFloat())
        val cy = y.coerceIn(0f, (size.y - 1).coerceAtLeast(1).toFloat())
        val ex = endX.coerceIn(0f, (size.x - 1).coerceAtLeast(1).toFloat())
        val ey = endY.coerceIn(0f, (size.y - 1).coerceAtLeast(1).toFloat())
        val dur = durationMs.coerceIn(45L, 1400L)
        if (displayId != Display.DEFAULT_DISPLAY && VDisplayClient.isConnected) {
            return VDisplayClient.injectTouch(displayId, cx, cy, ex, ey, dur).optBoolean("ok", false)
        }
        val swipe = kotlin.math.hypot((ex - cx).toDouble(), (ey - cy).toDouble()) >= 6.0
        val path = Path().apply {
            moveTo(cx, cy)
            if (swipe) lineTo(ex, ey)
        }
        val gesture = GestureDescription.Builder()
            .setDisplayId(displayId)
            .addStroke(GestureDescription.StrokeDescription(path, 0L, dur))
            .build()
        val latch = CountDownLatch(1)
        var okResult = false
        main.post {
            val accepted = dispatchGesture(gesture, object : GestureResultCallback() {
                override fun onCompleted(gestureDescription: GestureDescription?) {
                    okResult = true
                    latch.countDown()
                }
                override fun onCancelled(gestureDescription: GestureDescription?) {
                    latch.countDown()
                }
            }, main)
            if (!accepted) latch.countDown()
        }
        latch.await(dur + 2000L, TimeUnit.MILLISECONDS)
        return okResult
    }

    fun injectViewerText(displayId: Int, text: String, submit: Boolean = false): Boolean {
        if (text.isEmpty()) {
            return if (submit) injectViewerNav(displayId, KeyEvent.KEYCODE_ENTER) else false
        }
        var applied = false
        val isAscii = text.all { it.code in 0x20..0x7E }

        // 1. Try focused editable AccessibilityNodeInfo on the target display (supports full Unicode / CJK / passwords).
        val focused = findFocusedEditableNode(displayId)
        if (focused != null) {
            try {
                val existing = if (focused.isPassword) "" else (focused.text?.toString().orEmpty())
                val hint = focused.hintText?.toString().orEmpty()
                val base = if (existing.isNotEmpty() && existing == hint) "" else existing
                val args = Bundle().apply {
                    putCharSequence(AccessibilityNodeInfo.ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE, base + text)
                }
                applied = focused.performAction(AccessibilityNodeInfo.ACTION_SET_TEXT, args)
            } finally {
                focused.recycle()
            }
        }

        // 2. Fallback for Flutter / Weex2 / Canvas inputs where Accessibility doesn't expose isEditable.
        if (!applied && isAscii && displayId != Display.DEFAULT_DISPLAY && VDisplayClient.isConnected) {
            applied = VDisplayClient.injectText(displayId, text).optBoolean("ok", false)
        }

        if (applied && submit) {
            injectViewerNav(displayId, KeyEvent.KEYCODE_ENTER)
        }
        return applied
    }

    private fun findFocusedEditableNode(displayId: Int): AccessibilityNodeInfo? {
        val windows = runCatching { windowsOnAllDisplays?.get(displayId) }.getOrNull().orEmpty()
        for (w in windows) {
            if (w.type != AccessibilityWindowInfo.TYPE_APPLICATION) continue
            val root = w.root ?: continue
            try {
                val focused = root.findFocus(AccessibilityNodeInfo.FOCUS_INPUT)
                if (focused != null) {
                    if (focused.isEditable) return focused
                    focused.recycle()
                }
                val fallback = findFirstEditableNode(root, depth = 0)
                if (fallback != null) return fallback
            } finally {
                root.recycle()
            }
        }
        return null
    }

    private fun findFirstEditableNode(node: AccessibilityNodeInfo, depth: Int): AccessibilityNodeInfo? {
        if (depth > 18) return null
        if (node.isEditable && node.isFocused && node.isVisibleToUser) {
            return AccessibilityNodeInfo.obtain(node)
        }
        for (i in 0 until node.childCount) {
            val child = node.getChild(i) ?: continue
            try {
                val found = findFirstEditableNode(child, depth + 1)
                if (found != null) return found
            } finally {
                child.recycle()
            }
        }
        return null
    }

    fun injectViewerNav(displayId: Int, keyCode: Int): Boolean {
        if (displayId != Display.DEFAULT_DISPLAY) {
            if (!VDisplayClient.isConnected) return false
            return VDisplayClient.injectKey(displayId, keyCode).optBoolean("ok", false)
        }
        val global = when (keyCode) {
            KeyEvent.KEYCODE_BACK -> GLOBAL_ACTION_BACK
            KeyEvent.KEYCODE_HOME -> GLOBAL_ACTION_HOME
            KeyEvent.KEYCODE_APP_SWITCH -> GLOBAL_ACTION_RECENTS
            else -> return false
        }
        return performGlobalAction(global)
    }

    private fun ok() = JSONObject().put("ok", true)
    private fun fail(code: String, message: String, uncertain: Boolean = false) = AndroidPlatform.failure(code, message, uncertain)
    companion object { @Volatile var instance: StyxAccessibilityService? = null; private set }
}
