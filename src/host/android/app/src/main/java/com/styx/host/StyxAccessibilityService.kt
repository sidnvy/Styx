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
    private fun awaitScreenUpdate(displayId: Int, afterSequence: Long, maxWaitMs: Long = 700L) {
        val bounded = maxWaitMs.coerceIn(80L, 4000L)
        val state = eventState(displayId)
        val deadline = SystemClock.elapsedRealtime() + bounded
        synchronized(state.lock) {
            while (true) {
                val now = SystemClock.elapsedRealtime()
                val remaining = deadline - now
                if (remaining <= 0) return
                val seenChange = state.sequence > afterSequence
                val quietRemaining = state.lastEventAt + 80L - now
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
            "android_launch_app" -> launchApp(caller, params)
            "android_open_url" -> openUrl(caller, params)
            "android_stop_app" -> stopApp(params)
            "android_observe" -> observe(caller, params)
            "android_act" -> executeAct(caller, params)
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

    private fun launchApp(caller: String, params: JSONObject): JSONObject {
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
        val settleMs = params.optLong("settle_ms", 800L)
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
            awaitScreenUpdate(displayId, seq, settleMs)
            if (params.optBoolean("observe_after", false)) {
                attachPostObservation(caller, displayId, params, result)
            }
        }
        return result
    }

    private fun openUrl(caller: String, params: JSONObject): JSONObject {
        if (getSystemService(KeyguardManager::class.java).isKeyguardLocked)
            return fail("device_locked", "Unlock the phone before opening URLs.")
        val rawUrl = params.optString("url", "").trim()
        if (rawUrl.isEmpty() || rawUrl.length > 2048 || rawUrl.any { it.isISOControl() || it.isWhitespace() }) {
            return fail("invalid_arguments", "Valid url is required.")
        }
        val scheme = rawUrl.substringBefore("://", "").lowercase()
        val blockedSchemes = setOf("file", "content", "intent", "javascript", "data", "android-app")
        if (scheme.isEmpty() || scheme in blockedSchemes || !Regex("^[a-z][a-z0-9+.-]{1,31}$").matches(scheme)) {
            return fail("invalid_arguments", "Unsupported or unsafe URL scheme.")
        }
        val displayId = params.optInt("display_id", Display.DEFAULT_DISPLAY)
        if (displayId < 0) return fail("invalid_arguments", "display_id must be nonnegative.")
        if (displayId == Display.DEFAULT_DISPLAY) {
            HostRuntimeState.checkMainScreenMutationGate()?.let { (code, msg) -> return fail(code, msg) }
        }
        if (display(displayId) == null) {
            return fail("display_not_found", "The selected Android display no longer exists.")
        }
        val pkg = params.optString("package_name", "").trim().ifEmpty { null }
        val settleMs = params.optLong("settle_ms", 800L)
        val state = eventState(displayId)
        val seq = synchronized(state.lock) { state.sequence }
        val result = if (VDisplayClient.isConnected) {
            VDisplayClient.openUrl(rawUrl, displayId, pkg)
        } else {
            val viewIntent = Intent(Intent.ACTION_VIEW, android.net.Uri.parse(rawUrl)).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                if (pkg != null) setPackage(pkg)
            }
            val options = ActivityOptions.makeBasic().setLaunchDisplayId(displayId).toBundle()
            try {
                startActivity(viewIntent, options)
                ok().put("url", rawUrl).put("display_id", displayId).put("opened", true)
            } catch (error: SecurityException) {
                fail("vdisplay_helper_unavailable", "Opening URLs on secondary displays requires Styx vdisplay helper.")
            } catch (error: Exception) {
                fail("open_url_failed", "Android could not open URL on display $displayId.")
            }
        }
        if (result.optBoolean("ok", false)) {
            HostRuntimeState.recordAgentActivity(displayId, pkg, "Open ${scheme}:// link")
            awaitScreenUpdate(displayId, seq, settleMs)
            if (params.optBoolean("observe_after", false)) {
                attachPostObservation(caller, displayId, params, result)
            }
        }
        return result
    }

    private fun stopApp(params: JSONObject): JSONObject {
        if (getSystemService(KeyguardManager::class.java).isKeyguardLocked)
            return fail("device_locked", "Unlock the phone before stopping apps.")
        val pkg = params.optString("package_name", "").trim()
        if (pkg.isBlank()) return fail("invalid_arguments", "package_name is required.")
        if (!VDisplayClient.isConnected) {
            return fail("vdisplay_helper_unavailable", "Stopping apps requires Styx vdisplay helper.")
        }
        val result = VDisplayClient.stopApp(pkg)
        if (result.optBoolean("ok", false)) {
            observations.entries.removeIf { it.value.packageName == pkg }
            HostRuntimeState.recordAgentActivity(Display.DEFAULT_DISPLAY, pkg, "Stop ${pkg.substringAfterLast('.')}")
        }
        return result
    }

    private fun attachPostObservation(caller: String, displayId: Int, params: JSONObject, targetResponse: JSONObject) {
        val obsParams = JSONObject().put("display_id", displayId)
        if (params.has("screenshot")) obsParams.put("screenshot", params.optBoolean("screenshot", false))
        if (params.has("auto_screenshot")) obsParams.put("auto_screenshot", params.optBoolean("auto_screenshot", true))
        if (params.has("include_tree")) obsParams.put("include_tree", params.optBoolean("include_tree", true))
        if (params.has("compact")) obsParams.put("compact", params.optBoolean("compact", true))
        if (params.has("max_nodes")) obsParams.put("max_nodes", params.optInt("max_nodes", 300))
        if (params.has("max_dimension")) obsParams.put("max_dimension", params.optInt("max_dimension", 1024))
        if (params.has("quality")) obsParams.put("quality", params.optInt("quality", 72))
        val obs = observe(caller, obsParams)
        targetResponse.put("observation", obs)
        // Promote nested screenshot to top level as well so existing MCP image extractors pick it up effortlessly.
        if (obs.has("screenshot") && !targetResponse.has("screenshot")) {
            targetResponse.put("screenshot", obs.remove("screenshot"))
        }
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
        val compact = params.optBoolean("compact", true)
        val maxNodes = params.optInt("max_nodes", if (compact) 300 else 500)
        val maxDimension = params.optInt("max_dimension", 1024)
        val quality = params.optInt("quality", 72).coerceIn(35, 95)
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
        var rawVisited = 0
        var prunedCount = 0
        val maxVisitBudget = (maxNodes * 8).coerceIn(1000, 4000)
        val windowId = root.windowId
        val packageName = root.packageName?.toString()
        while (queue.isNotEmpty()) {
            val (node, path) = queue.removeFirst()
            try {
                if (targets.size >= maxNodes || rawVisited >= maxVisitBudget) { truncated = true; continue }
                if (refreshNodes && !node.refresh()) continue
                rawVisited++
                val bounds = Rect().also { node.getBoundsInScreen(it) }
                val text = if (node.isPassword) null else node.text?.toString()?.takeIf { it.isNotBlank() }
                val description = if (node.isPassword) null else node.contentDescription?.toString()?.takeIf { it.isNotBlank() }
                val viewId = node.viewIdResourceName?.takeIf { it.isNotBlank() }
                val cls = node.className?.toString()
                val interactive = node.isClickable || node.isLongClickable || node.isEditable || node.isScrollable || node.isFocused || node.isPassword
                val hasContent = text != null || description != null
                val hasArea = bounds.width() > 0 && bounds.height() > 0
                val emitNode = if (!compact) {
                    true
                } else {
                    node.isVisibleToUser && hasArea && (interactive || hasContent)
                }

                if (emitNode) {
                    val nodeId = "n${targets.size}"
                    val rawText = if (node.isPassword) null else node.text?.toString()
                    val rawDesc = if (node.isPassword) null else node.contentDescription?.toString()
                    targets[nodeId] = Target(path, node.viewIdResourceName, cls, rawText, rawDesc, AccessibilityNodeInfo(node))
                    if (compact) {
                        val obj = JSONObject()
                            .put("node_id", nodeId)
                            .put("bounds", JSONArray(listOf(bounds.left, bounds.top, bounds.right, bounds.bottom)))
                        val shortClass = cls?.removePrefix("android.widget.")?.removePrefix("android.view.")
                        if (!shortClass.isNullOrBlank()) obj.put("class_name", shortClass)
                        if (viewId != null) obj.put("view_id", viewId.substringAfter(":id/", viewId))
                        if (text != null) obj.put("text", text)
                        if (description != null) obj.put("description", description)
                        if (node.isClickable) obj.put("clickable", true)
                        if (node.isLongClickable) obj.put("long_clickable", true)
                        if (node.isEditable) obj.put("editable", true)
                        if (node.isScrollable) obj.put("scrollable", true)
                        if (!node.isEnabled) obj.put("enabled", false)
                        if (node.isFocused) obj.put("focused", true)
                        if (node.isPassword) obj.put("password", true)
                        nodes.put(obj)
                    } else {
                        nodes.put(JSONObject()
                            .put("node_id", nodeId)
                            .put("view_id", node.viewIdResourceName ?: JSONObject.NULL)
                            .put("class_name", cls ?: JSONObject.NULL)
                            .put("text", rawText ?: JSONObject.NULL)
                            .put("description", rawDesc ?: JSONObject.NULL)
                            .put("bounds", JSONArray(listOf(bounds.left, bounds.top, bounds.right, bounds.bottom)))
                            .put("clickable", node.isClickable).put("long_clickable", node.isLongClickable)
                            .put("editable", node.isEditable).put("scrollable", node.isScrollable)
                            .put("enabled", node.isEnabled).put("visible", node.isVisibleToUser)
                            .put("focused", node.isFocused).put("password", node.isPassword))
                    }
                } else {
                    prunedCount++
                }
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
        val includeTree = params.optBoolean("include_tree", true)
        val explicitScreenshot = if (params.has("screenshot")) params.optBoolean("screenshot", false) else null
        val autoScreenshot = params.optBoolean("auto_screenshot", true)
        val autoTriggered = explicitScreenshot == null && includeTree && autoScreenshot && targets.size < 5
        val shouldScreenshot = explicitScreenshot ?: autoTriggered

        val result = ok().put("observation_id", id).put("display_id", displayId).put("package_name", packageName ?: JSONObject.NULL)
            .put("window_id", windowId).put("permission_state", readiness)
            .put("display", JSONObject().put("width", size.x).put("height", size.y)
                .put("density", metrics.density))
            .put("compact", compact)
            .put("node_count", targets.size)
            .put("pruned_count", prunedCount)
            .put("truncated", truncated)
        if (autoTriggered) result.put("auto_screenshot_triggered", true)
        if (includeTree) result.put("nodes", nodes)
        if (shouldScreenshot) {
            val helperCapture = if (VDisplayClient.isManagedDisplay(displayId)) {
                VDisplayClient.captureDisplay(displayId, maxDimension, quality).takeIf { it.optBoolean("ok", false) }
            } else {
                null
            }
            val capture = helperCapture ?: screenshot(displayId, maxDimension, quality)
            if (capture.optBoolean("ok", false)) result.put("screenshot", capture.getJSONObject("screenshot"))
            else result.put("screenshot_error", capture.getJSONObject("error"))
        }
        return result.put("duration_ms", SystemClock.elapsedRealtime() - started)
    }

    private fun executeAct(caller: String, params: JSONObject): JSONObject {
        val action = params.getJSONObject("action")
        val obsId = params.optString("observation_id", "").takeIf { it.isNotBlank() }
        val reqDisplayId = if (params.has("display_id")) params.getInt("display_id") else null
        val resolvedDisplayId = reqDisplayId
            ?: obsId?.let { observation(caller, it)?.displayId }
            ?: Display.DEFAULT_DISPLAY
        val observeAfter = params.optBoolean("observe_after", false)
        val settleMs = params.optLong("settle_ms", 700L)
        val displayEvents = eventState(resolvedDisplayId)
        val seqBefore = synchronized(displayEvents.lock) { displayEvents.sequence }

        val outcome = if (isDynamicActionType(action.optString("type", ""))) {
            dynamicAct(caller, resolvedDisplayId, obsId, action)
        } else {
            if (obsId == null) return fail("invalid_arguments", "observation_id is required for this action.")
            act(caller, obsId, action, reqDisplayId)
        }

        if (outcome.optBoolean("ok", false) && observeAfter) {
            if (action.optString("type") !in setOf("wait_for", "sleep")) {
                awaitScreenUpdate(resolvedDisplayId, seqBefore, settleMs)
            }
            attachPostObservation(caller, resolvedDisplayId, params, outcome)
        }
        return outcome
    }

    private fun isDynamicActionType(type: String): Boolean =
        type in setOf("wait_for", "tap_text", "set_text_focused", "key", "sleep")

    private fun checkSensitiveGuard(displayId: Int, pkg: String?, label: String?, action: JSONObject): JSONObject? {
        if (action.optBoolean("confirmed_sensitive", false)) return null
        val text = label?.trim().orEmpty()
        if (text.isEmpty()) return null
        val matched = SENSITIVE_CONFIRM_PATTERNS.firstOrNull { text.contains(it, ignoreCase = true) } ?: return null
        val reason = "Confirm sensitive action \"$text\""
        runCatching { HostRuntimeState.requestIntervention(displayId, reason, pkg, 0) }
        return fail(
            "sensitive_action_requires_confirmation",
            "Blocked high-risk action \"$text\" (matched \"$matched\") to protect against unintended payments/changes. Ask the user to confirm in the Glass Window or re-issue after explicit user approval.",
        ).put("matched_keyword", matched).put("target_label", text)
    }

    private fun dynamicAct(caller: String, displayId: Int, observationId: String?, action: JSONObject): JSONObject {
        if (getSystemService(KeyguardManager::class.java).isKeyguardLocked)
            return fail("device_locked", "Unlock the phone before controlling its apps.")
        if (displayId < 0) return fail("invalid_arguments", "display_id must be nonnegative.")
        if (displayId == Display.DEFAULT_DISPLAY && action.optString("type") !in setOf("wait_for", "sleep")) {
            HostRuntimeState.checkMainScreenMutationGate()?.let { (code, msg) -> return fail(code, msg) }
        }
        if (display(displayId) == null) {
            return fail("display_not_found", "The selected Android display no longer exists.")
        }
        return when (val type = action.getString("type")) {
            "sleep" -> {
                val dur = action.optLong("duration_ms", 400L).coerceIn(10L, 3000L)
                Thread.sleep(dur)
                ok().put("performed", true).put("slept_ms", dur)
            }
            "wait_for" -> waitForTextOnDisplay(displayId, action)
            "tap_text" -> tapTextOnDisplay(displayId, action)
            "set_text_focused" -> {
                val text = action.optString("text", "")
                val submit = action.optBoolean("submit", false)
                val applied = injectViewerText(displayId, text, submit)
                if (applied) {
                    HostRuntimeState.recordAgentActivity(displayId, null, "Type text")
                    ok().put("performed", true)
                } else {
                    fail("action_not_performed", "No focused editable field found on display $displayId.")
                }
            }
            "key" -> {
                val codeName = action.optString("key_code", "").lowercase().trim()
                val keyCode = when (codeName) {
                    "enter" -> KeyEvent.KEYCODE_ENTER
                    "del", "backspace" -> KeyEvent.KEYCODE_DEL
                    "tab" -> KeyEvent.KEYCODE_TAB
                    "space" -> KeyEvent.KEYCODE_SPACE
                    "escape", "esc" -> KeyEvent.KEYCODE_ESCAPE
                    "back" -> KeyEvent.KEYCODE_BACK
                    "home" -> KeyEvent.KEYCODE_HOME
                    "recents" -> KeyEvent.KEYCODE_APP_SWITCH
                    else -> return fail("invalid_arguments", "Unsupported key_code: $codeName")
                }
                val performed = injectViewerNav(displayId, keyCode)
                if (performed) {
                    HostRuntimeState.recordAgentActivity(displayId, null, "Key $codeName")
                    ok().put("performed", true)
                } else {
                    fail("action_not_performed", "Could not inject key $codeName on display $displayId.")
                }
            }
            else -> fail("unsupported_action", "Unknown dynamic action: $type")
        }
    }

    private fun waitForTextOnDisplay(displayId: Int, action: JSONObject): JSONObject {
        val wantText = action.optString("text", "").takeIf { it.isNotBlank() }
        val goneText = action.optString("text_gone", "").takeIf { it.isNotBlank() }
        if (wantText == null && goneText == null) {
            return fail("invalid_arguments", "wait_for requires text or text_gone.")
        }
        val timeoutMs = action.optLong("timeout_ms", 5000L).coerceIn(200L, 15_000L)
        val exact = action.optBoolean("exact", false)
        val deadline = SystemClock.elapsedRealtime() + timeoutMs
        while (true) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) clearCache()
            val root = rootOnDisplay(displayId)
            val matched = if (root != null) {
                try {
                    val foundWant = wantText == null || findVisibleNodeByText(root, wantText, exact)?.also { it.recycle() } != null
                    val foundGone = goneText != null && findVisibleNodeByText(root, goneText, exact)?.also { it.recycle() } != null
                    foundWant && !foundGone
                } finally { root.recycle() }
            } else {
                wantText == null
            }
            if (matched) return ok().put("matched", true)
            if (SystemClock.elapsedRealtime() >= deadline) {
                return fail("wait_timeout", "Timed out after ${timeoutMs}ms waiting for condition on display $displayId.")
            }
            Thread.sleep(180L)
        }
    }

    private fun tapTextOnDisplay(displayId: Int, action: JSONObject): JSONObject {
        val query = action.optString("text", "").trim()
        if (query.isEmpty()) return fail("invalid_arguments", "tap_text requires non-empty text.")
        val exact = action.optBoolean("exact", false)
        val optional = action.optBoolean("optional", false)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) clearCache()
        val root = rootOnDisplay(displayId)
            ?: return if (optional) ok().put("performed", false).put("skipped", true)
                else fail("no_active_window", "No accessible app window on display $displayId.")
        try {
            val pkg = root.packageName?.toString()
            val match = findVisibleNodeByText(root, query, exact)
            if (match == null) {
                return if (optional) ok().put("performed", false).put("skipped", true)
                else fail("node_not_found", "No visible element matching \"$query\" found on display $displayId.")
            }
            try {
                val label = match.text?.toString()?.takeIf { it.isNotBlank() }
                    ?: match.contentDescription?.toString()?.takeIf { it.isNotBlank() }
                    ?: query
                checkSensitiveGuard(displayId, pkg, label, action)?.let { return it }

                // Prefer clickable node or clickable ancestor; fallback to coordinate tap at bounds center (Weex2/Flutter fix!).
                var clickableNode: AccessibilityNodeInfo? = if (match.isClickable && match.isEnabled) {
                    AccessibilityNodeInfo.obtain(match)
                } else {
                    findClickableAncestor(match)
                }
                if (clickableNode != null) {
                    try {
                        if (clickableNode.performAction(AccessibilityNodeInfo.ACTION_CLICK)) {
                            HostRuntimeState.recordAgentActivity(displayId, pkg, "Tap \"${label.take(22)}\"")
                            return ok().put("performed", true).put("method", "node_click").put("matched_text", label)
                        }
                    } finally { clickableNode.recycle() }
                }
                val bounds = Rect().also { match.getBoundsInScreen(it) }
                if (bounds.width() <= 0 || bounds.height() <= 0) {
                    return fail("node_not_ready", "Matched element \"$label\" has empty bounds.")
                }
                val cx = bounds.exactCenterX()
                val cy = bounds.exactCenterY()
                val tapped = injectViewerGesture(displayId, cx, cy, cx, cy, 55L)
                if (tapped) {
                    HostRuntimeState.recordAgentActivity(displayId, pkg, "Tap \"${label.take(22)}\"")
                    return ok().put("performed", true).put("method", "coord_tap").put("matched_text", label)
                        .put("x", cx.toInt()).put("y", cy.toInt())
                }
                return fail("action_not_performed", "Failed to tap matched element \"$label\".")
            } finally {
                match.recycle()
            }
        } finally {
            root.recycle()
        }
    }

    private fun findVisibleNodeByText(root: AccessibilityNodeInfo, query: String, exact: Boolean): AccessibilityNodeInfo? {
        val queue = ArrayDeque<AccessibilityNodeInfo>()
        queue.add(AccessibilityNodeInfo.obtain(root))
        var visited = 0
        while (queue.isNotEmpty() && visited < 1500) {
            val cur = queue.removeFirst()
            visited++
            val t = if (cur.isPassword) null else cur.text?.toString()?.trim()
            val d = if (cur.isPassword) null else cur.contentDescription?.toString()?.trim()
            val matched = cur.isVisibleToUser && listOfNotNull(t, d).any { s ->
                if (exact) s.equals(query, ignoreCase = true) else s.contains(query, ignoreCase = true)
            }
            if (matched) {
                while (queue.isNotEmpty()) queue.removeFirst().recycle()
                return cur
            }
            for (i in 0 until cur.childCount) {
                cur.getChild(i)?.let { queue.add(it) }
            }
            cur.recycle()
        }
        while (queue.isNotEmpty()) queue.removeFirst().recycle()
        return null
    }

    private fun findClickableAncestor(node: AccessibilityNodeInfo): AccessibilityNodeInfo? {
        var cur = node.parent
        var hops = 0
        while (cur != null && hops < 4) {
            if (cur.isClickable && cur.isEnabled) return cur
            val next = cur.parent
            cur.recycle()
            cur = next
            hops++
        }
        cur?.recycle()
        return null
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
            val actType = action.getString("type")
            if (actType == "click" || actType == "long_click") {
                checkSensitiveGuard(observed.displayId, observed.packageName, text ?: description, action)?.let { return it }
            }
            val actionId = when (actType) {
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
        val normalized = action.optString("coord_space", "pixel").equals("normalized", ignoreCase = true)
        val rawX = action.getDouble("x").toFloat()
        val rawY = action.getDouble("y").toFloat()
        val swipe = action.getString("type") == "swipe"
        val rawEndX = if (swipe) action.getDouble("end_x").toFloat() else rawX
        val rawEndY = if (swipe) action.getDouble("end_y").toFloat() else rawY
        val x: Float
        val y: Float
        val endX: Float
        val endY: Float
        if (normalized) {
            if (!rawX.isFinite() || !rawY.isFinite() || !rawEndX.isFinite() || !rawEndY.isFinite() ||
                rawX < 0f || rawX > 1000f || rawY < 0f || rawY > 1000f ||
                rawEndX < 0f || rawEndX > 1000f || rawEndY < 0f || rawEndY > 1000f
            ) {
                return fail("invalid_arguments", "Normalized gesture points must be in 0..1000.")
            }
            x = ((rawX / 1000f) * (observed.width - 1)).coerceIn(0f, (observed.width - 1).toFloat())
            y = ((rawY / 1000f) * (observed.height - 1)).coerceIn(0f, (observed.height - 1).toFloat())
            endX = ((rawEndX / 1000f) * (observed.width - 1)).coerceIn(0f, (observed.width - 1).toFloat())
            endY = ((rawEndY / 1000f) * (observed.height - 1)).coerceIn(0f, (observed.height - 1).toFloat())
        } else {
            x = rawX; y = rawY; endX = rawEndX; endY = rawEndY
            if (!x.isFinite() || !y.isFinite() || !endX.isFinite() || !endY.isFinite() ||
                x < 0 || x >= observed.width || y < 0 || y >= observed.height ||
                endX < 0 || endX >= observed.width || endY < 0 || endY >= observed.height) {
                return fail("invalid_arguments", "Gesture points must be inside the observed display.")
            }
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

    private fun screenshot(displayId: Int, maxDimension: Int, quality: Int = 72): JSONObject {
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
                    val bytes = ByteArrayOutputStream().also { output.compress(Bitmap.CompressFormat.JPEG, quality.coerceIn(35, 95), it) }.toByteArray()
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
        val id = params.optString("observation_id", "").takeIf { it.isNotBlank() }
        val observed = id?.let { observation(caller, it) }
        val steps = params.getJSONArray("steps")
        val hasStaticStep = (0 until steps.length()).any { idx ->
            val t = steps.optJSONObject(idx)?.optString("type", "") ?: ""
            !isDynamicActionType(t)
        }
        if (hasStaticStep && observed == null) {
            return fail("stale_observation", "Observe the current screen before acting.")
        }
        val displayId = when {
            params.has("display_id") -> params.getInt("display_id")
            observed != null -> observed.displayId
            else -> Display.DEFAULT_DISPLAY
        }
        if (observed != null && displayId != observed.displayId) {
            return fail("stale_observation", "The observation belongs to a different display.")
        }
        val observeAfter = params.optBoolean("observe_after", false)
        val settleMs = params.optLong("settle_ms", 700L)
        val results = JSONArray()
        var completed = 0
        var failure: JSONObject? = null
        var lastActionEventSequence: Long? = null
        val displayEvents = eventState(displayId)
        for (index in 0 until steps.length()) {
            val result = try {
                val step = steps.getJSONObject(index)
                val stepType = step.optString("type", "")
                val mutatesScreen = stepType !in setOf("wait_for", "sleep")
                if (observeAfter && index == steps.length() - 1 && mutatesScreen) {
                    lastActionEventSequence = synchronized(displayEvents.lock) { displayEvents.sequence }
                }
                if (isDynamicActionType(stepType)) {
                    dynamicAct(caller, displayId, id, step)
                } else {
                    act(caller, id!!, step, displayId)
                }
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
            if (failure == null) lastActionEventSequence?.let { awaitScreenUpdate(displayId, it, settleMs) }
            attachPostObservation(caller, displayId, params, response)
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
    companion object {
        @Volatile var instance: StyxAccessibilityService? = null; private set

        private val SENSITIVE_CONFIRM_PATTERNS = listOf(
            "确认支付",
            "立即付款",
            "立即支付",
            "免密支付",
            "确认转账",
            "刷脸支付",
            "确认付款",
            "注销账号",
            "Pay Now",
            "Confirm Payment",
            "Authorize Payment",
            "Confirm Transfer",
            "Delete Account",
        )
    }
}
