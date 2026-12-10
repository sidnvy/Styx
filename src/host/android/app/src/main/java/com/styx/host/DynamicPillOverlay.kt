package com.styx.host

import android.accessibilityservice.AccessibilityService
import android.animation.ObjectAnimator
import android.animation.ValueAnimator
import android.content.Intent
import android.graphics.Color
import android.graphics.PixelFormat
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.hardware.display.DisplayManager
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.text.TextUtils
import android.view.Display
import android.view.Gravity
import android.view.MotionEvent
import android.view.View
import android.view.WindowInsets
import android.view.WindowManager
import android.widget.LinearLayout
import android.widget.TextView
import kotlin.math.max
import kotlin.math.min

class DynamicPillOverlay(private val service: AccessibilityService) {
    private val main = Handler(Looper.getMainLooper())
    private val dm = service.getSystemService(DisplayManager::class.java)
    private val uiContext = runCatching {
        val mainDisplay = dm?.getDisplay(Display.DEFAULT_DISPLAY)
        if (mainDisplay != null) service.createDisplayContext(mainDisplay) else service
    }.getOrDefault(service)
    private val wm = uiContext.getSystemService(WindowManager::class.java)

    private var touchWatcherView: View? = null
    private var pillContainer: LinearLayout? = null
    private var pillLp: WindowManager.LayoutParams? = null
    private var edgeGlowView: View? = null
    private var edgeGlowAnimator: ObjectAnimator? = null
    private lateinit var dotView: View
    private lateinit var labelView: TextView
    private lateinit var actionView: TextView
    private var attached = false
    private var pillAdded = false
    private var displayListenerRegistered = false

    private val stateListener: (HostRuntimeState.Snapshot) -> Unit = { render(it) }

    private val displayListener = object : DisplayManager.DisplayListener {
        override fun onDisplayAdded(displayId: Int) = Unit
        override fun onDisplayRemoved(displayId: Int) = Unit
        override fun onDisplayChanged(displayId: Int) {
            if (displayId == Display.DEFAULT_DISPLAY && attached) {
                main.post { onDisplayMetricsChanged() }
            }
        }
    }

    fun attach() {
        if (attached) return
        attached = true
        runCatching {
            dm?.registerDisplayListener(displayListener, main)
            displayListenerRegistered = true
        }
        HostRuntimeState.addListener(notifyImmediately = true, stateListener)
    }

    fun detach() {
        if (!attached) return
        attached = false
        HostRuntimeState.removeListener(stateListener)
        if (displayListenerRegistered) {
            displayListenerRegistered = false
            runCatching { dm?.unregisterDisplayListener(displayListener) }
        }
        removeEdgeGlow()
        removePillView()
        removeTouchWatcher()
    }

    fun onDisplayMetricsChanged() {
        if (!attached) return
        updatePillLayoutGeometry()
        if (edgeGlowView != null) {
            // Re-apply edge glow bounds on Fold outer/inner transition or rotation.
            removeEdgeGlow()
            ensureEdgeGlow(true)
        }
    }

    private fun computeTopSafeOffsetPx(): Int {
        return runCatching {
            val insets = wm.currentWindowMetrics.windowInsets
            val statusTop = insets.getInsetsIgnoringVisibility(WindowInsets.Type.statusBars()).top
            val cutoutTop = insets.displayCutout?.safeInsetTop ?: 0
            max(statusTop, cutoutTop) + dp(6)
        }.getOrDefault(dp(34))
    }

    private fun computeLabelMaxWidthPx(): Int {
        val screenW = runCatching { wm.currentWindowMetrics.bounds.width() }
            .getOrDefault(uiContext.resources.displayMetrics.widthPixels)
            .coerceAtLeast(dp(240))
        val targetMax = min((screenW * 0.86f).toInt(), dp(390))
        return (targetMax - dp(116)).coerceAtLeast(dp(110))
    }

    private fun updatePillLayoutGeometry() {
        val box = pillContainer ?: return
        val lp = pillLp ?: return
        if (!pillAdded) return
        val newY = computeTopSafeOffsetPx()
        if (lp.y != newY) {
            lp.y = newY
            runCatching { wm.updateViewLayout(box, lp) }
        }
        if (::labelView.isInitialized) {
            labelView.maxWidth = computeLabelMaxWidthPx()
        }
    }

    private fun ensureTouchWatcher(shouldWatch: Boolean) {
        if (!shouldWatch) { removeTouchWatcher(); return }
        if (touchWatcherView != null) return
        val watcher = View(uiContext).apply {
            setBackgroundColor(Color.TRANSPARENT)
            setOnTouchListener { _, ev ->
                if (ev.actionMasked == MotionEvent.ACTION_OUTSIDE || ev.actionMasked == MotionEvent.ACTION_DOWN) {
                    HostRuntimeState.recordUserPhysicalTouch()
                }
                false
            }
        }
        val lp = WindowManager.LayoutParams(
            1, 1,
            WindowManager.LayoutParams.TYPE_ACCESSIBILITY_OVERLAY,
            WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE or
                WindowManager.LayoutParams.FLAG_NOT_TOUCH_MODAL or
                WindowManager.LayoutParams.FLAG_WATCH_OUTSIDE_TOUCH or
                WindowManager.LayoutParams.FLAG_LAYOUT_IN_SCREEN,
            PixelFormat.TRANSLUCENT,
        ).apply {
            gravity = Gravity.TOP or Gravity.START
            title = "StyxTouchYieldWatcher"
        }
        runCatching { wm.addView(watcher, lp); touchWatcherView = watcher }
    }

    private fun removeTouchWatcher() {
        val v = touchWatcherView ?: return
        touchWatcherView = null
        runCatching { wm.removeView(v) }
    }

    private fun ensureEdgeGlow(shouldShow: Boolean) {
        if (!shouldShow) { removeEdgeGlow(); return }
        if (edgeGlowView != null) return
        val glow = View(uiContext).apply {
            background = GradientDrawable().apply {
                shape = GradientDrawable.RECTANGLE
                cornerRadius = dp(18).toFloat()
                setColor(Color.TRANSPARENT)
                setStroke(dp(3), Color.parseColor("#B84ADE80"))
            }
            alpha = 0.72f
        }
        val lp = WindowManager.LayoutParams(
            WindowManager.LayoutParams.MATCH_PARENT,
            WindowManager.LayoutParams.MATCH_PARENT,
            WindowManager.LayoutParams.TYPE_ACCESSIBILITY_OVERLAY,
            WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE or
                WindowManager.LayoutParams.FLAG_NOT_TOUCHABLE or
                WindowManager.LayoutParams.FLAG_LAYOUT_IN_SCREEN or
                WindowManager.LayoutParams.FLAG_LAYOUT_NO_LIMITS,
            PixelFormat.TRANSLUCENT,
        ).apply {
            gravity = Gravity.TOP or Gravity.START
            title = "StyxCoPilotEdgeGlow"
        }
        runCatching {
            wm.addView(glow, lp)
            edgeGlowView = glow
            edgeGlowAnimator = ObjectAnimator.ofFloat(glow, View.ALPHA, 0.38f, 0.85f).apply {
                duration = 1100L
                repeatCount = ValueAnimator.INFINITE
                repeatMode = ValueAnimator.REVERSE
                start()
            }
        }
    }

    private fun removeEdgeGlow() {
        edgeGlowAnimator?.cancel()
        edgeGlowAnimator = null
        val v = edgeGlowView ?: return
        edgeGlowView = null
        runCatching { wm.removeView(v) }
    }

    private fun ensurePillView(): LinearLayout? {
        pillContainer?.let { if (pillAdded) return it }
        val dot = View(uiContext).apply { background = circle(Color.parseColor("#4ADE80")) }
        val label = TextView(uiContext).apply {
            textSize = 12.5f
            typeface = Typeface.create("sans-serif-medium", Typeface.BOLD)
            setTextColor(Color.parseColor("#F9FAFB"))
            maxLines = 1
            ellipsize = TextUtils.TruncateAt.END
        }
        val chip = TextView(uiContext).apply {
            textSize = 11.5f
            typeface = Typeface.create("sans-serif-medium", Typeface.BOLD)
            setTextColor(Color.parseColor("#0F1115"))
            background = pillBg(Color.parseColor("#F3F4F6"), 0)
            setPadding(dp(10), dp(4), dp(10), dp(4))
        }
        val box = LinearLayout(uiContext).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            background = pillBg(Color.parseColor("#EC13161D"), Color.parseColor("#384152"))
            setPadding(dp(12), dp(7), dp(8), dp(7))
            elevation = dp(6).toFloat()
            addView(dot, LinearLayout.LayoutParams(dp(8), dp(8)).apply { marginEnd = dp(8) })
            addView(label, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply { marginEnd = dp(10) })
            addView(chip)
        }
        val lp = WindowManager.LayoutParams(
            WindowManager.LayoutParams.WRAP_CONTENT,
            WindowManager.LayoutParams.WRAP_CONTENT,
            WindowManager.LayoutParams.TYPE_ACCESSIBILITY_OVERLAY,
            WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE or
                WindowManager.LayoutParams.FLAG_NOT_TOUCH_MODAL or
                WindowManager.LayoutParams.FLAG_LAYOUT_IN_SCREEN,
            PixelFormat.TRANSLUCENT,
        ).apply {
            gravity = Gravity.TOP or Gravity.CENTER_HORIZONTAL
            y = computeTopSafeOffsetPx()
            title = "StyxDynamicPill"
        }
        return runCatching {
            wm.addView(box, lp)
            dotView = dot; labelView = label; actionView = chip
            pillContainer = box; pillLp = lp; pillAdded = true
            box
        }.getOrNull()
    }

    private fun removePillView() {
        val v = pillContainer
        pillContainer = null
        pillLp = null
        pillAdded = false
        if (v != null) runCatching { wm.removeView(v) }
    }

    private fun render(snap: HostRuntimeState.Snapshot) {
        if (!attached) return
        val now = SystemClock.elapsedRealtime()
        val online = snap.hostState == "connected"
        ensureTouchWatcher(online && !snap.mainScreenPausedManual)

        val pendingInt = snap.activeIntervention?.takeIf { it.status == "pending" }
        val mainGuiding = online && snap.isMainGuidingActive(now)
        val preempted = online && snap.isTouchPreempted(now) &&
            (snap.mainDisplayActivity != null && (now - snap.mainDisplayActivity.updatedAtElapsedMs) <= 15_000L)
        val blockedMain = online && snap.mainScreenPausedManual &&
            snap.lastMainBlockedElapsedMs > 0L && (now - snap.lastMainBlockedElapsedMs) <= 10_000L

        // Edge glow only while AI is actively guiding physical Display 0 (vanishes instantly on user touch or pause)
        ensureEdgeGlow(mainGuiding && !preempted && !snap.mainScreenPausedManual && pendingInt == null)

        if (pendingInt == null && !mainGuiding && !preempted && !blockedMain) {
            removePillView()
            return
        }
        val box = ensurePillView() ?: return
        updatePillLayoutGeometry()

        when {
            pendingInt != null -> {
                dotView.background = circle(Color.parseColor("#FBBF24"))
                box.background = pillBg(Color.parseColor("#F21C160C"), Color.parseColor("#B45309"))
                val target = if (pendingInt.displayId == 0) "Main" else "D${pendingInt.displayId}"
                labelView.text = "Action ($target) · ${pendingInt.reason}"
                if (pendingInt.displayId > 0) {
                    actionView.text = "Open"
                    actionView.background = pillBg(Color.parseColor("#FBBF24"), 0)
                    actionView.setTextColor(Color.parseColor("#111827"))
                    actionView.setOnClickListener {
                        val open = Intent(service, MainActivity::class.java).apply {
                            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
                            putExtra(EXTRA_PEEK_DISPLAY_ID, pendingInt.displayId)
                        }
                        runCatching { service.startActivity(open) }
                    }
                } else {
                    actionView.text = "Done"
                    actionView.background = pillBg(Color.parseColor("#4ADE80"), 0)
                    actionView.setTextColor(Color.parseColor("#052E16"))
                    actionView.setOnClickListener { HostRuntimeState.resolveActiveIntervention(pendingInt.id) }
                }
            }
            snap.mainScreenPausedManual -> {
                dotView.background = circle(Color.parseColor("#9CA3AF"))
                box.background = pillBg(Color.parseColor("#EC13161D"), Color.parseColor("#384152"))
                labelView.text = "Co-Pilot Paused"
                actionView.text = "Resume"
                actionView.background = pillBg(Color.parseColor("#F3F4F6"), 0)
                actionView.setTextColor(Color.parseColor("#0F1115"))
                actionView.setOnClickListener { HostRuntimeState.resumeMainScreenNow() }
            }
            snap.isTouchPreempted(now) -> {
                dotView.background = circle(Color.parseColor("#FBBF24"))
                box.background = pillBg(Color.parseColor("#EC1A1710"), Color.parseColor("#78350F"))
                labelView.text = "Yielded to your touch"
                actionView.text = "Resume"
                actionView.background = pillBg(Color.parseColor("#FBBF24"), 0)
                actionView.setTextColor(Color.parseColor("#111827"))
                actionView.setOnClickListener { HostRuntimeState.resumeMainScreenNow() }
            }
            else -> {
                dotView.background = circle(Color.parseColor("#4ADE80"))
                box.background = pillBg(Color.parseColor("#EC111815"), Color.parseColor("#166534"))
                labelView.text = "Co-Pilot · ${snap.mainDisplayActivity?.lastAction ?: "Guiding screen"}"
                actionView.text = "Pause"
                actionView.background = pillBg(Color.parseColor("#272C36"), Color.parseColor("#4B5563"))
                actionView.setTextColor(Color.parseColor("#F9FAFB"))
                actionView.setOnClickListener { HostRuntimeState.setMainScreenPaused(true) }
            }
        }
    }

    private fun circle(c: Int) = GradientDrawable().apply { shape = GradientDrawable.OVAL; setColor(c) }
    private fun pillBg(fill: Int, stroke: Int) = GradientDrawable().apply {
        shape = GradientDrawable.RECTANGLE; cornerRadius = dp(999).toFloat(); setColor(fill)
        if (stroke != 0) setStroke(dp(1), stroke)
    }
    private fun dp(v: Int): Int = (v * uiContext.resources.displayMetrics.density).toInt()

    companion object {
        const val EXTRA_PEEK_DISPLAY_ID = "com.styx.host.EXTRA_PEEK_DISPLAY_ID"
    }
}
