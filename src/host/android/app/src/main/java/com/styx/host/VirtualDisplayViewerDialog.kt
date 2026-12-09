package com.styx.host

import android.app.Activity
import android.app.Dialog
import android.graphics.Bitmap
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.text.TextUtils
import android.view.Gravity
import android.view.KeyEvent
import android.view.MotionEvent
import android.view.SurfaceHolder
import android.view.SurfaceView
import android.view.View
import android.view.ViewConfiguration
import android.view.Window
import android.view.WindowInsets
import android.view.WindowManager
import android.widget.Button
import android.widget.FrameLayout
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.TextView
import com.styx.host.vdisplay.VDisplayClient
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference
import kotlin.math.hypot
import kotlin.math.min

/**
 * Full-screen interactive virtual display viewer & manual intervention handoff sheet.
 * Uses zero-copy 60fps SurfaceFlinger direct rendering (VirtualDisplay.setSurface) + real-time
 * MotionEvent passthrough for Tier 2 managed displays, with automatic snapshot-stream fallback.
 */
class VirtualDisplayViewerDialog(
    private val activity: Activity,
    val displayId: Int,
    private val initialTitle: String,
    initialWidth: Int,
    initialHeight: Int,
) : Dialog(activity, android.R.style.Theme_DeviceDefault_NoActionBar) {

    private val worker = Executors.newSingleThreadExecutor()
    private val inputWorker = Executors.newSingleThreadExecutor()
    private val main = Handler(Looper.getMainLooper())
    private val running = AtomicBoolean(false)
    private val captureBusy = AtomicBoolean(false)
    private val liveSurfaceAttached = AtomicBoolean(false)
    private val moveFlushScheduled = AtomicBoolean(false)
    private val pendingMove = AtomicReference<MoveSample?>(null)

    private data class MoveSample(val downTime: Long, val x: Float, val y: Float)

    private var nativeWidth = initialWidth.coerceAtLeast(320)
    private var nativeHeight = initialHeight.coerceAtLeast(480)
    private var currentBitmap: Bitmap? = null

    private lateinit var subtitleView: TextView
    private lateinit var interventionBanner: LinearLayout
    private lateinit var interventionReasonView: TextView
    private lateinit var resolveButton: Button
    private lateinit var stage: FrameLayout
    private lateinit var liveSurfaceView: SurfaceView
    private lateinit var screenImage: ImageView
    private lateinit var emptyStateView: TextView

    private var downViewX = 0f
    private var downViewY = 0f
    private var downDisplayX = 0f
    private var downDisplayY = 0f
    private var downTimeMs = 0L
    private var streamDownUptimeMs = 0L
    private var trackingTouch = false
    private var surfaceReady = false

    private val frameTick = object : Runnable {
        override fun run() {
            if (!running.get() || liveSurfaceAttached.get()) return
            requestFrame()
            main.postDelayed(this, 260L)
        }
    }

    private val stateListener: (HostRuntimeState.Snapshot) -> Unit = { snap ->
        renderInterventionState(snap)
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        requestWindowFeature(Window.FEATURE_NO_TITLE)
        window?.apply {
            setLayout(WindowManager.LayoutParams.MATCH_PARENT, WindowManager.LayoutParams.MATCH_PARENT)
            statusBarColor = Color.parseColor("#0B0D12")
            navigationBarColor = Color.parseColor("#0B0D12")
        }

        val root = LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(Color.parseColor("#0B0D12"))
            setPadding(dp(16), dp(12), dp(16), dp(16))
        }
        root.setOnApplyWindowInsetsListener { v, insets ->
            val bars = insets.getInsets(WindowInsets.Type.systemBars())
            v.setPadding(bars.left + dp(16), bars.top + dp(10), bars.right + dp(16), bars.bottom + dp(14))
            insets
        }

        // Top bar
        val topBar = LinearLayout(context).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        val titleCol = LinearLayout(context).apply { orientation = LinearLayout.VERTICAL }
        titleCol.addView(TextView(context).apply {
            text = "Display $displayId · $initialTitle"
            textSize = 16.5f
            typeface = Typeface.create("sans-serif-medium", Typeface.BOLD)
            setTextColor(Color.parseColor("#F9FAFB"))
            maxLines = 1
            ellipsize = TextUtils.TruncateAt.END
        })
        subtitleView = TextView(context).apply {
            text = "${nativeWidth}×${nativeHeight} · Connecting live surface…"
            textSize = 12.5f
            setTextColor(Color.parseColor("#9CA3AF"))
            maxLines = 1
            ellipsize = TextUtils.TruncateAt.END
        }
        titleCol.addView(subtitleView)
        topBar.addView(titleCol, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
            marginEnd = dp(12)
        })
        val closeBtn = smallButton("Close", Color.parseColor("#1F2430"), Color.parseColor("#F3F4F6")) { dismiss() }
        topBar.addView(closeBtn)
        root.addView(topBar)

        // Conditional intervention banner
        interventionBanner = LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL
            background = boxBg(Color.parseColor("#2A1F0D"), Color.parseColor("#B45309"), dp(12))
            setPadding(dp(14), dp(10), dp(14), dp(10))
            visibility = View.GONE
        }
        interventionBanner.addView(TextView(context).apply {
            text = "MANUAL INTERVENTION REQUIRED"
            textSize = 11f
            typeface = Typeface.create("sans-serif-medium", Typeface.BOLD)
            setTextColor(Color.parseColor("#FBBF24"))
        })
        interventionReasonView = TextView(context).apply {
            textSize = 13.5f
            setTextColor(Color.parseColor("#FEF3C7"))
            setPadding(0, dp(3), 0, 0)
        }
        interventionBanner.addView(interventionReasonView)
        root.addView(interventionBanner, LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT,
        ).apply { topMargin = dp(10) })

        // Center interactive display viewport
        stage = FrameLayout(context).apply {
            background = boxBg(Color.parseColor("#12161F"), Color.parseColor("#242A36"), dp(14))
        }
        liveSurfaceView = SurfaceView(context).apply {
            visibility = View.VISIBLE
            setOnTouchListener { view, ev -> handleSurfaceTouch(view, ev) }
            holder.addCallback(object : SurfaceHolder.Callback {
                override fun surfaceCreated(holder: SurfaceHolder) {
                    surfaceReady = true
                    holder.setFixedSize(nativeWidth, nativeHeight)
                    if (running.get()) {
                        attachLiveSurface(holder)
                    }
                }

                override fun surfaceChanged(holder: SurfaceHolder, format: Int, width: Int, height: Int) {
                    // Aspect ratio is maintained by layoutSurfaceToAspect().
                }

                override fun surfaceDestroyed(holder: SurfaceHolder) {
                    surfaceReady = false
                    detachLiveSurfaceAsync()
                }
            })
        }
        screenImage = ImageView(context).apply {
            scaleType = ImageView.ScaleType.FIT_CENTER
            visibility = View.GONE
            setOnTouchListener { view, ev -> handleFallbackImageTouch(view, ev) }
        }
        emptyStateView = TextView(context).apply {
            text = "Connecting live display stream…"
            textSize = 13.5f
            setTextColor(Color.parseColor("#9CA3AF"))
            gravity = Gravity.CENTER
            setPadding(dp(24), dp(24), dp(24), dp(24))
        }
        stage.addView(liveSurfaceView, FrameLayout.LayoutParams(
            FrameLayout.LayoutParams.MATCH_PARENT,
            FrameLayout.LayoutParams.MATCH_PARENT,
            Gravity.CENTER,
        ))
        stage.addView(screenImage, FrameLayout.LayoutParams(
            FrameLayout.LayoutParams.MATCH_PARENT,
            FrameLayout.LayoutParams.MATCH_PARENT,
        ))
        stage.addView(emptyStateView, FrameLayout.LayoutParams(
            FrameLayout.LayoutParams.WRAP_CONTENT,
            FrameLayout.LayoutParams.WRAP_CONTENT,
            Gravity.CENTER,
        ))
        stage.addOnLayoutChangeListener { _, _, _, _, _, _, _, _, _ ->
            layoutSurfaceToAspect()
        }
        root.addView(stage, LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            0,
            1f,
        ).apply {
            topMargin = dp(12)
            bottomMargin = dp(12)
        })

        // Navigation bar: Back / Home / Recents / Refresh
        val navRow = LinearLayout(context).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER
        }
        val navItems = listOf(
            "Back" to KeyEvent.KEYCODE_BACK,
            "Home" to KeyEvent.KEYCODE_HOME,
            "Recents" to KeyEvent.KEYCODE_APP_SWITCH,
        )
        for ((idx, pair) in navItems.withIndex()) {
            val btn = smallButton(pair.first, Color.parseColor("#181C26"), Color.parseColor("#E5E7EB")) {
                sendNavKey(pair.first, pair.second)
            }
            navRow.addView(btn, LinearLayout.LayoutParams(0, dp(42), 1f).apply {
                if (idx > 0) marginStart = dp(8)
            })
        }
        val refreshBtn = smallButton("Re-sync", Color.parseColor("#181C26"), Color.parseColor("#9CA3AF")) {
            if (surfaceReady && !liveSurfaceAttached.get()) {
                attachLiveSurface(liveSurfaceView.holder)
            } else if (!liveSurfaceAttached.get()) {
                requestFrame()
            } else {
                // Re-apply layout and fixed size if display rotated.
                liveSurfaceView.holder.setFixedSize(nativeWidth, nativeHeight)
                layoutSurfaceToAspect()
            }
        }
        navRow.addView(refreshBtn, LinearLayout.LayoutParams(0, dp(42), 1f).apply { marginStart = dp(8) })
        root.addView(navRow)

        // Resolve CTA button (visible whenever an intervention is pending)
        resolveButton = Button(context).apply {
            text = "Mark Done & Resume Agent"
            isAllCaps = false
            textSize = 15f
            typeface = Typeface.create("sans-serif-medium", Typeface.BOLD)
            setTextColor(Color.parseColor("#052E16"))
            background = boxBg(Color.parseColor("#4ADE80"), 0, dp(12))
            stateListAnimator = null
            visibility = View.GONE
            setOnClickListener {
                HostRuntimeState.resolveActiveIntervention()
                dismiss()
            }
        }
        root.addView(resolveButton, LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            dp(48),
        ).apply { topMargin = dp(10) })

        setContentView(root)
    }

    override fun onStart() {
        super.onStart()
        running.set(true)
        HostRuntimeState.addListener(notifyImmediately = true, stateListener)
        layoutSurfaceToAspect()
        if (surfaceReady) {
            attachLiveSurface(liveSurfaceView.holder)
        }
    }

    override fun onStop() {
        running.set(false)
        main.removeCallbacksAndMessages(null)
        HostRuntimeState.removeListener(stateListener)
        detachLiveSurfaceAsync()
        super.onStop()
    }

    override fun dismiss() {
        running.set(false)
        main.removeCallbacksAndMessages(null)
        if (liveSurfaceAttached.compareAndSet(true, false)) {
            runCatching {
                worker.execute { runCatching { VDisplayClient.detachSurface(displayId) } }
            }
        }
        super.dismiss()
        worker.shutdown()
        inputWorker.shutdown()
    }

    private fun layoutSurfaceToAspect() {
        val sw = stage.width - stage.paddingLeft - stage.paddingRight
        val sh = stage.height - stage.paddingTop - stage.paddingBottom
        if (sw <= 1 || sh <= 1 || nativeWidth <= 0 || nativeHeight <= 0) return
        val scale = min(sw.toFloat() / nativeWidth.toFloat(), sh.toFloat() / nativeHeight.toFloat())
        val tw = (nativeWidth * scale).toInt().coerceAtLeast(1)
        val th = (nativeHeight * scale).toInt().coerceAtLeast(1)
        val lp = liveSurfaceView.layoutParams as? FrameLayout.LayoutParams
        if (lp == null || lp.width != tw || lp.height != th) {
            liveSurfaceView.layoutParams = FrameLayout.LayoutParams(tw, th, Gravity.CENTER)
        }
    }

    private fun attachLiveSurface(holder: SurfaceHolder) {
        val surface = holder.surface
        if (surface == null || !surface.isValid) {
            enableSnapshotFallback()
            return
        }
        worker.execute {
            if (!running.get()) return@execute
            if (!VDisplayClient.isManagedDisplay(displayId)) {
                main.post { enableSnapshotFallback() }
                return@execute
            }
            val res = VDisplayClient.attachSurface(displayId, surface)
            if (res.optBoolean("ok", false) && res.optBoolean("attached", false)) {
                val w = res.optInt("width", nativeWidth).coerceAtLeast(320)
                val h = res.optInt("height", nativeHeight).coerceAtLeast(480)
                liveSurfaceAttached.set(true)
                main.post {
                    if (!running.get()) return@post
                    nativeWidth = w
                    nativeHeight = h
                    liveSurfaceView.holder.setFixedSize(w, h)
                    liveSurfaceView.visibility = View.VISIBLE
                    screenImage.visibility = View.GONE
                    emptyStateView.visibility = View.GONE
                    layoutSurfaceToAspect()
                    subtitleView.text = "${nativeWidth}×${nativeHeight} · 60fps zero-copy live"
                }
            } else {
                main.post { enableSnapshotFallback() }
            }
        }
    }

    private fun detachLiveSurfaceAsync() {
        if (liveSurfaceAttached.compareAndSet(true, false)) {
            runCatching {
                worker.execute { runCatching { VDisplayClient.detachSurface(displayId) } }
            }
        }
    }

    private fun enableSnapshotFallback() {
        if (!running.get() || liveSurfaceAttached.get()) return
        liveSurfaceView.visibility = View.GONE
        screenImage.visibility = View.VISIBLE
        subtitleView.text = "${nativeWidth}×${nativeHeight} · Snapshot preview"
        main.removeCallbacks(frameTick)
        main.post(frameTick)
    }

    private fun renderInterventionState(snap: HostRuntimeState.Snapshot) {
        val pending = snap.activeIntervention?.takeIf { it.status == "pending" }
        if (pending != null) {
            val prefix = if (pending.displayId == displayId) "" else "[Display ${pending.displayId}] "
            interventionReasonView.text = "$prefix${pending.reason}"
            interventionBanner.visibility = View.VISIBLE
            resolveButton.visibility = View.VISIBLE
        } else {
            interventionBanner.visibility = View.GONE
            resolveButton.visibility = View.GONE
        }
    }

    private fun requestFrame() {
        if (!running.get() || liveSurfaceAttached.get() || !captureBusy.compareAndSet(false, true)) return
        worker.execute {
            try {
                val svc = StyxAccessibilityService.instance
                if (svc == null) {
                    main.post {
                        if (running.get()) {
                            emptyStateView.text = "Enable Styx Android Control in Accessibility to view virtual displays."
                            emptyStateView.visibility = View.VISIBLE
                        }
                    }
                    return@execute
                }
                val (bmp, size, err) = svc.capturePreviewFrame(displayId, 960)
                main.post {
                    if (!running.get() || liveSurfaceAttached.get()) {
                        bmp?.recycle()
                        return@post
                    }
                    if (size != null && size.x > 0 && size.y > 0) {
                        nativeWidth = size.x
                        nativeHeight = size.y
                    }
                    if (bmp != null) {
                        val old = currentBitmap
                        currentBitmap = bmp
                        screenImage.setImageBitmap(bmp)
                        emptyStateView.visibility = View.GONE
                        subtitleView.text = "${nativeWidth}×${nativeHeight} · Snapshot preview"
                        if (old != null && old !== bmp) old.recycle()
                    } else if (currentBitmap == null) {
                        emptyStateView.text = err ?: "Waiting for display surface…"
                        emptyStateView.visibility = View.VISIBLE
                    }
                }
            } finally {
                captureBusy.set(false)
            }
        }
    }

    private fun mapSurfaceTouch(view: View, vx: Float, vy: Float): Pair<Float, Float>? {
        val vw = view.width.toFloat()
        val vh = view.height.toFloat()
        if (vw <= 1f || vh <= 1f) return null
        val dx = ((vx / vw) * nativeWidth.toFloat()).coerceIn(0f, (nativeWidth - 1).toFloat())
        val dy = ((vy / vh) * nativeHeight.toFloat()).coerceIn(0f, (nativeHeight - 1).toFloat())
        return dx to dy
    }

    private fun handleSurfaceTouch(view: View, event: MotionEvent): Boolean {
        val mapped = mapSurfaceTouch(view, event.x, event.y) ?: return false
        val (dx, dy) = mapped
        when (event.actionMasked) {
            MotionEvent.ACTION_DOWN -> {
                trackingTouch = true
                streamDownUptimeMs = SystemClock.uptimeMillis()
                pendingMove.set(null)
                val downTs = streamDownUptimeMs
                inputWorker.execute {
                    VDisplayClient.injectMotionEvent(displayId, downTs, downTs, MotionEvent.ACTION_DOWN, dx, dy)
                }
                return true
            }
            MotionEvent.ACTION_MOVE -> {
                if (!trackingTouch) return false
                pendingMove.set(MoveSample(streamDownUptimeMs, dx, dy))
                if (moveFlushScheduled.compareAndSet(false, true)) {
                    inputWorker.execute {
                        try {
                            val sample = pendingMove.getAndSet(null)
                            if (sample != null) {
                                VDisplayClient.injectMotionEvent(
                                    displayId,
                                    sample.downTime,
                                    SystemClock.uptimeMillis(),
                                    MotionEvent.ACTION_MOVE,
                                    sample.x,
                                    sample.y,
                                )
                            }
                        } finally {
                            moveFlushScheduled.set(false)
                            if (pendingMove.get() != null && moveFlushScheduled.compareAndSet(false, true)) {
                                inputWorker.execute {
                                    try {
                                        val tail = pendingMove.getAndSet(null)
                                        if (tail != null) {
                                            VDisplayClient.injectMotionEvent(
                                                displayId,
                                                tail.downTime,
                                                SystemClock.uptimeMillis(),
                                                MotionEvent.ACTION_MOVE,
                                                tail.x,
                                                tail.y,
                                            )
                                        }
                                    } finally {
                                        moveFlushScheduled.set(false)
                                    }
                                }
                            }
                        }
                    }
                }
                return true
            }
            MotionEvent.ACTION_UP, MotionEvent.ACTION_CANCEL -> {
                if (!trackingTouch) return false
                trackingTouch = false
                val action = event.actionMasked
                val downTs = streamDownUptimeMs
                pendingMove.set(null)
                inputWorker.execute {
                    VDisplayClient.injectMotionEvent(displayId, downTs, SystemClock.uptimeMillis(), action, dx, dy)
                }
                return true
            }
        }
        return trackingTouch
    }

    private fun mapImageTouchToDisplay(view: View, vx: Float, vy: Float, clampOutside: Boolean): Pair<Float, Float>? {
        val vw = view.width.toFloat()
        val vh = view.height.toFloat()
        if (vw <= 1f || vh <= 1f) return null
        val scale = min(vw / nativeWidth.toFloat(), vh / nativeHeight.toFloat())
        val drawnW = nativeWidth * scale
        val drawnH = nativeHeight * scale
        val offX = (vw - drawnW) * 0.5f
        val offY = (vh - drawnH) * 0.5f
        if (!clampOutside && (vx < offX || vx > offX + drawnW || vy < offY || vy > offY + drawnH)) {
            return null
        }
        val dx = ((vx - offX) / scale).coerceIn(0f, (nativeWidth - 1).toFloat())
        val dy = ((vy - offY) / scale).coerceIn(0f, (nativeHeight - 1).toFloat())
        return dx to dy
    }

    private fun handleFallbackImageTouch(view: View, event: MotionEvent): Boolean {
        when (event.actionMasked) {
            MotionEvent.ACTION_DOWN -> {
                val mapped = mapImageTouchToDisplay(view, event.x, event.y, clampOutside = false) ?: return false
                trackingTouch = true
                downViewX = event.x
                downViewY = event.y
                downDisplayX = mapped.first
                downDisplayY = mapped.second
                downTimeMs = SystemClock.elapsedRealtime()
                return true
            }
            MotionEvent.ACTION_UP -> {
                if (!trackingTouch) return false
                trackingTouch = false
                val end = mapImageTouchToDisplay(view, event.x, event.y, clampOutside = true) ?: return false
                val slop = ViewConfiguration.get(context).scaledTouchSlop.toFloat()
                val movedView = hypot((event.x - downViewX).toDouble(), (event.y - downViewY).toDouble())
                val isSwipe = movedView >= slop
                val sx = downDisplayX
                val sy = downDisplayY
                val ex = if (isSwipe) end.first else sx
                val ey = if (isSwipe) end.second else sy
                val dur = if (isSwipe) {
                    (SystemClock.elapsedRealtime() - downTimeMs).coerceIn(140L, 1100L)
                } else {
                    55L
                }
                inputWorker.execute {
                    StyxAccessibilityService.instance?.injectViewerGesture(displayId, sx, sy, ex, ey, dur)
                    main.postDelayed({ requestFrame() }, 90L)
                    main.postDelayed({ requestFrame() }, 280L)
                }
                return true
            }
            MotionEvent.ACTION_CANCEL -> {
                trackingTouch = false
                return false
            }
        }
        return trackingTouch
    }

    private fun sendNavKey(label: String, keyCode: Int) {
        inputWorker.execute {
            val ok = StyxAccessibilityService.instance?.injectViewerNav(displayId, keyCode) == true
            main.post {
                if (running.get() && !liveSurfaceAttached.get()) {
                    subtitleView.text = if (ok) "${nativeWidth}×${nativeHeight} · Sent $label"
                    else "${nativeWidth}×${nativeHeight} · $label requires Tier 2 vdisplay-helper"
                }
            }
            if (!liveSurfaceAttached.get()) {
                main.postDelayed({ requestFrame() }, 120L)
            }
        }
    }

    private fun smallButton(label: String, bg: Int, fg: Int, onClick: () -> Unit) = Button(context).apply {
        text = label
        isAllCaps = false
        textSize = 13f
        typeface = Typeface.create("sans-serif-medium", Typeface.BOLD)
        setTextColor(fg)
        background = boxBg(bg, Color.parseColor("#2E3646"), dp(10))
        stateListAnimator = null
        minHeight = 0
        minimumHeight = 0
        minWidth = 0
        minimumWidth = 0
        setPadding(dp(12), dp(6), dp(12), dp(6))
        setOnClickListener { onClick() }
    }

    private fun boxBg(fill: Int, stroke: Int, radiusPx: Int) = GradientDrawable().apply {
        shape = GradientDrawable.RECTANGLE
        cornerRadius = radiusPx.toFloat()
        setColor(fill)
        if (stroke != 0) setStroke(dp(1), stroke)
    }

    private fun dp(v: Int): Int = (v * context.resources.displayMetrics.density).toInt()
}
