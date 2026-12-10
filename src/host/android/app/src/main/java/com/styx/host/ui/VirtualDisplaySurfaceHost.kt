package com.styx.host.ui

import android.content.Context
import android.graphics.Bitmap
import android.graphics.Color
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.view.Gravity
import android.view.MotionEvent
import android.view.SurfaceHolder
import android.view.SurfaceView
import android.view.View
import android.view.ViewConfiguration
import android.widget.FrameLayout
import android.widget.ImageView
import com.styx.host.StyxAccessibilityService
import com.styx.host.vdisplay.VDisplayClient
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import kotlin.math.hypot
import kotlin.math.min

/** Chrome-less 60fps zero-copy SurfaceView host + coalesced MotionEvent passthrough. */
class VirtualDisplaySurfaceHost(context: Context) : FrameLayout(context) {
    enum class StreamMode { IDLE, CONNECTING, LIVE_60FPS, SNAPSHOT, ERROR }
    data class StreamStatus(
        val displayId: Int = -1,
        val mode: StreamMode = StreamMode.IDLE,
        val width: Int = 1080,
        val height: Int = 2340,
        val message: String? = null,
    )

    private val worker = Executors.newSingleThreadExecutor()
    private val inputWorker = Executors.newSingleThreadExecutor()
    private val main = Handler(Looper.getMainLooper())
    private val active = AtomicBoolean(false)
    private val captureBusy = AtomicBoolean(false)
    private val liveSurfaceAttached = AtomicBoolean(false)
    private val moveFlushScheduled = AtomicBoolean(false)
    private val attachingDisplayId = AtomicInteger(-1)
    private val pendingMove = AtomicReference<MoveSample?>(null)
    private data class MoveSample(val displayId: Int, val downTime: Long, val x: Float, val y: Float)

    @Volatile private var boundDisplayId = -1
    @Volatile private var attachedDisplayId = -1
    private var nativeWidth = 1080
    private var nativeHeight = 2340
    private var currentBitmap: Bitmap? = null
    private var surfaceReady = false
    private var trackingTouch = false
    private var downViewX = 0f
    private var downViewY = 0f
    private var downDisplayX = 0f
    private var downDisplayY = 0f
    private var downTimeMs = 0L
    private var streamDownUptimeMs = 0L

    var onStatusChanged: ((StreamStatus) -> Unit)? = null
    private val liveSurfaceView: SurfaceView
    private val screenImage: ImageView

    private val frameTick = object : Runnable {
        override fun run() {
            if (!active.get() || boundDisplayId <= 0 || liveSurfaceAttached.get()) return
            requestFrame()
            main.postDelayed(this, 260L)
        }
    }

    init {
        setBackgroundColor(Color.parseColor("#0A0C10"))
        liveSurfaceView = SurfaceView(context).apply {
            visibility = View.GONE
            setOnTouchListener { view, ev -> handleSurfaceTouch(view, ev) }
            holder.addCallback(object : SurfaceHolder.Callback {
                override fun surfaceCreated(holder: SurfaceHolder) {
                    surfaceReady = true
                    holder.setFixedSize(nativeWidth, nativeHeight)
                    if (active.get() && boundDisplayId > 0) attachLiveSurface(boundDisplayId, holder)
                }
                override fun surfaceChanged(holder: SurfaceHolder, format: Int, width: Int, height: Int) = Unit
                override fun surfaceDestroyed(holder: SurfaceHolder) {
                    surfaceReady = false
                    detachCurrentSurfaceAsync()
                }
            })
        }
        screenImage = ImageView(context).apply {
            scaleType = ImageView.ScaleType.FIT_CENTER
            visibility = View.GONE
            setOnTouchListener { view, ev -> handleFallbackImageTouch(view, ev) }
        }
        addView(liveSurfaceView, LayoutParams(LayoutParams.MATCH_PARENT, LayoutParams.MATCH_PARENT, Gravity.CENTER))
        addView(screenImage, LayoutParams(LayoutParams.MATCH_PARENT, LayoutParams.MATCH_PARENT))
        addOnLayoutChangeListener { _, _, _, _, _, _, _, _, _ -> layoutSurfaceToAspect() }
    }

    fun syncBinding(displayId: Int, width: Int, height: Int, isActive: Boolean) {
        if (displayId <= 0) { setIdle(); return }
        val prevActive = active.getAndSet(isActive)
        val changed = boundDisplayId != displayId
        val nextW = width.coerceAtLeast(320)
        val nextH = height.coerceAtLeast(480)
        val sizeChanged = nativeWidth != nextW || nativeHeight != nextH

        if (changed) {
            main.removeCallbacks(frameTick)
            detachCurrentSurfaceAsync()
            currentBitmap?.recycle()
            currentBitmap = null
            screenImage.setImageDrawable(null)
        }
        boundDisplayId = displayId
        nativeWidth = nextW
        nativeHeight = nextH

        if (!isActive) {
            if (prevActive || liveSurfaceAttached.get()) {
                main.removeCallbacks(frameTick)
                detachCurrentSurfaceAsync()
            }
            return
        }

        val alreadyLive = !changed && liveSurfaceAttached.get() && attachedDisplayId == displayId
        val alreadyAttaching = !changed && attachingDisplayId.get() == displayId
        if (liveSurfaceView.visibility != View.VISIBLE && screenImage.visibility != View.VISIBLE) {
            liveSurfaceView.visibility = View.VISIBLE
        } else if (changed) {
            screenImage.visibility = View.GONE
            liveSurfaceView.visibility = View.VISIBLE
        }
        if (sizeChanged || changed) {
            if (surfaceReady) liveSurfaceView.holder.setFixedSize(nativeWidth, nativeHeight)
            layoutSurfaceToAspect()
        }
        if (alreadyLive) {
            emitStatus(StreamMode.LIVE_60FPS)
        } else if (!alreadyAttaching) {
            emitStatus(StreamMode.CONNECTING)
            if (surfaceReady) attachLiveSurface(displayId, liveSurfaceView.holder)
        }
    }

    fun resync() {
        val id = boundDisplayId
        if (id <= 0 || !active.get()) return
        if (surfaceReady && !liveSurfaceAttached.get()) {
            attachLiveSurface(id, liveSurfaceView.holder)
        } else if (!liveSurfaceAttached.get()) {
            requestFrame()
        } else {
            liveSurfaceView.holder.setFixedSize(nativeWidth, nativeHeight)
            layoutSurfaceToAspect()
        }
    }

    fun sendNavKey(keyCode: Int) {
        val id = boundDisplayId
        if (id <= 0) return
        inputWorker.execute {
            StyxAccessibilityService.instance?.injectViewerNav(id, keyCode)
            if (!liveSurfaceAttached.get()) main.postDelayed({ requestFrame() }, 120L)
        }
    }

    fun sendText(text: String, submit: Boolean, onResult: (Boolean) -> Unit) {
        val id = boundDisplayId
        if (id <= 0) { onResult(false); return }
        inputWorker.execute {
            val svc = StyxAccessibilityService.instance
            val ok = if (svc != null) {
                svc.injectViewerText(id, text, submit)
            } else {
                val r = VDisplayClient.injectText(id, text).optBoolean("ok", false)
                if (r && submit) VDisplayClient.injectKey(id, android.view.KeyEvent.KEYCODE_ENTER)
                r
            }
            main.post { onResult(ok) }
            if (!liveSurfaceAttached.get()) main.postDelayed({ requestFrame() }, 120L)
        }
    }

    fun setIdle() {
        active.set(false)
        main.removeCallbacks(frameTick)
        detachCurrentSurfaceAsync()
        boundDisplayId = -1
        currentBitmap?.recycle(); currentBitmap = null
        screenImage.setImageDrawable(null)
        liveSurfaceView.visibility = View.GONE
        screenImage.visibility = View.GONE
        emitStatus(StreamMode.IDLE)
    }

    fun release() {
        active.set(false)
        main.removeCallbacksAndMessages(null)
        detachCurrentSurfaceAsync()
        currentBitmap?.recycle(); currentBitmap = null
        worker.shutdown()
        inputWorker.shutdown()
    }

    private fun emitStatus(mode: StreamMode, message: String? = null) {
        onStatusChanged?.invoke(StreamStatus(boundDisplayId, mode, nativeWidth, nativeHeight, message))
    }

    private fun layoutSurfaceToAspect() {
        val sw = width - paddingLeft - paddingRight
        val sh = height - paddingTop - paddingBottom
        if (sw <= 1 || sh <= 1 || nativeWidth <= 0 || nativeHeight <= 0) return
        val scale = min(sw.toFloat() / nativeWidth.toFloat(), sh.toFloat() / nativeHeight.toFloat())
        val tw = (nativeWidth * scale).toInt().coerceAtLeast(1)
        val th = (nativeHeight * scale).toInt().coerceAtLeast(1)
        val lp = liveSurfaceView.layoutParams as? LayoutParams
        if (lp == null || lp.width != tw || lp.height != th) {
            liveSurfaceView.layoutParams = LayoutParams(tw, th, Gravity.CENTER)
        }
    }

    private fun attachLiveSurface(targetDisplayId: Int, holder: SurfaceHolder) {
        if (liveSurfaceAttached.get() && attachedDisplayId == targetDisplayId) return
        if (!attachingDisplayId.compareAndSet(-1, targetDisplayId)) {
            if (attachingDisplayId.get() == targetDisplayId) return
            attachingDisplayId.set(targetDisplayId)
        }
        val surface = holder.surface
        if (surface == null || !surface.isValid) {
            attachingDisplayId.compareAndSet(targetDisplayId, -1)
            enableSnapshotFallback(targetDisplayId)
            return
        }
        worker.execute {
            try {
                if (!active.get() || boundDisplayId != targetDisplayId) return@execute
                if (liveSurfaceAttached.get() && attachedDisplayId == targetDisplayId) return@execute
                if (!VDisplayClient.isManagedDisplay(targetDisplayId)) {
                    main.post { enableSnapshotFallback(targetDisplayId) }
                    return@execute
                }
                val res = VDisplayClient.attachSurface(targetDisplayId, surface)
                if (res.optBoolean("ok", false) && res.optBoolean("attached", false)) {
                    val w = res.optInt("width", nativeWidth).coerceAtLeast(320)
                    val h = res.optInt("height", nativeHeight).coerceAtLeast(480)
                    attachedDisplayId = targetDisplayId
                    liveSurfaceAttached.set(true)
                    main.post {
                        if (!active.get() || boundDisplayId != targetDisplayId) {
                            detachCurrentSurfaceAsync()
                            return@post
                        }
                        nativeWidth = w; nativeHeight = h
                        liveSurfaceView.holder.setFixedSize(w, h)
                        liveSurfaceView.visibility = View.VISIBLE
                        screenImage.visibility = View.GONE
                        layoutSurfaceToAspect()
                        emitStatus(StreamMode.LIVE_60FPS)
                    }
                } else {
                    main.post { enableSnapshotFallback(targetDisplayId) }
                }
            } finally {
                attachingDisplayId.compareAndSet(targetDisplayId, -1)
            }
        }
    }

    private fun detachCurrentSurfaceAsync() {
        attachingDisplayId.set(-1)
        val idToDetach = attachedDisplayId
        if (liveSurfaceAttached.compareAndSet(true, false) && idToDetach > 0) {
            attachedDisplayId = -1
            runCatching { worker.execute { runCatching { VDisplayClient.detachSurface(idToDetach) } } }
        }
    }

    private fun enableSnapshotFallback(targetDisplayId: Int) {
        if (!active.get() || boundDisplayId != targetDisplayId || liveSurfaceAttached.get()) return
        liveSurfaceView.visibility = View.GONE
        screenImage.visibility = View.VISIBLE
        emitStatus(StreamMode.SNAPSHOT)
        main.removeCallbacks(frameTick)
        main.post(frameTick)
    }

    private fun requestFrame() {
        val targetDisplayId = boundDisplayId
        if (!active.get() || targetDisplayId <= 0 || liveSurfaceAttached.get() || !captureBusy.compareAndSet(false, true)) return
        worker.execute {
            try {
                val svc = StyxAccessibilityService.instance
                if (svc == null) {
                    main.post { if (active.get() && boundDisplayId == targetDisplayId) emitStatus(StreamMode.ERROR, "Enable Accessibility for preview") }
                    return@execute
                }
                val (bmp, size, err) = svc.capturePreviewFrame(targetDisplayId, 960)
                main.post {
                    if (!active.get() || boundDisplayId != targetDisplayId || liveSurfaceAttached.get()) {
                        bmp?.recycle(); return@post
                    }
                    if (size != null && size.x > 0 && size.y > 0) { nativeWidth = size.x; nativeHeight = size.y }
                    if (bmp != null) {
                        val old = currentBitmap; currentBitmap = bmp
                        screenImage.setImageBitmap(bmp)
                        emitStatus(StreamMode.SNAPSHOT)
                        if (old != null && old !== bmp) old.recycle()
                    } else if (currentBitmap == null) {
                        emitStatus(StreamMode.ERROR, err ?: "Waiting for rendered frame…")
                    }
                }
            } finally { captureBusy.set(false) }
        }
    }

    private fun mapSurfaceTouch(view: View, vx: Float, vy: Float): Pair<Float, Float>? {
        val vw = view.width.toFloat(); val vh = view.height.toFloat()
        if (vw <= 1f || vh <= 1f) return null
        return ((vx / vw) * nativeWidth.toFloat()).coerceIn(0f, (nativeWidth - 1).toFloat()) to
            ((vy / vh) * nativeHeight.toFloat()).coerceIn(0f, (nativeHeight - 1).toFloat())
    }

    private fun handleSurfaceTouch(view: View, event: MotionEvent): Boolean {
        val targetDisplayId = boundDisplayId
        if (targetDisplayId <= 0) return false
        val (dx, dy) = mapSurfaceTouch(view, event.x, event.y) ?: return false
        when (event.actionMasked) {
            MotionEvent.ACTION_DOWN -> {
                parent?.requestDisallowInterceptTouchEvent(true)
                trackingTouch = true
                streamDownUptimeMs = SystemClock.uptimeMillis()
                pendingMove.set(null)
                val downTs = streamDownUptimeMs
                inputWorker.execute { VDisplayClient.injectMotionEvent(targetDisplayId, downTs, downTs, MotionEvent.ACTION_DOWN, dx, dy) }
                return true
            }
            MotionEvent.ACTION_MOVE -> {
                if (!trackingTouch) return false
                pendingMove.set(MoveSample(targetDisplayId, streamDownUptimeMs, dx, dy))
                if (moveFlushScheduled.compareAndSet(false, true)) {
                    inputWorker.execute {
                        try {
                            pendingMove.getAndSet(null)?.let { s ->
                                VDisplayClient.injectMotionEvent(s.displayId, s.downTime, SystemClock.uptimeMillis(), MotionEvent.ACTION_MOVE, s.x, s.y)
                            }
                        } finally {
                            moveFlushScheduled.set(false)
                            if (pendingMove.get() != null && moveFlushScheduled.compareAndSet(false, true)) {
                                inputWorker.execute {
                                    try {
                                        pendingMove.getAndSet(null)?.let { t ->
                                            VDisplayClient.injectMotionEvent(t.displayId, t.downTime, SystemClock.uptimeMillis(), MotionEvent.ACTION_MOVE, t.x, t.y)
                                        }
                                    } finally { moveFlushScheduled.set(false) }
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
                parent?.requestDisallowInterceptTouchEvent(false)
                val action = event.actionMasked
                val downTs = streamDownUptimeMs
                pendingMove.set(null)
                inputWorker.execute { VDisplayClient.injectMotionEvent(targetDisplayId, downTs, SystemClock.uptimeMillis(), action, dx, dy) }
                return true
            }
        }
        return trackingTouch
    }

    private fun mapImageTouchToDisplay(view: View, vx: Float, vy: Float, clampOutside: Boolean): Pair<Float, Float>? {
        val vw = view.width.toFloat(); val vh = view.height.toFloat()
        if (vw <= 1f || vh <= 1f) return null
        val scale = min(vw / nativeWidth.toFloat(), vh / nativeHeight.toFloat())
        val drawnW = nativeWidth * scale; val drawnH = nativeHeight * scale
        val offX = (vw - drawnW) * 0.5f; val offY = (vh - drawnH) * 0.5f
        if (!clampOutside && (vx < offX || vx > offX + drawnW || vy < offY || vy > offY + drawnH)) return null
        return ((vx - offX) / scale).coerceIn(0f, (nativeWidth - 1).toFloat()) to
            ((vy - offY) / scale).coerceIn(0f, (nativeHeight - 1).toFloat())
    }

    private fun handleFallbackImageTouch(view: View, event: MotionEvent): Boolean {
        val targetDisplayId = boundDisplayId
        if (targetDisplayId <= 0) return false
        when (event.actionMasked) {
            MotionEvent.ACTION_DOWN -> {
                val mapped = mapImageTouchToDisplay(view, event.x, event.y, clampOutside = false) ?: return false
                trackingTouch = true; downViewX = event.x; downViewY = event.y
                downDisplayX = mapped.first; downDisplayY = mapped.second
                downTimeMs = SystemClock.elapsedRealtime()
                return true
            }
            MotionEvent.ACTION_UP -> {
                if (!trackingTouch) return false
                trackingTouch = false
                val end = mapImageTouchToDisplay(view, event.x, event.y, clampOutside = true) ?: return false
                val slop = ViewConfiguration.get(context).scaledTouchSlop.toFloat()
                val isSwipe = hypot((event.x - downViewX).toDouble(), (event.y - downViewY).toDouble()) >= slop
                val sx = downDisplayX; val sy = downDisplayY
                val ex = if (isSwipe) end.first else sx; val ey = if (isSwipe) end.second else sy
                val dur = if (isSwipe) (SystemClock.elapsedRealtime() - downTimeMs).coerceIn(140L, 1100L) else 55L
                inputWorker.execute {
                    StyxAccessibilityService.instance?.injectViewerGesture(targetDisplayId, sx, sy, ex, ey, dur)
                    main.postDelayed({ requestFrame() }, 90L)
                    main.postDelayed({ requestFrame() }, 280L)
                }
                return true
            }
            MotionEvent.ACTION_CANCEL -> { trackingTouch = false; return false }
        }
        return trackingTouch
    }
}
