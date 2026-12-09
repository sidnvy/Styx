package com.styx.host

import android.content.Context
import android.graphics.Bitmap
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.text.InputType
import android.text.TextUtils
import android.view.inputmethod.EditorInfo
import android.view.inputmethod.InputMethodManager
import android.widget.EditText
import android.view.Gravity
import android.view.KeyEvent
import android.view.MotionEvent
import android.view.SurfaceHolder
import android.view.SurfaceView
import android.view.View
import android.view.ViewConfiguration
import android.widget.Button
import android.widget.FrameLayout
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.TextView
import com.styx.host.vdisplay.VDisplayClient
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import kotlin.math.hypot
import kotlin.math.min

/**
 * Reusable embeddable 60fps zero-copy virtual display viewport (SurfaceFlinger direct rendering
 * via VirtualDisplay.setSurface) + real-time coalesced MotionEvent passthrough, with automatic
 * snapshot-stream fallback for non-Tier-2 displays.
 */
class VirtualDisplayCanvasView(
    context: Context,
    private val ui: UiTheme,
) : LinearLayout(context) {

    private val worker = Executors.newSingleThreadExecutor()
    private val inputWorker = Executors.newSingleThreadExecutor()
    private val main = Handler(Looper.getMainLooper())
    private val active = AtomicBoolean(false)
    private val captureBusy = AtomicBoolean(false)
    private val liveSurfaceAttached = AtomicBoolean(false)
    private val moveFlushScheduled = AtomicBoolean(false)
    private val pendingMove = AtomicReference<MoveSample?>(null)

    private data class MoveSample(val displayId: Int, val downTime: Long, val x: Float, val y: Float)

    @Volatile private var boundDisplayId: Int = -1
    @Volatile private var attachedDisplayId: Int = -1
    private val attachingDisplayId = AtomicInteger(-1)
    private var boundTitle: String = "Virtual Display"
    private var nativeWidth: Int = 1080
    private var nativeHeight: Int = 2340
    private var currentBitmap: Bitmap? = null

    private var surfaceReady = false
    private var trackingTouch = false
    private var downViewX = 0f
    private var downViewY = 0f
    private var downDisplayX = 0f
    private var downDisplayY = 0f
    private var downTimeMs = 0L
    private var streamDownUptimeMs = 0L

    private val titleView: TextView
    private val subtitleView: TextView
    private val backActionBtn: Button
    private val interventionBanner: LinearLayout
    private val interventionReasonView: TextView
    private val resolveButton: Button
    private val stage: FrameLayout
    private val liveSurfaceView: SurfaceView
    private val screenImage: ImageView
    private val emptyStateContainer: LinearLayout
    private val emptyTitleView: TextView
    private val emptyDetailView: TextView
    private val inputBar: LinearLayout
    private val textInput: EditText
    private val navRow: LinearLayout
    private lateinit var typeToggleBtn: Button
    private var inputBarVisible = false

    private var onBackAction: (() -> Unit)? = null
    private var onResolvedCallback: (() -> Unit)? = null

    private val frameTick = object : Runnable {
        override fun run() {
            if (!active.get() || boundDisplayId <= 0 || liveSurfaceAttached.get()) return
            requestFrame()
            main.postDelayed(this, 260L)
        }
    }

    init {
        orientation = VERTICAL
        setBackgroundColor(Color.parseColor("#0B0D12"))
        setPadding(dp(14), dp(10), dp(14), dp(12))

        // Top bar
        val topBar = LinearLayout(context).apply {
            orientation = HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        val titleCol = LinearLayout(context).apply { orientation = VERTICAL }
        titleView = TextView(context).apply {
            text = "Virtual Glass Window"
            textSize = 15.5f
            typeface = Typeface.create("sans-serif-medium", Typeface.BOLD)
            setTextColor(Color.parseColor("#F9FAFB"))
            maxLines = 1
            ellipsize = TextUtils.TruncateAt.END
        }
        subtitleView = TextView(context).apply {
            text = "Zero-copy 60fps stage ready"
            textSize = 12f
            setTextColor(Color.parseColor("#9CA3AF"))
            maxLines = 1
            ellipsize = TextUtils.TruncateAt.END
        }
        titleCol.addView(titleView)
        titleCol.addView(subtitleView)
        topBar.addView(titleCol, LayoutParams(0, LayoutParams.WRAP_CONTENT, 1f).apply { marginEnd = dp(10) })

        backActionBtn = smallButton("Console", Color.parseColor("#1F2430"), Color.parseColor("#F3F4F6")) {
            onBackAction?.invoke()
        }.apply { visibility = View.GONE }
        topBar.addView(backActionBtn)
        addView(topBar)

        // Conditional intervention banner
        interventionBanner = LinearLayout(context).apply {
            orientation = VERTICAL
            background = boxBg(Color.parseColor("#2A1F0D"), Color.parseColor("#B45309"), dp(12))
            setPadding(dp(12), dp(8), dp(12), dp(8))
            visibility = View.GONE
        }
        interventionBanner.addView(TextView(context).apply {
            text = "MANUAL INTERVENTION REQUIRED"
            textSize = 10.5f
            typeface = Typeface.create("sans-serif-medium", Typeface.BOLD)
            setTextColor(Color.parseColor("#FBBF24"))
        })
        interventionReasonView = TextView(context).apply {
            textSize = 13f
            setTextColor(Color.parseColor("#FEF3C7"))
            setPadding(0, dp(2), 0, 0)
        }
        interventionBanner.addView(interventionReasonView)
        addView(interventionBanner, LayoutParams(LayoutParams.MATCH_PARENT, LayoutParams.WRAP_CONTENT).apply {
            topMargin = dp(8)
        })

        // Center viewport stage
        stage = FrameLayout(context).apply {
            background = boxBg(Color.parseColor("#12161F"), Color.parseColor("#242A36"), dp(14))
        }
        liveSurfaceView = SurfaceView(context).apply {
            visibility = View.GONE
            setOnTouchListener { view, ev -> handleSurfaceTouch(view, ev) }
            holder.addCallback(object : SurfaceHolder.Callback {
                override fun surfaceCreated(holder: SurfaceHolder) {
                    surfaceReady = true
                    holder.setFixedSize(nativeWidth, nativeHeight)
                    if (active.get() && boundDisplayId > 0) {
                        attachLiveSurface(boundDisplayId, holder)
                    }
                }

                override fun surfaceChanged(holder: SurfaceHolder, format: Int, width: Int, height: Int) {
                    // Aspect ratio is maintained by layoutSurfaceToAspect().
                }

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
        emptyStateContainer = LinearLayout(context).apply {
            orientation = VERTICAL
            gravity = Gravity.CENTER
            setPadding(dp(24), dp(24), dp(24), dp(24))
        }
        emptyTitleView = TextView(context).apply {
            text = "No Active Virtual Display"
            textSize = 15.5f
            typeface = Typeface.create("sans-serif-medium", Typeface.BOLD)
            setTextColor(Color.parseColor("#E5E7EB"))
            gravity = Gravity.CENTER
        }
        emptyDetailView = TextView(context).apply {
            text = "When an AI agent launches an app in the background, its live 60fps glass window appears here automatically — zero focus stealing."
            textSize = 13f
            setTextColor(Color.parseColor("#9CA3AF"))
            gravity = Gravity.CENTER
            setPadding(0, dp(8), 0, 0)
        }
        emptyStateContainer.addView(emptyTitleView)
        emptyStateContainer.addView(emptyDetailView)

        stage.addView(liveSurfaceView, FrameLayout.LayoutParams(
            FrameLayout.LayoutParams.MATCH_PARENT,
            FrameLayout.LayoutParams.MATCH_PARENT,
            Gravity.CENTER,
        ))
        stage.addView(screenImage, FrameLayout.LayoutParams(
            FrameLayout.LayoutParams.MATCH_PARENT,
            FrameLayout.LayoutParams.MATCH_PARENT,
        ))
        stage.addView(emptyStateContainer, FrameLayout.LayoutParams(
            FrameLayout.LayoutParams.MATCH_PARENT,
            FrameLayout.LayoutParams.WRAP_CONTENT,
            Gravity.CENTER,
        ))
        stage.addOnLayoutChangeListener { _, _, _, _, _, _, _, _, _ ->
            layoutSurfaceToAspect()
        }
        addView(stage, LayoutParams(LayoutParams.MATCH_PARENT, 0, 1f).apply {
            topMargin = dp(10)
            bottomMargin = dp(10)
        })

        // Inline keyboard input bridge (for OTP, search, passwords, CJK text into virtual screen)
        inputBar = LinearLayout(context).apply {
            orientation = HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            background = boxBg(Color.parseColor("#141923"), Color.parseColor("#2B3445"), dp(12))
            setPadding(dp(8), dp(6), dp(8), dp(6))
            visibility = View.GONE
        }
        textInput = EditText(context).apply {
            hint = "Type into virtual screen…"
            setHintTextColor(Color.parseColor("#6B7280"))
            setTextColor(Color.parseColor("#F9FAFB"))
            textSize = 13.5f
            isSingleLine = true
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
            imeOptions = EditorInfo.IME_ACTION_SEND
            background = null
            setPadding(dp(6), dp(4), dp(6), dp(4))
            setOnEditorActionListener { _, actionId, _ ->
                if (actionId == EditorInfo.IME_ACTION_SEND || actionId == EditorInfo.IME_ACTION_DONE) {
                    sendTypedText(submit = true)
                    true
                } else {
                    false
                }
            }
        }
        inputBar.addView(textInput, LayoutParams(0, LayoutParams.WRAP_CONTENT, 1f).apply { marginEnd = dp(6) })
        val delBtn = smallButton("⌫", Color.parseColor("#1F2430"), Color.parseColor("#E5E7EB")) {
            sendNavKey("Backspace", KeyEvent.KEYCODE_DEL)
        }
        val enterBtn = smallButton("↵", Color.parseColor("#1F2430"), Color.parseColor("#E5E7EB")) {
            sendNavKey("Enter", KeyEvent.KEYCODE_ENTER)
        }
        val sendBtn = smallButton("Send", Color.parseColor("#22C55E"), Color.parseColor("#052E16")) {
            sendTypedText(submit = false)
        }
        inputBar.addView(delBtn, LayoutParams(LayoutParams.WRAP_CONTENT, dp(34)).apply { marginEnd = dp(6) })
        inputBar.addView(enterBtn, LayoutParams(LayoutParams.WRAP_CONTENT, dp(34)).apply { marginEnd = dp(6) })
        inputBar.addView(sendBtn, LayoutParams(LayoutParams.WRAP_CONTENT, dp(34)))
        addView(inputBar, LayoutParams(LayoutParams.MATCH_PARENT, LayoutParams.WRAP_CONTENT).apply {
            bottomMargin = dp(8)
        })

        // Navigation bar
        navRow = LinearLayout(context).apply {
            orientation = HORIZONTAL
            gravity = Gravity.CENTER
            visibility = View.GONE
        }
        val navItems = listOf(
            "Back" to KeyEvent.KEYCODE_BACK,
            "Home" to KeyEvent.KEYCODE_HOME,
        )
        for ((idx, pair) in navItems.withIndex()) {
            val btn = smallButton(pair.first, Color.parseColor("#181C26"), Color.parseColor("#E5E7EB")) {
                sendNavKey(pair.first, pair.second)
            }
            navRow.addView(btn, LayoutParams(0, dp(40), 1f).apply {
                if (idx > 0) marginStart = dp(8)
            })
        }
        typeToggleBtn = smallButton("Type", Color.parseColor("#181C26"), Color.parseColor("#E5E7EB")) {
            toggleInputBar(!inputBarVisible)
        }
        navRow.addView(typeToggleBtn, LayoutParams(0, dp(40), 1f).apply { marginStart = dp(8) })
        val resyncBtn = smallButton("Re-sync", Color.parseColor("#181C26"), Color.parseColor("#9CA3AF")) {
            val id = boundDisplayId
            if (id > 0) {
                if (surfaceReady && !liveSurfaceAttached.get()) {
                    attachLiveSurface(id, liveSurfaceView.holder)
                } else if (!liveSurfaceAttached.get()) {
                    requestFrame()
                } else {
                    liveSurfaceView.holder.setFixedSize(nativeWidth, nativeHeight)
                    layoutSurfaceToAspect()
                }
            }
        }
        navRow.addView(resyncBtn, LayoutParams(0, dp(40), 1f).apply { marginStart = dp(8) })
        addView(navRow)

        // Resolve CTA
        resolveButton = Button(context).apply {
            text = "Mark Done & Resume Agent"
            isAllCaps = false
            textSize = 14.5f
            typeface = Typeface.create("sans-serif-medium", Typeface.BOLD)
            setTextColor(Color.parseColor("#052E16"))
            background = boxBg(Color.parseColor("#4ADE80"), 0, dp(12))
            stateListAnimator = null
            visibility = View.GONE
            setOnClickListener {
                HostRuntimeState.resolveActiveIntervention()
                onResolvedCallback?.invoke()
            }
        }
        addView(resolveButton, LayoutParams(LayoutParams.MATCH_PARENT, dp(46)).apply {
            topMargin = dp(8)
        })
    }

    fun currentDisplayId(): Int = boundDisplayId

    fun configureBackAction(label: String?, onClick: (() -> Unit)?) {
        onBackAction = onClick
        if (label != null && onClick != null) {
            backActionBtn.text = label
            backActionBtn.visibility = View.VISIBLE
        } else {
            backActionBtn.visibility = View.GONE
        }
    }

    fun setOnResolvedListener(listener: (() -> Unit)?) {
        onResolvedCallback = listener
    }

    fun setActive(isActive: Boolean) {
        val prev = active.getAndSet(isActive)
        if (prev == isActive) return
        if (isActive) {
            if (boundDisplayId > 0) {
                if (surfaceReady && !liveSurfaceAttached.get()) {
                    attachLiveSurface(boundDisplayId, liveSurfaceView.holder)
                } else if (!liveSurfaceAttached.get()) {
                    liveSurfaceView.visibility = View.VISIBLE
                }
            }
        } else {
            main.removeCallbacks(frameTick)
            detachCurrentSurfaceAsync()
        }
    }

    fun bindDisplay(displayId: Int, title: String, width: Int, height: Int, detailSuffix: String? = null) {
        val changed = boundDisplayId != displayId
        val nextW = width.coerceAtLeast(320)
        val nextH = height.coerceAtLeast(480)
        val sizeChanged = nativeWidth != nextW || nativeHeight != nextH
        val alreadyLive = !changed && liveSurfaceAttached.get() && attachedDisplayId == displayId
        val alreadyAttaching = !changed && attachingDisplayId.get() == displayId

        if (changed) {
            main.removeCallbacks(frameTick)
            detachCurrentSurfaceAsync()
            currentBitmap?.recycle()
            currentBitmap = null
            screenImage.setImageDrawable(null)
        }

        boundDisplayId = displayId
        boundTitle = title
        nativeWidth = nextW
        nativeHeight = nextH

        titleView.text = "Display $displayId · $title"
        navRow.visibility = View.VISIBLE
        if (alreadyLive) {
            emptyStateContainer.visibility = View.GONE
            subtitleView.text = buildSubtitle("60fps zero-copy live", detailSuffix)
        } else if (!alreadyAttaching) {
            emptyStateContainer.visibility = View.VISIBLE
            emptyTitleView.text = "Connecting Display $displayId…"
            emptyDetailView.text = "Mounting zero-copy 60fps surface"
            subtitleView.text = buildSubtitle("Connecting live surface…", detailSuffix)
        }

        if (liveSurfaceView.visibility != View.VISIBLE) {
            liveSurfaceView.visibility = View.VISIBLE
        }
        if (sizeChanged || changed) {
            if (surfaceReady) {
                liveSurfaceView.holder.setFixedSize(nativeWidth, nativeHeight)
            }
            layoutSurfaceToAspect()
        }
        if (active.get() && surfaceReady && !alreadyLive && !alreadyAttaching) {
            attachLiveSurface(displayId, liveSurfaceView.holder)
        }
    }

    fun showIdleState(helperReady: Boolean) {
        main.removeCallbacks(frameTick)
        detachCurrentSurfaceAsync()
        boundDisplayId = -1
        currentBitmap?.recycle()
        currentBitmap = null
        screenImage.setImageDrawable(null)
        liveSurfaceView.visibility = View.GONE
        screenImage.visibility = View.GONE
        toggleInputBar(false)
        navRow.visibility = View.GONE
        emptyStateContainer.visibility = View.VISIBLE
        titleView.text = "Virtual Glass Window"
        subtitleView.text = if (helperReady) "Tier 2 · 60fps ready" else "Start vdisplay-helper for virtual displays"
        emptyTitleView.text = if (helperReady) "No Active Virtual Display" else "Virtual Display Helper Offline"
        emptyDetailView.text = if (helperReady) {
            "When an AI agent opens an app in the background, its live 60fps screen appears here automatically — zero focus stealing."
        } else {
            "Start vdisplay-helper.sh from your workstation to enable isolated 60fps background screens."
        }
    }

    fun renderRuntimeState(snap: HostRuntimeState.Snapshot) {
        val pending = snap.activeIntervention?.takeIf { it.status == "pending" }
        if (pending != null && (boundDisplayId <= 0 || pending.displayId == boundDisplayId || pending.displayId > 0)) {
            val prefix = if (boundDisplayId > 0 && pending.displayId == boundDisplayId) "" else "[Display ${pending.displayId}] "
            interventionReasonView.text = "$prefix${pending.reason}"
            interventionBanner.visibility = View.VISIBLE
            resolveButton.visibility = View.VISIBLE
        } else {
            interventionBanner.visibility = View.GONE
            resolveButton.visibility = View.GONE
        }
    }

    fun release() {
        active.set(false)
        main.removeCallbacksAndMessages(null)
        detachCurrentSurfaceAsync()
        currentBitmap?.recycle()
        currentBitmap = null
        worker.shutdown()
        inputWorker.shutdown()
    }

    private fun buildSubtitle(modeLabel: String, suffix: String?): String = buildString {
        append("${nativeWidth}×${nativeHeight} · $modeLabel")
        if (!suffix.isNullOrBlank()) {
            append(" · ")
            append(suffix)
        }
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
                        nativeWidth = w
                        nativeHeight = h
                        liveSurfaceView.holder.setFixedSize(w, h)
                        liveSurfaceView.visibility = View.VISIBLE
                        screenImage.visibility = View.GONE
                        emptyStateContainer.visibility = View.GONE
                        layoutSurfaceToAspect()
                        subtitleView.text = "${nativeWidth}×${nativeHeight} · 60fps zero-copy live"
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
            runCatching {
                worker.execute { runCatching { VDisplayClient.detachSurface(idToDetach) } }
            }
        }
    }

    private fun enableSnapshotFallback(targetDisplayId: Int) {
        if (!active.get() || boundDisplayId != targetDisplayId || liveSurfaceAttached.get()) return
        liveSurfaceView.visibility = View.GONE
        screenImage.visibility = View.VISIBLE
        subtitleView.text = "${nativeWidth}×${nativeHeight} · Snapshot preview"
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
                    main.post {
                        if (active.get() && boundDisplayId == targetDisplayId) {
                            emptyTitleView.text = "Accessibility Control Disabled"
                            emptyDetailView.text = "Enable Styx Android Control in Accessibility settings."
                            emptyStateContainer.visibility = View.VISIBLE
                        }
                    }
                    return@execute
                }
                val (bmp, size, err) = svc.capturePreviewFrame(targetDisplayId, 960)
                main.post {
                    if (!active.get() || boundDisplayId != targetDisplayId || liveSurfaceAttached.get()) {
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
                        emptyStateContainer.visibility = View.GONE
                        subtitleView.text = "${nativeWidth}×${nativeHeight} · Snapshot preview"
                        if (old != null && old !== bmp) old.recycle()
                    } else if (currentBitmap == null) {
                        emptyTitleView.text = "Waiting for Display $targetDisplayId"
                        emptyDetailView.text = err ?: "Waiting for rendered surface…"
                        emptyStateContainer.visibility = View.VISIBLE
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
        val targetDisplayId = boundDisplayId
        if (targetDisplayId <= 0) return false
        val mapped = mapSurfaceTouch(view, event.x, event.y) ?: return false
        val (dx, dy) = mapped
        when (event.actionMasked) {
            MotionEvent.ACTION_DOWN -> {
                parent?.requestDisallowInterceptTouchEvent(true)
                trackingTouch = true
                streamDownUptimeMs = SystemClock.uptimeMillis()
                pendingMove.set(null)
                val downTs = streamDownUptimeMs
                inputWorker.execute {
                    VDisplayClient.injectMotionEvent(targetDisplayId, downTs, downTs, MotionEvent.ACTION_DOWN, dx, dy)
                }
                return true
            }
            MotionEvent.ACTION_MOVE -> {
                if (!trackingTouch) return false
                pendingMove.set(MoveSample(targetDisplayId, streamDownUptimeMs, dx, dy))
                if (moveFlushScheduled.compareAndSet(false, true)) {
                    inputWorker.execute {
                        try {
                            val sample = pendingMove.getAndSet(null)
                            if (sample != null) {
                                VDisplayClient.injectMotionEvent(
                                    sample.displayId,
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
                                                tail.displayId,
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
                parent?.requestDisallowInterceptTouchEvent(false)
                val action = event.actionMasked
                val downTs = streamDownUptimeMs
                pendingMove.set(null)
                inputWorker.execute {
                    VDisplayClient.injectMotionEvent(targetDisplayId, downTs, SystemClock.uptimeMillis(), action, dx, dy)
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
        val targetDisplayId = boundDisplayId
        if (targetDisplayId <= 0) return false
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
                    StyxAccessibilityService.instance?.injectViewerGesture(targetDisplayId, sx, sy, ex, ey, dur)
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

    private fun toggleInputBar(show: Boolean) {
        inputBarVisible = show
        inputBar.visibility = if (show) View.VISIBLE else View.GONE
        typeToggleBtn.background = boxBg(
            if (show) Color.parseColor("#132A1E") else Color.parseColor("#181C26"),
            if (show) Color.parseColor("#4ADE80") else Color.parseColor("#2E3646"),
            dp(10),
        )
        typeToggleBtn.setTextColor(if (show) Color.parseColor("#4ADE80") else Color.parseColor("#E5E7EB"))
        val imm = context.getSystemService(InputMethodManager::class.java)
        if (show) {
            textInput.requestFocus()
            main.post { imm?.showSoftInput(textInput, InputMethodManager.SHOW_IMPLICIT) }
        } else {
            imm?.hideSoftInputFromWindow(textInput.windowToken, 0)
        }
    }

    private fun sendTypedText(submit: Boolean) {
        val targetDisplayId = boundDisplayId
        if (targetDisplayId <= 0) return
        val content = textInput.text?.toString().orEmpty()
        if (content.isEmpty()) {
            if (submit) sendNavKey("Enter", KeyEvent.KEYCODE_ENTER)
            return
        }
        textInput.setText("")
        inputWorker.execute {
            val svc = StyxAccessibilityService.instance
            val ok = if (svc != null) {
                svc.injectViewerText(targetDisplayId, content, submit)
            } else {
                val r = VDisplayClient.injectText(targetDisplayId, content).optBoolean("ok", false)
                if (r && submit) VDisplayClient.injectKey(targetDisplayId, KeyEvent.KEYCODE_ENTER)
                r
            }
            main.post {
                if (active.get()) {
                    subtitleView.text = if (ok) {
                        "${nativeWidth}×${nativeHeight} · ${if (liveSurfaceAttached.get()) "60fps zero-copy live" else "Snapshot"} · Text sent"
                    } else {
                        "${nativeWidth}×${nativeHeight} · Tap an input field in the virtual screen first"
                    }
                }
            }
            if (!liveSurfaceAttached.get()) {
                main.postDelayed({ requestFrame() }, 120L)
            }
        }
    }

    private fun sendNavKey(label: String, keyCode: Int) {
        val targetDisplayId = boundDisplayId
        if (targetDisplayId <= 0) return
        inputWorker.execute {
            val ok = StyxAccessibilityService.instance?.injectViewerNav(targetDisplayId, keyCode) == true
            main.post {
                if (active.get() && !liveSurfaceAttached.get()) {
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
        textSize = 12.5f
        typeface = Typeface.create("sans-serif-medium", Typeface.BOLD)
        setTextColor(fg)
        background = boxBg(bg, Color.parseColor("#2E3646"), dp(10))
        stateListAnimator = null
        minHeight = 0
        minimumHeight = 0
        minWidth = 0
        minimumWidth = 0
        setPadding(dp(11), dp(6), dp(11), dp(6))
        setOnClickListener { onClick() }
    }

    private fun boxBg(fill: Int, stroke: Int, radiusPx: Int) = GradientDrawable().apply {
        shape = GradientDrawable.RECTANGLE
        cornerRadius = radiusPx.toFloat()
        setColor(fill)
        if (stroke != 0) setStroke(dp(1), stroke)
    }

    private fun dp(v: Int): Int = ui.dp(v)
}
