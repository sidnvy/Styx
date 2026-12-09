package com.styx.host

import android.Manifest
import android.app.Activity
import android.app.AlertDialog
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Intent
import android.content.SharedPreferences
import android.content.pm.PackageManager
import android.content.res.Configuration
import android.graphics.Color
import android.hardware.Sensor
import android.hardware.SensorEvent
import android.hardware.SensorEventListener
import android.hardware.SensorManager
import android.hardware.display.DisplayManager
import android.graphics.Typeface
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.provider.Settings
import android.text.InputType
import android.text.TextUtils
import android.view.Gravity
import android.view.Surface
import android.view.View
import android.view.WindowInsets
import android.widget.Button
import android.widget.FrameLayout
import android.widget.EditText
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import com.styx.host.vdisplay.VDisplayClient
import org.json.JSONArray
import org.json.JSONObject
import java.util.concurrent.Executors

class MainActivity : Activity() {
    private val worker = Executors.newSingleThreadExecutor()
    private val main = Handler(Looper.getMainLooper())
    private lateinit var ui: UiTheme
    private var visible = false
    private var refreshBusy = false
    private var actionBusy = false
    private var hostActive = false

    private var cachedPaired = false
    private var cachedPerms = JSONObject()
    private var cachedDisplays = JSONArray()
    private enum class LayoutMode { SLIM_RAIL, COMPACT, EXPANDED_DUAL, BOOK_DUAL, TABLETOP_SPLIT }

    private var currentLayoutMode = LayoutMode.COMPACT
    private var selectedDisplayId: Int = -1
    private var compactFocusGlass: Boolean = false
    private var compactUserDismissedGlass: Boolean = false
    private var diagnosticsExpanded: Boolean = false
    private var diagnosticsUserToggled: Boolean = false
    private var dedicatedHostRole: Boolean = false

    private var sensorManager: SensorManager? = null
    private var hingeSensor: Sensor? = null
    private var hingeAngleDeg: Float = 180f
    private var isHalfFolded: Boolean = false

    private val hingeListener = object : SensorEventListener {
        override fun onSensorChanged(event: SensorEvent) {
            val angle = event.values.firstOrNull() ?: return
            hingeAngleDeg = angle
            val nextHalf = angle in 55f..155f
            if (nextHalf != isHalfFolded) {
                isHalfFolded = nextHalf
                adaptiveRoot.post {
                    applyAdaptiveLayout(force = true)
                    renderConsole(HostRuntimeState.snapshot())
                }
            }
        }
        override fun onAccuracyChanged(sensor: Sensor?, accuracy: Int) = Unit
    }

    private lateinit var adaptiveRoot: FrameLayout
    private lateinit var dualContainer: LinearLayout
    private lateinit var leftPaneHost: FrameLayout
    private lateinit var paneDivider: View
    private lateinit var rightPaneHost: FrameLayout
    private lateinit var glassCanvasView: VirtualDisplayCanvasView
    private lateinit var slimRailContainer: LinearLayout
    private lateinit var slimStatusDot: View
    private lateinit var slimChipText: TextView
    private lateinit var slimDetailText: TextView
    private lateinit var slimActionBtn: Button
    private lateinit var diagnosticsToggleRow: LinearLayout
    private lateinit var diagnosticsToggleLabel: TextView
    private lateinit var diagnosticsToggleChevron: TextView
    private lateinit var diagnosticsBody: LinearLayout
    private lateinit var rolePersonalBtn: Button
    private lateinit var roleDedicatedBtn: Button
    private lateinit var mainScroll: ScrollView
    private lateinit var statusPill: TextView
    private lateinit var headerTitle: TextView
    private lateinit var headerSubtitle: TextView

    // Zone A: Urgent Intervention & Recovery Banner
    private lateinit var interventionCard: LinearLayout
    private lateinit var interventionTitle: TextView
    private lateinit var interventionReason: TextView
    private lateinit var interventionOpenBtn: Button
    private lateinit var interventionDoneBtn: Button

    private lateinit var heroStatusCard: LinearLayout
    private lateinit var heroTitle: TextView
    private lateinit var heroDetail: TextView
    private lateinit var heroPrimaryBtn: Button

    // Guided Setup (shown until paired & core permissions granted)
    private lateinit var onboardingSection: LinearLayout
    private lateinit var onboardingProgress: TextView
    private lateinit var step1Body: LinearLayout
    private lateinit var step1Badge: TextView
    private lateinit var gatewayInput: EditText
    private lateinit var codeInput: EditText
    private lateinit var labelInput: EditText
    private lateinit var pairButton: Button
    private lateinit var setupMessage: TextView
    private lateinit var step2Body: LinearLayout
    private lateinit var step2Badge: TextView
    private lateinit var step3Body: LinearLayout
    private lateinit var step3Badge: TextView
    private lateinit var setupNotifBadge: TextView
    private lateinit var setupNotifBtn: Button
    private lateinit var setupBatBadge: TextView
    private lateinit var setupBatBtn: Button

    // Zone B: Screens & Co-Pilot Console
    private lateinit var screensCard: LinearLayout
    private lateinit var engineBadge: TextView
    private lateinit var mainScreenSubtitle: TextView
    private lateinit var mainScreenToggleBtn: Button
    private lateinit var virtualDisplaysContainer: LinearLayout

    // Zone C: Recent Activity Feed
    private lateinit var activityCard: LinearLayout
    private lateinit var activityListContainer: LinearLayout

    // Zone D: System Readiness
    private lateinit var readinessCard: LinearLayout
    private lateinit var accBadge: TextView
    private lateinit var accBtn: Button
    private lateinit var vdisplayBadge: TextView
    private lateinit var vdisplayBtn: Button
    private lateinit var notifBadge: TextView
    private lateinit var notifBtn: Button
    private lateinit var batBadge: TextView
    private lateinit var batBtn: Button

    // Zone E: Host & Pairing Management (bottom section, safe from accidental taps)
    private lateinit var hostManageCard: LinearLayout
    private lateinit var deviceValue: TextView
    private lateinit var gatewayValue: TextView
    private lateinit var envIdRow: LinearLayout
    private lateinit var envIdValue: TextView
    private lateinit var diagValue: TextView
    private lateinit var reconnectHostButton: Button
    private lateinit var toggleHostButton: Button
    private lateinit var forgetButton: Button

    private val runtimeListener: (HostRuntimeState.Snapshot) -> Unit = { snap ->
        cachedPerms = AndroidPlatform.readiness(applicationContext)
        renderConsole(snap)
        refreshPlatformFacts(syncNative = false)
    }

    private val periodicDisplayPoll = object : Runnable {
        override fun run() {
            if (!visible) return
            refreshPlatformFacts(syncNative = false)
            main.postDelayed(this, 2400L)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            setRecentsScreenshotEnabled(false)
        }
        ui = UiTheme(this)
        window.decorView.setBackgroundColor(ui.bgColor)
        val settings = getSharedPreferences("settings", MODE_PRIVATE)

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(ui.bgColor)
            setPadding(ui.dp(18), ui.dp(14), ui.dp(18), ui.dp(30))
        }

        root.addView(buildHeader())
        interventionCard = buildInterventionCard()
        root.addView(interventionCard, ui.marginParams(top = 14))

        heroStatusCard = buildHeroStatusCard()
        root.addView(heroStatusCard, ui.marginParams(top = 14))

        onboardingSection = buildOnboardingSection(settings)
        root.addView(onboardingSection, ui.marginParams(top = 14))

        screensCard = buildScreensCard()
        root.addView(screensCard, ui.marginParams(top = 14))

        activityCard = buildActivityCard()
        root.addView(activityCard, ui.marginParams(top = 14))

        diagnosticsToggleRow = buildDiagnosticsToggleRow()
        root.addView(diagnosticsToggleRow, ui.marginParams(top = 14))

        diagnosticsBody = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            visibility = View.GONE
        }
        readinessCard = buildReadinessCard()
        diagnosticsBody.addView(readinessCard, ui.marginParams(top = 10))
        hostManageCard = buildHostManagementCard(settings)
        diagnosticsBody.addView(hostManageCard, ui.marginParams(top = 12))
        root.addView(diagnosticsBody)

        mainScroll = ScrollView(this).apply {
            setBackgroundColor(ui.bgColor)
            isFillViewport = true
            addView(root)
        }

        glassCanvasView = VirtualDisplayCanvasView(this, ui).apply {
            setOnResolvedListener {
                if (currentLayoutMode == LayoutMode.COMPACT) {
                    compactFocusGlass = false
                    compactUserDismissedGlass = true
                    applyAdaptiveLayout(force = true)
                }
            }
        }

        leftPaneHost = FrameLayout(this).apply {
            addView(mainScroll, FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.MATCH_PARENT,
            ))
        }
        paneDivider = View(this).apply {
            setBackgroundColor(ui.cardBorder)
            visibility = View.GONE
        }
        rightPaneHost = FrameLayout(this).apply {
            setBackgroundColor(Color.parseColor("#0B0D12"))
            addView(glassCanvasView, FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.MATCH_PARENT,
            ))
            visibility = View.GONE
        }

        dualContainer = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            setBackgroundColor(ui.bgColor)
            addView(leftPaneHost, LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.MATCH_PARENT,
            ))
            addView(paneDivider, LinearLayout.LayoutParams(ui.dp(1), LinearLayout.LayoutParams.MATCH_PARENT))
            addView(rightPaneHost, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.MATCH_PARENT, 1f))
        }

        slimRailContainer = buildSlimRailView()

        adaptiveRoot = FrameLayout(this).apply {
            setBackgroundColor(ui.bgColor)
            addView(dualContainer, FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.MATCH_PARENT,
            ))
            addView(slimRailContainer, FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.MATCH_PARENT,
            ))
            setOnApplyWindowInsetsListener { v, insets ->
                val bars = insets.getInsets(WindowInsets.Type.systemBars())
                v.setPadding(bars.left, bars.top, bars.right, bars.bottom)
                insets
            }
            addOnLayoutChangeListener { _, l, _, r, _, ol, _, or, _ ->
                if ((r - l) != (or - ol) && (r - l) > 0) {
                    post { applyAdaptiveLayout(force = false) }
                }
            }
        }
        setContentView(adaptiveRoot)
        dedicatedHostRole = settings.getString("device_role", "personal") == "dedicated"
        sensorManager = getSystemService(SensorManager::class.java)
        hingeSensor = sensorManager?.getDefaultSensor(Sensor.TYPE_HINGE_ANGLE)
        cachedPaired = CredentialStore(applicationContext).exists()
        cachedPerms = AndroidPlatform.readiness(applicationContext)
        applyAdaptiveLayout(force = true)
        renderConsole(HostRuntimeState.snapshot())
        handleIncomingIntent(intent)
    }

    override fun onConfigurationChanged(newConfig: Configuration) {
        super.onConfigurationChanged(newConfig)
        adaptiveRoot.post {
            applyAdaptiveLayout(force = true)
            renderConsole(HostRuntimeState.snapshot())
        }
    }

    @Deprecated("Deprecated in Java")
    override fun onBackPressed() {
        if (currentLayoutMode == LayoutMode.COMPACT && compactFocusGlass) {
            compactFocusGlass = false
            compactUserDismissedGlass = true
            applyAdaptiveLayout(force = true)
            renderConsole(HostRuntimeState.snapshot())
            return
        }
        super.onBackPressed()
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleIncomingIntent(intent)
    }

    override fun onStart() {
        super.onStart()
        visible = true
        hingeSensor?.let { s ->
            runCatching { sensorManager?.registerListener(hingeListener, s, SensorManager.SENSOR_DELAY_UI) }
        }
        HostRuntimeState.addListener(notifyImmediately = true, runtimeListener)
        refreshPlatformFacts(syncNative = true)
        syncGlassCanvasActivity()
        main.postDelayed(periodicDisplayPoll, 2400L)
    }

    override fun onStop() {
        visible = false
        runCatching { sensorManager?.unregisterListener(hingeListener) }
        main.removeCallbacks(periodicDisplayPoll)
        HostRuntimeState.removeListener(runtimeListener)
        glassCanvasView.setActive(false)
        super.onStop()
    }

    override fun onDestroy() {
        glassCanvasView.release()
        worker.shutdown()
        super.onDestroy()
    }

    override fun onRequestPermissionsResult(requestCode: Int, permissions: Array<out String>, grantResults: IntArray) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        refreshPlatformFacts(syncNative = false)
    }

    private fun buildDiagnosticsToggleRow(): LinearLayout {
        val row = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            background = ui.roundedRect(ui.cardBg, ui.cardBorder, ui.dp(14))
            setPadding(ui.dp(16), ui.dp(13), ui.dp(16), ui.dp(13))
            visibility = View.GONE
            setOnClickListener {
                diagnosticsUserToggled = true
                diagnosticsExpanded = !diagnosticsExpanded
                updateDiagnosticsDrawerVisibility()
            }
        }
        diagnosticsToggleLabel = TextView(this).apply {
            text = "Device & Diagnostics"
            textSize = 14f
            typeface = Typeface.create("sans-serif-medium", Typeface.BOLD)
            setTextColor(ui.textPrimary)
        }
        diagnosticsToggleChevron = TextView(this).apply {
            text = "Show"
            textSize = 12.5f
            typeface = Typeface.create("sans-serif-medium", Typeface.BOLD)
            setTextColor(ui.textSecondary)
        }
        row.addView(diagnosticsToggleLabel, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        row.addView(diagnosticsToggleChevron)
        return row
    }

    private fun setDeviceRole(settings: SharedPreferences, dedicated: Boolean) {
        dedicatedHostRole = dedicated
        settings.edit().putString("device_role", if (dedicated) "dedicated" else "personal").apply()
        diagnosticsUserToggled = false
        diagnosticsExpanded = dedicated
        updateDeviceRoleButtons()
        updateDiagnosticsDrawerVisibility()
        renderConsole(HostRuntimeState.snapshot())
    }

    private fun updateDeviceRoleButtons() {
        if (!::rolePersonalBtn.isInitialized) return
        val apply = { btn: Button, selected: Boolean ->
            btn.background = ui.roundedRect(
                if (selected) ui.greenBg else Color.TRANSPARENT,
                if (selected) ui.greenText else ui.cardBorder,
                ui.dp(999),
            )
            btn.setTextColor(if (selected) ui.greenText else ui.textSecondary)
        }
        apply(rolePersonalBtn, !dedicatedHostRole)
        apply(roleDedicatedBtn, dedicatedHostRole)
    }

    private fun updateDiagnosticsDrawerVisibility() {
        diagnosticsBody.visibility = if (diagnosticsExpanded) View.VISIBLE else View.GONE
        diagnosticsToggleChevron.text = if (diagnosticsExpanded) "Hide" else "Show"
    }

    private fun buildSlimRailView(): LinearLayout {
        val rail = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER_HORIZONTAL
            setBackgroundColor(Color.parseColor("#0B0D12"))
            setPadding(ui.dp(6), ui.dp(16), ui.dp(6), ui.dp(16))
            visibility = View.GONE
        }
        val icon = ImageView(this).apply {
            setImageResource(R.mipmap.ic_launcher)
            scaleType = ImageView.ScaleType.FIT_CENTER
        }
        rail.addView(icon, LinearLayout.LayoutParams(ui.dp(34), ui.dp(34)))

        slimStatusDot = View(this).apply {
            background = ui.roundedRect(ui.greenText, 0, ui.dp(999))
        }
        rail.addView(slimStatusDot, LinearLayout.LayoutParams(ui.dp(10), ui.dp(10)).apply {
            topMargin = ui.dp(12)
        })

        slimChipText = TextView(this).apply {
            text = "Ready"
            textSize = 11.5f
            typeface = Typeface.create("sans-serif-medium", Typeface.BOLD)
            setTextColor(Color.parseColor("#F9FAFB"))
            gravity = Gravity.CENTER
            maxLines = 2
            ellipsize = TextUtils.TruncateAt.END
        }
        rail.addView(slimChipText, LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT,
        ).apply { topMargin = ui.dp(10) })

        slimDetailText = TextView(this).apply {
            text = "Tap to expand"
            textSize = 10.5f
            setTextColor(Color.parseColor("#9CA3AF"))
            gravity = Gravity.CENTER
            maxLines = 3
            ellipsize = TextUtils.TruncateAt.END
        }
        rail.addView(slimDetailText, LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT,
        ).apply { topMargin = ui.dp(8) })

        // Spacer pushing quick action button to ergonomic thumb zone
        rail.addView(View(this), LinearLayout.LayoutParams(1, 0, 1f))

        slimActionBtn = Button(this).apply {
            text = "Pause"
            isAllCaps = false
            textSize = 11f
            typeface = Typeface.create("sans-serif-medium", Typeface.BOLD)
            setTextColor(Color.parseColor("#F3F4F6"))
            background = ui.roundedRect(Color.parseColor("#1F2430"), Color.parseColor("#374151"), ui.dp(10))
            stateListAnimator = null
            minHeight = 0
            minimumHeight = 0
            minWidth = 0
            minimumWidth = 0
            setPadding(ui.dp(4), ui.dp(10), ui.dp(4), ui.dp(10))
            setOnClickListener {
                if (hostActive) HostRuntimeState.toggleMainScreenPaused() else startHost()
            }
        }
        rail.addView(slimActionBtn, LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT,
        ))
        return rail
    }

    private fun computeWindowSizeDp(): Pair<Int, Int> {
        val density = resources.displayMetrics.density.coerceAtLeast(1f)
        val rootW = adaptiveRoot.width
        val rootH = adaptiveRoot.height
        val wDp = if (rootW > 0) (rootW / density).toInt() else resources.configuration.screenWidthDp
        val hDp = if (rootH > 0) (rootH / density).toInt() else resources.configuration.screenHeightDp
        return wDp to hDp
    }

    private fun isDualPaneMode(mode: LayoutMode = currentLayoutMode): Boolean =
        mode == LayoutMode.EXPANDED_DUAL || mode == LayoutMode.BOOK_DUAL || mode == LayoutMode.TABLETOP_SPLIT

    private fun reorderDualChildren(glassFirst: Boolean) {
        val wantFirst = if (glassFirst) rightPaneHost else leftPaneHost
        if (dualContainer.getChildAt(0) === wantFirst) return
        dualContainer.removeAllViews()
        if (glassFirst) {
            dualContainer.addView(rightPaneHost)
            dualContainer.addView(paneDivider)
            dualContainer.addView(leftPaneHost)
        } else {
            dualContainer.addView(leftPaneHost)
            dualContainer.addView(paneDivider)
            dualContainer.addView(rightPaneHost)
        }
    }

    private fun applyAdaptiveLayout(force: Boolean) {
        val (widthDp, heightDp) = computeWindowSizeDp()
        val rotation = runCatching { display?.rotation }.getOrNull() ?: Surface.ROTATION_0
        val isHorizontalHinge = rotation == Surface.ROTATION_90 || rotation == Surface.ROTATION_270
        val nextMode = when {
            widthDp in 1 until 250 -> LayoutMode.SLIM_RAIL
            isHalfFolded && !isInMultiWindowMode && isHorizontalHinge && heightDp >= 600 && widthDp >= 480 ->
                LayoutMode.TABLETOP_SPLIT
            isHalfFolded && !isInMultiWindowMode && !isHorizontalHinge && widthDp >= 640 ->
                LayoutMode.BOOK_DUAL
            widthDp >= 640 -> LayoutMode.EXPANDED_DUAL
            else -> LayoutMode.COMPACT
        }
        val modeChanged = nextMode != currentLayoutMode
        currentLayoutMode = nextMode
        if (!force && !modeChanged) return

        when (nextMode) {
            LayoutMode.SLIM_RAIL -> {
                dualContainer.visibility = View.GONE
                slimRailContainer.visibility = View.VISIBLE
                glassCanvasView.setActive(false)
            }
            LayoutMode.TABLETOP_SPLIT -> {
                // Tabletop 90° posture: top 50% live 60fps Glass Window, bottom 50% Console & controls.
                slimRailContainer.visibility = View.GONE
                dualContainer.visibility = View.VISIBLE
                dualContainer.orientation = LinearLayout.VERTICAL
                reorderDualChildren(glassFirst = true)
                rightPaneHost.layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f)
                rightPaneHost.visibility = View.VISIBLE
                paneDivider.layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, ui.dp(2))
                paneDivider.visibility = View.VISIBLE
                leftPaneHost.layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f)
                leftPaneHost.visibility = View.VISIBLE
                glassCanvasView.configureBackAction(null, null)
                syncGlassCanvasActivity()
            }
            LayoutMode.BOOK_DUAL -> {
                // Book posture: 50/50 split cleanly aligned along the vertical physical hinge.
                slimRailContainer.visibility = View.GONE
                dualContainer.visibility = View.VISIBLE
                dualContainer.orientation = LinearLayout.HORIZONTAL
                reorderDualChildren(glassFirst = false)
                leftPaneHost.layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.MATCH_PARENT, 1f)
                leftPaneHost.visibility = View.VISIBLE
                paneDivider.layoutParams = LinearLayout.LayoutParams(ui.dp(2), LinearLayout.LayoutParams.MATCH_PARENT)
                paneDivider.visibility = View.VISIBLE
                rightPaneHost.layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.MATCH_PARENT, 1f)
                rightPaneHost.visibility = View.VISIBLE
                glassCanvasView.configureBackAction(null, null)
                syncGlassCanvasActivity()
            }
            LayoutMode.EXPANDED_DUAL -> {
                slimRailContainer.visibility = View.GONE
                dualContainer.visibility = View.VISIBLE
                dualContainer.orientation = LinearLayout.HORIZONTAL
                reorderDualChildren(glassFirst = false)
                val leftWidthPx = ui.dp((widthDp * 0.42f).toInt().coerceIn(330, 390))
                leftPaneHost.layoutParams = LinearLayout.LayoutParams(leftWidthPx, LinearLayout.LayoutParams.MATCH_PARENT)
                leftPaneHost.visibility = View.VISIBLE
                paneDivider.layoutParams = LinearLayout.LayoutParams(ui.dp(1), LinearLayout.LayoutParams.MATCH_PARENT)
                paneDivider.visibility = View.VISIBLE
                rightPaneHost.layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.MATCH_PARENT, 1f)
                rightPaneHost.visibility = View.VISIBLE
                glassCanvasView.configureBackAction(null, null)
                syncGlassCanvasActivity()
            }
            LayoutMode.COMPACT -> {
                slimRailContainer.visibility = View.GONE
                dualContainer.visibility = View.VISIBLE
                dualContainer.orientation = LinearLayout.HORIZONTAL
                reorderDualChildren(glassFirst = false)
                paneDivider.visibility = View.GONE
                if (compactFocusGlass && selectedDisplayId > 0) {
                    leftPaneHost.visibility = View.GONE
                    rightPaneHost.layoutParams = LinearLayout.LayoutParams(
                        LinearLayout.LayoutParams.MATCH_PARENT,
                        LinearLayout.LayoutParams.MATCH_PARENT,
                    )
                    rightPaneHost.visibility = View.VISIBLE
                    glassCanvasView.configureBackAction("Console") {
                        compactFocusGlass = false
                        compactUserDismissedGlass = true
                        applyAdaptiveLayout(force = true)
                        renderConsole(HostRuntimeState.snapshot())
                    }
                    syncGlassCanvasActivity()
                } else {
                    leftPaneHost.layoutParams = LinearLayout.LayoutParams(
                        LinearLayout.LayoutParams.MATCH_PARENT,
                        LinearLayout.LayoutParams.MATCH_PARENT,
                    )
                    leftPaneHost.visibility = View.VISIBLE
                    rightPaneHost.visibility = View.GONE
                    glassCanvasView.setActive(false)
                }
            }
        }
    }

    private fun syncGlassCanvasActivity() {
        val shouldShowCanvas = visible && when (currentLayoutMode) {
            LayoutMode.EXPANDED_DUAL, LayoutMode.BOOK_DUAL, LayoutMode.TABLETOP_SPLIT -> true
            LayoutMode.COMPACT -> compactFocusGlass && selectedDisplayId > 0
            LayoutMode.SLIM_RAIL -> false
        }
        glassCanvasView.setActive(shouldShowCanvas && selectedDisplayId > 0)
    }

    private fun buildHeader(): LinearLayout {
        val row = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        val icon = ImageView(this).apply {
            setImageResource(R.mipmap.ic_launcher)
            scaleType = ImageView.ScaleType.FIT_CENTER
        }
        row.addView(icon, LinearLayout.LayoutParams(ui.dp(42), ui.dp(42)).apply { marginEnd = ui.dp(12) })

        val titles = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        headerTitle = TextView(this).apply {
            text = "Styx"
            textSize = 20.5f
            typeface = Typeface.create("sans-serif-medium", Typeface.BOLD)
            setTextColor(ui.textPrimary)
            maxLines = 1
            ellipsize = TextUtils.TruncateAt.END
        }
        headerSubtitle = TextView(this).apply {
            text = "Android Host Console"
            textSize = 12.5f
            setTextColor(ui.textSecondary)
            maxLines = 1
            ellipsize = TextUtils.TruncateAt.END
        }
        titles.addView(headerTitle)
        titles.addView(headerSubtitle)
        row.addView(titles, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
            marginEnd = ui.dp(8)
        })

        statusPill = ui.pill("Checking", ui.neutralBg, ui.neutralText)
        row.addView(statusPill)
        return row
    }

    private fun buildInterventionCard(): LinearLayout {
        val card = ui.cardContainer(fill = ui.amberBg, border = ui.amberBorder).apply { visibility = View.GONE }
        interventionTitle = TextView(this).apply {
            text = "ACTION REQUIRED"
            textSize = 12f
            typeface = Typeface.create("sans-serif-medium", Typeface.BOLD)
            setTextColor(ui.amberText)
        }
        card.addView(interventionTitle)
        interventionReason = TextView(this).apply {
            textSize = 14.5f
            typeface = Typeface.create("sans-serif-medium", Typeface.NORMAL)
            setTextColor(ui.textPrimary)
            setPadding(0, ui.dp(6), 0, ui.dp(14))
        }
        card.addView(interventionReason)
        val btnRow = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        interventionOpenBtn = ui.primaryButton("Open Screen & Resolve", bg = ui.amberText, fg = Color.parseColor("#111827")) {}
        interventionDoneBtn = ui.outlineButton("Mark Done", fg = ui.textPrimary) {
            HostRuntimeState.resolveActiveIntervention()
        }
        btnRow.addView(interventionOpenBtn, LinearLayout.LayoutParams(0, ui.dp(44), 1.3f).apply { marginEnd = ui.dp(8) })
        btnRow.addView(interventionDoneBtn, LinearLayout.LayoutParams(0, ui.dp(44), 1f))
        card.addView(btnRow)
        return card
    }

    private fun buildHeroStatusCard(): LinearLayout {
        val card = ui.cardContainer().apply { visibility = View.GONE }
        heroTitle = ui.sectionTitle("Host Stopped")
        card.addView(heroTitle)
        heroDetail = TextView(this).apply {
            textSize = 13.5f
            setTextColor(ui.textSecondary)
            setPadding(0, ui.dp(4), 0, ui.dp(14))
        }
        card.addView(heroDetail)
        heroPrimaryBtn = ui.primaryButton("Start Host") { startHost() }
        card.addView(heroPrimaryBtn, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, ui.dp(46)))
        return card
    }

    private fun buildScreensCard(): LinearLayout {
        val card = ui.cardContainer().apply { visibility = View.GONE }
        val head = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        head.addView(ui.sectionTitle("Screens & Co-Pilot"), LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        engineBadge = ui.pill("Tier 2 Checking", ui.neutralBg, ui.neutralText).apply {
            setOnClickListener { showVDisplayHelperDialog() }
        }
        head.addView(engineBadge)
        card.addView(head)

        // Main physical screen (Display 0) Co-Pilot card
        val mainBox = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            background = ui.roundedRect(ui.subCardBg, ui.cardBorder, ui.dp(12))
            setPadding(ui.dp(14), ui.dp(12), ui.dp(12), ui.dp(12))
        }
        val mainCol = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        mainCol.addView(TextView(this).apply {
            text = "Main Screen · Display 0"
            textSize = 14.5f
            typeface = Typeface.create("sans-serif-medium", Typeface.BOLD)
            setTextColor(ui.textPrimary)
        })
        mainScreenSubtitle = TextView(this).apply {
            text = "Co-Pilot ready · Auto-yields on your touch"
            textSize = 12.5f
            setTextColor(ui.textSecondary)
            setPadding(0, ui.dp(2), 0, 0)
        }
        mainCol.addView(mainScreenSubtitle)
        mainBox.addView(mainCol, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply { marginEnd = ui.dp(10) })
        mainScreenToggleBtn = ui.compactChipButton("Pause") {
            HostRuntimeState.toggleMainScreenPaused()
        }
        mainBox.addView(mainScreenToggleBtn)
        card.addView(mainBox, ui.marginParams(top = 14))

        virtualDisplaysContainer = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        card.addView(virtualDisplaysContainer, ui.marginParams(top = 10))
        return card
    }

    private fun buildActivityCard(): LinearLayout {
        val card = ui.cardContainer().apply { visibility = View.GONE }
        card.addView(ui.sectionTitle("Recent Activity"))
        activityListContainer = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        card.addView(activityListContainer, ui.marginParams(top = 10))
        return card
    }

    private fun buildReadinessCard(): LinearLayout {
        val card = ui.cardContainer().apply { visibility = View.GONE }
        card.addView(ui.sectionTitle("System Readiness"))
        val r1 = readinessRow("Android Control (Accessibility)", "Enable") {
            startActivity(Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS))
        }
        accBadge = r1.second; accBtn = r1.third
        card.addView(r1.first, ui.marginParams(top = 12))
        card.addView(ui.divider(), ui.dividerParams())

        val r2 = readinessRow("Virtual Display Engine (UID 2000)", "Guide") { showVDisplayHelperDialog() }
        vdisplayBadge = r2.second; vdisplayBtn = r2.third
        card.addView(r2.first)
        card.addView(ui.divider(), ui.dividerParams())

        val r3 = readinessRow("Live Notifications", "Allow") { requestNotificationPermission() }
        notifBadge = r3.second; notifBtn = r3.third
        card.addView(r3.first)
        card.addView(ui.divider(), ui.dividerParams())

        val r4 = readinessRow("Unrestricted Battery", "Allow") {
            startActivity(Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS))
        }
        batBadge = r4.second; batBtn = r4.third
        card.addView(r4.first)
        return card
    }

    private fun buildHostManagementCard(settings: SharedPreferences): LinearLayout {
        val card = ui.cardContainer().apply { visibility = View.GONE }
        card.addView(ui.sectionTitle("Host & Pairing"))

        val dRow = ui.infoRow("Device", settings.getString("device_label", Build.MODEL) ?: Build.MODEL)
        deviceValue = dRow.second
        card.addView(dRow.first, ui.marginParams(top = 12))

        val gRow = ui.infoRow("Gateway", settings.getString("gateway_url", "").orEmpty().ifBlank { "Configured" }) {
            copyToClipboard("Gateway URL", gatewayValue.text.toString())
        }
        gatewayValue = gRow.second
        card.addView(gRow.first, ui.marginParams(top = 9))

        val eRow = ui.infoRow("Environment", "", monospace = true) {
            copyToClipboard("Environment ID", envIdValue.text.toString())
        }
        envIdRow = eRow.first; envIdValue = eRow.second
        card.addView(envIdRow, ui.marginParams(top = 9))

        val sRow = ui.infoRow("Transport", "Idle", monospace = true)
        diagValue = sRow.second
        card.addView(sRow.first, ui.marginParams(top = 9))

        card.addView(ui.divider(), ui.dividerParams(12))
        val roleRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        roleRow.addView(TextView(this).apply {
            text = "Device Role"
            textSize = 13.5f
            setTextColor(ui.textSecondary)
        }, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        rolePersonalBtn = ui.compactChipButton("Personal") { setDeviceRole(settings, dedicated = false) }
        roleDedicatedBtn = ui.compactChipButton("Dedicated") { setDeviceRole(settings, dedicated = true) }
        roleRow.addView(rolePersonalBtn, LinearLayout.LayoutParams(LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT).apply { marginEnd = ui.dp(6) })
        roleRow.addView(roleDedicatedBtn)
        card.addView(roleRow)

        val actionsRow = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        reconnectHostButton = ui.outlineButton("Reconnect") { triggerImmediateReconnect() }
        toggleHostButton = ui.outlineButton("Stop Host") {
            if (hostActive) stopHost() else startHost()
        }
        actionsRow.addView(reconnectHostButton, LinearLayout.LayoutParams(0, ui.dp(44), 1f).apply { marginEnd = ui.dp(10) })
        actionsRow.addView(toggleHostButton, LinearLayout.LayoutParams(0, ui.dp(44), 1f))
        card.addView(actionsRow, ui.marginParams(top = 16))

        forgetButton = Button(this).apply {
            text = "Forget Pairing"
            isAllCaps = false
            textSize = 13.5f
            setTextColor(ui.redText)
            background = ui.roundedRect(Color.TRANSPARENT, 0, ui.dp(10))
            stateListAnimator = null
            setOnClickListener { confirmForgetPairing() }
        }
        card.addView(forgetButton, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, ui.dp(40)).apply {
            topMargin = ui.dp(8)
        })
        return card
    }

    private fun buildOnboardingSection(settings: SharedPreferences): LinearLayout {
        val section = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        onboardingProgress = TextView(this).apply {
            text = "Setup Checklist"
            textSize = 13f
            typeface = Typeface.create("sans-serif-medium", Typeface.BOLD)
            setTextColor(ui.textSecondary)
            setPadding(ui.dp(4), 0, ui.dp(4), ui.dp(8))
        }
        section.addView(onboardingProgress)

        val card1 = ui.cardContainer()
        val h1 = stepHeader("1. Pair with Gateway")
        step1Badge = h1.second
        card1.addView(h1.first)
        step1Body = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        val descRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        descRow.addView(TextView(this).apply {
            text = "Paste your Gateway invitation or enter the address and short code."
            textSize = 13f
            setTextColor(ui.textSecondary)
        }, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply { marginEnd = ui.dp(10) })
        descRow.addView(ui.compactChipButton("Paste") { pasteInvitationFromClipboard() })
        step1Body.addView(descRow, ui.marginParams(top = 8, bottom = 12))

        gatewayInput = ui.styledInput("https://your-gateway:port", settings.getString("gateway_url", "") ?: "", InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_URI)
        codeInput = ui.styledInput("Invitation short code", "", InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD)
        labelInput = ui.styledInput("Device name", settings.getString("device_label", Build.MODEL) ?: Build.MODEL, InputType.TYPE_CLASS_TEXT)
        step1Body.addView(ui.fieldLabel("Gateway URL"))
        step1Body.addView(gatewayInput, ui.marginParams(top = 5, bottom = 10))
        step1Body.addView(ui.fieldLabel("Invitation code"))
        step1Body.addView(codeInput, ui.marginParams(top = 5, bottom = 10))
        step1Body.addView(ui.fieldLabel("Device name"))
        step1Body.addView(labelInput, ui.marginParams(top = 5, bottom = 14))
        pairButton = ui.primaryButton("Pair Device") { onPairClicked(settings) }
        step1Body.addView(pairButton, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, ui.dp(46)))
        setupMessage = TextView(this).apply {
            textSize = 13f
            setTextColor(ui.redText)
            visibility = View.GONE
            setPadding(0, ui.dp(10), 0, 0)
        }
        step1Body.addView(setupMessage)
        card1.addView(step1Body)
        section.addView(card1)

        val card2 = ui.cardContainer()
        val h2 = stepHeader("2. Enable Android Control")
        step2Badge = h2.second
        card2.addView(h2.first)
        step2Body = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        step2Body.addView(TextView(this).apply {
            text = "Sideloaded APK? First open App Info → tap menu (top right) → Allow restricted settings, then enable Styx in Accessibility."
            textSize = 13f
            setTextColor(ui.textSecondary)
            setPadding(0, ui.dp(8), 0, ui.dp(12))
        })
        val bRow2 = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        bRow2.addView(ui.outlineButton("App Info") { openAppInfo() }, LinearLayout.LayoutParams(0, ui.dp(44), 1f).apply { marginEnd = ui.dp(8) })
        bRow2.addView(ui.primaryButton("Accessibility") {
            startActivity(Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS))
        }, LinearLayout.LayoutParams(0, ui.dp(44), 1.3f))
        step2Body.addView(bRow2)
        card2.addView(step2Body)
        section.addView(card2, ui.marginParams(top = 12))

        val card3 = ui.cardContainer()
        val h3 = stepHeader("3. Live Status & Background")
        step3Badge = h3.second
        card3.addView(h3.first)
        step3Body = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        val sn = readinessRow("Live Notifications", "Allow") { requestNotificationPermission() }
        setupNotifBadge = sn.second; setupNotifBtn = sn.third
        step3Body.addView(sn.first, ui.marginParams(top = 10))
        step3Body.addView(ui.divider(), ui.dividerParams())
        val sb = readinessRow("Unrestricted Battery", "Allow") {
            startActivity(Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS))
        }
        setupBatBadge = sb.second; setupBatBtn = sb.third
        step3Body.addView(sb.first)
        card3.addView(step3Body)
        section.addView(card3, ui.marginParams(top = 12))
        return section
    }

    private fun inspectDisplaysDirectly(): JSONArray {
        val accDisplays = StyxAccessibilityService.instance?.inspectDisplaysForUi()?.optJSONArray("displays")
        val pkgById = HashMap<Int, String>()
        if (accDisplays != null) {
            for (i in 0 until accDisplays.length()) {
                val obj = accDisplays.optJSONObject(i) ?: continue
                val id = obj.optInt("display_id", -1)
                val pkg = obj.optString("package_name", "").takeIf { it.isNotBlank() && it != "null" }
                if (id >= 0 && pkg != null) pkgById[id] = pkg
            }
        }
        val helperConnected = VDisplayClient.isConnected
        val managedIds = if (helperConnected) VDisplayClient.listManagedDisplayIds() else emptySet()
        val snap = HostRuntimeState.snapshot()
        val dm = getSystemService(DisplayManager::class.java)
        val result = JSONArray()
        for (target in dm.displays) {
            val id = target.displayId
            val mode = runCatching { target.mode }.getOrNull()
            val w = mode?.physicalWidth?.takeIf { it > 0 } ?: 1080
            val h = mode?.physicalHeight?.takeIf { it > 0 } ?: 2340
            val pkg = pkgById[id] ?: snap.displayActivities[id]?.packageName
            result.put(
                JSONObject()
                    .put("display_id", id)
                    .put("name", target.name ?: "Display $id")
                    .put("width", w)
                    .put("height", h)
                    .put("managed", id in managedIds)
                    .put("package_name", pkg ?: JSONObject.NULL)
            )
        }
        return result
    }

    private fun refreshPlatformFacts(syncNative: Boolean) {
        if (refreshBusy) return
        refreshBusy = true
        worker.execute {
            val paired = CredentialStore(applicationContext).exists()
            if (syncNative) {
                runCatching { NativeHost.status() }.getOrNull()?.let { HostRuntimeState.onRustStatusJson(it) }
            }
            val perms = AndroidPlatform.readiness(applicationContext)
            val displays = inspectDisplaysDirectly()
            runOnUiThread {
                cachedPaired = paired
                cachedPerms = perms
                cachedDisplays = displays
                refreshBusy = false
                renderConsole(HostRuntimeState.snapshot())
            }
        }
    }

    private fun renderConsole(snap: HostRuntimeState.Snapshot) {
        val paired = cachedPaired
        val accReady = cachedPerms.optBoolean("accessibility", false)
        val batReady = cachedPerms.optBoolean("ignoring_battery_optimizations", false)
        val helperReady = cachedPerms.optBoolean("vdisplay_helper", VDisplayClient.isConnected)
        val notifReady = hasNotificationPermission()
        val bgReady = batReady && notifReady
        val allSetupDone = paired && accReady && bgReady

        val settings = getSharedPreferences("settings", MODE_PRIVATE)
        val savedGateway = settings.getString("gateway_url", "").orEmpty()
        val savedLabel = settings.getString("device_label", Build.MODEL).orEmpty().ifBlank { Build.MODEL }

        headerTitle.text = if (paired) savedLabel else "Styx"
        headerSubtitle.text = if (paired) snap.friendlyTitle() else "Android Host Setup"
        hostActive = paired && snap.isHostActive()

        when {
            !paired -> ui.applyPill(statusPill, "Setup", ui.neutralBg, ui.neutralText)
            snap.activeIntervention?.status == "pending" -> ui.applyPill(statusPill, "Action!", ui.amberBg, ui.amberText)
            snap.hostState == "connected" -> ui.applyPill(statusPill, snap.statusChipText(), ui.greenBg, ui.greenText)
            snap.hostState in setOf("starting", "running", "connecting", "reconnecting", "disconnected") ->
                ui.applyPill(statusPill, snap.statusChipText(), ui.amberBg, ui.amberText)
            snap.hostState in setOf("revoked", "failed") -> ui.applyPill(statusPill, "Attention", ui.redBg, ui.redText)
            else -> ui.applyPill(statusPill, "Stopped", ui.neutralBg, ui.neutralText)
        }

        // Zone A1: Manual Intervention Card
        val pending = snap.activeIntervention?.takeIf { it.status == "pending" && paired }
        if (pending != null) {
            val targetName = if (pending.displayId == 0) "Main Screen (Display 0)" else "Virtual Display ${pending.displayId}"
            interventionTitle.text = "ACTION REQUIRED · ${targetName.uppercase()}"
            interventionReason.text = pending.reason
            if (pending.displayId > 0) {
                interventionOpenBtn.visibility = View.VISIBLE
                interventionOpenBtn.setOnClickListener { openDisplayViewer(pending.displayId) }
            } else {
                interventionOpenBtn.visibility = View.GONE
            }
            interventionCard.visibility = View.VISIBLE
        } else {
            interventionCard.visibility = View.GONE
        }

        // Zone A2: Hero Start / Reconnect Banner when Host is offline or reconnecting
        if (paired && snap.hostState !in setOf("connected", "stopping")) {
            heroStatusCard.visibility = View.VISIBLE
            heroTitle.text = snap.friendlyTitle()
            heroDetail.text = snap.friendlyDetail()
            when {
                snap.hostState in setOf("reconnecting", "disconnected", "connecting", "starting") -> {
                    heroPrimaryBtn.text = "Reconnect Now"
                    heroPrimaryBtn.setOnClickListener { triggerImmediateReconnect() }
                }
                snap.hostState == "revoked" -> {
                    heroPrimaryBtn.text = "Forget Pairing to Re-Pair"
                    heroPrimaryBtn.setOnClickListener { confirmForgetPairing() }
                }
                else -> {
                    heroPrimaryBtn.text = "Start Host"
                    heroPrimaryBtn.setOnClickListener { startHost() }
                }
            }
            heroPrimaryBtn.isEnabled = !actionBusy
        } else {
            heroStatusCard.visibility = View.GONE
        }

        // Guided Setup checklist visibility
        onboardingSection.visibility = if (allSetupDone) View.GONE else View.VISIBLE
        val doneCount = listOf(paired, accReady, bgReady).count { it }
        onboardingProgress.text = "Setup · $doneCount of 3 ready"
        step1Body.visibility = if (paired) View.GONE else View.VISIBLE
        ui.applyPill(step1Badge, if (paired) "Paired" else "Required", if (paired) ui.greenBg else ui.neutralBg, if (paired) ui.greenText else ui.neutralText)
        step2Body.visibility = if (accReady) View.GONE else View.VISIBLE
        ui.applyPill(step2Badge, if (accReady) "Enabled" else "Required", if (accReady) ui.greenBg else ui.amberBg, if (accReady) ui.greenText else ui.amberText)
        step3Body.visibility = if (bgReady) View.GONE else View.VISIBLE
        ui.applyPill(step3Badge, if (bgReady) "Ready" else "Recommended", if (bgReady) ui.greenBg else ui.neutralBg, if (bgReady) ui.greenText else ui.neutralText)
        updateReadinessRow(notifReady, "Allowed", setupNotifBadge, setupNotifBtn)
        updateReadinessRow(batReady, "Unrestricted", setupBatBadge, setupBatBtn)

        // Console cards (shown whenever paired)
        val showConsole = paired
        screensCard.visibility = if (showConsole) View.VISIBLE else View.GONE
        activityCard.visibility = if (showConsole) View.VISIBLE else View.GONE
        diagnosticsToggleRow.visibility = if (showConsole) View.VISIBLE else View.GONE
        readinessCard.visibility = if (allSetupDone) View.VISIBLE else View.GONE
        hostManageCard.visibility = if (showConsole) View.VISIBLE else View.GONE
        if (showConsole) {
            val needsAttention = !accReady || !helperReady || snap.hostState in setOf("revoked", "failed")
            if (!diagnosticsUserToggled) {
                diagnosticsExpanded = dedicatedHostRole || needsAttention
            }
            diagnosticsToggleLabel.text = when {
                needsAttention -> "Device & Diagnostics · Attention"
                dedicatedHostRole -> "Device & Diagnostics · Dedicated"
                else -> "Device & Diagnostics"
            }
            updateDeviceRoleButtons()
            updateDiagnosticsDrawerVisibility()
        } else {
            diagnosticsBody.visibility = View.GONE
        }

        // Update 90:10 Slim Edge Rail state (with amber intervention alert & live app label)
        val pendingSlim = snap.activeIntervention?.takeIf { it.status == "pending" }
        val slimDotColor = when {
            !paired || !hostActive -> ui.neutralText
            pendingSlim != null -> ui.amberText
            snap.hostState == "connected" -> ui.greenText
            snap.hostState in setOf("revoked", "failed") -> ui.redText
            else -> ui.amberText
        }
        slimRailContainer.setBackgroundColor(
            Color.parseColor(if (pendingSlim != null) "#241809" else "#0B0D12"),
        )
        slimStatusDot.background = ui.roundedRect(slimDotColor, 0, ui.dp(999))
        slimChipText.text = if (paired) snap.statusChipText() else "Setup"
        val activeBg = snap.activeBackgroundDisplays().firstOrNull()
        val liveAppShort = activeBg?.packageName?.substringAfterLast('.')?.take(10)
        slimDetailText.text = when {
            pendingSlim != null -> "D${pendingSlim.displayId}\nAction!"
            activeBg != null && liveAppShort != null -> "D${activeBg.displayId}\n$liveAppShort"
            activeBg != null -> "D${activeBg.displayId} live"
            snap.mainScreenPausedManual -> "Main\npaused"
            hostActive -> "Tap to\nexpand"
            else -> "Stopped"
        }
        slimActionBtn.text = when {
            pendingSlim != null -> "Done"
            !hostActive -> "Start"
            snap.mainScreenPausedManual -> "Resume"
            else -> "Pause"
        }
        slimActionBtn.setOnClickListener {
            when {
                pendingSlim != null -> HostRuntimeState.resolveActiveIntervention(pendingSlim.id)
                hostActive -> HostRuntimeState.toggleMainScreenPaused()
                else -> startHost()
            }
        }
        glassCanvasView.renderRuntimeState(snap)

        if (showConsole) {
            renderScreensSection(snap, accReady, helperReady)
            renderActivityFeed(snap)
            updateReadinessRow(accReady, "Enabled", accBadge, accBtn)
            if (helperReady) {
                ui.applyPill(vdisplayBadge, "Tier 2 Ready", ui.greenBg, ui.greenText)
                vdisplayBadge.visibility = View.VISIBLE
                vdisplayBtn.visibility = View.GONE
            } else {
                ui.applyPill(vdisplayBadge, "Optional", ui.neutralBg, ui.neutralText)
                vdisplayBadge.visibility = View.GONE
                vdisplayBtn.visibility = View.VISIBLE
            }
            updateReadinessRow(notifReady, "Allowed", notifBadge, notifBtn)
            updateReadinessRow(batReady, "Unrestricted", batBadge, batBtn)

            deviceValue.text = savedLabel
            gatewayValue.text = savedGateway.ifBlank { "Configured" }
            val envId = snap.environmentId
            if (envId.isNotBlank()) {
                envIdValue.text = envId
                envIdRow.visibility = View.VISIBLE
            } else {
                envIdRow.visibility = View.GONE
            }
            diagValue.text = buildString {
                append(snap.hostState)
                append(" · ")
                append(snap.networkTransport)
                snap.errorCode?.let { append(" (").append(it).append(")") }
            }
            reconnectHostButton.isEnabled = !actionBusy && hostActive
            toggleHostButton.isEnabled = !actionBusy
            toggleHostButton.text = if (hostActive) "Stop Host" else "Start Host"
            toggleHostButton.setTextColor(if (hostActive) ui.textPrimary else ui.accentText)
            toggleHostButton.background = if (hostActive) {
                ui.roundedRect(Color.TRANSPARENT, ui.cardBorder, ui.dp(12))
            } else {
                ui.roundedRect(ui.accentBg, 0, ui.dp(12))
            }
        }
    }

    private fun renderScreensSection(snap: HostRuntimeState.Snapshot, accReady: Boolean, helperReady: Boolean) {
        if (helperReady) {
            ui.applyPill(engineBadge, "Engine · Tier 2", ui.greenBg, ui.greenText)
        } else {
            ui.applyPill(engineBadge, "Helper Offline", ui.amberBg, ui.amberText)
        }
        val now = SystemClock.elapsedRealtime()
        when {
            !accReady -> {
                mainScreenSubtitle.text = "Enable Android Control to allow screen navigation"
                mainScreenToggleBtn.text = "Setup"
                mainScreenToggleBtn.setOnClickListener { startActivity(Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS)) }
            }
            snap.mainScreenPausedManual -> {
                mainScreenSubtitle.text = "Paused by you · Agent cannot touch Display 0"
                mainScreenToggleBtn.text = "Resume"
                mainScreenToggleBtn.background = ui.roundedRect(ui.accentBg, 0, ui.dp(999))
                mainScreenToggleBtn.setTextColor(ui.accentText)
                mainScreenToggleBtn.setOnClickListener { HostRuntimeState.resumeMainScreenNow() }
            }
            snap.isTouchPreempted(now) -> {
                mainScreenSubtitle.text = "Yielded to your touch · Co-Pilot resumes shortly"
                mainScreenToggleBtn.text = "Resume"
                mainScreenToggleBtn.background = ui.roundedRect(ui.amberBg, ui.amberBorder, ui.dp(999))
                mainScreenToggleBtn.setTextColor(ui.amberText)
                mainScreenToggleBtn.setOnClickListener { HostRuntimeState.resumeMainScreenNow() }
            }
            snap.isMainGuidingActive(now) -> {
                mainScreenSubtitle.text = "Guiding · ${snap.mainDisplayActivity?.lastAction ?: "Active"}"
                mainScreenToggleBtn.text = "Pause"
                mainScreenToggleBtn.background = ui.roundedRect(Color.TRANSPARENT, ui.cardBorder, ui.dp(999))
                mainScreenToggleBtn.setTextColor(ui.textPrimary)
                mainScreenToggleBtn.setOnClickListener { HostRuntimeState.setMainScreenPaused(true) }
            }
            else -> {
                mainScreenSubtitle.text = "Co-Pilot ready · Auto-yields when you touch"
                mainScreenToggleBtn.text = "Pause"
                mainScreenToggleBtn.background = ui.roundedRect(Color.TRANSPARENT, ui.cardBorder, ui.dp(999))
                mainScreenToggleBtn.setTextColor(ui.textPrimary)
                mainScreenToggleBtn.setOnClickListener { HostRuntimeState.setMainScreenPaused(true) }
            }
        }

        data class VirtualRowInfo(val id: Int, val name: String, val w: Int, val h: Int, val pkg: String?, val act: String?)
        val virtualList = mutableListOf<VirtualRowInfo>()
        for (i in 0 until cachedDisplays.length()) {
            val d = cachedDisplays.optJSONObject(i) ?: continue
            val id = d.optInt("display_id", 0)
            if (id <= 0) continue
            val name = d.optString("name", "Display $id")
            val w = d.optInt("width", 1080)
            val h = d.optInt("height", 2340)
            val pkg = d.optString("package_name", "").takeIf { it.isNotBlank() && it != "null" }
                ?: snap.displayActivities[id]?.packageName
            val act = snap.displayActivities[id]?.lastAction
            virtualList.add(VirtualRowInfo(id, name, w, h, pkg, act))
        }

        // Only drop selectedDisplayId when DisplayManager genuinely reports it gone
        val dm = getSystemService(DisplayManager::class.java)
        if (selectedDisplayId > 0 && virtualList.none { it.id == selectedDisplayId } && dm.getDisplay(selectedDisplayId) == null) {
            selectedDisplayId = -1
            compactUserDismissedGlass = false
            if (compactFocusGlass) {
                compactFocusGlass = false
                applyAdaptiveLayout(force = true)
            }
        }
        if (selectedDisplayId <= 0 && virtualList.isNotEmpty() && isDualPaneMode()) {
            selectedDisplayId = snap.activeBackgroundDisplays().firstOrNull()?.displayId
                ?.takeIf { id -> virtualList.any { it.id == id } }
                ?: virtualList.first().id
            if (!compactUserDismissedGlass) {
                compactFocusGlass = true
            }
        }

        val selectedInfo = virtualList.firstOrNull { it.id == selectedDisplayId }
        if (selectedInfo != null) {
            glassCanvasView.bindDisplay(
                displayId = selectedInfo.id,
                title = selectedInfo.pkg?.substringAfterLast('.') ?: selectedInfo.name,
                width = selectedInfo.w,
                height = selectedInfo.h,
                detailSuffix = selectedInfo.act,
            )
            syncGlassCanvasActivity()
        } else {
            glassCanvasView.showIdleState(helperReady)
        }

        virtualDisplaysContainer.removeAllViews()
        for ((idx, item) in virtualList.withIndex()) {
            val isSelected = isDualPaneMode() && item.id == selectedDisplayId
            val row = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
                background = ui.roundedRect(
                    if (isSelected) ui.greenBg else ui.subCardBg,
                    if (isSelected) ui.greenText else ui.cardBorder,
                    ui.dp(12),
                )
                setPadding(ui.dp(14), ui.dp(11), ui.dp(12), ui.dp(11))
                setOnClickListener { openDisplayViewer(item.id, item.name, item.w, item.h) }
            }
            val col = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
            col.addView(TextView(this).apply {
                text = "${item.name} · Display ${item.id}"
                textSize = 14f
                typeface = Typeface.create("sans-serif-medium", Typeface.BOLD)
                setTextColor(ui.textPrimary)
            })
            val detailParts = mutableListOf("${item.w}×${item.h}")
            item.pkg?.substringAfterLast('.')?.let { detailParts.add(it) }
            item.act?.let { detailParts.add(it) }
            col.addView(TextView(this).apply {
                text = detailParts.joinToString(" · ")
                textSize = 12f
                setTextColor(ui.textSecondary)
                maxLines = 1
                ellipsize = TextUtils.TruncateAt.END
            })
            row.addView(col, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply { marginEnd = ui.dp(10) })
            val chipLabel = if (isSelected) "Live" else "View"
            val chipBg = if (isSelected) ui.greenBg else Color.TRANSPARENT
            val chipFg = if (isSelected) ui.greenText else ui.textPrimary
            row.addView(ui.compactChipButton(chipLabel, bg = chipBg, fg = chipFg) {
                openDisplayViewer(item.id, item.name, item.w, item.h)
            })
            virtualDisplaysContainer.addView(row, ui.marginParams(top = if (idx == 0) 0 else 8))
        }
        if (virtualList.isEmpty()) {
            virtualDisplaysContainer.addView(TextView(this).apply {
                text = if (helperReady) {
                    "No virtual displays active · Agents create isolated screens on demand."
                } else {
                    "No virtual displays active · Start Tier 2 vdisplay-helper for background screens."
                }
                textSize = 12.5f
                setTextColor(ui.textSecondary)
                setPadding(ui.dp(4), ui.dp(4), ui.dp(4), 0)
            })
        }
    }

    private fun renderActivityFeed(snap: HostRuntimeState.Snapshot) {
        activityListContainer.removeAllViews()
        val items = snap.recentActivity.take(7)
        if (items.isEmpty()) {
            activityListContainer.addView(TextView(this).apply {
                text = "Idle · Waiting for agent commands"
                textSize = 13f
                setTextColor(ui.textSecondary)
            })
            return
        }
        for ((idx, item) in items.withIndex()) {
            val row = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
            }
            row.addView(TextView(this).apply {
                text = item.timeLabel
                textSize = 11.5f
                typeface = Typeface.MONOSPACE
                setTextColor(ui.textSecondary)
            }, LinearLayout.LayoutParams(LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT).apply {
                marginEnd = ui.dp(8)
            })
            val (tagBg, tagFg) = when {
                item.tag == "Alert" -> ui.amberBg to ui.amberText
                item.tag == "Net" -> ui.neutralBg to ui.textPrimary
                item.tag == "D0" || item.tag == "Main" -> ui.greenBg to ui.greenText
                else -> ui.neutralBg to ui.neutralText
            }
            row.addView(ui.pill(item.tag, tagBg, tagFg), LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ).apply { marginEnd = ui.dp(8) })
            row.addView(TextView(this).apply {
                text = item.summary
                textSize = 13f
                setTextColor(ui.textPrimary)
                maxLines = 1
                ellipsize = TextUtils.TruncateAt.END
            }, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
            activityListContainer.addView(row, ui.marginParams(top = if (idx == 0) 0 else 8))
        }
    }

    private fun openDisplayViewer(displayId: Int, fallbackName: String? = null, fallbackW: Int = 1080, fallbackH: Int = 2340) {
        var name = fallbackName ?: "Virtual Display"
        var w = fallbackW
        var h = fallbackH
        for (i in 0 until cachedDisplays.length()) {
            val d = cachedDisplays.optJSONObject(i) ?: continue
            if (d.optInt("display_id", -1) == displayId) {
                val pkg = d.optString("package_name", "").takeIf { it.isNotBlank() && it != "null" }
                name = pkg?.substringAfterLast('.') ?: d.optString("name", name)
                w = d.optInt("width", w)
                h = d.optInt("height", h)
                break
            }
        }
        selectedDisplayId = displayId
        compactUserDismissedGlass = false
        compactFocusGlass = true
        glassCanvasView.bindDisplay(displayId, name, w, h)
        applyAdaptiveLayout(force = true)
        renderConsole(HostRuntimeState.snapshot())
    }

    private fun showVDisplayHelperDialog() {
        val connected = VDisplayClient.isConnected
        val msg = if (connected) {
            "Tier 2 Virtual Display Engine (UID 2000 shell daemon) is connected and ready to create isolated background screens."
        } else {
            "Virtual displays run inside a lightweight non-root ADB shell daemon (survives until phone reboot).\n\nFrom your paired workstation, run:\nsrc/host/android/vdisplay-helper.sh start"
        }
        AlertDialog.Builder(this)
            .setTitle("Virtual Display Engine")
            .setMessage(msg)
            .setPositiveButton("OK", null)
            .show()
    }

    private fun triggerImmediateReconnect() {
        if (!CredentialStore(applicationContext).exists()) return
        startForegroundService(Intent(this, HostService::class.java).setAction(HostService.ACTION_RECONNECT))
        Toast.makeText(this, "Reconnecting to Gateway…", Toast.LENGTH_SHORT).show()
    }

    private fun startHost() {
        requestNotificationPermission()
        startForegroundService(Intent(this, HostService::class.java))
        refreshPlatformFacts(syncNative = false)
    }

    private fun stopHost() {
        startService(Intent(this, HostService::class.java).setAction(HostService.STOP))
    }

    private fun handleIncomingIntent(intent: Intent?) {
        if (intent == null) return
        if (intent.hasExtra(DynamicPillOverlay.EXTRA_PEEK_DISPLAY_ID)) {
            val id = intent.getIntExtra(DynamicPillOverlay.EXTRA_PEEK_DISPLAY_ID, -1)
            intent.removeExtra(DynamicPillOverlay.EXTRA_PEEK_DISPLAY_ID)
            if (id > 0) {
                main.post { openDisplayViewer(id) }
            }
            return
        }
        if (intent.action != Intent.ACTION_VIEW) return
        val uri = intent.data ?: return
        if (!uri.scheme.equals("styx", ignoreCase = true) || !uri.host.equals("pair", ignoreCase = true)) return
        intent.data = null
        val origin = uri.getQueryParameter("origin")?.trim()?.takeIf {
            it.startsWith("https://", true) || it.startsWith("http://", true)
        }
        val code = uri.getQueryParameter("code")?.trim()?.takeIf { it.isNotEmpty() }
        if (origin == null && code == null) return
        if (CredentialStore(applicationContext).exists()) {
            AlertDialog.Builder(this)
                .setTitle("Already paired")
                .setMessage("This phone is already paired to a Gateway. Scroll to Host & Pairing and tap Forget Pairing first to pair with another Gateway.")
                .setPositiveButton("OK", null)
                .show()
            return
        }
        if (origin != null) gatewayInput.setText(origin)
        if (code != null) codeInput.setText(code)
        showSetupMessage("Filled invitation link. Review the Gateway URL and tap Pair Device.", isError = false)
    }

    private fun parseInvitation(raw: String): Pair<String?, String?> {
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) return null to null
        if (trimmed.startsWith("styx://", ignoreCase = true)) {
            val uri = Uri.parse(trimmed)
            if (uri.host.equals("pair", ignoreCase = true)) {
                val origin = uri.getQueryParameter("origin")?.trim()?.takeIf {
                    it.startsWith("https://", true) || it.startsWith("http://", true)
                }
                val code = uri.getQueryParameter("code")?.trim()?.takeIf { it.isNotEmpty() }
                if (origin != null || code != null) return origin to code
            }
        }
        val tokens = trimmed.split(Regex("\\s+")).filter { it.isNotBlank() }
        if (tokens.size >= 2) {
            val urlToken = tokens.firstOrNull { it.startsWith("https://", true) || it.startsWith("http://", true) }
            if (urlToken != null) return urlToken to tokens.firstOrNull { it != urlToken }
        }
        return if (trimmed.startsWith("https://", true) || trimmed.startsWith("http://", true)) trimmed to null else null to trimmed
    }

    private fun pasteInvitationFromClipboard() {
        val clip = getSystemService(ClipboardManager::class.java)?.primaryClip
        val text = clip?.takeIf { it.itemCount > 0 }?.getItemAt(0)?.coerceToText(this)?.toString().orEmpty()
        if (text.isBlank()) {
            showSetupMessage("Clipboard is empty.", isError = true)
            return
        }
        val (url, code) = parseInvitation(text)
        if (url != null) gatewayInput.setText(url)
        if (code != null) codeInput.setText(code)
        when {
            url != null && code != null -> showSetupMessage("Filled Gateway URL and invitation code from clipboard.", isError = false)
            url != null -> showSetupMessage("Filled Gateway URL. Enter the invitation code.", isError = false)
            code != null -> showSetupMessage("Filled invitation code from clipboard.", isError = false)
            else -> showSetupMessage("Could not recognize a Gateway URL or code in clipboard.", isError = true)
        }
    }

    private fun showSetupMessage(message: String, isError: Boolean) {
        setupMessage.text = message
        setupMessage.setTextColor(if (isError) ui.redText else ui.greenText)
        setupMessage.visibility = View.VISIBLE
    }

    private fun onPairClicked(settings: SharedPreferences) {
        var gatewayUrl = gatewayInput.text.toString().trim()
        var invitationCode = codeInput.text.toString().trim()
        if (invitationCode.isBlank()) {
            val (u, c) = parseInvitation(gatewayUrl)
            if (u != null && c != null) { gatewayUrl = u; invitationCode = c; gatewayInput.setText(u) }
        } else if (gatewayUrl.isBlank()) {
            val (u, c) = parseInvitation(invitationCode)
            if (u != null && c != null) { gatewayUrl = u; invitationCode = c; gatewayInput.setText(u) }
        }
        val deviceLabel = labelInput.text.toString().trim().ifEmpty { Build.MODEL }
        if (gatewayUrl.isBlank() || invitationCode.isBlank()) {
            showSetupMessage("Enter your Gateway URL and invitation short code.", isError = true)
            return
        }
        codeInput.text.clear()
        actionBusy = true
        pairButton.isEnabled = false
        pairButton.text = "Pairing…"
        setupMessage.visibility = View.GONE
        settings.edit().putString("gateway_url", gatewayUrl).putString("device_label", deviceLabel).apply()
        worker.execute {
            try {
                val result = JSONObject(NativeHost.pair(gatewayUrl, invitationCode, deviceLabel, AndroidPlatform(applicationContext)))
                runOnUiThread {
                    actionBusy = false
                    pairButton.isEnabled = true
                    pairButton.text = "Pair Device"
                    if (result.optBoolean("ok", false)) {
                        cachedPaired = true
                        startHost()
                    } else {
                        val code = result.optJSONObject("error")?.optString("code")?.takeIf { it.isNotBlank() }
                        showSetupMessage(
                            if (code != null) "Pairing failed ($code)." else "Pairing failed. Verify the Gateway URL and invitation code.",
                            isError = true,
                        )
                    }
                    refreshPlatformFacts(syncNative = true)
                }
            } catch (_: Exception) {
                runOnUiThread {
                    actionBusy = false
                    pairButton.isEnabled = true
                    pairButton.text = "Pair Device"
                    showSetupMessage("Pairing failed. Check the Gateway address and invitation state.", isError = true)
                }
            }
        }
    }

    private fun confirmForgetPairing() {
        AlertDialog.Builder(this)
            .setTitle("Forget pairing?")
            .setMessage("Stop this Host and remove its local pairing credentials. A new invitation is required to pair again. Revoke the old device record separately on your Gateway.")
            .setNegativeButton("Cancel", null)
            .setPositiveButton("Forget") { _, _ ->
                stopHost()
                actionBusy = true
                forgetButton.isEnabled = false
                toggleHostButton.isEnabled = false
                worker.execute {
                    runCatching { NativeHost.forget(AndroidPlatform(applicationContext)) }
                    runOnUiThread {
                        actionBusy = false
                        cachedPaired = false
                        codeInput.text.clear()
                        forgetButton.isEnabled = true
                        toggleHostButton.isEnabled = true
                        setupMessage.visibility = View.GONE
                        refreshPlatformFacts(syncNative = true)
                    }
                }
            }
            .show()
    }

    private fun copyToClipboard(label: String, text: String) {
        if (text.isBlank()) return
        getSystemService(ClipboardManager::class.java)?.setPrimaryClip(ClipData.newPlainText(label, text))
        Toast.makeText(this, "Copied $label", Toast.LENGTH_SHORT).show()
    }

    private fun openAppInfo() {
        startActivity(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.fromParts("package", packageName, null)))
    }

    private fun hasNotificationPermission(): Boolean =
        Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU ||
            checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED

    private fun requestNotificationPermission() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU && !hasNotificationPermission()) {
            requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), 1)
        }
    }

    private fun stepHeader(title: String): Pair<LinearLayout, TextView> {
        val row = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        row.addView(ui.sectionTitle(title), LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
            marginEnd = ui.dp(10)
        })
        val badge = ui.pill("Required", ui.neutralBg, ui.neutralText)
        row.addView(badge)
        return row to badge
    }

    private fun readinessRow(title: String, actionLabel: String, onClick: () -> Unit): Triple<LinearLayout, TextView, Button> {
        val row = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        row.addView(TextView(this).apply {
            text = title
            textSize = 13.5f
            setTextColor(ui.textPrimary)
        }, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply { marginEnd = ui.dp(8) })
        val badge = ui.pill("Ready", ui.greenBg, ui.greenText)
        row.addView(badge)
        val btn = ui.compactChipButton(actionLabel, bg = ui.accentBg, border = 0, fg = ui.accentText, onClick = onClick)
        row.addView(btn)
        return Triple(row, badge, btn)
    }

    private fun updateReadinessRow(ready: Boolean, readyLabel: String, badge: TextView, action: Button) {
        if (ready) {
            ui.applyPill(badge, readyLabel, ui.greenBg, ui.greenText)
            badge.visibility = View.VISIBLE
            action.visibility = View.GONE
        } else {
            badge.visibility = View.GONE
            action.visibility = View.VISIBLE
        }
    }
}
