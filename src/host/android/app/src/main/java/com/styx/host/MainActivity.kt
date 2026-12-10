package com.styx.host

import android.Manifest
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Intent
import android.content.SharedPreferences
import android.content.pm.PackageManager
import android.content.res.Configuration
import android.hardware.display.DisplayManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.provider.Settings
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.OnBackPressedCallback
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.lifecycle.lifecycleScope
import androidx.window.layout.FoldingFeature
import androidx.window.layout.WindowInfoTracker
import com.styx.host.ui.StyxActions
import com.styx.host.ui.StyxApp
import com.styx.host.ui.StyxTheme
import com.styx.host.ui.StyxUiState
import com.styx.host.ui.VirtualDisplayInfo
import com.styx.host.vdisplay.VDisplayClient
import com.styx.host.vdisplay.selfheal.AdbPairingNotification
import com.styx.host.vdisplay.selfheal.VDisplaySelfHealCoordinator
import kotlinx.coroutines.launch
import org.json.JSONObject
import java.util.concurrent.Executors

class MainActivity : ComponentActivity(), StyxActions {
    private val worker = Executors.newSingleThreadExecutor()
    private val main = Handler(Looper.getMainLooper())
    private lateinit var settings: SharedPreferences

    private var uiState by mutableStateOf(StyxUiState())
    private var foldingFeatureState by mutableStateOf<FoldingFeature?>(null)
    private var multiWindowState by mutableStateOf(false)
    private var compactUserDismissedGlass = false
    private var refreshBusy = false

    private val runtimeListener: (HostRuntimeState.Snapshot) -> Unit = { snap ->
        applyRuntimeSnapshot(snap)
        refreshPlatformFacts(syncNative = false)
    }

    private val periodicDisplayPoll = object : Runnable {
        override fun run() {
            if (!uiState.activityVisible) return
            refreshPlatformFacts(syncNative = false)
            main.postDelayed(this, 2400L)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge()
        super.onCreate(savedInstanceState)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            setRecentsScreenshotEnabled(false)
        }
        settings = getSharedPreferences("settings", MODE_PRIVATE)
        multiWindowState = isInMultiWindowMode

        val initialLabel = settings.getString("device_label", Build.MODEL).orEmpty().ifBlank { Build.MODEL }
        val initialGateway = settings.getString("gateway_url", "").orEmpty()
        uiState = uiState.copy(
            paired = CredentialStore(applicationContext).exists(),
            deviceLabel = initialLabel,
            gatewayUrl = initialGateway,
            dedicatedRole = settings.getString("device_role", "personal") == "dedicated",
            pairGatewayDraft = initialGateway,
            pairLabelDraft = initialLabel,
            accessibilityEnabled = AccessibilityToggle.isAccessibilityEnabled(applicationContext),
            hasWriteSecureSettings = AccessibilityToggle.hasWriteSecureSettings(applicationContext),
            helperConnected = VDisplayClient.isConnected,
            notificationsAllowed = hasNotificationPermission(),
        )

        onBackPressedDispatcher.addCallback(this, object : OnBackPressedCallback(true) {
            override fun handleOnBackPressed() {
                when {
                    uiState.settingsOpen -> {
                        uiState = uiState.copy(settingsOpen = false)
                    }
                    uiState.compactFocusGlass -> {
                        compactUserDismissedGlass = true
                        uiState = uiState.copy(compactFocusGlass = false)
                    }
                    else -> {
                        isEnabled = false
                        onBackPressedDispatcher.onBackPressed()
                        isEnabled = true
                    }
                }
            }
        })

        lifecycleScope.launch {
            runCatching {
                WindowInfoTracker.getOrCreate(this@MainActivity)
                    .windowLayoutInfo(this@MainActivity)
                    .collect { info ->
                        foldingFeatureState = info.displayFeatures
                            .filterIsInstance<FoldingFeature>()
                            .firstOrNull()
                    }
            }
        }

        setContent {
            StyxTheme {
                StyxApp(
                    state = uiState,
                    foldingFeature = foldingFeatureState,
                    isInMultiWindow = multiWindowState,
                    actions = this,
                )
            }
        }

        handleIncomingIntent(intent)
    }

    override fun onConfigurationChanged(newConfig: Configuration) {
        super.onConfigurationChanged(newConfig)
        multiWindowState = isInMultiWindowMode
    }

    override fun onMultiWindowModeChanged(isInMultiWindowMode: Boolean, newConfig: Configuration) {
        super.onMultiWindowModeChanged(isInMultiWindowMode, newConfig)
        multiWindowState = isInMultiWindowMode
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleIncomingIntent(intent)
    }

    override fun onStart() {
        super.onStart()
        multiWindowState = isInMultiWindowMode
        uiState = uiState.copy(activityVisible = true)
        HostRuntimeState.addListener(notifyImmediately = true, runtimeListener)
        refreshPlatformFacts(syncNative = true)
        main.postDelayed(periodicDisplayPoll, 2400L)
    }

    override fun onStop() {
        uiState = uiState.copy(activityVisible = false)
        main.removeCallbacks(periodicDisplayPoll)
        HostRuntimeState.removeListener(runtimeListener)
        super.onStop()
    }

    override fun onDestroy() {
        worker.shutdown()
        super.onDestroy()
    }

    @Deprecated("Deprecated in Java")
    override fun onRequestPermissionsResult(requestCode: Int, permissions: Array<String>, grantResults: IntArray) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        refreshPlatformFacts(syncNative = false)
    }

    private fun applyRuntimeSnapshot(snap: HostRuntimeState.Snapshot) {
        uiState = uiState.copy(
            hostSnapshot = snap,
            accessibilityEnabled = AccessibilityToggle.isAccessibilityEnabled(applicationContext),
            hasWriteSecureSettings = AccessibilityToggle.hasWriteSecureSettings(applicationContext),
            notificationsAllowed = hasNotificationPermission(),
        )
    }

    private fun inspectVirtualDisplays(snap: HostRuntimeState.Snapshot): List<VirtualDisplayInfo> {
        val accDisplays = StyxAccessibilityService.instance?.inspectDisplaysForUi()?.optJSONArray("displays")
        val pkgById = HashMap<Int, String>()
        if (accDisplays != null) {
            for (i in 0 until accDisplays.length()) {
                val obj = accDisplays.optJSONObject(i) ?: continue
                val id = obj.optInt("display_id", -1)
                val pkg = obj.optString("package_name", "").takeIf { it.isNotBlank() && it != "null" }
                if (id > 0 && pkg != null) pkgById[id] = pkg
            }
        }
        val helperConnected = VDisplayClient.isConnected
        val managedIds = if (helperConnected) VDisplayClient.listManagedDisplayIds() else emptySet()
        val dm = getSystemService(DisplayManager::class.java)
        val result = mutableListOf<VirtualDisplayInfo>()
        for (target in dm.displays) {
            val id = target.displayId
            if (id <= 0) continue
            val mode = runCatching { target.mode }.getOrNull()
            val w = mode?.physicalWidth?.takeIf { it > 0 } ?: 1080
            val h = mode?.physicalHeight?.takeIf { it > 0 } ?: 2340
            val pkg = pkgById[id] ?: snap.displayActivities[id]?.packageName
            val act = snap.displayActivities[id]?.lastAction
            result.add(
                VirtualDisplayInfo(
                    displayId = id,
                    name = target.name ?: "Display $id",
                    width = w,
                    height = h,
                    packageName = pkg,
                    lastAction = act,
                    managed = id in managedIds,
                ),
            )
        }
        return result
    }

    private fun refreshPlatformFacts(syncNative: Boolean) {
        if (refreshBusy) return
        refreshBusy = true
        worker.execute {
            try {
                val paired = CredentialStore(applicationContext).exists()
                if (syncNative) {
                    runCatching { NativeHost.status() }.getOrNull()?.let { HostRuntimeState.onRustStatusJson(it) }
                }
                val snap = HostRuntimeState.snapshot()
                val perms = AndroidPlatform.readiness(applicationContext)
                val vds = inspectVirtualDisplays(snap)
                val helperReady = perms.optBoolean("vdisplay_helper", VDisplayClient.isConnected)
                val batReady = perms.optBoolean("ignoring_battery_optimizations", false)
                val accReady = AccessibilityToggle.isAccessibilityEnabled(applicationContext)
                val hasWriteSecure = AccessibilityToggle.hasWriteSecureSettings(applicationContext)
                val selfHealPaired = VDisplaySelfHealCoordinator.get(applicationContext).isPaired()
                val dm = getSystemService(DisplayManager::class.java)

                runOnUiThread {
                    var nextSelected = uiState.selectedDisplayId
                    var nextCompactGlass = uiState.compactFocusGlass

                    if (nextSelected > 0 && vds.none { it.displayId == nextSelected } && dm.getDisplay(nextSelected) == null) {
                        nextSelected = -1
                        nextCompactGlass = false
                        compactUserDismissedGlass = false
                    }
                    if (nextSelected <= 0 && vds.isNotEmpty()) {
                        nextSelected = snap.activeBackgroundDisplays().firstOrNull()?.displayId
                            ?.takeIf { id -> vds.any { it.displayId == id } }
                            ?: vds.first().displayId
                        if (!compactUserDismissedGlass) {
                            nextCompactGlass = true
                        }
                    }

                    uiState = uiState.copy(
                        paired = paired,
                        hostSnapshot = snap,
                        deviceLabel = settings.getString("device_label", Build.MODEL).orEmpty().ifBlank { Build.MODEL },
                        gatewayUrl = settings.getString("gateway_url", "").orEmpty(),
                        accessibilityEnabled = accReady,
                        hasWriteSecureSettings = hasWriteSecure,
                        helperConnected = helperReady,
                        adbSelfHealPaired = selfHealPaired,
                        notificationsAllowed = hasNotificationPermission(),
                        batteryUnrestricted = batReady,
                        virtualDisplays = vds,
                        selectedDisplayId = nextSelected,
                        compactFocusGlass = nextCompactGlass,
                    )
                }
            } finally {
                refreshBusy = false
            }
        }
    }

    private fun handleIncomingIntent(intent: Intent?) {
        if (intent == null) return
        if (intent.hasExtra(DynamicPillOverlay.EXTRA_PEEK_DISPLAY_ID)) {
            val id = intent.getIntExtra(DynamicPillOverlay.EXTRA_PEEK_DISPLAY_ID, -1)
            intent.removeExtra(DynamicPillOverlay.EXTRA_PEEK_DISPLAY_ID)
            if (id > 0) {
                main.post { onSelectDisplay(id) }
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
            Toast.makeText(this, "Already paired. Forget pairing in Settings first.", Toast.LENGTH_LONG).show()
            return
        }
        uiState = uiState.copy(
            pairGatewayDraft = origin ?: uiState.pairGatewayDraft,
            pairCodeDraft = code ?: uiState.pairCodeDraft,
            setupNotice = "Invitation link loaded. Tap Pair Device to connect.",
            setupNoticeIsError = false,
        )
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

    override fun onToggleAccessibility(enable: Boolean) {
        when (AccessibilityToggle.setEnabled(applicationContext, enable)) {
            AccessibilityToggle.Result.ENABLED -> {
                uiState = uiState.copy(accessibilityEnabled = true)
                Toast.makeText(this, "Accessibility enabled", Toast.LENGTH_SHORT).show()
                main.postDelayed({ refreshPlatformFacts(syncNative = false) }, 350L)
            }
            AccessibilityToggle.Result.DISABLED -> {
                uiState = uiState.copy(accessibilityEnabled = false)
                Toast.makeText(this, "Accessibility hidden (Off)", Toast.LENGTH_SHORT).show()
                main.postDelayed({ refreshPlatformFacts(syncNative = false) }, 350L)
            }
            AccessibilityToggle.Result.NEEDS_SETTINGS -> {
                onOpenAccessibilitySettings()
            }
        }
    }

    override fun onToggleMainScreenCoPilot(enabled: Boolean) {
        HostRuntimeState.setMainScreenPaused(!enabled)
    }

    override fun onStartHost() {
        onRequestNotificationPermission()
        startForegroundService(Intent(this, HostService::class.java))
        refreshPlatformFacts(syncNative = false)
    }

    override fun onStopHost() {
        startService(Intent(this, HostService::class.java).setAction(HostService.STOP))
    }

    override fun onReconnectHost() {
        if (!CredentialStore(applicationContext).exists()) return
        startForegroundService(Intent(this, HostService::class.java).setAction(HostService.ACTION_RECONNECT))
        Toast.makeText(this, "Reconnecting to Gateway…", Toast.LENGTH_SHORT).show()
    }

    override fun onSelectDisplay(displayId: Int) {
        compactUserDismissedGlass = false
        uiState = uiState.copy(
            selectedDisplayId = displayId,
            compactFocusGlass = true,
            settingsOpen = false,
        )
        refreshPlatformFacts(syncNative = false)
    }

    override fun onDestroyDisplay(displayId: Int) {
        if (displayId <= 0) return
        val remaining = uiState.virtualDisplays.filterNot { it.displayId == displayId }
        val nextSelected = if (uiState.selectedDisplayId == displayId) {
            remaining.firstOrNull()?.displayId ?: -1
        } else {
            uiState.selectedDisplayId
        }
        uiState = uiState.copy(
            virtualDisplays = remaining,
            selectedDisplayId = nextSelected,
            compactFocusGlass = if (nextSelected <= 0) false else uiState.compactFocusGlass,
        )
        worker.execute {
            val res = runCatching { VDisplayClient.destroyDisplay(displayId) }.getOrNull()
            val ok = res?.optBoolean("ok", false) == true
            runOnUiThread {
                Toast.makeText(
                    this,
                    if (ok) "Closed Display $displayId" else "Could not close Display $displayId",
                    Toast.LENGTH_SHORT,
                ).show()
                refreshPlatformFacts(syncNative = false)
            }
        }
    }

    override fun onBackFromGlass() {
        compactUserDismissedGlass = true
        uiState = uiState.copy(compactFocusGlass = false)
    }

    override fun onOpenSettings(open: Boolean) {
        uiState = uiState.copy(settingsOpen = open)
    }

    override fun onSetDedicatedRole(dedicated: Boolean) {
        settings.edit().putString("device_role", if (dedicated) "dedicated" else "personal").apply()
        uiState = uiState.copy(dedicatedRole = dedicated)
    }

    override fun onResolveIntervention(interventionId: String?) {
        HostRuntimeState.resolveActiveIntervention(interventionId)
    }

    override fun onOpenAccessibilitySettings() {
        startActivity(Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS))
    }

    override fun onOpenAppInfo() {
        startActivity(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.fromParts("package", packageName, null)))
    }

    override fun onRequestNotificationPermission() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU && !hasNotificationPermission()) {
            requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), 1)
        }
    }

    override fun onOpenBatterySettings() {
        startActivity(Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS))
    }

    override fun onStartAdbPairing() {
        if (checkSelfPermission("android.permission.ACCESS_LOCAL_NETWORK") != PackageManager.PERMISSION_GRANTED) {
            runCatching { requestPermissions(arrayOf("android.permission.ACCESS_LOCAL_NETWORK"), 2) }
        }
        AdbPairingNotification.startPairingSession(applicationContext)
        Toast.makeText(
            this,
            "Open Wireless debugging → Pair with pairing code, then enter the code in the notification.",
            Toast.LENGTH_LONG,
        ).show()
        runCatching {
            startActivity(Intent(Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS))
        }.onFailure {
            runCatching { startActivity(Intent(Settings.ACTION_SETTINGS)) }
        }
    }

    override fun onTriggerVDisplayRecovery() {
        Toast.makeText(this, "Attempting zero-PC Tier 2 recovery…", Toast.LENGTH_SHORT).show()
        worker.execute {
            val res = VDisplaySelfHealCoordinator.get(applicationContext).recoverBlocking("manual_ui")
            runOnUiThread {
                val msg = if (res.ok) {
                    "Tier 2 Helper online (port ${res.port})"
                } else {
                    "Recovery: ${res.code}${if (res.detail.isNotBlank()) " (${res.detail})" else ""}"
                }
                Toast.makeText(this, msg, Toast.LENGTH_LONG).show()
                refreshPlatformFacts(syncNative = false)
            }
        }
    }

    override fun onCopy(label: String, value: String) {
        if (value.isBlank()) return
        getSystemService(ClipboardManager::class.java)?.setPrimaryClip(ClipData.newPlainText(label, value))
        Toast.makeText(this, "Copied $label", Toast.LENGTH_SHORT).show()
    }

    override fun onPairDraftChanged(gateway: String, code: String, label: String) {
        uiState = uiState.copy(
            pairGatewayDraft = gateway,
            pairCodeDraft = code,
            pairLabelDraft = label,
            setupNotice = null,
        )
    }

    override fun onPasteInvitation() {
        val clip = getSystemService(ClipboardManager::class.java)?.primaryClip
        val text = clip?.takeIf { it.itemCount > 0 }?.getItemAt(0)?.coerceToText(this)?.toString().orEmpty()
        if (text.isBlank()) {
            uiState = uiState.copy(setupNotice = "Clipboard is empty.", setupNoticeIsError = true)
            return
        }
        val (url, code) = parseInvitation(text)
        uiState = uiState.copy(
            pairGatewayDraft = url ?: uiState.pairGatewayDraft,
            pairCodeDraft = code ?: uiState.pairCodeDraft,
            setupNotice = when {
                url != null && code != null -> "Filled Gateway URL and invitation code."
                url != null -> "Filled Gateway URL. Enter the invitation code."
                code != null -> "Filled invitation code."
                else -> "Could not recognize a Gateway URL or code."
            },
            setupNoticeIsError = (url == null && code == null),
        )
    }

    override fun onPairSubmit() {
        var gatewayUrl = uiState.pairGatewayDraft.trim()
        var invitationCode = uiState.pairCodeDraft.trim()
        if (invitationCode.isBlank()) {
            val (u, c) = parseInvitation(gatewayUrl)
            if (u != null && c != null) { gatewayUrl = u; invitationCode = c }
        } else if (gatewayUrl.isBlank()) {
            val (u, c) = parseInvitation(invitationCode)
            if (u != null && c != null) { gatewayUrl = u; invitationCode = c }
        }
        val deviceLabel = uiState.pairLabelDraft.trim().ifEmpty { Build.MODEL }
        if (gatewayUrl.isBlank() || invitationCode.isBlank()) {
            uiState = uiState.copy(
                setupNotice = "Enter your Gateway URL and invitation short code.",
                setupNoticeIsError = true,
            )
            return
        }
        uiState = uiState.copy(
            actionBusy = true,
            pairGatewayDraft = gatewayUrl,
            pairCodeDraft = "",
            setupNotice = null,
        )
        settings.edit().putString("gateway_url", gatewayUrl).putString("device_label", deviceLabel).apply()
        worker.execute {
            try {
                val result = JSONObject(NativeHost.pair(gatewayUrl, invitationCode, deviceLabel, AndroidPlatform(applicationContext)))
                runOnUiThread {
                    uiState = uiState.copy(actionBusy = false)
                    if (result.optBoolean("ok", false)) {
                        uiState = uiState.copy(paired = true)
                        onStartHost()
                    } else {
                        val code = result.optJSONObject("error")?.optString("code")?.takeIf { it.isNotBlank() }
                        uiState = uiState.copy(
                            setupNotice = if (code != null) "Pairing failed ($code)." else "Pairing failed. Verify URL and code.",
                            setupNoticeIsError = true,
                        )
                    }
                    refreshPlatformFacts(syncNative = true)
                }
            } catch (_: Exception) {
                runOnUiThread {
                    uiState = uiState.copy(
                        actionBusy = false,
                        setupNotice = "Pairing failed. Check Gateway address and network.",
                        setupNoticeIsError = true,
                    )
                }
            }
        }
    }

    override fun onForgetPairing() {
        onStopHost()
        uiState = uiState.copy(actionBusy = true)
        worker.execute {
            runCatching { NativeHost.forget(AndroidPlatform(applicationContext)) }
            runOnUiThread {
                uiState = uiState.copy(
                    actionBusy = false,
                    paired = false,
                    settingsOpen = false,
                    pairCodeDraft = "",
                    setupNotice = null,
                )
                refreshPlatformFacts(syncNative = true)
            }
        }
    }

    private fun hasNotificationPermission(): Boolean =
        Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU ||
            checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED
}
