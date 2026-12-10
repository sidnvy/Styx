package com.styx.host.ui

import android.os.Build
import androidx.compose.animation.AnimatedContent
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.DeleteOutline
import androidx.compose.material.icons.rounded.Devices
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.adaptive.currentWindowAdaptiveInfo
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.window.layout.FoldingFeature
import com.styx.host.HostRuntimeState

data class StyxUiState(
    val paired: Boolean = false,
    val hostSnapshot: HostRuntimeState.Snapshot = HostRuntimeState.snapshot(),
    val deviceLabel: String = Build.MODEL,
    val gatewayUrl: String = "",
    val dedicatedRole: Boolean = false,
    val accessibilityEnabled: Boolean = false,
    val hasWriteSecureSettings: Boolean = false,
    val helperConnected: Boolean = false,
    val adbSelfHealPaired: Boolean = false,
    val notificationsAllowed: Boolean = true,
    val batteryUnrestricted: Boolean = false,
    val virtualDisplays: List<VirtualDisplayInfo> = emptyList(),
    val selectedDisplayId: Int = -1,
    val compactFocusGlass: Boolean = false,
    val settingsOpen: Boolean = false,
    val actionBusy: Boolean = false,
    val activityVisible: Boolean = true,
    val pairGatewayDraft: String = "",
    val pairCodeDraft: String = "",
    val pairLabelDraft: String = Build.MODEL,
    val setupNotice: String? = null,
    val setupNoticeIsError: Boolean = false,
)

interface StyxActions {
    fun onToggleAccessibility(enable: Boolean)
    fun onToggleMainScreenCoPilot(enabled: Boolean)
    fun onStartHost()
    fun onStopHost()
    fun onReconnectHost()
    fun onSelectDisplay(displayId: Int)
    fun onDestroyDisplay(displayId: Int)
    fun onBackFromGlass()
    fun onOpenSettings(open: Boolean)
    fun onSetDedicatedRole(dedicated: Boolean)
    fun onResolveIntervention(interventionId: String?)
    fun onOpenAccessibilitySettings()
    fun onOpenAppInfo()
    fun onRequestNotificationPermission()
    fun onOpenBatterySettings()
    fun onCopy(label: String, value: String)
    fun onPairDraftChanged(gateway: String, code: String, label: String)
    fun onPasteInvitation()
    fun onPairSubmit()
    fun onForgetPairing()
    fun onStartAdbPairing()
    fun onTriggerVDisplayRecovery()
}

private enum class AdaptiveLayoutMode {
    SLIM_RAIL,
    COMPACT,
    EXPANDED_DUAL,
    BOOK_DUAL,
    TABLETOP_SPLIT,
}

@Composable
fun StyxApp(
    state: StyxUiState,
    foldingFeature: FoldingFeature?,
    isInMultiWindow: Boolean,
    actions: StyxActions,
) {
    val adaptiveInfo = currentWindowAdaptiveInfo()
    var showHelperDialog by remember { mutableStateOf(false) }
    var showForgetDialog by remember { mutableStateOf(false) }

    val selectedDisplay = state.virtualDisplays.firstOrNull { it.displayId == state.selectedDisplayId }
    val pendingIntervention = state.hostSnapshot.activeIntervention?.takeIf { it.status == "pending" && state.paired }

    BoxWithConstraints(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.surface)
            .windowInsetsPadding(WindowInsets.safeDrawing),
    ) {
        val widthDp = maxWidth.value.toInt()
        val heightDp = maxHeight.value.toInt()
        val isHalfOpened = foldingFeature?.state == FoldingFeature.State.HALF_OPENED
        val isTabletop = (isHalfOpened && foldingFeature?.orientation == FoldingFeature.Orientation.HORIZONTAL) ||
            adaptiveInfo.windowPosture.isTabletop
        val isBook = isHalfOpened && foldingFeature?.orientation == FoldingFeature.Orientation.VERTICAL

        val layoutMode = when {
            widthDp in 1 until 250 -> AdaptiveLayoutMode.SLIM_RAIL
            isTabletop && !isInMultiWindow && heightDp >= 560 && widthDp >= 480 -> AdaptiveLayoutMode.TABLETOP_SPLIT
            isBook && !isInMultiWindow && widthDp >= 640 -> AdaptiveLayoutMode.BOOK_DUAL
            widthDp >= 640 -> AdaptiveLayoutMode.EXPANDED_DUAL
            else -> AdaptiveLayoutMode.COMPACT
        }

        val isDual = layoutMode == AdaptiveLayoutMode.EXPANDED_DUAL ||
            layoutMode == AdaptiveLayoutMode.BOOK_DUAL ||
            layoutMode == AdaptiveLayoutMode.TABLETOP_SPLIT

        val effectiveDisplay = selectedDisplay ?: if (isDual) state.virtualDisplays.firstOrNull() else null
        val streamActive = state.activityVisible && effectiveDisplay != null && when (layoutMode) {
            AdaptiveLayoutMode.SLIM_RAIL -> false
            AdaptiveLayoutMode.COMPACT -> state.compactFocusGlass && !state.settingsOpen
            AdaptiveLayoutMode.EXPANDED_DUAL,
            AdaptiveLayoutMode.BOOK_DUAL,
            AdaptiveLayoutMode.TABLETOP_SPLIT,
            -> true
        }

        when (layoutMode) {
            AdaptiveLayoutMode.SLIM_RAIL -> {
                SlimEdgeSupervisorRail(state = state, pendingIntervention = pendingIntervention, actions = actions)
            }
            AdaptiveLayoutMode.TABLETOP_SPLIT -> {
                Column(
                    modifier = Modifier.fillMaxSize().padding(horizontal = 12.dp, vertical = 8.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    VirtualDisplayGlassPane(
                        display = effectiveDisplay,
                        isStreamActive = streamActive,
                        helperReady = state.helperConnected,
                        pendingIntervention = pendingIntervention,
                        showBackToConsole = false,
                        onBackToConsole = actions::onBackFromGlass,
                        onDestroyDisplay = { actions.onDestroyDisplay(it) },
                        onResolveIntervention = { actions.onResolveIntervention(pendingIntervention?.id) },
                        modifier = Modifier.fillMaxWidth().weight(1f),
                    )
                    PrimaryPaneHost(
                        state = state,
                        selectedDisplayId = effectiveDisplay?.displayId ?: -1,
                        isDualPane = true,
                        actions = actions,
                        onShowHelperGuide = { showHelperDialog = true },
                        onRequestForget = { showForgetDialog = true },
                        modifier = Modifier.fillMaxWidth().weight(1f),
                    )
                }
            }
            AdaptiveLayoutMode.BOOK_DUAL, AdaptiveLayoutMode.EXPANDED_DUAL -> {
                Row(
                    modifier = Modifier.fillMaxSize().padding(horizontal = 12.dp, vertical = 8.dp),
                    horizontalArrangement = Arrangement.spacedBy(14.dp),
                ) {
                    val leftModifier = if (layoutMode == AdaptiveLayoutMode.BOOK_DUAL) {
                        Modifier.weight(1f)
                    } else {
                        Modifier.width((widthDp * 0.42f).toInt().coerceIn(340, 396).dp)
                    }
                    PrimaryPaneHost(
                        state = state,
                        selectedDisplayId = effectiveDisplay?.displayId ?: -1,
                        isDualPane = true,
                        actions = actions,
                        onShowHelperGuide = { showHelperDialog = true },
                        onRequestForget = { showForgetDialog = true },
                        modifier = leftModifier.fillMaxHeight(),
                    )
                    VirtualDisplayGlassPane(
                        display = effectiveDisplay,
                        isStreamActive = streamActive,
                        helperReady = state.helperConnected,
                        pendingIntervention = pendingIntervention,
                        showBackToConsole = false,
                        onBackToConsole = actions::onBackFromGlass,
                        onDestroyDisplay = { actions.onDestroyDisplay(it) },
                        onResolveIntervention = { actions.onResolveIntervention(pendingIntervention?.id) },
                        modifier = Modifier.weight(1f).fillMaxHeight(),
                    )
                }
            }
            AdaptiveLayoutMode.COMPACT -> {
                if (state.compactFocusGlass && effectiveDisplay != null && !state.settingsOpen) {
                    Box(modifier = Modifier.fillMaxSize().padding(8.dp)) {
                        VirtualDisplayGlassPane(
                            display = effectiveDisplay,
                            isStreamActive = streamActive,
                            helperReady = state.helperConnected,
                            pendingIntervention = pendingIntervention,
                            showBackToConsole = true,
                            onBackToConsole = actions::onBackFromGlass,
                            onDestroyDisplay = { actions.onDestroyDisplay(it) },
                            onResolveIntervention = { actions.onResolveIntervention(pendingIntervention?.id) },
                        )
                    }
                } else {
                    PrimaryPaneHost(
                        state = state,
                        selectedDisplayId = effectiveDisplay?.displayId ?: -1,
                        isDualPane = false,
                        actions = actions,
                        onShowHelperGuide = { showHelperDialog = true },
                        onRequestForget = { showForgetDialog = true },
                        modifier = Modifier.fillMaxSize(),
                    )
                }
            }
        }
    }

    if (showHelperDialog) {
        AlertDialog(
            onDismissRequest = { showHelperDialog = false },
            icon = { Icon(Icons.Rounded.Devices, contentDescription = null) },
            title = { Text("Virtual Display Engine") },
            text = {
                Text(
                    when {
                        state.helperConnected && state.adbSelfHealPaired ->
                            "Tier 2 Virtual Display Helper (UID 2000) is online and on-device zero-PC auto-recovery is paired."
                        state.helperConnected ->
                            "Tier 2 Virtual Display Helper (UID 2000) is online. Pair once with Wireless Debugging so Styx can recover automatically after reboots without a PC."
                        state.adbSelfHealPaired ->
                            "Tier 2 Helper is offline. Tap Recover Now on a trusted Wi-Fi network to restart it automatically without a PC."
                        else ->
                            "Background virtual screens run via a non-root UID-2000 helper. Tap Pair on Device to link Wireless Debugging once for zero-PC auto-recovery, or run:\nsrc/host/android/vdisplay-helper.sh start"
                    },
                )
            },
            dismissButton = {
                TextButton(onClick = { showHelperDialog = false }) { Text("Close") }
            },
            confirmButton = {
                if (state.adbSelfHealPaired && !state.helperConnected) {
                    Button(onClick = {
                        showHelperDialog = false
                        actions.onTriggerVDisplayRecovery()
                    }) { Text("Recover Now") }
                } else if (!state.adbSelfHealPaired) {
                    Button(onClick = {
                        showHelperDialog = false
                        actions.onStartAdbPairing()
                    }) { Text("Pair on Device") }
                } else {
                    TextButton(onClick = { showHelperDialog = false }) { Text("Done") }
                }
            },
        )
    }

    if (showForgetDialog) {
        AlertDialog(
            onDismissRequest = { showForgetDialog = false },
            icon = { Icon(Icons.Rounded.DeleteOutline, contentDescription = null) },
            title = { Text("Forget pairing?") },
            text = { Text("This stops the Host and deletes local pairing credentials. You will need a new invitation code to pair again.") },
            dismissButton = { TextButton(onClick = { showForgetDialog = false }) { Text("Cancel") } },
            confirmButton = {
                Button(
                    onClick = { showForgetDialog = false; actions.onForgetPairing() },
                    colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error, contentColor = MaterialTheme.colorScheme.onError),
                ) { Text("Forget") }
            },
        )
    }
}

@Composable
private fun PrimaryPaneHost(
    state: StyxUiState,
    selectedDisplayId: Int,
    isDualPane: Boolean,
    actions: StyxActions,
    onShowHelperGuide: () -> Unit,
    onRequestForget: () -> Unit,
    modifier: Modifier = Modifier,
) {
    AnimatedContent(targetState = state.settingsOpen, label = "PrimaryPaneRoute", modifier = modifier) { inSettings ->
        if (inSettings) {
            SettingsPane(state = state, actions = actions, onShowHelperGuide = onShowHelperGuide, onRequestForget = onRequestForget)
        } else {
            HomeConsolePane(state = state, selectedDisplayId = selectedDisplayId, isDualPane = isDualPane, actions = actions, onShowHelperGuide = onShowHelperGuide)
        }
    }
}
