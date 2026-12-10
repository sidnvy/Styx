package com.styx.host.ui

import android.os.SystemClock
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.rounded.BatteryChargingFull
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.ChevronRight
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.ContentPaste
import androidx.compose.material.icons.rounded.DeleteOutline
import androidx.compose.material.icons.rounded.Devices
import androidx.compose.material.icons.rounded.Done
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.Link
import androidx.compose.material.icons.rounded.NotificationsActive
import androidx.compose.material.icons.rounded.PanTool
import androidx.compose.material.icons.rounded.Pause
import androidx.compose.material.icons.rounded.PlayArrow
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material.icons.rounded.Smartphone
import androidx.compose.material.icons.rounded.TouchApp
import androidx.compose.material.icons.rounded.Visibility
import androidx.compose.material.icons.rounded.VisibilityOff
import androidx.compose.material.icons.rounded.WarningAmber
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.FilledTonalIconButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.IconButtonDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.styx.host.HostRuntimeState

@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun HomeConsolePane(
    state: StyxUiState,
    selectedDisplayId: Int,
    isDualPane: Boolean,
    actions: StyxActions,
    onShowHelperGuide: () -> Unit,
) {
    val snap = state.hostSnapshot
    val hostActive = state.paired && snap.isHostActive()
    val pending = snap.activeIntervention?.takeIf { it.status == "pending" && state.paired }
    val activeBg = snap.activeBackgroundDisplays()

    val (statusTitle, statusColor) = when {
        !state.paired -> "Set up Host" to MaterialTheme.colorScheme.outline
        pending != null -> "Action Required" to Color(0xFFF59E0B)
        !hostActive -> "Host Stopped" to MaterialTheme.colorScheme.outline
        snap.hostState in setOf("reconnecting", "disconnected", "starting", "connecting") ->
            "Connecting" to Color(0xFFF59E0B)
        snap.hostState in setOf("revoked", "failed") -> "Attention" to MaterialTheme.colorScheme.error
        !state.accessibilityEnabled -> "Hidden" to MaterialTheme.colorScheme.outline
        activeBg.isNotEmpty() -> "Running · D${activeBg.first().displayId}" to Color(0xFF22C55E)
        snap.mainScreenPausedManual -> "Ready · Main Off" to Color(0xFF22C55E)
        else -> "Ready" to Color(0xFF22C55E)
    }

    Column(modifier = Modifier.fillMaxSize()) {
        // Pure Material 3 TopAppBar — NO app icon / logo inside the app!
        TopAppBar(
            colors = TopAppBarDefaults.topAppBarColors(
                containerColor = Color.Transparent,
                scrolledContainerColor = Color.Transparent,
            ),
            windowInsets = WindowInsets(0, 0, 0, 0),
            title = {
                Column {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Box(
                            modifier = Modifier
                                .size(9.dp)
                                .clip(CircleShape)
                                .background(statusColor),
                        )
                        Text(
                            text = statusTitle,
                            style = MaterialTheme.typography.titleLarge,
                            fontWeight = FontWeight.SemiBold,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                    Text(
                        text = if (state.paired) {
                            "${snap.networkTransport} · ${state.deviceLabel}"
                        } else {
                            "Pair with your Styx Gateway"
                        },
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
            },
            actions = {
                if (state.paired) {
                    IconButton(onClick = { actions.onOpenSettings(true) }) {
                        Icon(Icons.Rounded.Settings, contentDescription = "Settings")
                    }
                }
            },
        )

        LazyColumn(
            modifier = Modifier
                .fillMaxWidth()
                .weight(1f),
            contentPadding = PaddingValues(start = 12.dp, end = 12.dp, top = 4.dp, bottom = 24.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp),
        ) {
            if (pending != null) {
                item(key = "intervention") {
                    Surface(
                        shape = RoundedCornerShape(24.dp),
                        color = MaterialTheme.colorScheme.tertiaryContainer,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Column(modifier = Modifier.padding(18.dp)) {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
                                Icon(
                                    Icons.Rounded.WarningAmber,
                                    contentDescription = null,
                                    tint = MaterialTheme.colorScheme.onTertiaryContainer,
                                    modifier = Modifier.size(20.dp),
                                )
                                Text(
                                    text = if (pending.displayId == 0) "Main Screen Needs You" else "Display ${pending.displayId} Needs You",
                                    style = MaterialTheme.typography.labelLarge,
                                    fontWeight = FontWeight.SemiBold,
                                    color = MaterialTheme.colorScheme.onTertiaryContainer,
                                )
                            }
                            Spacer(Modifier.height(8.dp))
                            Text(
                                text = pending.reason,
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.onTertiaryContainer,
                            )
                            Spacer(Modifier.height(14.dp))
                            Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                                if (pending.displayId > 0) {
                                    Button(
                                        onClick = { actions.onSelectDisplay(pending.displayId) },
                                        modifier = Modifier.weight(1f),
                                    ) { Text("Open Screen") }
                                }
                                FilledTonalButton(
                                    onClick = { actions.onResolveIntervention(pending.id) },
                                    modifier = Modifier.weight(1f),
                                ) { Text("Mark Done") }
                            }
                        }
                    }
                }
            }

            if (state.paired && snap.hostState !in setOf("connected", "stopping")) {
                item(key = "offline_hero") {
                    Surface(
                        shape = RoundedCornerShape(24.dp),
                        color = MaterialTheme.colorScheme.secondaryContainer,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Column(modifier = Modifier.padding(18.dp)) {
                            Text(
                                text = snap.friendlyTitle(),
                                style = MaterialTheme.typography.titleMedium,
                                fontWeight = FontWeight.SemiBold,
                                color = MaterialTheme.colorScheme.onSecondaryContainer,
                            )
                            Spacer(Modifier.height(4.dp))
                            Text(
                                text = snap.friendlyDetail(),
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSecondaryContainer.copy(alpha = 0.85f),
                            )
                            Spacer(Modifier.height(14.dp))
                            when {
                                snap.hostState in setOf("reconnecting", "disconnected", "connecting", "starting") -> {
                                    Button(
                                        onClick = actions::onReconnectHost,
                                        enabled = !state.actionBusy,
                                        modifier = Modifier.fillMaxWidth(),
                                    ) {
                                        Icon(Icons.Rounded.Refresh, contentDescription = null, modifier = Modifier.size(18.dp))
                                        Spacer(Modifier.width(8.dp))
                                        Text("Reconnect Now")
                                    }
                                }
                                snap.hostState == "revoked" -> {
                                    Button(
                                        onClick = { actions.onOpenSettings(true) },
                                        colors = ButtonDefaults.buttonColors(
                                            containerColor = MaterialTheme.colorScheme.error,
                                            contentColor = MaterialTheme.colorScheme.onError,
                                        ),
                                        modifier = Modifier.fillMaxWidth(),
                                    ) { Text("Open Settings to Re-pair") }
                                }
                                else -> {
                                    Button(
                                        onClick = actions::onStartHost,
                                        enabled = !state.actionBusy,
                                        modifier = Modifier.fillMaxWidth(),
                                    ) {
                                        Icon(Icons.Rounded.PlayArrow, contentDescription = null, modifier = Modifier.size(18.dp))
                                        Spacer(Modifier.width(6.dp))
                                        Text("Start Host")
                                    }
                                }
                            }
                        }
                    }
                }
            }

            if (!state.paired) {
                item(key = "pairing") {
                    PairingCard(state = state, actions = actions)
                }
            }

            if (state.paired) {
                item(key = "controls") {
                    Surface(
                        shape = RoundedCornerShape(24.dp),
                        color = MaterialTheme.colorScheme.surfaceContainerLow,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Column(modifier = Modifier.padding(vertical = 6.dp)) {
                            SwitchControlRow(
                                icon = if (state.accessibilityEnabled) Icons.Rounded.Visibility else Icons.Rounded.VisibilityOff,
                                title = "Accessibility Control",
                                subtitle = when {
                                    state.accessibilityEnabled -> "Active · Tap to hide from risk checks"
                                    state.hasWriteSecureSettings -> "Hidden · 1-tap instant enable"
                                    else -> "Off · Opens system Accessibility"
                                },
                                checked = state.accessibilityEnabled,
                                onCheckedChange = actions::onToggleAccessibility,
                            )
                            HorizontalDivider(
                                modifier = Modifier.padding(horizontal = 18.dp),
                                color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.45f),
                            )
                            val now = SystemClock.elapsedRealtime()
                            val mainSubtitle = when {
                                !state.accessibilityEnabled -> "Requires Accessibility Control"
                                snap.mainScreenPausedManual -> "Paused · Virtual screens still work"
                                snap.isTouchPreempted(now) -> "Yielded while you touch screen"
                                snap.isMainGuidingActive(now) -> "Guiding · ${snap.mainDisplayActivity?.lastAction ?: "Active"}"
                                else -> "Ready · Auto-yields on your touch"
                            }
                            SwitchControlRow(
                                icon = if (snap.mainScreenPausedManual) Icons.Rounded.PanTool else Icons.Rounded.TouchApp,
                                title = "Main Screen Co-Pilot",
                                subtitle = mainSubtitle,
                                checked = !snap.mainScreenPausedManual,
                                enabled = state.accessibilityEnabled,
                                onCheckedChange = actions::onToggleMainScreenCoPilot,
                            )
                        }
                    }
                }

                item(key = "screens_header") {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 6.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Text(
                            text = "Background Screens",
                            style = MaterialTheme.typography.titleSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                        Surface(
                            shape = RoundedCornerShape(999.dp),
                            color = if (state.helperConnected) {
                                MaterialTheme.colorScheme.secondaryContainer
                            } else {
                                MaterialTheme.colorScheme.surfaceContainerHigh
                            },
                            modifier = Modifier.clickable(onClick = onShowHelperGuide),
                        ) {
                            Text(
                                text = if (state.helperConnected) "Tier 2 · 60fps" else "Helper Offline",
                                style = MaterialTheme.typography.labelSmall,
                                color = if (state.helperConnected) {
                                    MaterialTheme.colorScheme.onSecondaryContainer
                                } else {
                                    MaterialTheme.colorScheme.onSurfaceVariant
                                },
                                modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp),
                            )
                        }
                    }
                }

                if (state.virtualDisplays.isEmpty()) {
                    item(key = "screens_empty") {
                        Surface(
                            shape = RoundedCornerShape(20.dp),
                            color = MaterialTheme.colorScheme.surfaceContainerLow,
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Row(
                                modifier = Modifier.padding(18.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(12.dp),
                            ) {
                                Icon(
                                    Icons.Rounded.Devices,
                                    contentDescription = null,
                                    tint = MaterialTheme.colorScheme.onSurfaceVariant,
                                    modifier = Modifier.size(22.dp),
                                )
                                Text(
                                    text = if (state.helperConnected) {
                                        "No background screens running yet. Agents spin up isolated displays automatically."
                                    } else {
                                        "Start Tier 2 vdisplay-helper to enable isolated background displays."
                                    },
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                        }
                    }
                } else {
                    items(
                        count = state.virtualDisplays.size,
                        key = { idx -> "vd_${state.virtualDisplays[idx].displayId}" },
                    ) { idx ->
                        val vd = state.virtualDisplays[idx]
                        val isSelected = isDualPane && vd.displayId == selectedDisplayId
                        Surface(
                            shape = RoundedCornerShape(20.dp),
                            color = if (isSelected) {
                                MaterialTheme.colorScheme.secondaryContainer
                            } else {
                                MaterialTheme.colorScheme.surfaceContainerLow
                            },
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(20.dp))
                                .clickable { actions.onSelectDisplay(vd.displayId) },
                        ) {
                            Row(
                                modifier = Modifier.padding(horizontal = 16.dp, vertical = 14.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(12.dp),
                            ) {
                                Surface(
                                    shape = RoundedCornerShape(14.dp),
                                    color = if (isSelected) {
                                        MaterialTheme.colorScheme.primary
                                    } else {
                                        MaterialTheme.colorScheme.surfaceContainerHigh
                                    },
                                    modifier = Modifier.size(40.dp),
                                ) {
                                    Box(contentAlignment = Alignment.Center) {
                                        Icon(
                                            Icons.Rounded.Smartphone,
                                            contentDescription = null,
                                            tint = if (isSelected) {
                                                MaterialTheme.colorScheme.onPrimary
                                            } else {
                                                MaterialTheme.colorScheme.onSurfaceVariant
                                            },
                                            modifier = Modifier.size(20.dp),
                                        )
                                    }
                                }
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(
                                        text = vd.friendlyLabel,
                                        style = MaterialTheme.typography.titleSmall,
                                        fontWeight = FontWeight.SemiBold,
                                        color = if (isSelected) {
                                            MaterialTheme.colorScheme.onSecondaryContainer
                                        } else {
                                            MaterialTheme.colorScheme.onSurface
                                        },
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis,
                                    )
                                    val sub = buildString {
                                        append("Display ${vd.displayId} · ${vd.width}×${vd.height}")
                                        vd.lastAction?.let { append(" · ").append(it) }
                                    }
                                    Text(
                                        text = sub,
                                        style = MaterialTheme.typography.bodySmall,
                                        color = if (isSelected) {
                                            MaterialTheme.colorScheme.onSecondaryContainer.copy(alpha = 0.8f)
                                        } else {
                                            MaterialTheme.colorScheme.onSurfaceVariant
                                        },
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis,
                                    )
                                }
                                if (isSelected) {
                                    Surface(
                                        shape = RoundedCornerShape(999.dp),
                                        color = MaterialTheme.colorScheme.primary,
                                    ) {
                                        Text(
                                            text = "Live",
                                            style = MaterialTheme.typography.labelSmall,
                                            color = MaterialTheme.colorScheme.onPrimary,
                                            modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp),
                                        )
                                    }
                                } else {
                                    Icon(
                                        Icons.Rounded.ChevronRight,
                                        contentDescription = "Open Glass Window",
                                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                                    )
                                }
                                if (vd.managed) {
                                    IconButton(
                                        onClick = { actions.onDestroyDisplay(vd.displayId) },
                                        modifier = Modifier.size(34.dp),
                                    ) {
                                        Icon(
                                            imageVector = Icons.Rounded.Close,
                                            contentDescription = "Close Display ${vd.displayId}",
                                            tint = if (isSelected) {
                                                MaterialTheme.colorScheme.onSecondaryContainer
                                            } else {
                                                MaterialTheme.colorScheme.onSurfaceVariant
                                            },
                                            modifier = Modifier.size(18.dp),
                                        )
                                    }
                                }
                            }
                        }
                    }
                }

                val recent = snap.recentActivity.take(5)
                if (recent.isNotEmpty()) {
                    item(key = "activity_header") {
                        Text(
                            text = "Recent Activity",
                            style = MaterialTheme.typography.titleSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.padding(horizontal = 6.dp),
                        )
                    }
                    item(key = "activity_card") {
                        Surface(
                            shape = RoundedCornerShape(20.dp),
                            color = MaterialTheme.colorScheme.surfaceContainerLow,
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Column(
                                modifier = Modifier.padding(horizontal = 16.dp, vertical = 12.dp),
                                verticalArrangement = Arrangement.spacedBy(10.dp),
                            ) {
                                for (entry in recent) {
                                    Row(
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                                    ) {
                                        Text(
                                            text = entry.timeLabel,
                                            style = MaterialTheme.typography.labelSmall,
                                            fontFamily = FontFamily.Monospace,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                                        )
                                        Surface(
                                            shape = RoundedCornerShape(999.dp),
                                            color = MaterialTheme.colorScheme.surfaceContainerHigh,
                                        ) {
                                            Text(
                                                text = entry.tag,
                                                style = MaterialTheme.typography.labelSmall,
                                                color = MaterialTheme.colorScheme.onSurface,
                                                modifier = Modifier.padding(horizontal = 8.dp, vertical = 2.dp),
                                            )
                                        }
                                        Text(
                                            text = entry.summary,
                                            style = MaterialTheme.typography.bodySmall,
                                            color = MaterialTheme.colorScheme.onSurface,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis,
                                            modifier = Modifier.weight(1f),
                                        )
                                    }
                                }
                            }
                        }
                    }
                }

                if (state.dedicatedRole) {
                    item(key = "dedicated_strip") {
                        Surface(
                            shape = RoundedCornerShape(20.dp),
                            color = MaterialTheme.colorScheme.surfaceContainerLow,
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(20.dp))
                                .clickable { actions.onOpenSettings(true) },
                        ) {
                            Row(
                                modifier = Modifier.padding(horizontal = 16.dp, vertical = 12.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(10.dp),
                            ) {
                                Icon(
                                    Icons.Rounded.Info,
                                    contentDescription = null,
                                    tint = MaterialTheme.colorScheme.onSurfaceVariant,
                                    modifier = Modifier.size(18.dp),
                                )
                                Text(
                                    text = "Dedicated Host · ${snap.hostState} (${snap.networkTransport})",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    modifier = Modifier.weight(1f),
                                )
                                Icon(
                                    Icons.Rounded.ChevronRight,
                                    contentDescription = null,
                                    tint = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun SwitchControlRow(
    icon: ImageVector,
    title: String,
    subtitle: String,
    checked: Boolean,
    enabled: Boolean = true,
    onCheckedChange: (Boolean) -> Unit,
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(enabled = enabled) { onCheckedChange(!checked) }
            .padding(horizontal = 18.dp, vertical = 14.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        Surface(
            shape = CircleShape,
            color = if (checked && enabled) {
                MaterialTheme.colorScheme.primaryContainer
            } else {
                MaterialTheme.colorScheme.surfaceContainerHigh
            },
            modifier = Modifier.size(40.dp),
        ) {
            Box(contentAlignment = Alignment.Center) {
                Icon(
                    imageVector = icon,
                    contentDescription = null,
                    tint = if (checked && enabled) {
                        MaterialTheme.colorScheme.onPrimaryContainer
                    } else {
                        MaterialTheme.colorScheme.onSurfaceVariant
                    },
                    modifier = Modifier.size(20.dp),
                )
            }
        }
        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = title,
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.Medium,
                color = MaterialTheme.colorScheme.onSurface,
            )
            Text(
                text = subtitle,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        }
        Switch(checked = checked, onCheckedChange = onCheckedChange, enabled = enabled)
    }
}

@Composable
private fun PairingCard(state: StyxUiState, actions: StyxActions) {
    Surface(
        shape = RoundedCornerShape(24.dp),
        color = MaterialTheme.colorScheme.surfaceContainerLow,
        modifier = Modifier.fillMaxWidth(),
    ) {
        Column(
            modifier = Modifier.padding(18.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Text("Pair This Device", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
            Text(
                "Paste an invitation link from your Gateway, or enter the URL and short code below.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            OutlinedTextField(
                value = state.pairGatewayDraft,
                onValueChange = { actions.onPairDraftChanged(it, state.pairCodeDraft, state.pairLabelDraft) },
                label = { Text("Gateway URL") },
                singleLine = true,
                shape = RoundedCornerShape(14.dp),
                modifier = Modifier.fillMaxWidth(),
            )
            OutlinedTextField(
                value = state.pairCodeDraft,
                onValueChange = { actions.onPairDraftChanged(state.pairGatewayDraft, it, state.pairLabelDraft) },
                label = { Text("Invitation Code") },
                singleLine = true,
                shape = RoundedCornerShape(14.dp),
                modifier = Modifier.fillMaxWidth(),
            )
            OutlinedTextField(
                value = state.pairLabelDraft,
                onValueChange = { actions.onPairDraftChanged(state.pairGatewayDraft, state.pairCodeDraft, it) },
                label = { Text("Device Name") },
                singleLine = true,
                shape = RoundedCornerShape(14.dp),
                modifier = Modifier.fillMaxWidth(),
            )
            if (state.setupNotice != null) {
                Text(
                    text = state.setupNotice,
                    style = MaterialTheme.typography.bodySmall,
                    color = if (state.setupNoticeIsError) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.primary,
                )
            }
            Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                FilledTonalButton(onClick = actions::onPasteInvitation, modifier = Modifier.weight(1f)) {
                    Icon(Icons.Rounded.ContentPaste, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(6.dp))
                    Text("Paste")
                }
                Button(onClick = actions::onPairSubmit, enabled = !state.actionBusy, modifier = Modifier.weight(1.3f)) {
                    Icon(Icons.Rounded.Link, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(6.dp))
                    Text(if (state.actionBusy) "Pairing…" else "Pair Device")
                }
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun SettingsPane(
    state: StyxUiState,
    actions: StyxActions,
    onShowHelperGuide: () -> Unit,
    onRequestForget: () -> Unit,
) {
    val snap = state.hostSnapshot
    val hostActive = state.paired && snap.isHostActive()

    Column(modifier = Modifier.fillMaxSize()) {
        TopAppBar(
            colors = TopAppBarDefaults.topAppBarColors(containerColor = Color.Transparent),
            windowInsets = WindowInsets(0, 0, 0, 0),
            navigationIcon = {
                IconButton(onClick = { actions.onOpenSettings(false) }) {
                    Icon(Icons.AutoMirrored.Rounded.ArrowBack, contentDescription = "Back")
                }
            },
            title = {
                Text("Settings", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.SemiBold)
            },
        )

        LazyColumn(
            modifier = Modifier
                .fillMaxWidth()
                .weight(1f),
            contentPadding = PaddingValues(start = 12.dp, end = 12.dp, top = 4.dp, bottom = 28.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp),
        ) {
            item(key = "role") {
                Surface(
                    shape = RoundedCornerShape(24.dp),
                    color = MaterialTheme.colorScheme.surfaceContainerLow,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(modifier = Modifier.padding(18.dp)) {
                        Text("Device Role", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
                        Spacer(Modifier.height(4.dp))
                        Text(
                            text = if (state.dedicatedRole) {
                                "Dedicated Host: keeps connection telemetry surfaced on Home for unattended devices."
                            } else {
                                "Personal Device: quiet, distraction-free companion optimized for daily foldables & phones."
                            },
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                        Spacer(Modifier.height(12.dp))
                        SingleChoiceSegmentedButtonRow(modifier = Modifier.fillMaxWidth()) {
                            SegmentedButton(
                                selected = !state.dedicatedRole,
                                onClick = { actions.onSetDedicatedRole(false) },
                                shape = SegmentedButtonDefaults.itemShape(index = 0, count = 2),
                            ) { Text("Personal") }
                            SegmentedButton(
                                selected = state.dedicatedRole,
                                onClick = { actions.onSetDedicatedRole(true) },
                                shape = SegmentedButtonDefaults.itemShape(index = 1, count = 2),
                            ) { Text("Dedicated") }
                        }
                    }
                }
            }

            item(key = "readiness") {
                Surface(
                    shape = RoundedCornerShape(24.dp),
                    color = MaterialTheme.colorScheme.surfaceContainerLow,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(modifier = Modifier.padding(vertical = 8.dp)) {
                        Text(
                            "System Readiness",
                            style = MaterialTheme.typography.titleSmall,
                            fontWeight = FontWeight.SemiBold,
                            modifier = Modifier.padding(horizontal = 18.dp, vertical = 10.dp),
                        )
                        ReadinessItem(
                            icon = Icons.Rounded.Visibility,
                            title = "Android Accessibility",
                            statusText = if (state.accessibilityEnabled) "Enabled" else "Off",
                            ready = state.accessibilityEnabled,
                            actionLabel = "System",
                            onAction = actions::onOpenAccessibilitySettings,
                        )
                        ReadinessItem(
                            icon = Icons.Rounded.Security,
                            title = "1-Tap Tile Permission",
                            statusText = if (state.hasWriteSecureSettings) "Granted" else "ADB grant",
                            ready = state.hasWriteSecureSettings,
                            actionLabel = "App Info",
                            onAction = actions::onOpenAppInfo,
                        )
                        ReadinessItem(
                            icon = Icons.Rounded.Devices,
                            title = "Virtual Display Engine",
                            statusText = if (state.helperConnected) "Tier 2 Ready" else "Offline",
                            ready = state.helperConnected,
                            actionLabel = if (!state.helperConnected && state.adbSelfHealPaired) "Recover" else "Guide",
                            onAction = if (!state.helperConnected && state.adbSelfHealPaired) actions::onTriggerVDisplayRecovery else onShowHelperGuide,
                        )
                        ReadinessItem(
                            icon = Icons.Rounded.Refresh,
                            title = "Auto-Recovery (Zero-PC)",
                            statusText = if (state.adbSelfHealPaired) "Paired (Loopback ADB)" else "Not paired",
                            ready = state.adbSelfHealPaired,
                            actionLabel = if (state.adbSelfHealPaired) "Recover" else "Pair",
                            onAction = if (state.adbSelfHealPaired) actions::onTriggerVDisplayRecovery else actions::onStartAdbPairing,
                        )
                        ReadinessItem(
                            icon = Icons.Rounded.NotificationsActive,
                            title = "Live Notifications",
                            statusText = if (state.notificationsAllowed) "Allowed" else "Required",
                            ready = state.notificationsAllowed,
                            actionLabel = "Allow",
                            onAction = actions::onRequestNotificationPermission,
                        )
                        ReadinessItem(
                            icon = Icons.Rounded.BatteryChargingFull,
                            title = "Unrestricted Battery",
                            statusText = if (state.batteryUnrestricted) "Unrestricted" else "Optimized",
                            ready = state.batteryUnrestricted,
                            actionLabel = "Allow",
                            onAction = actions::onOpenBatterySettings,
                        )
                    }
                }
            }

            item(key = "host_mgmt") {
                Surface(
                    shape = RoundedCornerShape(24.dp),
                    color = MaterialTheme.colorScheme.surfaceContainerLow,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(
                        modifier = Modifier.padding(18.dp),
                        verticalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        Text("Host & Pairing", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
                        InfoLine("Device", state.deviceLabel)
                        InfoLine(
                            label = "Gateway",
                            value = state.gatewayUrl.ifBlank { "Configured" },
                            onCopy = { actions.onCopy("Gateway URL", state.gatewayUrl) },
                        )
                        if (snap.environmentId.isNotBlank()) {
                            InfoLine(
                                label = "Environment",
                                value = snap.environmentId,
                                monospace = true,
                                onCopy = { actions.onCopy("Environment ID", snap.environmentId) },
                            )
                        }
                        InfoLine(
                            label = "Transport",
                            value = buildString {
                                append(snap.hostState)
                                append(" · ")
                                append(snap.networkTransport)
                                snap.errorCode?.let { append(" (").append(it).append(")") }
                            },
                            monospace = true,
                        )
                        Spacer(Modifier.height(4.dp))
                        Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                            OutlinedButton(
                                onClick = actions::onReconnectHost,
                                enabled = !state.actionBusy && hostActive,
                                modifier = Modifier.weight(1f),
                            ) { Text("Reconnect") }
                            if (hostActive) {
                                FilledTonalButton(
                                    onClick = actions::onStopHost,
                                    enabled = !state.actionBusy,
                                    modifier = Modifier.weight(1f),
                                ) { Text("Stop Host") }
                            } else {
                                Button(
                                    onClick = actions::onStartHost,
                                    enabled = !state.actionBusy,
                                    modifier = Modifier.weight(1f),
                                ) { Text("Start Host") }
                            }
                        }
                        TextButton(
                            onClick = onRequestForget,
                            colors = ButtonDefaults.textButtonColors(contentColor = MaterialTheme.colorScheme.error),
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Icon(Icons.Rounded.DeleteOutline, contentDescription = null, modifier = Modifier.size(18.dp))
                            Spacer(Modifier.width(6.dp))
                            Text("Forget Pairing")
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun ReadinessItem(
    icon: ImageVector,
    title: String,
    statusText: String,
    ready: Boolean,
    actionLabel: String,
    onAction: () -> Unit,
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onAction)
            .padding(horizontal = 18.dp, vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Icon(icon, contentDescription = null, tint = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.size(20.dp))
        Column(modifier = Modifier.weight(1f)) {
            Text(title, style = MaterialTheme.typography.bodyMedium)
            Text(
                statusText,
                style = MaterialTheme.typography.bodySmall,
                color = if (ready) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        if (ready) {
            Icon(Icons.Rounded.CheckCircle, contentDescription = "Ready", tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(20.dp))
        } else {
            FilledTonalButton(onClick = onAction, contentPadding = PaddingValues(horizontal = 12.dp, vertical = 4.dp)) {
                Text(actionLabel, style = MaterialTheme.typography.labelMedium)
            }
        }
    }
}

@Composable
private fun InfoLine(
    label: String,
    value: String,
    monospace: Boolean = false,
    onCopy: (() -> Unit)? = null,
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .let { if (onCopy != null) it.clickable(onClick = onCopy) else it },
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        Text(label, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Text(
            value,
            style = MaterialTheme.typography.bodySmall,
            fontFamily = if (monospace) FontFamily.Monospace else FontFamily.Default,
            color = MaterialTheme.colorScheme.onSurface,
            maxLines = 1,
            overflow = TextOverflow.MiddleEllipsis,
            textAlign = TextAlign.End,
            modifier = Modifier.weight(1f),
        )
        if (onCopy != null) {
            Icon(Icons.Rounded.ContentCopy, contentDescription = "Copy", tint = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.size(15.dp))
        }
    }
}

@Composable
internal fun SlimEdgeSupervisorRail(
    state: StyxUiState,
    pendingIntervention: HostRuntimeState.Intervention?,
    actions: StyxActions,
) {
    val snap = state.hostSnapshot
    val hostActive = state.paired && snap.isHostActive()
    val activeBg = snap.activeBackgroundDisplays().firstOrNull()
    val activeVd = state.virtualDisplays.firstOrNull { it.displayId == activeBg?.displayId }
        ?: state.virtualDisplays.firstOrNull()

    val railContainer = if (pendingIntervention != null) {
        MaterialTheme.colorScheme.tertiaryContainer
    } else {
        MaterialTheme.colorScheme.surfaceContainerLow
    }
    val dotColor = when {
        !state.paired || !hostActive -> MaterialTheme.colorScheme.outline
        pendingIntervention != null -> Color(0xFFF59E0B)
        !state.accessibilityEnabled -> MaterialTheme.colorScheme.outline
        snap.hostState == "connected" -> Color(0xFF22C55E)
        else -> Color(0xFFF59E0B)
    }

    Surface(
        modifier = Modifier
            .fillMaxSize()
            .padding(6.dp),
        shape = RoundedCornerShape(22.dp),
        color = railContainer,
    ) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(horizontal = 6.dp, vertical = 16.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            Box(
                modifier = Modifier
                    .size(10.dp)
                    .clip(CircleShape)
                    .background(dotColor),
            )
            Spacer(Modifier.height(10.dp))
            Text(
                text = when {
                    pendingIntervention != null -> "Action!"
                    !state.accessibilityEnabled -> "Hidden"
                    !hostActive -> "Off"
                    activeVd != null -> "D${activeVd.displayId}"
                    else -> "Ready"
                },
                style = MaterialTheme.typography.labelMedium,
                fontWeight = FontWeight.SemiBold,
                textAlign = TextAlign.Center,
                maxLines = 1,
            )
            Spacer(Modifier.height(4.dp))
            Text(
                text = when {
                    pendingIntervention != null -> "D${pendingIntervention.displayId}"
                    activeVd != null -> activeVd.friendlyLabel.take(9)
                    else -> "Expand"
                },
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                textAlign = TextAlign.Center,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis,
            )

            Spacer(Modifier.weight(1f))

            FilledTonalIconButton(
                onClick = { actions.onToggleAccessibility(!state.accessibilityEnabled) },
                colors = IconButtonDefaults.filledTonalIconButtonColors(
                    containerColor = if (state.accessibilityEnabled) {
                        MaterialTheme.colorScheme.primaryContainer
                    } else {
                        MaterialTheme.colorScheme.surfaceContainerHigh
                    },
                ),
                modifier = Modifier.size(44.dp),
            ) {
                Icon(
                    imageVector = if (state.accessibilityEnabled) Icons.Rounded.Visibility else Icons.Rounded.VisibilityOff,
                    contentDescription = "Toggle Accessibility",
                    modifier = Modifier.size(20.dp),
                )
            }

            Spacer(Modifier.height(10.dp))

            FilledTonalIconButton(
                onClick = {
                    when {
                        pendingIntervention != null -> actions.onResolveIntervention(pendingIntervention.id)
                        !hostActive -> actions.onStartHost()
                        else -> actions.onToggleMainScreenCoPilot(snap.mainScreenPausedManual)
                    }
                },
                modifier = Modifier.size(44.dp),
            ) {
                Icon(
                    imageVector = when {
                        pendingIntervention != null -> Icons.Rounded.Done
                        !hostActive || snap.mainScreenPausedManual -> Icons.Rounded.PlayArrow
                        else -> Icons.Rounded.Pause
                    },
                    contentDescription = "Quick Action",
                    modifier = Modifier.size(20.dp),
                )
            }
        }
    }
}
