package com.styx.host.ui

import android.view.KeyEvent
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInVertically
import androidx.compose.animation.slideOutVertically
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.automirrored.rounded.Backspace
import androidx.compose.material.icons.automirrored.rounded.KeyboardReturn
import androidx.compose.material.icons.automirrored.rounded.Send
import androidx.compose.material.icons.rounded.Check
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.Devices
import androidx.compose.material.icons.rounded.Home
import androidx.compose.material.icons.rounded.Keyboard
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.WarningAmber
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilledIconButton
import androidx.compose.material3.FilledTonalIconButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.IconButtonDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import com.styx.host.HostRuntimeState

data class VirtualDisplayInfo(
    val displayId: Int,
    val name: String,
    val width: Int,
    val height: Int,
    val packageName: String?,
    val lastAction: String?,
    val managed: Boolean,
) {
    val friendlyLabel: String
        get() {
            val shortPkg = packageName?.substringAfterLast('.')?.takeIf { it.isNotBlank() }
            if (shortPkg != null && shortPkg != "application" && shortPkg != "android") {
                return shortPkg.replaceFirstChar { it.uppercase() }
            }
            val midPkg = packageName?.split('.')?.dropLast(1)?.lastOrNull()?.takeIf { it.isNotBlank() && it != "com" }
            return midPkg?.replaceFirstChar { it.uppercase() } ?: name
        }
}

@Composable
fun VirtualDisplayGlassPane(
    display: VirtualDisplayInfo?,
    isStreamActive: Boolean,
    helperReady: Boolean,
    pendingIntervention: HostRuntimeState.Intervention?,
    showBackToConsole: Boolean,
    onBackToConsole: () -> Unit,
    onDestroyDisplay: (Int) -> Unit,
    onResolveIntervention: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val hostRef = remember { mutableStateOf<VirtualDisplaySurfaceHost?>(null) }
    var streamStatus by remember { mutableStateOf(VirtualDisplaySurfaceHost.StreamStatus()) }
    var keyboardBarVisible by remember { mutableStateOf(false) }
    var typedText by remember { mutableStateOf("") }
    var inputHint by remember { mutableStateOf<String?>(null) }

    LaunchedEffect(display?.displayId) {
        if (display == null) {
            keyboardBarVisible = false; typedText = ""; inputHint = null
        }
    }
    DisposableEffect(Unit) {
        onDispose { hostRef.value?.release(); hostRef.value = null }
    }

    Surface(
        modifier = modifier.fillMaxSize().imePadding(),
        shape = RoundedCornerShape(24.dp),
        color = if (display != null) Color(0xFF0A0C10) else MaterialTheme.colorScheme.surfaceContainerLow,
    ) {
        if (display == null) {
            Column(
                modifier = Modifier.fillMaxSize().padding(32.dp),
                verticalArrangement = Arrangement.Center,
                horizontalAlignment = Alignment.CenterHorizontally,
            ) {
                Surface(shape = CircleShape, color = MaterialTheme.colorScheme.secondaryContainer, modifier = Modifier.size(64.dp)) {
                    Box(contentAlignment = Alignment.Center) {
                        Icon(Icons.Rounded.Devices, contentDescription = null, tint = MaterialTheme.colorScheme.onSecondaryContainer, modifier = Modifier.size(30.dp))
                    }
                }
                Spacer(Modifier.height(18.dp))
                Text(
                    text = if (helperReady) "Glass Window Ready" else "Virtual Engine Offline",
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.SemiBold,
                )
                Spacer(Modifier.height(8.dp))
                Text(
                    text = if (helperReady) {
                        "Background agent screens appear here in 60fps zero-copy without stealing your keyboard or touch focus."
                    } else {
                        "Start vdisplay-helper on your paired workstation to unlock isolated 60fps background screens."
                    },
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    textAlign = TextAlign.Center,
                )
            }
        } else {
            Box(modifier = Modifier.fillMaxSize()) {
                AndroidView(
                    modifier = Modifier.fillMaxSize().clip(RoundedCornerShape(24.dp)),
                    factory = { ctx ->
                        VirtualDisplaySurfaceHost(ctx).also { host ->
                            host.onStatusChanged = { streamStatus = it }
                            hostRef.value = host
                            host.syncBinding(display.displayId, display.width, display.height, isStreamActive)
                        }
                    },
                    update = { host ->
                        host.onStatusChanged = { streamStatus = it }
                        host.syncBinding(display.displayId, display.width, display.height, isStreamActive)
                    },
                )

                if (streamStatus.mode == VirtualDisplaySurfaceHost.StreamMode.CONNECTING ||
                    streamStatus.mode == VirtualDisplaySurfaceHost.StreamMode.ERROR
                ) {
                    Column(modifier = Modifier.align(Alignment.Center), horizontalAlignment = Alignment.CenterHorizontally) {
                        if (streamStatus.mode == VirtualDisplaySurfaceHost.StreamMode.CONNECTING) {
                            CircularProgressIndicator(color = Color(0xFF6DD58C), strokeWidth = 2.5.dp, modifier = Modifier.size(30.dp))
                            Spacer(Modifier.height(12.dp))
                        }
                        Text(
                            text = streamStatus.message ?: "Connecting Display ${display.displayId}…",
                            style = MaterialTheme.typography.bodySmall,
                            color = Color(0xFFD1D5DB),
                        )
                    }
                }

                // Floating top status pill + optional back-to-console button
                Row(
                    modifier = Modifier.align(Alignment.TopStart).fillMaxWidth().padding(12.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    if (showBackToConsole) {
                        FilledTonalIconButton(
                            onClick = onBackToConsole,
                            colors = IconButtonDefaults.filledTonalIconButtonColors(containerColor = Color(0xC814171F), contentColor = Color(0xFFF3F4F6)),
                            modifier = Modifier.size(38.dp),
                        ) {
                            Icon(Icons.AutoMirrored.Rounded.ArrowBack, contentDescription = "Back to Console", modifier = Modifier.size(20.dp))
                        }
                    }
                    Surface(
                        shape = RoundedCornerShape(999.dp),
                        color = Color(0xC814171F),
                        modifier = Modifier.weight(1f, fill = false),
                    ) {
                        Row(
                            modifier = Modifier.padding(horizontal = 12.dp, vertical = 7.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            Box(
                                modifier = Modifier.size(8.dp).clip(CircleShape).background(
                                    when (streamStatus.mode) {
                                        VirtualDisplaySurfaceHost.StreamMode.LIVE_60FPS -> Color(0xFF4ADE80)
                                        VirtualDisplaySurfaceHost.StreamMode.SNAPSHOT -> Color(0xFF60A5FA)
                                        else -> Color(0xFFFBBF24)
                                    },
                                ),
                            )
                            val modeTag = when (streamStatus.mode) {
                                VirtualDisplaySurfaceHost.StreamMode.LIVE_60FPS -> "60fps"
                                VirtualDisplaySurfaceHost.StreamMode.SNAPSHOT -> "Preview"
                                else -> "Linking"
                            }
                            Text(
                                text = "${display.friendlyLabel} · D${display.displayId} · $modeTag",
                                style = MaterialTheme.typography.labelMedium,
                                color = Color(0xFFF9FAFB),
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        }
                    }
                    Spacer(Modifier.weight(1f))
                    if (display.managed) {
                        FilledTonalIconButton(
                            onClick = { onDestroyDisplay(display.displayId) },
                            colors = IconButtonDefaults.filledTonalIconButtonColors(
                                containerColor = Color(0xC814171F),
                                contentColor = Color(0xFFE5E7EB),
                            ),
                            modifier = Modifier.size(36.dp),
                        ) {
                            Icon(
                                Icons.Rounded.Close,
                                contentDescription = "Close virtual screen",
                                modifier = Modifier.size(18.dp),
                            )
                        }
                    }
                }

                if (pendingIntervention != null && pendingIntervention.status == "pending") {
                    Surface(
                        modifier = Modifier.align(Alignment.TopCenter).fillMaxWidth().padding(start = 12.dp, end = 12.dp, top = 58.dp),
                        shape = RoundedCornerShape(18.dp),
                        color = Color(0xEB2A1E0B),
                    ) {
                        Row(
                            modifier = Modifier.padding(horizontal = 14.dp, vertical = 10.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(10.dp),
                        ) {
                            Icon(Icons.Rounded.WarningAmber, contentDescription = null, tint = Color(0xFFFBBF24), modifier = Modifier.size(20.dp))
                            Text(pendingIntervention.reason, style = MaterialTheme.typography.bodySmall, color = Color(0xFFFEF3C7), modifier = Modifier.weight(1f), maxLines = 2, overflow = TextOverflow.Ellipsis)
                            Button(
                                onClick = onResolveIntervention,
                                shape = RoundedCornerShape(999.dp),
                                colors = ButtonDefaults.buttonColors(containerColor = Color(0xFF4ADE80), contentColor = Color(0xFF052E16)),
                                contentPadding = PaddingValues(horizontal = 12.dp, vertical = 4.dp),
                            ) {
                                Icon(Icons.Rounded.Check, contentDescription = null, modifier = Modifier.size(16.dp))
                                Spacer(Modifier.width(4.dp))
                                Text("Done", style = MaterialTheme.typography.labelMedium)
                            }
                        }
                    }
                }

                // Bottom floating keyboard bar + icon pill toolbar
                Column(
                    modifier = Modifier.align(Alignment.BottomCenter).fillMaxWidth().padding(12.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    AnimatedVisibility(
                        visible = keyboardBarVisible,
                        enter = fadeIn() + slideInVertically { it / 2 },
                        exit = fadeOut() + slideOutVertically { it / 2 },
                    ) {
                        Surface(shape = RoundedCornerShape(20.dp), color = Color(0xEB151821), modifier = Modifier.fillMaxWidth()) {
                            Column(modifier = Modifier.padding(horizontal = 10.dp, vertical = 8.dp)) {
                                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                    OutlinedTextField(
                                        value = typedText,
                                        onValueChange = { typedText = it; inputHint = null },
                                        placeholder = { Text("Type into D${display.displayId}…", color = Color(0xFF9CA3AF), style = MaterialTheme.typography.bodySmall) },
                                        singleLine = true,
                                        textStyle = MaterialTheme.typography.bodyMedium.copy(color = Color(0xFFF9FAFB)),
                                        keyboardOptions = KeyboardOptions(imeAction = ImeAction.Send),
                                        keyboardActions = KeyboardActions(onSend = {
                                            val payload = typedText; typedText = ""
                                            hostRef.value?.sendText(payload, submit = true) { ok ->
                                                inputHint = if (ok) null else "Tap an input field on screen first"
                                            }
                                        }),
                                        colors = OutlinedTextFieldDefaults.colors(
                                            focusedBorderColor = Color(0xFF4ADE80),
                                            unfocusedBorderColor = Color(0xFF374151),
                                            cursorColor = Color(0xFF4ADE80),
                                        ),
                                        shape = RoundedCornerShape(14.dp),
                                        modifier = Modifier.weight(1f),
                                    )
                                    IconButton(onClick = { hostRef.value?.sendNavKey(KeyEvent.KEYCODE_DEL) }, modifier = Modifier.size(38.dp)) {
                                        Icon(Icons.AutoMirrored.Rounded.Backspace, contentDescription = "Backspace", tint = Color(0xFFE5E7EB), modifier = Modifier.size(20.dp))
                                    }
                                    IconButton(onClick = { hostRef.value?.sendNavKey(KeyEvent.KEYCODE_ENTER) }, modifier = Modifier.size(38.dp)) {
                                        Icon(Icons.AutoMirrored.Rounded.KeyboardReturn, contentDescription = "Enter", tint = Color(0xFFE5E7EB), modifier = Modifier.size(20.dp))
                                    }
                                    FilledIconButton(
                                        onClick = {
                                            val payload = typedText; typedText = ""
                                            hostRef.value?.sendText(payload, submit = false) { ok ->
                                                inputHint = if (ok) null else "Tap an input field on screen first"
                                            }
                                        },
                                        colors = IconButtonDefaults.filledIconButtonColors(containerColor = Color(0xFF4ADE80), contentColor = Color(0xFF052E16)),
                                        modifier = Modifier.size(38.dp),
                                    ) {
                                        Icon(Icons.AutoMirrored.Rounded.Send, contentDescription = "Send", modifier = Modifier.size(18.dp))
                                    }
                                }
                                if (inputHint != null) {
                                    Text(inputHint!!, style = MaterialTheme.typography.labelSmall, color = Color(0xFFFBBF24), modifier = Modifier.padding(start = 6.dp, top = 4.dp))
                                }
                            }
                        }
                    }

                    Surface(shape = RoundedCornerShape(999.dp), color = Color(0xCC14171F)) {
                        Row(modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                            IconButton(onClick = { hostRef.value?.sendNavKey(KeyEvent.KEYCODE_BACK) }, modifier = Modifier.size(40.dp)) {
                                Icon(Icons.AutoMirrored.Rounded.ArrowBack, contentDescription = "Virtual Back", tint = Color(0xFFF3F4F6), modifier = Modifier.size(20.dp))
                            }
                            IconButton(onClick = { hostRef.value?.sendNavKey(KeyEvent.KEYCODE_HOME) }, modifier = Modifier.size(40.dp)) {
                                Icon(Icons.Rounded.Home, contentDescription = "Virtual Home", tint = Color(0xFFF3F4F6), modifier = Modifier.size(20.dp))
                            }
                            IconButton(
                                onClick = { keyboardBarVisible = !keyboardBarVisible },
                                colors = IconButtonDefaults.iconButtonColors(
                                    containerColor = if (keyboardBarVisible) Color(0xFF1B3B2B) else Color.Transparent,
                                    contentColor = if (keyboardBarVisible) Color(0xFF4ADE80) else Color(0xFFF3F4F6),
                                ),
                                modifier = Modifier.size(40.dp),
                            ) {
                                Icon(Icons.Rounded.Keyboard, contentDescription = "Keyboard Input", modifier = Modifier.size(20.dp))
                            }
                            IconButton(onClick = { hostRef.value?.resync() }, modifier = Modifier.size(40.dp)) {
                                Icon(Icons.Rounded.Refresh, contentDescription = "Re-sync", tint = Color(0xFF9CA3AF), modifier = Modifier.size(19.dp))
                            }
                        }
                    }
                }
            }
        }
    }
}
