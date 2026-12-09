package com.styx.host

import android.Manifest
import android.app.PendingIntent
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.provider.Settings
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import android.widget.Toast

/**
 * Shared real AccessibilityService toggle using WRITE_SECURE_SETTINGS (granted once via ADB,
 * persists across reboots) with safe preservation of all other enabled accessibility services.
 */
object AccessibilityToggle {
    enum class Result {
        ENABLED,
        DISABLED,
        NEEDS_SETTINGS,
    }

    private fun targetComponent(context: Context): ComponentName =
        ComponentName(context.packageName, StyxAccessibilityService::class.java.name)

    fun hasWriteSecureSettings(context: Context): Boolean =
        context.checkSelfPermission(Manifest.permission.WRITE_SECURE_SETTINGS) == PackageManager.PERMISSION_GRANTED

    private fun parseEnabledEntries(context: Context): MutableList<String> {
        val raw = runCatching {
            Settings.Secure.getString(context.contentResolver, Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES)
        }.getOrNull().orEmpty()
        return raw.split(':')
            .map { it.trim() }
            .filter { it.isNotEmpty() && !it.equals("null", ignoreCase = true) }
            .toMutableList()
    }

    private fun matchesStyx(entry: String, target: ComponentName): Boolean {
        val parsed = ComponentName.unflattenFromString(entry)
        if (parsed != null) {
            return parsed.packageName == target.packageName && parsed.className == target.className
        }
        return entry == target.flattenToString() || entry == target.flattenToShortString()
    }

    fun isListedInSecureSettings(context: Context): Boolean {
        val enabledFlag = runCatching {
            Settings.Secure.getInt(context.contentResolver, Settings.Secure.ACCESSIBILITY_ENABLED, 0)
        }.getOrDefault(0)
        if (enabledFlag == 0) return false
        val target = targetComponent(context)
        return parseEnabledEntries(context).any { matchesStyx(it, target) }
    }

    fun isAccessibilityEnabled(context: Context): Boolean =
        isListedInSecureSettings(context) || StyxAccessibilityService.instance != null

    fun setEnabled(context: Context, enable: Boolean): Result {
        val target = targetComponent(context)
        val canWrite = hasWriteSecureSettings(context)
        if (!enable) {
            var changed = false
            if (canWrite) {
                val entries = parseEnabledEntries(context)
                val filtered = entries.filterNot { matchesStyx(it, target) }
                val wroteList = runCatching {
                    Settings.Secure.putString(
                        context.contentResolver,
                        Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES,
                        filtered.joinToString(":"),
                    )
                }.getOrDefault(false)
                val wroteFlag = runCatching {
                    Settings.Secure.putInt(
                        context.contentResolver,
                        Settings.Secure.ACCESSIBILITY_ENABLED,
                        if (filtered.isEmpty()) 0 else 1,
                    )
                }.getOrDefault(false)
                changed = wroteList && wroteFlag
            }
            val running = StyxAccessibilityService.instance
            if (running != null) {
                runCatching { running.disableSelf() }
                changed = true
            }
            if (changed || !isAccessibilityEnabled(context)) {
                HostRuntimeState.notifyPlatformStateChanged()
                StyxTileService.requestRefresh(context)
                return Result.DISABLED
            }
            return Result.NEEDS_SETTINGS
        }

        // Enable path
        if (canWrite) {
            val entries = parseEnabledEntries(context)
            if (entries.none { matchesStyx(it, target) }) {
                entries.add(target.flattenToString())
            }
            val wroteList = runCatching {
                Settings.Secure.putString(
                    context.contentResolver,
                    Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES,
                    entries.joinToString(":"),
                )
            }.getOrDefault(false)
            val wroteFlag = runCatching {
                Settings.Secure.putInt(
                    context.contentResolver,
                    Settings.Secure.ACCESSIBILITY_ENABLED,
                    1,
                )
            }.getOrDefault(false)
            if (wroteList && wroteFlag) {
                HostRuntimeState.notifyPlatformStateChanged()
                StyxTileService.requestRefresh(context)
                return Result.ENABLED
            }
        }
        return Result.NEEDS_SETTINGS
    }

    fun toggle(context: Context): Result = setEnabled(context, !isAccessibilityEnabled(context))
}

/**
 * Quick Settings tile that directly enables/disables Styx's system AccessibilityService
 * so apps with accessibility risk checks see Styx completely off when toggled off.
 */
class StyxTileService : TileService() {

    private val main = Handler(Looper.getMainLooper())
    private val listener: (HostRuntimeState.Snapshot) -> Unit = {
        renderTile()
    }

    override fun onStartListening() {
        super.onStartListening()
        HostRuntimeState.addListener(notifyImmediately = true, listener)
        renderTile()
    }

    override fun onStopListening() {
        HostRuntimeState.removeListener(listener)
        super.onStopListening()
    }

    override fun onClick() {
        super.onClick()
        when (AccessibilityToggle.toggle(applicationContext)) {
            AccessibilityToggle.Result.ENABLED -> {
                renderTile(forcedEnabled = true)
                Toast.makeText(applicationContext, "Styx Accessibility enabled", Toast.LENGTH_SHORT).show()
                main.postDelayed({ renderTile() }, 450L)
            }
            AccessibilityToggle.Result.DISABLED -> {
                renderTile(forcedEnabled = false)
                Toast.makeText(applicationContext, "Styx Accessibility hidden (Off)", Toast.LENGTH_SHORT).show()
                main.postDelayed({ renderTile() }, 450L)
            }
            AccessibilityToggle.Result.NEEDS_SETTINGS -> {
                Toast.makeText(
                    applicationContext,
                    "Grant WRITE_SECURE_SETTINGS via ADB for 1-tap toggle",
                    Toast.LENGTH_SHORT,
                ).show()
                val intent = Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                if (Build.VERSION.SDK_INT >= 34) {
                    val pi = PendingIntent.getActivity(
                        this,
                        32,
                        intent,
                        PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
                    )
                    startActivityAndCollapse(pi)
                } else {
                    @Suppress("DEPRECATION")
                    startActivityAndCollapse(intent)
                }
            }
        }
    }

    private fun renderTile(forcedEnabled: Boolean? = null) {
        val tile = qsTile ?: return
        val enabled = forcedEnabled ?: AccessibilityToggle.isAccessibilityEnabled(applicationContext)
        val hasPerm = AccessibilityToggle.hasWriteSecureSettings(applicationContext)
        tile.label = "Styx Control"
        if (enabled) {
            tile.state = Tile.STATE_ACTIVE
            tile.subtitle = "Accessibility On"
        } else {
            tile.state = Tile.STATE_INACTIVE
            tile.subtitle = if (hasPerm) "Hidden · Tap to on" else "Off · Opens Settings"
        }
        tile.updateTile()
    }

    companion object {
        fun requestRefresh(context: Context) {
            runCatching {
                requestListeningState(context, ComponentName(context, StyxTileService::class.java))
            }
        }
    }
}
