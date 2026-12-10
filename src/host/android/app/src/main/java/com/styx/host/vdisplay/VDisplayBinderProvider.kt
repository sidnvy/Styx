package com.styx.host.vdisplay

import android.Manifest
import android.content.ContentProvider
import android.content.ContentValues
import android.content.pm.PackageManager
import android.database.Cursor
import android.net.Uri
import android.os.Binder
import android.os.Bundle
import android.os.Process
import android.provider.Settings
import com.styx.host.vdisplay.selfheal.VDisplaySelfHealCoordinator

/** Accepts only live Binder registration and diagnostics from UID 2000 (shell) or UID 0 (root). */
class VDisplayBinderProvider : ContentProvider() {
    override fun onCreate(): Boolean = true

    override fun call(method: String, arg: String?, extras: Bundle?): Bundle {
        val callingUid = Binder.getCallingUid()
        if (callingUid != Process.SHELL_UID && callingUid != Process.ROOT_UID) {
            throw SecurityException("Unauthorized caller UID $callingUid for vdisplay binder registration")
        }
        return when (method) {
            VDisplayProtocol.METHOD_REGISTER_BINDER -> registerBinder(extras)
            VDisplayProtocol.METHOD_PROBE_ADB_WIFI -> probeAdbWifiSettings()
            VDisplayProtocol.METHOD_SELF_HEAL_STATUS -> selfHealStatus()
            VDisplayProtocol.METHOD_TRIGGER_SELF_HEAL -> triggerSelfHeal()
            VDisplayProtocol.METHOD_PAIR_ADB_CODE -> pairAdbCode(arg)
            else -> throw IllegalArgumentException("Unsupported provider method: $method")
        }
    }

    private fun registerBinder(extras: Bundle?): Bundle {
        val binder = extras?.getBinder(VDisplayProtocol.EXTRA_BINDER)
            ?: throw IllegalArgumentException("Missing helper binder extra")
        if (!binder.isBinderAlive) {
            throw IllegalArgumentException("Submitted helper binder is not alive")
        }
        val appToken = VDisplayClient.register(binder)
        return Bundle().apply {
            putBinder(VDisplayProtocol.EXTRA_APP_TOKEN, appToken)
            putString(VDisplayProtocol.EXTRA_VERSION, VDisplayProtocol.PROTOCOL_VERSION)
        }
    }

    /**
     * Non-destructive probe for `Settings.Global.adb_wifi_enabled`.
     *
     * Clears Binder calling identity so SettingsProvider evaluates `com.styx.host`'s own UID and
     * `WRITE_SECURE_SETTINGS` grant rather than the invoking `adb shell` (UID 2000) identity.
     */
    private fun probeAdbWifiSettings(): Bundle {
        val appContext = context?.applicationContext
            ?: throw IllegalStateException("Provider context unavailable")
        val token = Binder.clearCallingIdentity()
        try {
            val cr = appContext.contentResolver
            val hasPermission = appContext.checkSelfPermission(Manifest.permission.WRITE_SECURE_SETTINGS) ==
                PackageManager.PERMISSION_GRANTED
            val currentValue = try {
                Settings.Global.getInt(cr, KEY_ADB_WIFI_ENABLED, -1)
            } catch (err: Throwable) {
                return Bundle().apply {
                    putInt("app_uid", Process.myUid())
                    putBoolean("has_write_secure_settings", hasPermission)
                    putInt("current_value", -1)
                    putBoolean("write_same_value_attempted", false)
                    putBoolean("write_same_value_ok", false)
                    putString("error_class", err.javaClass.name)
                    putString("error_message", err.message ?: "")
                }
            }

            var attempted = false
            var writeOk = false
            var readBack = currentValue
            var errorClass = ""
            var errorMessage = ""

            if (currentValue == 0 || currentValue == 1) {
                attempted = true
                try {
                    writeOk = Settings.Global.putInt(cr, KEY_ADB_WIFI_ENABLED, currentValue)
                    readBack = Settings.Global.getInt(cr, KEY_ADB_WIFI_ENABLED, -1)
                } catch (err: Throwable) {
                    writeOk = false
                    errorClass = err.javaClass.name
                    errorMessage = err.message ?: ""
                }
            }

            return Bundle().apply {
                putInt("app_uid", Process.myUid())
                putBoolean("has_write_secure_settings", hasPermission)
                putInt("current_value", currentValue)
                putBoolean("write_same_value_attempted", attempted)
                putBoolean("write_same_value_ok", writeOk)
                putInt("read_back_value", readBack)
                putString("error_class", errorClass)
                putString("error_message", errorMessage)
            }
        } finally {
            Binder.restoreCallingIdentity(token)
        }
    }

    private fun selfHealStatus(): Bundle {
        val appContext = context?.applicationContext
            ?: throw IllegalStateException("Provider context unavailable")
        val token = Binder.clearCallingIdentity()
        return try {
            val coord = VDisplaySelfHealCoordinator.get(appContext)
            val stored = coord.loadIdentityState()
            Bundle().apply {
                putBoolean("helper_connected", VDisplayClient.isConnected)
                putBoolean("adb_tls_paired", stored?.paired == true)
                putBoolean("has_identity", stored != null)
                putString("status", coord.statusSummary())
                putString("android_public_key_prefix", stored?.androidPublicKey?.take(32).orEmpty())
            }
        } finally {
            Binder.restoreCallingIdentity(token)
        }
    }

    private fun triggerSelfHeal(): Bundle {
        val appContext = context?.applicationContext
            ?: throw IllegalStateException("Provider context unavailable")
        val token = Binder.clearCallingIdentity()
        return try {
            val res = VDisplaySelfHealCoordinator.get(appContext).recoverBlocking("provider_diagnostic")
            Bundle().apply {
                putBoolean("ok", res.ok)
                putString("code", res.code)
                putInt("port", res.port)
                putBoolean("restored_adb_wifi_off", res.restoredAdbWifiOff)
                putString("detail", res.detail)
                putBoolean("helper_connected", VDisplayClient.isConnected)
            }
        } finally {
            Binder.restoreCallingIdentity(token)
        }
    }


    private fun pairAdbCode(arg: String?): Bundle {
        val appContext = context?.applicationContext
            ?: throw IllegalStateException("Provider context unavailable")
        val raw = arg?.trim().orEmpty()
        val parts = raw.split(':')
        val port = parts.getOrNull(0)?.toIntOrNull() ?: 0
        val code = parts.getOrNull(1)?.trim().orEmpty()
        val token = Binder.clearCallingIdentity()
        return try {
            val res = VDisplaySelfHealCoordinator.get(appContext).pairOnPortBlocking(port, code)
            Bundle().apply {
                putBoolean("ok", res.ok)
                putString("code", res.code)
                putInt("port", res.port)
                putString("detail", res.detail)
            }
        } finally {
            Binder.restoreCallingIdentity(token)
        }
    }

    override fun query(
        uri: Uri,
        projection: Array<out String>?,
        selection: String?,
        selectionArgs: Array<out String>?,
        sortOrder: String?,
    ): Cursor? = null

    override fun getType(uri: Uri): String? = null

    override fun insert(uri: Uri, values: ContentValues?): Uri? {
        throw UnsupportedOperationException("VDisplayBinderProvider does not store rows")
    }

    override fun delete(uri: Uri, selection: String?, selectionArgs: Array<out String>?): Int {
        throw UnsupportedOperationException("VDisplayBinderProvider does not store rows")
    }

    override fun update(
        uri: Uri,
        values: ContentValues?,
        selection: String?,
        selectionArgs: Array<out String>?,
    ): Int {
        throw UnsupportedOperationException("VDisplayBinderProvider does not store rows")
    }

    companion object {
        private const val KEY_ADB_WIFI_ENABLED = "adb_wifi_enabled"
    }
}
