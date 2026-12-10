package com.styx.host.vdisplay.selfheal

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.SystemClock
import android.provider.Settings
import com.styx.host.NativeHost
import com.styx.host.vdisplay.VDisplayClient
import org.json.JSONObject
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

/**
 * Coordinates one-time loopback ADB-over-TLS pairing and post-reboot recovery of
 * the Tier 2 `styx-vdisplay` process without requiring a desktop computer.
 */
class VDisplaySelfHealCoordinator private constructor(context: Context) {
    data class RecoveryResult(
        val ok: Boolean,
        val code: String,
        val port: Int = 0,
        val restoredAdbWifiOff: Boolean = false,
        val detail: String = "",
    )

    private val appContext = context.applicationContext
    private val store = AdbSelfHealStore(appContext)
    private val executor = Executors.newSingleThreadExecutor { r ->
        Thread(r, "styx-vdisplay-selfheal").apply { isDaemon = true }
    }
    private val inFlight = AtomicBoolean(false)
    private val lastStatus = AtomicReference("idle")

    fun isPaired(): Boolean = store.isPaired()

    fun loadIdentityState(): AdbSelfHealStore.State? = store.loadState()

    fun statusSummary(): String =
        "paired=${store.isPaired()},vdisplay_connected=${VDisplayClient.isConnected},state=${lastStatus.get()}"

    /**
     * Completes SPAKE2 pairing against a known local port (`127.0.0.1:<port>`)
     * using the 6-digit Wireless Debugging pairing code.
     */
    fun pairOnPortBlocking(port: Int, pairingCode: String): RecoveryResult {
        val code = pairingCode.trim()
        if (port !in 1..65535) {
            return RecoveryResult(ok = false, code = "invalid_port", port = port)
        }
        if (code.length != 6 || !code.all { it.isDigit() }) {
            return RecoveryResult(ok = false, code = "pairing_code_must_be_6_digits", port = port)
        }
        val state = ensureIdentityState()
            ?: return RecoveryResult(ok = false, code = "identity_generation_failed", port = port)

        lastStatus.set("pairing_port_$port")
        val raw = NativeHost.adbPair(port, code, state.pkcs8Pem)
        val res = runCatching { JSONObject(raw) }.getOrNull()
            ?: return RecoveryResult(ok = false, code = "native_pair_invalid_response", port = port)
        return if (res.optBoolean("ok", false)) {
            store.saveState(state.copy(paired = true))
            lastStatus.set("paired")
            RecoveryResult(ok = true, code = "paired", port = port)
        } else {
            val err = res.optJSONObject("error")
            val errCode = err?.optString("code", "pairing_failed") ?: res.optString("error", "pairing_failed")
            val errDetail = err?.optString("detail", "") ?: ""
            lastStatus.set("pair_failed:$errCode")
            RecoveryResult(ok = false, code = errCode, port = port, detail = errDetail)
        }
    }

    /** Triggers non-blocking Tier 2 `styx-vdisplay` recovery if paired and not yet bound. */
    fun requestRecoveryAsync(reason: String) {
        if (VDisplayClient.isConnected) {
            lastStatus.set("already_connected")
            return
        }
        val state = store.loadState()
        if (state == null || !state.paired) {
            lastStatus.set("not_paired")
            return
        }
        if (!inFlight.compareAndSet(false, true)) {
            return
        }
        executor.execute {
            try {
                // Give an already-running `styx-vdisplay` process a brief window to re-register
                // its Binder after app restart/upgrade before initiating loopback ADB discovery.
                val graceDeadline = SystemClock.elapsedRealtime() + EXISTING_HELPER_REBIND_GRACE_MS
                while (SystemClock.elapsedRealtime() < graceDeadline) {
                    if (VDisplayClient.isConnected) {
                        lastStatus.set("already_connected")
                        return@execute
                    }
                    Thread.sleep(250L)
                }
                recoverBlockingInternal(reason, state)
            } finally {
                inFlight.set(false)
            }
        }
    }

    /** Synchronously attempts to restore `styx-vdisplay` via loopback ADB-over-TLS. */
    fun recoverBlocking(reason: String): RecoveryResult {
        if (VDisplayClient.isConnected) {
            lastStatus.set("already_connected")
            return RecoveryResult(ok = true, code = "already_connected")
        }
        val state = store.loadState()
        if (state == null || !state.paired) {
            lastStatus.set("not_paired")
            return RecoveryResult(ok = false, code = "not_paired")
        }
        if (!inFlight.compareAndSet(false, true)) {
            return RecoveryResult(ok = false, code = "recovery_in_flight")
        }
        return try {
            recoverBlockingInternal(reason, state)
        } finally {
            inFlight.set(false)
        }
    }

    private fun recoverBlockingInternal(reason: String, state: AdbSelfHealStore.State): RecoveryResult {
        if (VDisplayClient.isConnected) {
            lastStatus.set("already_connected")
            return RecoveryResult(ok = true, code = "already_connected")
        }
        if (!isWifiConnected()) {
            lastStatus.set("waiting_for_wifi:$reason")
            return RecoveryResult(ok = false, code = "waiting_for_wifi")
        }

        val cr = appContext.contentResolver
        val canWriteSecure = appContext.checkSelfPermission(Manifest.permission.WRITE_SECURE_SETTINGS) ==
            PackageManager.PERMISSION_GRANTED
        val initialAdbWifi = runCatching {
            Settings.Global.getInt(cr, KEY_ADB_WIFI_ENABLED, 0)
        }.getOrDefault(0)
        var toggledOnByUs = false
        var restoredOff = false

        val result = try {
            if (initialAdbWifi != 1 && canWriteSecure) {
                val wrote = runCatching {
                    Settings.Global.putInt(cr, KEY_ADB_WIFI_ENABLED, 1)
                }.getOrDefault(false)
                if (wrote) {
                    toggledOnByUs = true
                }
            }

            lastStatus.set("discovering_connect_port:$reason")
            val port = AdbNsdWatcher.awaitLocalServicePort(
                appContext,
                AdbNsdWatcher.SERVICE_CONNECT,
                CONNECT_DISCOVERY_TIMEOUT_MS,
            )
            if (port == null) {
                val code = if (initialAdbWifi != 1 && !toggledOnByUs) "adb_wifi_disabled" else "connect_port_unavailable"
                lastStatus.set("$code:$reason")
                RecoveryResult(ok = false, code = code)
            } else {
                lastStatus.set("bootstrapping_port_$port")
                val apkPath = appContext.applicationInfo.sourceDir
                val raw = NativeHost.adbBootstrapVDisplay(port, apkPath, state.pkcs8Pem)
                val res = runCatching { JSONObject(raw) }.getOrNull()
                if (res?.optBoolean("ok", false) != true) {
                    val err = res?.optJSONObject("error")
                    val errCode = err?.optString("code", "bootstrap_failed") ?: "bootstrap_failed"
                    val errDetail = err?.optString("detail", "") ?: ""
                    lastStatus.set("bootstrap_error:$errCode")
                    RecoveryResult(ok = false, code = errCode, port = port, detail = errDetail)
                } else {
                    val deadline = SystemClock.elapsedRealtime() + 4_000L
                    while (SystemClock.elapsedRealtime() < deadline) {
                        if (VDisplayClient.isConnected) {
                            lastStatus.set("recovered:$reason")
                            break
                        }
                        Thread.sleep(100L)
                    }
                    if (VDisplayClient.isConnected) {
                        RecoveryResult(ok = true, code = "recovered", port = port)
                    } else {
                        lastStatus.set("binder_registration_timeout:$reason")
                        RecoveryResult(ok = false, code = "binder_registration_timeout", port = port)
                    }
                }
            }
        } catch (err: Throwable) {
            lastStatus.set("recovery_exception:$reason")
            RecoveryResult(ok = false, code = "recovery_exception", detail = err.message.orEmpty())
        } finally {
            // Security invariant: never leave wireless ADB enabled if we turned it on.
            if (toggledOnByUs) {
                restoredOff = runCatching {
                    Settings.Global.putInt(cr, KEY_ADB_WIFI_ENABLED, 0)
                }.getOrDefault(false)
            }
        }
        return result.copy(restoredAdbWifiOff = restoredOff)
    }

    private fun ensureIdentityState(): AdbSelfHealStore.State? {
        store.loadState()?.let { return it }
        val raw = NativeHost.adbGenerateIdentity()
        val json = runCatching { JSONObject(raw) }.getOrNull() ?: return null
        if (!json.optBoolean("ok", false)) return null
        val state = AdbSelfHealStore.State(
            pkcs8Pem = json.getString("pkcs8_pem"),
            androidPublicKey = json.getString("android_public_key"),
            paired = false,
        )
        store.saveState(state)
        return state
    }

    private fun isWifiConnected(): Boolean {
        val cm = appContext.getSystemService(ConnectivityManager::class.java) ?: return false
        val network = cm.activeNetwork ?: return false
        val caps = cm.getNetworkCapabilities(network) ?: return false
        return caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)
    }

    companion object {
        private const val KEY_ADB_WIFI_ENABLED = "adb_wifi_enabled"
        private const val CONNECT_DISCOVERY_TIMEOUT_MS = 10_000L
        private const val EXISTING_HELPER_REBIND_GRACE_MS = 2_500L

        @Volatile
        private var instance: VDisplaySelfHealCoordinator? = null

        fun get(context: Context): VDisplaySelfHealCoordinator =
            instance ?: synchronized(this) {
                instance ?: VDisplaySelfHealCoordinator(context).also { instance = it }
            }
    }
}
