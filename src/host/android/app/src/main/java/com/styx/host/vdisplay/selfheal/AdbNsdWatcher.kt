package com.styx.host.vdisplay.selfheal

import android.content.Context
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo
import android.os.Build
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.NetworkInterface
import java.util.concurrent.CompletableFuture
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Discovers local `_adb-tls-connect._tcp.` or `_adb-tls-pairing._tcp.` mDNS ports
 * and filters strictly to loopback / local device interface addresses so we never
 * connect to another device on the LAN.
 */
object AdbNsdWatcher {
    const val SERVICE_CONNECT = "_adb-tls-connect._tcp."
    const val SERVICE_PAIRING = "_adb-tls-pairing._tcp."

    // Shared daemon executor so NsdManager's async onServiceInfoCallbackUnregistered never hits a shut-down pool.
    private val callbackExecutor = Executors.newSingleThreadExecutor { r ->
        Thread(r, "styx-adb-nsd").apply { isDaemon = true }
    }

    fun awaitLocalServicePort(
        context: Context,
        serviceType: String,
        timeoutMs: Long,
    ): Int? {
        val nsd = context.applicationContext.getSystemService(NsdManager::class.java) ?: return null
        val localAddresses = collectLocalAddresses()
        val result = CompletableFuture<Int>()
        val stopped = AtomicBoolean(false)
        val activeCallbacks = mutableListOf<Any>()
        lateinit var listener: NsdManager.DiscoveryListener

        fun stopDiscovery() {
            if (stopped.compareAndSet(false, true)) {
                runCatching { nsd.stopServiceDiscovery(listener) }
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                    synchronized(activeCallbacks) {
                        for (cb in activeCallbacks) {
                            runCatching {
                                nsd.unregisterServiceInfoCallback(cb as NsdManager.ServiceInfoCallback)
                            }
                        }
                        activeCallbacks.clear()
                    }
                }
            }
        }

        listener = object : NsdManager.DiscoveryListener {
            override fun onStartDiscoveryFailed(serviceType: String, errorCode: Int) {
                stopDiscovery()
                result.completeExceptionally(IllegalStateException("nsd_start_failed:$errorCode"))
            }

            override fun onStopDiscoveryFailed(serviceType: String, errorCode: Int) {}
            override fun onDiscoveryStarted(serviceType: String) {}
            override fun onDiscoveryStopped(serviceType: String) {}

            override fun onServiceFound(serviceInfo: NsdServiceInfo) {
                if (result.isDone) return
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                    val cb = object : NsdManager.ServiceInfoCallback {
                        override fun onServiceInfoCallbackRegistrationFailed(errorCode: Int) {}
                        override fun onServiceLost() {}
                        override fun onServiceInfoCallbackUnregistered() {}
                        override fun onServiceUpdated(resolved: NsdServiceInfo) {
                            if (result.isDone) return
                            val port = resolved.port
                            val hosts = resolved.hostAddresses
                            if (port in 1..65535 && hosts.any { isLocalDeviceAddress(it, localAddresses) }) {
                                if (result.complete(port)) {
                                    stopDiscovery()
                                }
                            }
                        }
                    }
                    synchronized(activeCallbacks) { activeCallbacks.add(cb) }
                    runCatching { nsd.registerServiceInfoCallback(serviceInfo, callbackExecutor, cb) }
                } else {
                    @Suppress("DEPRECATION")
                    nsd.resolveService(
                        serviceInfo,
                        object : NsdManager.ResolveListener {
                            override fun onResolveFailed(info: NsdServiceInfo, errorCode: Int) {}
                            override fun onServiceResolved(resolved: NsdServiceInfo) {
                                if (result.isDone) return
                                val port = resolved.port
                                @Suppress("DEPRECATION")
                                val host = resolved.host
                                if (port in 1..65535 && isLocalDeviceAddress(host, localAddresses)) {
                                    if (result.complete(port)) {
                                        stopDiscovery()
                                    }
                                }
                            }
                        },
                    )
                }
            }

            override fun onServiceLost(serviceInfo: NsdServiceInfo) {}
        }

        return try {
            nsd.discoverServices(serviceType, NsdManager.PROTOCOL_DNS_SD, listener)
            result.get(timeoutMs, TimeUnit.MILLISECONDS)
        } catch (_: Throwable) {
            null
        } finally {
            stopDiscovery()
        }
    }

    private fun collectLocalAddresses(): Set<ByteArrayKey> {
        val out = HashSet<ByteArrayKey>()
        runCatching {
            val ifaces = NetworkInterface.getNetworkInterfaces() ?: return@runCatching
            while (ifaces.hasMoreElements()) {
                val addrs = ifaces.nextElement().inetAddresses
                while (addrs.hasMoreElements()) {
                    out.add(ByteArrayKey(addrs.nextElement().address))
                }
            }
        }
        return out
    }

    private fun isLocalDeviceAddress(host: InetAddress?, localAddresses: Set<ByteArrayKey>): Boolean {
        if (host == null) return false
        if (host.isLoopbackAddress) return true
        if (host is Inet4Address && host.address.contentEquals(byteArrayOf(127, 0, 0, 1))) return true
        if (host is Inet6Address && host.isLoopbackAddress) return true
        return ByteArrayKey(host.address) in localAddresses
    }

    private class ByteArrayKey(private val bytes: ByteArray) {
        override fun equals(other: Any?): Boolean =
            other is ByteArrayKey && bytes.contentEquals(other.bytes)

        override fun hashCode(): Int = bytes.contentHashCode()
    }
}
