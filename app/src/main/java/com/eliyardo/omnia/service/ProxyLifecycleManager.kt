package com.eliyardo.omnia.service

import android.util.Log
import com.eliyardo.omnia.dns.DnsConfig
import com.eliyardo.omnia.dns.ProxyEngineTransport
import com.eliyardo.omnia.dns.TunnelDnsResolver
import com.eliyardo.omnia.proxy.HttpProxyServer
import com.eliyardo.omnia.proxy.Socks5Server
import com.eliyardo.omnia.settings.AppSettings
import com.eliyardo.omnia.tunnel.ProxyState
import com.eliyardo.omnia.tunnel.TunnelEngine
import com.eliyardo.omnia.tunnel.TunnelState
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/**
 * Serializes lifecycle management and live DNS updates for the local SOCKS5 and HTTP CONNECT servers.
 */
class ProxyLifecycleManager(
    private val tunnelEngine: TunnelEngine,
    private val settings: AppSettings,
    private val scopeProvider: () -> CoroutineScope,
    private val isProxyModeActive: () -> Boolean,
    private val activeCustomDnsProvider: () -> DnsConfig?,
    private val pushedDnsProvider: () -> List<String>
) {
    companion object {
        private const val TAG = "ProxyLifecycleManager"
    }

    private val mutex = Mutex()
    private val refLock = Any()
    @Volatile private var startJob: Job? = null
    @Volatile private var socks5Server: Socks5Server? = null
    @Volatile private var httpProxyServer: HttpProxyServer? = null

    @Volatile
    var activeResolver: TunnelDnsResolver? = null
        private set

    @Volatile
    private var latestRemoteDns: Boolean = false

    private val _proxyState = MutableStateFlow(ProxyState())
    val proxyState: StateFlow<ProxyState> = _proxyState.asStateFlow()

    fun updateDns(remoteDns: Boolean, dnsConfig: DnsConfig?) {
        val newResolver = if (remoteDns && dnsConfig != null) {
            TunnelDnsResolver(dnsConfig, ProxyEngineTransport(tunnelEngine)).also {
                it.updateServerPushedDns(pushedDnsProvider())
            }
        } else {
            null
        }
        val previous: TunnelDnsResolver?
        synchronized(refLock) {
            previous = activeResolver
            activeResolver = newResolver
            latestRemoteDns = remoteDns
            socks5Server?.let {
                it.remoteDns = remoteDns
                it.customDnsResolver = newResolver
            }
            httpProxyServer?.let {
                it.remoteDns = remoteDns
                it.customDnsResolver = newResolver
            }
        }
        previous?.cancel()
    }

    fun updateServerPushedDns(servers: List<String>) {
        val resolver = synchronized(refLock) { activeResolver }
        resolver?.updateServerPushedDns(servers)
    }

    fun start() {
        startJob?.cancel()
        startJob = scopeProvider().launch(Dispatchers.IO) {
            mutex.withLock {
                if (!isActive || tunnelEngine.state.value !is TunnelState.Connected || !isProxyModeActive()) {
                    Log.d(TAG, "Skipping proxy start: inactive or not connected in proxy mode")
                    return@withLock
                }
                stopLocked()

                val socks5Port = settings.socks5Port.first()
                val httpPort = settings.httpPort.first()
                val rawAuthEnabled = settings.proxyAuthEnabled.first()
                val authUser = settings.proxyUsername.first()
                val authPass = settings.proxyPassword.first()
                val remoteDns = settings.dnsMode.first() == AppSettings.DNS_MODE_REMOTE
                val rawBindAddr = settings.bindAddress.first()
                val allowLan = settings.allowLan.first()

                if (!isActive) return@withLock

                val effectiveBindAddr = if (allowLan) "0.0.0.0" else rawBindAddr
                if (effectiveBindAddr == "0.0.0.0" && (!rawAuthEnabled || authUser.isBlank() || authPass.isBlank())) {
                    Log.w(TAG, "LAN access is enabled on 0.0.0.0 without proxy authentication. Any device on the local network can connect.")
                }

                val activeDnsCfg = if (remoteDns) activeCustomDnsProvider() else null
                val builtResolver = activeDnsCfg?.let { cfg ->
                    TunnelDnsResolver(cfg, ProxyEngineTransport(tunnelEngine)).also {
                        it.updateServerPushedDns(pushedDnsProvider())
                    }
                }
                val previousResolver: TunnelDnsResolver?
                val initialRemoteDns: Boolean
                val initialResolver: TunnelDnsResolver?
                synchronized(refLock) {
                    previousResolver = activeResolver
                    activeResolver = builtResolver
                    latestRemoteDns = remoteDns
                    initialRemoteDns = latestRemoteDns
                    initialResolver = activeResolver
                }
                previousResolver?.cancel()

                val s5 = Socks5Server(
                    tunnelEngine = tunnelEngine,
                    bindAddress = effectiveBindAddr,
                    port = socks5Port,
                    authRequired = rawAuthEnabled,
                    authUsername = authUser,
                    authPassword = authPass,
                    remoteDns = initialRemoteDns
                ).also { it.customDnsResolver = initialResolver }

                val http = HttpProxyServer(
                    tunnelEngine = tunnelEngine,
                    bindAddress = effectiveBindAddr,
                    port = httpPort,
                    authRequired = rawAuthEnabled,
                    authUsername = authUser,
                    authPassword = authPass,
                    remoteDns = initialRemoteDns
                ).also { it.customDnsResolver = initialResolver }

                if (!isActive) {
                    s5.stop()
                    http.stop()
                    return@withLock
                }

                val socks5Started = s5.start()
                val httpStarted = http.start()

                if (!isActive) {
                    s5.stop()
                    http.stop()
                    return@withLock
                }

                val assigned = synchronized(refLock) {
                    if (isActive) {
                        // Re-apply latest DNS state in case updateDns() raced during socket startup
                        s5.remoteDns = latestRemoteDns
                        s5.customDnsResolver = activeResolver
                        http.remoteDns = latestRemoteDns
                        http.customDnsResolver = activeResolver
                        socks5Server = s5
                        httpProxyServer = http
                        true
                    } else {
                        false
                    }
                }
                if (!assigned) {
                    s5.stop()
                    http.stop()
                    return@withLock
                }
                _proxyState.value = ProxyState(
                    socks5Running = socks5Started,
                    socks5Port = socks5Port,
                    httpRunning = httpStarted,
                    httpPort = httpPort
                )
                Log.i(TAG, "Proxy servers started: SOCKS5=$socks5Started HTTP=$httpStarted")
            }
        }
    }

    fun stopAsync() {
        startJob?.cancel()
        startJob = null
        scopeProvider().launch(Dispatchers.IO) {
            stopSuspend()
        }
    }

    suspend fun stopSuspend() {
        startJob?.cancel()
        startJob = null
        mutex.withLock {
            stopLocked()
        }
    }

    fun stopImmediate() {
        startJob?.cancel()
        startJob = null
        stopLocked()
    }

    private fun stopLocked() {
        val s5: Socks5Server?
        val http: HttpProxyServer?
        val prevResolver: TunnelDnsResolver?
        synchronized(refLock) {
            s5 = socks5Server
            http = httpProxyServer
            prevResolver = activeResolver
            socks5Server = null
            httpProxyServer = null
            activeResolver = null
        }
        prevResolver?.cancel()
        try {
            s5?.stop()
            http?.stop()
        } catch (e: Exception) {
            Log.w(TAG, "Error stopping proxy servers", e)
        } finally {
            _proxyState.value = ProxyState()
        }
    }
}
