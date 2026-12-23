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
import com.eliyardo.omnia.tunnel.TunnelLogBuffer
import com.eliyardo.omnia.tunnel.TunnelState
import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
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
    private val lifecycleEpoch = AtomicInteger(0)
    private val dnsRevision = AtomicInteger(0)
    @Volatile private var startJob: Job? = null
    @Volatile private var stopJob: Job? = null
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
            dnsRevision.incrementAndGet()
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
        val myEpoch = lifecycleEpoch.incrementAndGet()
        stopJob?.cancel()
        stopJob = null
        startJob?.cancel()
        startJob = scopeProvider().launch(Dispatchers.IO) {
            mutex.withLock {
                if (!isActive || lifecycleEpoch.get() != myEpoch ||
                    tunnelEngine.state.value !is TunnelState.Connected || !isProxyModeActive()
                ) {
                    Log.d(TAG, "Skipping proxy start: inactive or not connected in proxy mode")
                    return@withLock
                }
                stopLocked()

                // Single atomic Preferences snapshot prevents torn allowLan/bindAddress/auth/DNS reads
                val prefs = settings.readSnapshotPreferences()
                val socks5Port = (prefs[AppSettings.SOCKS5_PORT] ?: AppSettings.DEFAULT_SOCKS5_PORT).coerceIn(1, 65535)
                val httpPort = (prefs[AppSettings.HTTP_PORT] ?: AppSettings.DEFAULT_HTTP_PORT).coerceIn(1, 65535)
                val rawAuthEnabled = prefs[AppSettings.PROXY_AUTH_ENABLED] ?: false
                val authUser = prefs[AppSettings.PROXY_USERNAME].orEmpty()
                val rawAuthPass = prefs[AppSettings.PROXY_PASSWORD].orEmpty()
                val authPassRes = if (rawAuthPass.isNotEmpty()) {
                    com.eliyardo.omnia.security.KeystoreHelper.decryptWithResultAndLegacyFallback(
                        rawAuthPass, AppSettings.PROXY_PASSWORD_AAD
                    ).first
                } else {
                    com.eliyardo.omnia.security.KeystoreHelper.DecryptionResult.Empty()
                }
                val authPassDecryptError = authPassRes !is com.eliyardo.omnia.security.KeystoreHelper.DecryptionResult.Success &&
                    authPassRes !is com.eliyardo.omnia.security.KeystoreHelper.DecryptionResult.Empty
                val authPass = if (authPassRes is com.eliyardo.omnia.security.KeystoreHelper.DecryptionResult.Success) {
                    authPassRes.decryptedText
                } else ""
                if (rawAuthEnabled && authPassDecryptError) {
                    val msg = "Proxy password could not be decrypted with Android Keystore; failing closed to 127.0.0.1 and disabling LAN sharing."
                    Log.e(TAG, msg)
                    TunnelLogBuffer.log(TunnelLogBuffer.LEVEL_ERROR, "Proxy", msg)
                }
                val remoteDns = (prefs[AppSettings.DNS_MODE] ?: AppSettings.DNS_MODE_REMOTE) == AppSettings.DNS_MODE_REMOTE
                val allowLan = prefs[AppSettings.ALLOW_LAN] ?: false

                if (!isActive || lifecycleEpoch.get() != myEpoch) return@withLock

                val hasValidAuth = rawAuthEnabled && !authPassDecryptError && authUser.isNotBlank() && authPass.isNotBlank()
                // Fail-closed: NEVER bind 0.0.0.0 unless allowLan is true AND valid credentials are configured
                val effectiveBindAddr = when {
                    allowLan && hasValidAuth -> "0.0.0.0"
                    allowLan -> {
                        val msg = "LAN access requested without valid proxy authentication; refusing 0.0.0.0 and binding 127.0.0.1 instead."
                        Log.w(TAG, msg)
                        TunnelLogBuffer.log(TunnelLogBuffer.LEVEL_WARN, "Proxy", msg)
                        "127.0.0.1"
                    }
                    else -> "127.0.0.1"
                }

                val sampledDnsRev = dnsRevision.get()
                val activeDnsCfg = if (remoteDns) activeCustomDnsProvider() else null
                val builtResolver = activeDnsCfg?.let { cfg ->
                    TunnelDnsResolver(cfg, ProxyEngineTransport(tunnelEngine)).also {
                        it.updateServerPushedDns(pushedDnsProvider())
                    }
                }
                val previousResolver: TunnelDnsResolver?
                val initialRemoteDns: Boolean
                val initialResolver: TunnelDnsResolver?
                var discardBuiltResolver = false
                synchronized(refLock) {
                    if (dnsRevision.get() == sampledDnsRev) {
                        previousResolver = activeResolver
                        activeResolver = builtResolver
                        latestRemoteDns = remoteDns
                    } else {
                        // A newer updateDns() raced during startup; preserve its state
                        previousResolver = null
                        discardBuiltResolver = true
                    }
                    initialRemoteDns = latestRemoteDns
                    initialResolver = activeResolver
                }
                previousResolver?.cancel()
                if (discardBuiltResolver) builtResolver?.cancel()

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

                if (!isActive || lifecycleEpoch.get() != myEpoch) {
                    s5.stop()
                    http.stop()
                    if (!discardBuiltResolver) stopLocked()
                    return@withLock
                }

                val socks5Started = s5.start()
                val httpStarted = http.start()

                if (!isActive || lifecycleEpoch.get() != myEpoch) {
                    s5.stop()
                    http.stop()
                    return@withLock
                }

                val assigned = synchronized(refLock) {
                    if (isActive && lifecycleEpoch.get() == myEpoch) {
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
                val errorMsg = when {
                    !socks5Started && !httpStarted -> "Failed to bind SOCKS5 (:$socks5Port) and HTTP (:$httpPort)"
                    !socks5Started -> "SOCKS5 failed to bind :$socks5Port"
                    !httpStarted -> "HTTP failed to bind :$httpPort"
                    else -> null
                }
                _proxyState.value = ProxyState(
                    socks5Running = socks5Started,
                    socks5Port = socks5Port,
                    httpRunning = httpStarted,
                    httpPort = httpPort,
                    error = errorMsg
                )
                Log.i(TAG, "Proxy servers started on $effectiveBindAddr: SOCKS5=$socks5Started HTTP=$httpStarted")
            }
        }
    }

    fun stopAsync() {
        val myEpoch = lifecycleEpoch.incrementAndGet()
        startJob?.cancel()
        startJob = null
        stopJob?.cancel()
        stopJob = scopeProvider().launch(Dispatchers.IO) {
            mutex.withLock {
                if (lifecycleEpoch.get() == myEpoch) {
                    stopLocked()
                }
            }
        }
    }

    suspend fun stopSuspend() {
        lifecycleEpoch.incrementAndGet()
        startJob?.cancel()
        startJob = null
        stopJob?.cancel()
        stopJob = null
        mutex.withLock {
            stopLocked()
        }
    }

    fun stopImmediate() {
        lifecycleEpoch.incrementAndGet()
        startJob?.cancel()
        startJob = null
        stopJob?.cancel()
        stopJob = null
        // Close sockets off Main if called synchronously on teardown; detach refs immediately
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
        _proxyState.value = ProxyState()
        Thread({
            try { prevResolver?.cancel() } catch (_: Exception) {}
            try { s5?.stop() } catch (e: Exception) { Log.w(TAG, "Error stopping SOCKS5 server", e) }
            try { http?.stop() } catch (e: Exception) { Log.w(TAG, "Error stopping HTTP proxy server", e) }
        }, "omnia-proxy-stop").apply { isDaemon = true; start() }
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
        try {
            prevResolver?.cancel()
        } catch (e: Exception) {
            Log.w(TAG, "Error cancelling proxy DNS resolver", e)
        }
        try {
            s5?.stop()
        } catch (e: Exception) {
            Log.w(TAG, "Error stopping SOCKS5 server", e)
        }
        try {
            http?.stop()
        } catch (e: Exception) {
            Log.w(TAG, "Error stopping HTTP proxy server", e)
        } finally {
            _proxyState.value = ProxyState()
        }
    }
}
