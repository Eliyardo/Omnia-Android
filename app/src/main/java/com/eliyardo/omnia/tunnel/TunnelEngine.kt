package com.eliyardo.omnia.tunnel

import android.util.Log
import com.eliyardo.omnia.BuildConfig
import com.eliyardo.omnia.service.TunnelEventClassifier
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.receiveAsFlow
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicLong

class TunnelEngine {
    
    companion object {
        private const val TAG = "TunnelEngine"
        
        init {
            try {
                System.loadLibrary("omnia")
            } catch (e: UnsatisfiedLinkError) {
                // Ignore in host unit tests where native library is not present
            }
        }
    }
    
    @Volatile
    private var nativeHandle: Long = 0L
    private val handleLock = java.util.concurrent.locks.ReentrantReadWriteLock()
    private val stateLock = Any()
    private val _state = MutableStateFlow<TunnelState>(TunnelState.Disconnected)
    val state: StateFlow<TunnelState> = _state.asStateFlow()

    data class NativeStateEvent(
        val code: Int,
        val eventName: String,
        val message: String,
        val isRecoverable: Boolean = false
    )

    // Unbounded FIFO channel ensures back-to-back Error -> Disconnected events are never dropped
    private val _stateEvents = Channel<NativeStateEvent>(Channel.UNLIMITED)
    val stateEvents: Flow<NativeStateEvent> = _stateEvents.receiveAsFlow()

    private val _connectionInfo = MutableStateFlow<TunnelConnectionInfo?>(null)
    val connectionInfo: StateFlow<TunnelConnectionInfo?> = _connectionInfo.asStateFlow()

    private val _authChallenge = MutableStateFlow<AuthChallengeRequest?>(null)
    val authChallenge: StateFlow<AuthChallengeRequest?> = _authChallenge.asStateFlow()

    fun clearAuthChallenge() {
        _authChallenge.value = null
    }
    
    private val _stats = MutableStateFlow(TrafficStats())
    val stats: StateFlow<TrafficStats> = _stats.asStateFlow()
    
    private val connectionCallbacks = ConcurrentHashMap<Long, TunnelConnectionCallback>()
    private val udpConnectionCallbacks = ConcurrentHashMap<Long, TunnelUdpCallback>()
    private val connIdToCallbackId = ConcurrentHashMap<Int, Long>()
    private val udpConnIdToCallbackId = ConcurrentHashMap<Int, Long>()
    private val callbackIdGenerator = AtomicLong(0)
    
    data class TrafficStats(
        val bytesIn: Long = 0,
        val bytesOut: Long = 0,
        val bytesInPerSec: Long = 0,
        val bytesOutPerSec: Long = 0
    )
    
    interface TunnelConnectionCallback {
        fun onConnected(connId: Int)
        fun onDataReceived(connId: Int, data: ByteArray, offset: Int, length: Int)
        fun onSendReady(connId: Int) {}
        fun onConnectionClosed(connId: Int, reason: String)
        fun onError(connId: Int, error: String)
    }

    interface TunnelUdpCallback {
        fun onUdpDataReceived(connId: Int, remoteHost: String, remotePort: Int, data: ByteArray, offset: Int, length: Int)
        fun onUdpClosed(connId: Int, reason: String)
    }
    
    fun initialize(): Boolean {
        handleLock.writeLock().lock()
        try {
            if (nativeHandle != 0L) return true
            nativeHandle = nativeInit()
            return nativeHandle != 0L
        } finally {
            handleLock.writeLock().unlock()
        }
    }
    
    fun connect(
        profileContent: String,
        username: String? = null,
        password: String? = null,
        isTunMode: Boolean = false,
        securityLevel: String = "preferred",
        enforceTls13: Boolean = false,
        protoOverride: String = "adaptive",
        connTimeout: Int = 60,
        ipv6Enabled: Boolean = true,
        bypassLanTun: Boolean = true,
        upstreamProxyHost: String = "",
        upstreamProxyPort: Int = 0,
        upstreamProxyUser: String = "",
        upstreamProxyPass: String = "",
        upstreamProxyAllowCleartext: Boolean = false,
        interceptDns: Boolean = false,
        privateKeyPassword: String = "",
        challengeResponse: String = "",
        dynamicChallengeCookie: String = "",
        seamlessTunnel: Boolean = true
    ): Boolean {
        handleLock.writeLock().lock()
        try {
            if (nativeHandle == 0L) {
                if (BuildConfig.DEBUG) Log.i(TAG, "Engine not initialized yet, initializing...")
                if (!initialize()) {
                    Log.e(TAG, "Failed to initialize native engine")
                    return false
                }
            }
            lastStatsTime = 0L
            lastBytesIn = 0L
            lastBytesOut = 0L
            _connectionInfo.value = null
            _authChallenge.value = null
            _state.value = TunnelState.Connecting()
            val profileBytes = profileContent.toByteArray(Charsets.UTF_8)
            val userBytes = (username ?: "").toByteArray(Charsets.UTF_8)
            val passBytes = (password ?: "").toByteArray(Charsets.UTF_8)
            val upUserBytes = upstreamProxyUser.toByteArray(Charsets.UTF_8)
            val upPassBytes = upstreamProxyPass.toByteArray(Charsets.UTF_8)
            val keyPassBytes = privateKeyPassword.toByteArray(Charsets.UTF_8)
            val chalRespBytes = challengeResponse.toByteArray(Charsets.UTF_8)
            val dynCookieBytes = dynamicChallengeCookie.toByteArray(Charsets.UTF_8)
            return try {
                nativeConnect(
                    nativeHandle,
                    profileBytes,
                    userBytes,
                    passBytes,
                    isTunMode,
                    securityLevel,
                    enforceTls13,
                    protoOverride,
                    connTimeout,
                    ipv6Enabled,
                    bypassLanTun,
                    upstreamProxyHost,
                    upstreamProxyPort,
                    upUserBytes,
                    upPassBytes,
                    upstreamProxyAllowCleartext,
                    interceptDns,
                    keyPassBytes,
                    chalRespBytes,
                    dynCookieBytes,
                    seamlessTunnel
                ) == 0
            } catch (t: Throwable) {
                Log.e(TAG, "nativeConnect threw exception", t)
                _state.value = TunnelState.Error("Native connect error: ${t.message}")
                false
            } finally {
                profileBytes.fill(0)
                userBytes.fill(0)
                passBytes.fill(0)
                upUserBytes.fill(0)
                upPassBytes.fill(0)
                keyPassBytes.fill(0)
                chalRespBytes.fill(0)
                dynCookieBytes.fill(0)
            }
        } finally {
            handleLock.writeLock().unlock()
        }
    }
    
    fun disconnect() {
        cancelPendingDns()
        handleLock.writeLock().lock()
        try {
            if (nativeHandle == 0L) return
            nativeDisconnect(nativeHandle)
            _state.value = TunnelState.Disconnected
            _connectionInfo.value = null
            _authChallenge.value = null
            lastStatsTime = 0L
            lastBytesIn = 0L
            lastBytesOut = 0L
            _stats.value = TrafficStats()
            connectionCallbacks.clear()
            udpConnectionCallbacks.clear()
            connIdToCallbackId.clear()
            udpConnIdToCallbackId.clear()
        } finally {
            handleLock.writeLock().unlock()
        }
    }

    private fun cancelPendingDns() {
        if (!handleLock.readLock().tryLock()) return
        try {
            if (nativeHandle != 0L) {
                nativeCancelPendingDns(nativeHandle)
            }
        } finally {
            handleLock.readLock().unlock()
        }
    }

    fun pause(reason: String = "paused") {
        if (!handleLock.readLock().tryLock()) return
        try {
            if (nativeHandle != 0L) {
                nativePause(nativeHandle, reason)
            }
        } finally {
            handleLock.readLock().unlock()
        }
    }

    fun resume() {
        if (!handleLock.readLock().tryLock()) return
        try {
            if (nativeHandle != 0L) {
                nativeResume(nativeHandle)
            }
        } finally {
            handleLock.readLock().unlock()
        }
    }

    fun reconnectCore() {
        if (!handleLock.readLock().tryLock()) return
        try {
            if (nativeHandle != 0L) {
                nativeReconnect(nativeHandle)
            }
        } finally {
            handleLock.readLock().unlock()
        }
    }
    
    fun destroy() {
        cancelPendingDns()
        handleLock.writeLock().lock()
        try {
            if (nativeHandle == 0L) return
            val handle = nativeHandle
            nativeHandle = 0L
            nativeDestroy(handle)
            synchronized(stateLock) {
                _state.value = TunnelState.Disconnected
            }
            _connectionInfo.value = null
            _authChallenge.value = null
            lastStatsTime = 0L
            lastBytesIn = 0L
            lastBytesOut = 0L
            _stats.value = TrafficStats()
            connectionCallbacks.clear()
            udpConnectionCallbacks.clear()
            connIdToCallbackId.clear()
            udpConnIdToCallbackId.clear()
        } finally {
            handleLock.writeLock().unlock()
        }
    }
    
    fun openConnection(host: String, port: Int, callback: TunnelConnectionCallback): Int {
        if (!handleLock.readLock().tryLock()) return -1
        try {
            if (nativeHandle == 0L) return -1
            val callbackId = callbackIdGenerator.incrementAndGet()
            // Register BEFORE invoking nativeOpenConnection so fast SYN-ACK/RST callbacks never race
            connectionCallbacks[callbackId] = callback
            val connId = nativeOpenConnection(nativeHandle, host, port, callbackId)
            if (connId >= 0) {
                connIdToCallbackId[connId] = callbackId
            } else {
                connectionCallbacks.remove(callbackId)
            }
            return connId
        } finally {
            handleLock.readLock().unlock()
        }
    }
    
    fun sendData(connId: Int, data: ByteArray, offset: Int = 0, length: Int = data.size): Int {
        if (!handleLock.readLock().tryLock()) return -1
        try {
            if (nativeHandle == 0L) return -1
            return nativeSendData(nativeHandle, connId, data, offset, length)
        } finally {
            handleLock.readLock().unlock()
        }
    }
    
    fun closeConnection(connId: Int) {
        val cbId = connIdToCallbackId.remove(connId)
        if (!handleLock.readLock().tryLock()) {
            if (cbId != null) connectionCallbacks.remove(cbId)
            return
        }
        try {
            if (nativeHandle != 0L) {
                nativeCloseConnection(nativeHandle, connId)
            }
        } finally {
            handleLock.readLock().unlock()
        }
        if (cbId != null) connectionCallbacks.remove(cbId)
    }

    fun openUdpConnection(callback: TunnelUdpCallback): Int {
        if (!handleLock.readLock().tryLock()) return -1
        try {
            if (nativeHandle == 0L) return -1
            val callbackId = callbackIdGenerator.incrementAndGet()
            udpConnectionCallbacks[callbackId] = callback
            val connId = nativeOpenUdpConnection(nativeHandle, callbackId)
            if (connId >= 0) {
                udpConnIdToCallbackId[connId] = callbackId
            } else {
                udpConnectionCallbacks.remove(callbackId)
            }
            return connId
        } finally {
            handleLock.readLock().unlock()
        }
    }

    fun sendUdpData(connId: Int, host: String, port: Int, data: ByteArray, offset: Int = 0, length: Int = data.size): Int {
        if (!handleLock.readLock().tryLock()) return -1
        try {
            if (nativeHandle == 0L) return -1
            return nativeSendUdpData(nativeHandle, connId, host, port, data, offset, length)
        } finally {
            handleLock.readLock().unlock()
        }
    }

    fun closeUdpConnection(connId: Int) {
        val cbId = udpConnIdToCallbackId.remove(connId)
        if (!handleLock.readLock().tryLock()) {
            if (cbId != null) udpConnectionCallbacks.remove(cbId)
            return
        }
        try {
            if (nativeHandle != 0L) {
                nativeCloseUdpConnection(nativeHandle, connId)
            }
        } finally {
            handleLock.readLock().unlock()
        }
        if (cbId != null) udpConnectionCallbacks.remove(cbId)
    }
    
    fun resolveHostname(hostname: String): String? {
        if (!handleLock.readLock().tryLock()) return null
        try {
            if (nativeHandle == 0L) return null
            return nativeResolveHostname(nativeHandle, hostname)
        } finally {
            handleLock.readLock().unlock()
        }
    }
    
    // --- JNI callbacks (called from native code) ---
    
    @androidx.annotation.Keep
    fun onVpnStateChanged(state: Int, eventName: String, message: String) {
        if (BuildConfig.DEBUG) Log.d(TAG, "VPN state changed: $state [$eventName] - $message")
        TunnelLogBuffer.log(
            level = if (state == 4) TunnelLogBuffer.LEVEL_ERROR else TunnelLogBuffer.LEVEL_INFO,
            tag = "State",
            message = message.ifBlank { eventName.ifBlank { "State=$state" } }
        )
        val isRecoverable = if (state == 4) TunnelEventClassifier.isRecoverableError(eventName) else false
        synchronized(stateLock) {
            _stateEvents.trySend(NativeStateEvent(state, eventName, message, isRecoverable))
            if (state == 0 && eventName == "DISCONNECTING") {
                return
            }
            val prev = _state.value
            _state.value = when (state) {
                0 -> {
                    // Do not let a trailing native DISCONNECTED clear an active Error state or challenge prompt.
                    // Explicit user disconnects reset _state inside disconnect().
                    if (prev is TunnelState.Error &&
                        eventName != "DYNAMIC_CHALLENGE" &&
                        eventName != "NEED_CREDS"
                    ) {
                        prev
                    } else {
                        _connectionInfo.value = null
                        TunnelState.Disconnected
                    }
                }
                1 -> TunnelState.Connecting(message)
                2 -> TunnelState.Connected(serverAddress = message)
                3 -> TunnelState.Reconnecting(reason = message)
                5 -> TunnelState.Paused(reason = message)
                4 -> {
                    _connectionInfo.value = null
                    TunnelState.Error(message, isRecoverable = isRecoverable)
                }
                else -> TunnelState.Error("Unknown state: $state", isRecoverable = false)
            }
        }
    }

    @androidx.annotation.Keep
    fun onAuthRequired(type: String, prompt: String, echo: Boolean, cookie: String) {
        TunnelLogBuffer.log(TunnelLogBuffer.LEVEL_INFO, "Auth", "Challenge required: $type")
        _authChallenge.value = AuthChallengeRequest(
            type = type,
            prompt = prompt,
            echo = echo,
            cookie = cookie
        )
    }

    @androidx.annotation.Keep
    fun onConnectionInfo(
        serverHost: String,
        serverPort: String,
        serverProto: String,
        serverIp: String,
        vpnIp4: String,
        vpnIp6: String,
        gw4: String,
        gw6: String,
        clientIp: String,
        tunName: String
    ) {
        val info = TunnelConnectionInfo(
            serverHost = serverHost,
            serverPort = serverPort,
            serverProto = serverProto,
            serverIp = serverIp,
            vpnIp4 = vpnIp4,
            vpnIp6 = vpnIp6,
            gw4 = gw4,
            gw6 = gw6,
            clientIp = clientIp,
            tunName = tunName
        )
        _connectionInfo.value = info
        TunnelLogBuffer.log(
            TunnelLogBuffer.LEVEL_INFO,
            "Session",
            "Connected server=${info.serverIp.ifBlank { info.serverHost }}:${info.serverPort}/${info.serverProto} vpn4=${info.vpnIp4} vpn6=${info.vpnIp6.ifBlank { "none" }}"
        )
    }
    
    @androidx.annotation.Keep
    fun onTunnelConnected(connId: Int, callbackId: Long) {
        connectionCallbacks[callbackId]?.onConnected(connId)
    }
    
    @androidx.annotation.Keep
    fun onTunnelDataReceived(connId: Int, callbackId: Long, data: ByteArray, offset: Int, length: Int) {
        connectionCallbacks[callbackId]?.onDataReceived(connId, data, offset, length)
    }

    @androidx.annotation.Keep
    fun onTunnelSendReady(connId: Int, callbackId: Long) {
        connectionCallbacks[callbackId]?.onSendReady(connId)
    }

    @androidx.annotation.Keep
    fun onTunnelUdpDataReceived(connId: Int, callbackId: Long, remoteHost: String, remotePort: Int, data: ByteArray, offset: Int, length: Int) {
        udpConnectionCallbacks[callbackId]?.onUdpDataReceived(connId, remoteHost, remotePort, data, offset, length)
    }
    
    @androidx.annotation.Keep
    fun onTunnelConnectionClosed(connId: Int, callbackId: Long, reason: String) {
        connectionCallbacks.remove(callbackId)?.onConnectionClosed(connId, reason)
        connIdToCallbackId.remove(connId, callbackId)
    }
    
    @Volatile private var lastStatsTime: Long = 0L
    @Volatile private var lastBytesIn: Long = 0L
    @Volatile private var lastBytesOut: Long = 0L

    @androidx.annotation.Keep
    fun onStatsUpdated(bytesIn: Long, bytesOut: Long) {
        val nowNs = System.nanoTime()
        val dt = if (lastStatsTime > 0L) (nowNs - lastStatsTime) / 1_000_000_000.0 else 1.0
        val inSpeed = if (dt > 0.0 && lastStatsTime > 0L) ((bytesIn - lastBytesIn) / dt).toLong().coerceAtLeast(0) else 0L
        val outSpeed = if (dt > 0.0 && lastStatsTime > 0L) ((bytesOut - lastBytesOut) / dt).toLong().coerceAtLeast(0) else 0L

        lastStatsTime = nowNs
        lastBytesIn = bytesIn
        lastBytesOut = bytesOut

        _stats.value = TrafficStats(
            bytesIn = bytesIn,
            bytesOut = bytesOut,
            bytesInPerSec = inSpeed,
            bytesOutPerSec = outSpeed
        )
    }
    
    @androidx.annotation.Keep
    fun onLog(level: Int, message: String) {
        val sanitized = TunnelLogBuffer.sanitize(message)
        TunnelLogBuffer.log(level, "Core", message)
        when {
            level <= 1 -> Log.e(TAG, sanitized)
            level == 2 -> Log.w(TAG, sanitized)
            level == 3 && BuildConfig.DEBUG -> Log.i(TAG, sanitized)
            BuildConfig.DEBUG -> Log.d(TAG, sanitized)
        }
    }

    fun acknowledgeData(connId: Int, length: Int) {
        if (length <= 0) return
        if (!handleLock.readLock().tryLock()) return
        try {
            if (nativeHandle != 0L) {
                nativeAcknowledgeData(nativeHandle, connId, length)
            }
        } finally {
            handleLock.readLock().unlock()
        }
    }

    fun shutdownWrite(connId: Int) {
        if (!handleLock.readLock().tryLock()) return
        try {
            if (nativeHandle != 0L) {
                nativeShutdownWrite(nativeHandle, connId)
            }
        } finally {
            handleLock.readLock().unlock()
        }
    }

    var onProtectSocketCallback: ((socket: Int) -> Boolean)? = null
    var onServerDnsPushedCallback: ((servers: Array<String>) -> Unit)? = null
    var onTunDnsQueryCallback: ((query: ByteArray) -> ByteArray?)? = null
    var onGetLocalSubnetsCallback: ((ipv6: Boolean) -> Array<String>)? = null
    var onEstablishVpnCallback: ((
        ip: String,
        prefix: Int,
        ipv6: String,
        ipv6Prefix: Int,
        mtu: Int,
        dns: Array<String>,
        routes: Array<String>,
        rerouteGwIpv4: Boolean,
        rerouteGwIpv6: Boolean,
        excludedRoutes: Array<String>
    ) -> Int)? = null

    @androidx.annotation.Keep
    fun onProtectSocket(socket: Int): Boolean {
        return onProtectSocketCallback?.invoke(socket) ?: false
    }

    @androidx.annotation.Keep
    fun onServerDnsPushed(servers: Array<String>) {
        onServerDnsPushedCallback?.invoke(servers)
    }

    @androidx.annotation.Keep
    fun onTunDnsQuery(query: ByteArray): ByteArray? {
        return onTunDnsQueryCallback?.invoke(query)
    }

    @androidx.annotation.Keep
    fun onGetLocalSubnets(ipv6: Boolean): Array<String> {
        return onGetLocalSubnetsCallback?.invoke(ipv6) ?: emptyArray()
    }

    @androidx.annotation.Keep
    fun onEstablishVpn(
        ip: String,
        prefix: Int,
        ipv6: String,
        ipv6Prefix: Int,
        mtu: Int,
        dns: Array<String>,
        routes: Array<String>,
        rerouteGwIpv4: Boolean,
        rerouteGwIpv6: Boolean,
        excludedRoutes: Array<String>
    ): Int {
        return onEstablishVpnCallback?.invoke(
            ip, prefix, ipv6, ipv6Prefix, mtu, dns, routes,
            rerouteGwIpv4, rerouteGwIpv6, excludedRoutes
        ) ?: -1
    }
    
    fun setCustomDns(dns1: String?, dns2: String?) {
        if (!handleLock.readLock().tryLock()) return
        try {
            if (nativeHandle != 0L) {
                nativeSetCustomDns(nativeHandle, dns1 ?: "", dns2 ?: "")
            }
        } finally {
            handleLock.readLock().unlock()
        }
    }

    // --- Native methods ---
    
    private external fun nativeInit(): Long
    private external fun nativeConnect(
        handle: Long,
        profileUtf8: ByteArray,
        usernameUtf8: ByteArray,
        passwordUtf8: ByteArray,
        isTunMode: Boolean,
        securityLevel: String,
        enforceTls13: Boolean,
        protoOverride: String,
        connTimeout: Int,
        ipv6Enabled: Boolean,
        bypassLanTun: Boolean,
        upstreamProxyHost: String,
        upstreamProxyPort: Int,
        upstreamProxyUserUtf8: ByteArray,
        upstreamProxyPassUtf8: ByteArray,
        upstreamProxyAllowCleartext: Boolean,
        interceptDns: Boolean,
        privateKeyPasswordUtf8: ByteArray,
        challengeResponseUtf8: ByteArray,
        dynamicChallengeCookieUtf8: ByteArray,
        seamlessTunnel: Boolean
    ): Int
    private external fun nativeDisconnect(handle: Long)
    private external fun nativePause(handle: Long, reason: String)
    private external fun nativeResume(handle: Long)
    private external fun nativeReconnect(handle: Long)
    private external fun nativeDestroy(handle: Long)
    private external fun nativeSetCustomDns(handle: Long, dns1: String, dns2: String)
    private external fun nativeCancelPendingDns(handle: Long)
    private external fun nativeOpenConnection(handle: Long, host: String, port: Int, callbackId: Long): Int
    private external fun nativeSendData(handle: Long, connId: Int, data: ByteArray, offset: Int, length: Int): Int
    private external fun nativeAcknowledgeData(handle: Long, connId: Int, length: Int)
    private external fun nativeShutdownWrite(handle: Long, connId: Int)
    private external fun nativeCloseConnection(handle: Long, connId: Int)
    private external fun nativeOpenUdpConnection(handle: Long, callbackId: Long): Int
    private external fun nativeSendUdpData(handle: Long, connId: Int, host: String, port: Int, data: ByteArray, offset: Int, length: Int): Int
    private external fun nativeCloseUdpConnection(handle: Long, connId: Int)
    private external fun nativeResolveHostname(handle: Long, hostname: String): String?
}
