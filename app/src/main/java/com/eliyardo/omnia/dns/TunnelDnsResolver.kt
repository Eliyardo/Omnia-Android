package com.eliyardo.omnia.dns

import android.util.Log
import com.eliyardo.omnia.BuildConfig
import com.eliyardo.omnia.tunnel.TunnelEngine
import com.eliyardo.omnia.tunnel.TunnelLogBuffer
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/**
 * Full custom DNS configuration resolved from AppSettings.
 * When null, Omnia uses OpenVPN server-pushed DNS natively.
 */
data class DnsConfig(
    val protocol: DnsProtocol,
    val primary: DnsEndpoint,
    val secondary: DnsEndpoint? = null,
    val bootstrapProtocol: DnsProtocol = DnsProtocol.UDP,
    val bootstrapEndpoint: DnsEndpoint? = null
) {
    val requiresBootstrap: Boolean
        get() = ((primary.protocol == DnsProtocol.DOH || primary.protocol == DnsProtocol.DOT) && !primary.isIpLiteral) ||
            (secondary != null && (secondary.protocol == DnsProtocol.DOH || secondary.protocol == DnsProtocol.DOT) && !secondary.isIpLiteral)
}

/**
 * Transport abstraction so [TunnelDnsResolver] works identically in:
 * - Proxy Mode (via [ProxyEngineTransport] over lwIP / TunnelEngine)
 * - TUN Mode (via [DirectInTunnelTransport] using unprotected sockets that route into tun0)
 */
interface TunnelDnsTransport {
    fun exchangeUdp(host: String, port: Int, query: ByteArray, timeoutMs: Int): ByteArray?
    fun exchangeTcp(host: String, port: Int, query: ByteArray, timeoutMs: Int): ByteArray?
    fun exchangeTls(
        connectIp: String,
        port: Int,
        sniHost: String,
        isIpLiteral: Boolean,
        timeoutMs: Int,
        session: (input: InputStream, write: (ByteArray) -> Unit) -> ByteArray?
    ): ByteArray?
    fun cancelAll() {}
}

/**
 * TUN Mode transport: uses plain, UNPROTECTED Java/Kotlin sockets.
 * Because these sockets are NOT passed to VpnService.protect(), Android routes them
 * strictly inside the active tun0 OpenVPN tunnel.
 */
class DirectInTunnelTransport : TunnelDnsTransport {
    private val activeSockets = ConcurrentHashMap.newKeySet<java.io.Closeable>()
    private val cancelled = AtomicBoolean(false)

    override fun cancelAll() {
        cancelled.set(true)
        for (s in activeSockets) {
            try { s.close() } catch (_: Exception) {}
        }
        activeSockets.clear()
    }

    override fun exchangeUdp(host: String, port: Int, query: ByteArray, timeoutMs: Int): ByteArray? {
        if (cancelled.get()) return null
        val addr = try {
            InetAddress.getByName(host) // host is guaranteed to be an IP literal (no DNS leak)
        } catch (_: Exception) {
            return null
        }
        val socket = try { DatagramSocket() } catch (_: Exception) { return null }
        activeSockets.add(socket)
        return try {
            if (cancelled.get()) return null
            socket.connect(addr, port)
            val deadline = System.currentTimeMillis() + timeoutMs
            val expectedTxId = if (query.size >= 2) {
                ((query[0].toInt() and 0xFF) shl 8) or (query[1].toInt() and 0xFF)
            } else -1
            socket.send(DatagramPacket(query, query.size))
            val respBuf = ByteArray(4096)
            while (!cancelled.get()) {
                val remaining = (deadline - System.currentTimeMillis()).toInt()
                if (remaining <= 0) return null
                socket.soTimeout = remaining
                val respPkt = DatagramPacket(respBuf, respBuf.size)
                socket.receive(respPkt)
                val data = respBuf.copyOf(respPkt.length)
                if (expectedTxId >= 0 && DnsWireCodec.parseResponse(data, expectedTxId) == null) {
                    continue
                }
                return data
            }
            null
        } catch (e: Exception) {
            if (!cancelled.get()) {
                val msg = "UDP DNS failed: ${e.javaClass.simpleName}: ${e.message}"
                Log.w("DirectDnsTransport", msg)
                TunnelLogBuffer.log(TunnelLogBuffer.LEVEL_WARN, "DNS", msg)
            }
            null
        } finally {
            activeSockets.remove(socket)
            try { socket.close() } catch (_: Exception) {}
        }
    }

    override fun exchangeTcp(host: String, port: Int, query: ByteArray, timeoutMs: Int): ByteArray? {
        if (cancelled.get()) return null
        val addr = try {
            InetAddress.getByName(host) // IP literal only
        } catch (_: Exception) {
            return null
        }
        val socket = Socket()
        activeSockets.add(socket)
        return try {
            if (cancelled.get()) return null
            socket.soTimeout = timeoutMs
            socket.connect(InetSocketAddress(addr, port), timeoutMs)
            val framed = frameTcpQuery(query)
            socket.getOutputStream().apply {
                write(framed)
                flush()
            }
            readTcpDnsMessage(socket.getInputStream())
        } catch (e: Exception) {
            if (!cancelled.get()) {
                val msg = "TCP DNS failed: ${e.javaClass.simpleName}: ${e.message}"
                Log.w("DirectDnsTransport", msg)
                TunnelLogBuffer.log(TunnelLogBuffer.LEVEL_WARN, "DNS", msg)
            }
            null
        } finally {
            activeSockets.remove(socket)
            try { socket.close() } catch (_: Exception) {}
        }
    }

    override fun exchangeTls(
        connectIp: String,
        port: Int,
        sniHost: String,
        isIpLiteral: Boolean,
        timeoutMs: Int,
        session: (input: InputStream, write: (ByteArray) -> Unit) -> ByteArray?
    ): ByteArray? {
        if (cancelled.get()) return null
        val addr = try {
            InetAddress.getByName(connectIp) // IP literal only
        } catch (_: Exception) {
            return null
        }
        val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
        val rawSocket = Socket()
        var sslSocket: SSLSocket? = null
        activeSockets.add(rawSocket)
        return try {
            if (cancelled.get()) return null
            rawSocket.soTimeout = timeoutMs
            rawSocket.connect(InetSocketAddress(addr, port), timeoutMs)
            val tls = factory.createSocket(rawSocket, sniHost, port, true) as SSLSocket
            sslSocket = tls
            activeSockets.add(tls)
            configureTlsSocket(tls, sniHost, isIpLiteral, timeoutMs)
            tls.startHandshake()
            val out = tls.getOutputStream()
            session(tls.getInputStream()) { bytes ->
                out.write(bytes)
                out.flush()
            }
        } catch (e: Exception) {
            if (!cancelled.get()) {
                val msg = "TLS DNS error: ${e.javaClass.simpleName}: ${e.message}"
                TunnelLogBuffer.log(TunnelLogBuffer.LEVEL_WARN, "DNS", msg)
                if (BuildConfig.DEBUG) {
                    Log.w("DirectDnsTransport", "TLS DNS error to $connectIp:$port ($sniHost): ${e.javaClass.simpleName}: ${e.message}")
                } else {
                    Log.w("DirectDnsTransport", msg)
                }
            }
            null
        } finally {
            sslSocket?.let {
                activeSockets.remove(it)
                try { it.close() } catch (_: Exception) {}
            }
            activeSockets.remove(rawSocket)
            try { rawSocket.close() } catch (_: Exception) {}
        }
    }
}

/**
 * Proxy Mode transport: routes every DNS packet strictly through [TunnelEngine] / lwIP.
 * For DoT/DoH, bridges a JSSE [SSLSocket] over a private 127.0.0.1 loopback TCP pipe into
 * [TunnelEngine.openConnection] so no DNS or TLS traffic ever leaves the OpenVPN tunnel.
 */
class ProxyEngineTransport(private val engine: TunnelEngine) : TunnelDnsTransport {
    private val cancelled = AtomicBoolean(false)
    private val activeClosables = ConcurrentHashMap.newKeySet<java.io.Closeable>()
    private val activeTcpConnIds = ConcurrentHashMap.newKeySet<Int>()
    private val activeUdpConnIds = ConcurrentHashMap.newKeySet<Int>()

    override fun cancelAll() {
        cancelled.set(true)
        for (c in activeClosables) {
            try { c.close() } catch (_: Exception) {}
        }
        activeClosables.clear()
        for (id in activeTcpConnIds) {
            try { engine.closeConnection(id) } catch (_: Exception) {}
        }
        activeTcpConnIds.clear()
        for (id in activeUdpConnIds) {
            try { engine.closeUdpConnection(id) } catch (_: Exception) {}
        }
        activeUdpConnIds.clear()
    }

    override fun exchangeUdp(host: String, port: Int, query: ByteArray, timeoutMs: Int): ByteArray? {
        if (cancelled.get()) return null
        val targetAddr = try { InetAddress.getByName(host) } catch (_: Exception) { null }
        val expectedTxId = if (query.size >= 2) {
            ((query[0].toInt() and 0xFF) shl 8) or (query[1].toInt() and 0xFF)
        } else -1
        val future = CompletableFuture<ByteArray>()
        val connId = engine.openUdpConnection(object : TunnelEngine.TunnelUdpCallback {
            override fun onUdpDataReceived(
                connId: Int,
                remoteHost: String,
                remotePort: Int,
                data: ByteArray,
                offset: Int,
                length: Int
            ) {
                if (future.isDone || offset < 0 || length <= 0 || offset + length > data.size) return
                if (remotePort != port) return
                val hostMatches = remoteHost == host ||
                    (targetAddr != null && try { InetAddress.getByName(remoteHost) == targetAddr } catch (_: Exception) { false })
                if (!hostMatches) return
                val copy = data.copyOfRange(offset, offset + length)
                if (expectedTxId >= 0 && DnsWireCodec.parseResponse(copy, expectedTxId) == null) return
                future.complete(copy)
            }

            override fun onUdpClosed(connId: Int, reason: String) {
                future.completeExceptionally(RuntimeException("UDP DNS closed: $reason"))
            }
        })
        if (connId < 0) return null
        activeUdpConnIds.add(connId)
        return try {
            if (cancelled.get()) return null
            val sent = engine.sendUdpData(connId, host, port, query, 0, query.size)
            if (sent < 0) return null
            future.get(timeoutMs.toLong(), TimeUnit.MILLISECONDS)
        } catch (e: Exception) {
            if (!cancelled.get()) {
                val msg = "Proxy UDP DNS failed: ${e.javaClass.simpleName}: ${e.message}"
                Log.w("ProxyDnsTransport", msg)
                TunnelLogBuffer.log(TunnelLogBuffer.LEVEL_WARN, "DNS", msg)
            }
            null
        } finally {
            activeUdpConnIds.remove(connId)
            engine.closeUdpConnection(connId)
        }
    }

    override fun exchangeTcp(host: String, port: Int, query: ByteArray, timeoutMs: Int): ByteArray? {
        val connected = CompletableFuture<Boolean>()
        val responseFuture = CompletableFuture<ByteArray>()
        val buffer = ByteArrayOutputStream()

        val connId = engine.openConnection(host, port, object : TunnelEngine.TunnelConnectionCallback {
            override fun onConnected(connId: Int) {
                connected.complete(true)
            }

            override fun onDataReceived(connId: Int, data: ByteArray, offset: Int, length: Int) {
                if (length <= 0 || offset < 0 || offset + length > data.size) return
                engine.acknowledgeData(connId, length)
                synchronized(buffer) {
                    buffer.write(data, offset, length)
                    val arr = buffer.toByteArray()
                    if (arr.size >= 2) {
                        val expected = ((arr[0].toInt() and 0xFF) shl 8) or (arr[1].toInt() and 0xFF)
                        if (expected in 1..65535 && arr.size >= 2 + expected) {
                            responseFuture.complete(arr.copyOfRange(2, 2 + expected))
                        }
                    }
                }
            }

            override fun onConnectionClosed(connId: Int, reason: String) {
                connected.complete(false)
                if (!responseFuture.isDone) {
                    responseFuture.completeExceptionally(RuntimeException("TCP DNS closed: $reason"))
                }
            }

            override fun onError(connId: Int, error: String) {
                connected.complete(false)
                if (!responseFuture.isDone) {
                    responseFuture.completeExceptionally(RuntimeException("TCP DNS error: $error"))
                }
            }
        })
        if (connId < 0) return null
        return try {
            if (!connected.get(timeoutMs.toLong(), TimeUnit.MILLISECONDS)) return null
            val framed = frameTcpQuery(query)
            if (engine.sendData(connId, framed, 0, framed.size) < 0) return null
            responseFuture.get(timeoutMs.toLong(), TimeUnit.MILLISECONDS)
        } catch (e: Exception) {
            val msg = "Proxy TCP DNS failed: ${e.javaClass.simpleName}: ${e.message}"
            Log.w("ProxyDnsTransport", msg)
            TunnelLogBuffer.log(TunnelLogBuffer.LEVEL_WARN, "DNS", msg)
            null
        } finally {
            engine.closeConnection(connId)
        }
    }

    override fun exchangeTls(
        connectIp: String,
        port: Int,
        sniHost: String,
        isIpLiteral: Boolean,
        timeoutMs: Int,
        session: (input: InputStream, write: (ByteArray) -> Unit) -> ByteArray?
    ): ByteArray? {
        if (cancelled.get()) return null
        val server = ServerSocket(0, 1, InetAddress.getLoopbackAddress())
        activeClosables.add(server)
        server.soTimeout = timeoutMs
        val localPort = server.localPort
        val closed = AtomicBoolean(false)
        var accepted: Socket? = null
        var clientRaw: Socket? = null
        var tunnelConnId = -1
        var pumpInThread: Thread? = null
        var pumpOutThread: Thread? = null
        val inboundQueue = LinkedBlockingQueue<ByteArray>(64)

        return try {
            if (cancelled.get()) return null
            val tunnelReady = CompletableFuture<Boolean>()
            clientRaw = Socket()
            activeClosables.add(clientRaw)
            clientRaw.soTimeout = timeoutMs
            clientRaw.connect(InetSocketAddress(InetAddress.getLoopbackAddress(), localPort), timeoutMs)
            val bridge = server.accept()
            // Verify loopback peer matches our own client socket to prevent local port-race hijack
            if (bridge.remoteSocketAddress != clientRaw.localSocketAddress) {
                try { bridge.close() } catch (_: Exception) {}
                return null
            }
            accepted = bridge
            activeClosables.add(bridge)
            bridge.soTimeout = timeoutMs
            val bridgeOut = bridge.getOutputStream()

            tunnelConnId = engine.openConnection(connectIp, port, object : TunnelEngine.TunnelConnectionCallback {
                override fun onConnected(connId: Int) {
                    tunnelReady.complete(true)
                }

                override fun onDataReceived(connId: Int, data: ByteArray, offset: Int, length: Int) {
                    if (closed.get() || length <= 0 || offset < 0 || offset + length > data.size) return
                    val copy = data.copyOfRange(offset, offset + length)
                    // Non-blocking enqueue so lwip-loop thread can never stall on loopback socket writes
                    if (!inboundQueue.offer(copy)) {
                        closed.set(true)
                        engine.closeConnection(connId)
                        try { bridge.close() } catch (_: Exception) {}
                    } else {
                        engine.acknowledgeData(connId, length)
                    }
                }

                override fun onConnectionClosed(connId: Int, reason: String) {
                    tunnelReady.complete(false)
                    closed.set(true)
                    inboundQueue.offer(ByteArray(0))
                    try { bridge.close() } catch (_: Exception) {}
                }

                override fun onError(connId: Int, error: String) {
                    tunnelReady.complete(false)
                    closed.set(true)
                    inboundQueue.offer(ByteArray(0))
                    try { bridge.close() } catch (_: Exception) {}
                }
            })
            if (tunnelConnId < 0) return null
            activeTcpConnIds.add(tunnelConnId)
            if (cancelled.get()) return null
            if (!tunnelReady.get(timeoutMs.toLong(), TimeUnit.MILLISECONDS)) return null

            val activeConnId = tunnelConnId
            pumpOutThread = Thread({
                try {
                    while (!closed.get()) {
                        val chunk = inboundQueue.poll(200, TimeUnit.MILLISECONDS) ?: continue
                        if (chunk.isEmpty()) break
                        bridgeOut.write(chunk)
                        bridgeOut.flush()
                    }
                } catch (_: Exception) {
                    closed.set(true)
                }
            }, "omnia-dns-tls-rx").apply {
                isDaemon = true
                start()
            }

            pumpInThread = Thread({
                val buf = ByteArray(16384)
                try {
                    val inp = bridge.getInputStream()
                    while (!closed.get()) {
                        val n = inp.read(buf)
                        if (n <= 0) break
                        if (engine.sendData(activeConnId, buf, 0, n) < 0) break
                    }
                } catch (_: Exception) {
                    // Normal teardown
                } finally {
                    closed.set(true)
                }
            }, "omnia-dns-tls-tx").apply {
                isDaemon = true
                start()
            }

            val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
            val sslSocket = factory.createSocket(clientRaw, sniHost, port, true) as SSLSocket
            sslSocket.use { tls ->
                configureTlsSocket(tls, sniHost, isIpLiteral, timeoutMs)
                tls.startHandshake()
                val out = tls.getOutputStream()
                session(tls.getInputStream()) { bytes ->
                    out.write(bytes)
                    out.flush()
                }
            }
        } catch (e: Exception) {
            val msg = "Proxy TLS DNS error: ${e.javaClass.simpleName}: ${e.message}"
            TunnelLogBuffer.log(TunnelLogBuffer.LEVEL_WARN, "DNS", msg)
            if (BuildConfig.DEBUG) {
                Log.w("ProxyDnsTransport", "TLS DNS error to $connectIp:$port ($sniHost): ${e.javaClass.simpleName}: ${e.message}")
            } else {
                Log.w("ProxyDnsTransport", msg)
            }
            null
        } finally {
            closed.set(true)
            inboundQueue.offer(ByteArray(0))
            if (tunnelConnId >= 0) {
                activeTcpConnIds.remove(tunnelConnId)
                engine.closeConnection(tunnelConnId)
            }
            accepted?.let { activeClosables.remove(it); try { it.close() } catch (_: Exception) {} }
            clientRaw?.let { activeClosables.remove(it); try { it.close() } catch (_: Exception) {} }
            activeClosables.remove(server)
            try { server.close() } catch (_: Exception) {}
            try { pumpInThread?.join(500) } catch (_: Exception) {}
            try { pumpOutThread?.join(500) } catch (_: Exception) {}
        }
    }
}

private fun configureTlsSocket(tls: SSLSocket, sniHost: String, isIpLiteral: Boolean, timeoutMs: Int) {
    tls.soTimeout = timeoutMs
    val params = tls.sslParameters
    params.endpointIdentificationAlgorithm = "HTTPS"
    if (!isIpLiteral && sniHost.isNotEmpty()) {
        try {
            params.serverNames = listOf(SNIHostName(sniHost))
        } catch (_: Exception) {
            // Ignore malformed SNI
        }
    }
    tls.sslParameters = params
}

internal fun frameTcpQuery(query: ByteArray): ByteArray {
    val framed = ByteArray(2 + query.size)
    framed[0] = ((query.size shr 8) and 0xFF).toByte()
    framed[1] = (query.size and 0xFF).toByte()
    System.arraycopy(query, 0, framed, 2, query.size)
    return framed
}

internal fun readTcpDnsMessage(input: InputStream): ByteArray? {
    val lenBuf = ByteArray(2)
    if (!readFully(input, lenBuf, 2)) return null
    val msgLen = ((lenBuf[0].toInt() and 0xFF) shl 8) or (lenBuf[1].toInt() and 0xFF)
    if (msgLen <= 0 || msgLen > 65535) return null
    val msg = ByteArray(msgLen)
    return if (readFully(input, msg, msgLen)) msg else null
}

private fun readFully(input: InputStream, target: ByteArray, length: Int): Boolean {
    var offset = 0
    while (offset < length) {
        val n = input.read(target, offset, length - offset)
        if (n < 0) return false
        offset += n
    }
    return true
}

/**
 * Unified, zero-leak DNS resolver supporting Plain UDP, Plain TCP, DoH, and DoT.
 */
class TunnelDnsResolver(
    private val config: DnsConfig,
    private val transport: TunnelDnsTransport,
    private val timeoutMs: Int = DEFAULT_TIMEOUT_MS
) {
    companion object {
        private const val TAG = "TunnelDnsResolver"
        private const val DEFAULT_TIMEOUT_MS = 5_000
        private const val MIN_CACHE_TTL_MS = 30_000L
        private const val MAX_CACHE_TTL_MS = 3_600_000L
        private const val NEGATIVE_CACHE_TTL_MS = 15_000L
        private const val MAX_HTTP_HEADER_BYTES = 16 * 1024
        private const val MAX_DNS_BODY_BYTES = 64 * 1024
    }

    private data class CacheEntry(
        val addresses: List<String>,
        val expiresAtMs: Long
    )

    private val domainCache = ConcurrentHashMap<String, CacheEntry>()
    private val bootstrapCache = ConcurrentHashMap<String, CacheEntry>()

    @Volatile
    private var serverPushedDns: List<String> = emptyList()

    fun updateServerPushedDns(servers: List<String>) {
        serverPushedDns = servers.filter { com.eliyardo.omnia.settings.AppSettings.isValidIpAddress(it) }
    }

    fun clearCaches() {
        domainCache.clear()
        bootstrapCache.clear()
    }

    fun cancel() {
        transport.cancelAll()
    }

    /**
     * Resolves a domain name to an IP address string using the configured custom DNS protocol.
     * Strictly uses the tunnel transport — never Android's system resolver.
     */
    fun resolveDomain(domain: String, qtype: Int = DnsWireCodec.TYPE_A): String? {
        val normalized = domain.trim().trimEnd('.').lowercase()
        if (normalized.isEmpty()) return null
        if (com.eliyardo.omnia.settings.AppSettings.isValidIpAddress(normalized)) return normalized

        val cacheKey = "$normalized|$qtype"
        val now = System.currentTimeMillis()
        domainCache[cacheKey]?.let { entry ->
            if (now < entry.expiresAtMs) {
                return entry.addresses.firstOrNull()
            } else {
                domainCache.remove(cacheKey)
            }
        }

        val txId = DnsWireCodec.nextTxId()
        val query = try {
            DnsWireCodec.buildQuery(normalized, qtype, txId)
        } catch (_: Exception) {
            return null
        }

        // Do NOT negative-cache transport/bootstrap failures (e.g. before OpenVPN pushes DNS)
        val responseWire = forwardRawQuery(query) ?: return null

        val parsed = DnsWireCodec.parseResponse(responseWire, expectedTxId = txId) ?: return null
        val ttlMs = (parsed.minTtlSeconds.toLong() * 1000L).coerceIn(MIN_CACHE_TTL_MS, MAX_CACHE_TTL_MS)
        if (parsed.addresses.isEmpty()) {
            // Only negative-cache authoritative NXDOMAIN (3) or NODATA (0) answers
            if (parsed.rcode == 0 || parsed.rcode == 3) {
                domainCache[cacheKey] = CacheEntry(emptyList(), now + NEGATIVE_CACHE_TTL_MS)
            }
            return null
        }

        domainCache[cacheKey] = CacheEntry(parsed.addresses, now + ttlMs)
        return parsed.addresses.firstOrNull()
    }

    /**
     * Forwards a raw RFC 1035 DNS wire query through Primary (then Secondary on failure).
     * Rewrites the transaction ID back to the client's original ID.
     */
    fun forwardRawQuery(queryWire: ByteArray): ByteArray? {
        if (queryWire.size < 12) return null
        val clientTxId = ((queryWire[0].toInt() and 0xFF) shl 8) or (queryWire[1].toInt() and 0xFF)

        val primaryResp = queryEndpoint(config.primary, queryWire, clientTxId)
        if (primaryResp != null) {
            return DnsWireCodec.rewriteTransactionId(primaryResp, clientTxId)
        }

        val secondary = config.secondary ?: return null
        val secondaryResp = queryEndpoint(secondary, queryWire, clientTxId)
        return secondaryResp?.let { DnsWireCodec.rewriteTransactionId(it, clientTxId) }
    }

    private fun queryEndpoint(endpoint: DnsEndpoint, queryWire: ByteArray, expectedTxId: Int): ByteArray? {
        return when (endpoint.protocol) {
            DnsProtocol.UDP -> queryPlainUdpWithTcpFallback(endpoint.host, endpoint.port, queryWire, expectedTxId)
            DnsProtocol.TCP -> {
                val resp = transport.exchangeTcp(endpoint.host, endpoint.port, queryWire, timeoutMs) ?: return null
                if (DnsWireCodec.parseResponse(resp, expectedTxId = expectedTxId) == null) null else resp
            }
            DnsProtocol.DOT -> {
                val resp = queryDot(endpoint, queryWire) ?: return null
                if (DnsWireCodec.parseResponse(resp, expectedTxId = expectedTxId) == null) null else resp
            }
            DnsProtocol.DOH -> {
                val resp = queryDoh(endpoint, queryWire) ?: return null
                // RFC 8484 permits txId=0x0000 on DoH responses
                if (DnsWireCodec.parseResponse(resp, expectedTxId = null) == null) null else resp
            }
        }
    }

    private fun queryPlainUdpWithTcpFallback(
        host: String,
        port: Int,
        queryWire: ByteArray,
        expectedTxId: Int? = null
    ): ByteArray? {
        val udpResp = transport.exchangeUdp(host, port, queryWire, timeoutMs)
        if (udpResp != null) {
            val parsed = DnsWireCodec.parseResponse(udpResp, expectedTxId = expectedTxId)
            if (parsed == null) {
                return null
            }
            if (!parsed.truncated) {
                return udpResp
            }
            val tcpResp = transport.exchangeTcp(host, port, queryWire, timeoutMs)
            if (tcpResp != null && DnsWireCodec.parseResponse(tcpResp, expectedTxId = expectedTxId) != null) {
                return tcpResp
            }
            return udpResp
        }
        return null
    }

    private fun queryDot(endpoint: DnsEndpoint, queryWire: ByteArray): ByteArray? {
        val connectIp = resolveConnectIp(endpoint) ?: return null
        val framed = frameTcpQuery(queryWire)
        return transport.exchangeTls(
            connectIp = connectIp,
            port = endpoint.port,
            sniHost = endpoint.host,
            isIpLiteral = endpoint.isIpLiteral,
            timeoutMs = timeoutMs
        ) { input, write ->
            write(framed)
            readTcpDnsMessage(input)
        }
    }

    private fun queryDoh(endpoint: DnsEndpoint, queryWire: ByteArray): ByteArray? {
        val connectIp = resolveConnectIp(endpoint) ?: return null
        val hostHeader = buildHostHeader(endpoint)
        val requestHeader = buildString {
            append("POST ").append(endpoint.path).append(" HTTP/1.1\r\n")
            append("Host: ").append(hostHeader).append("\r\n")
            append("Content-Type: application/dns-message\r\n")
            append("Accept: application/dns-message\r\n")
            append("Content-Length: ").append(queryWire.size).append("\r\n")
            append("Connection: close\r\n\r\n")
        }.toByteArray(Charsets.US_ASCII)

        return transport.exchangeTls(
            connectIp = connectIp,
            port = endpoint.port,
            sniHost = endpoint.host,
            isIpLiteral = endpoint.isIpLiteral,
            timeoutMs = timeoutMs
        ) { input, write ->
            write(requestHeader + queryWire)
            readDohHttpResponse(input)
        }
    }

    private fun buildHostHeader(endpoint: DnsEndpoint): String {
        val formattedHost = if (endpoint.host.contains(':') && !endpoint.host.startsWith("[")) {
            "[${endpoint.host}]"
        } else {
            endpoint.host
        }
        return if (endpoint.port == 443) formattedHost else "$formattedHost:${endpoint.port}"
    }

    private fun resolveConnectIp(endpoint: DnsEndpoint): String? {
        if (endpoint.isIpLiteral) return endpoint.host
        val domain = endpoint.host.lowercase()
        val now = System.currentTimeMillis()
        bootstrapCache[domain]?.let { entry ->
            if (now < entry.expiresAtMs) return entry.addresses.firstOrNull()
            bootstrapCache.remove(domain)
        }

        // Strict zero-leak bootstrap list:
        // 1. User-configured plain UDP/TCP bootstrap endpoint (if set)
        // 2. OpenVPN server-pushed DNS strictly inside the tunnel
        val bootstrapTargets = mutableListOf<Triple<DnsProtocol, String, Int>>()
        val customBootstrap = config.bootstrapEndpoint
        if (customBootstrap != null) {
            bootstrapTargets.add(Triple(customBootstrap.protocol, customBootstrap.host, customBootstrap.port))
        } else {
            val fallbackProto = if (config.bootstrapProtocol == DnsProtocol.TCP) DnsProtocol.TCP else DnsProtocol.UDP
            for (ip in serverPushedDns) {
                bootstrapTargets.add(Triple(fallbackProto, ip, 53))
            }
        }

        if (bootstrapTargets.isEmpty()) {
            val msg = "No bootstrap DNS available yet to resolve custom DoH/DoT resolver"
            Log.w(TAG, msg)
            TunnelLogBuffer.log(TunnelLogBuffer.LEVEL_WARN, "DNS", msg)
            return null
        }

        val txId = DnsWireCodec.nextTxId()
        val query = try {
            DnsWireCodec.buildQuery(domain, DnsWireCodec.TYPE_A, txId)
        } catch (_: Exception) {
            return null
        }

        for ((bProto, bHost, bPort) in bootstrapTargets) {
            val resp = when (bProto) {
                DnsProtocol.TCP -> transport.exchangeTcp(bHost, bPort, query, timeoutMs)
                else -> queryPlainUdpWithTcpFallback(bHost, bPort, query)
            } ?: continue
            val parsed = DnsWireCodec.parseResponse(resp, expectedTxId = txId) ?: continue
            val firstIp = parsed.addresses.firstOrNull() ?: continue
            val ttlMs = (parsed.minTtlSeconds.toLong() * 1000L).coerceIn(MIN_CACHE_TTL_MS, MAX_CACHE_TTL_MS)
            bootstrapCache[domain] = CacheEntry(parsed.addresses, now + ttlMs)
            return firstIp
        }
        return null
    }

    private fun readDohHttpResponse(input: InputStream): ByteArray? {
        val headerBuf = ByteArrayOutputStream(512)
        var state = 0 // tracking \r\n\r\n
        while (headerBuf.size() < MAX_HTTP_HEADER_BYTES) {
            val b = input.read()
            if (b < 0) return null
            headerBuf.write(b)
            state = when (state) {
                0 -> if (b == '\r'.code) 1 else 0
                1 -> if (b == '\n'.code) 2 else if (b == '\r'.code) 1 else 0
                2 -> if (b == '\r'.code) 3 else 0
                3 -> if (b == '\n'.code) 4 else if (b == '\r'.code) 1 else 0
                else -> 0
            }
            if (state == 4) break
        }
        if (state != 4) return null

        val headerText = headerBuf.toString(Charsets.US_ASCII.name())
        val lines = headerText.split("\r\n")
        val statusLine = lines.firstOrNull() ?: return null
        val parts = statusLine.split(' ')
        if (parts.size < 2 || parts[1] != "200") {
            val msg = "DoH HTTP response rejected with status=${parts.getOrNull(1)}"
            Log.w(TAG, msg)
            TunnelLogBuffer.log(TunnelLogBuffer.LEVEL_WARN, "DNS", msg)
            return null
        }

        var contentLength: Int? = null
        var chunked = false
        var contentType: String? = null
        for (i in 1 until lines.size) {
            val line = lines[i]
            val colon = line.indexOf(':')
            if (colon <= 0) continue
            val name = line.substring(0, colon).trim().lowercase()
            val value = line.substring(colon + 1).trim()
            if (name == "content-length") {
                val parsedLen = value.toIntOrNull()
                if (parsedLen == null || parsedLen < 0 || parsedLen > MAX_DNS_BODY_BYTES) {
                    return null
                }
                contentLength = parsedLen
            } else if (name == "transfer-encoding" && value.contains("chunked", ignoreCase = true)) {
                chunked = true
            } else if (name == "content-type") {
                contentType = value
            }
        }

        if (contentType != null && !contentType.contains("application/dns-message", ignoreCase = true)) {
            return null
        }

        return when {
            chunked -> readChunkedBody(input)
            contentLength != null -> {
                if (contentLength <= 0) return null
                val body = ByteArray(contentLength)
                if (readFully(input, body, contentLength)) body else null
            }
            else -> readToEof(input)
        }
    }

    private fun readChunkedBody(input: InputStream): ByteArray? {
        val out = ByteArrayOutputStream(512)
        var sawZeroChunk = false
        while (out.size() < MAX_DNS_BODY_BYTES) {
            val line = readAsciiLine(input) ?: return null
            val semi = line.indexOf(';')
            val sizeStr = (if (semi >= 0) line.substring(0, semi) else line).trim()
            val chunkSize = sizeStr.toIntOrNull(16) ?: return null
            if (chunkSize == 0) {
                sawZeroChunk = true
                break
            }
            if (chunkSize < 0 || chunkSize > MAX_DNS_BODY_BYTES - out.size()) return null
            val chunk = ByteArray(chunkSize)
            if (!readFully(input, chunk, chunkSize)) return null
            out.write(chunk)
            // Consume trailing CRLF
            val r = input.read()
            val n = input.read()
            if (r != '\r'.code || n != '\n'.code) return null
        }
        return if (sawZeroChunk && out.size() > 0) out.toByteArray() else null
    }

    private fun readToEof(input: InputStream): ByteArray? {
        val out = ByteArrayOutputStream(512)
        val buf = ByteArray(2048)
        while (out.size() < MAX_DNS_BODY_BYTES) {
            val n = input.read(buf)
            if (n < 0) {
                return if (out.size() > 0) out.toByteArray() else null
            }
            if (n > MAX_DNS_BODY_BYTES - out.size()) {
                return null // Reject truncated oversized DoH body
            }
            out.write(buf, 0, n)
        }
        // Check if exact EOF follows MAX_DNS_BODY_BYTES
        return if (input.read() < 0 && out.size() > 0) out.toByteArray() else null
    }

    private fun readAsciiLine(input: InputStream): String? {
        val sb = StringBuilder()
        while (sb.length < 256) {
            val b = input.read()
            if (b < 0) return null
            if (b == '\n'.code) {
                if (sb.isNotEmpty() && sb[sb.length - 1] == '\r') sb.setLength(sb.length - 1)
                return sb.toString()
            }
            sb.append(b.toChar())
        }
        return null
    }
}
