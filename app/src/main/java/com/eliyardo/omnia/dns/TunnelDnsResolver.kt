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
import java.util.ArrayDeque
import java.util.Locale
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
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
 * Result of a TLS DNS exchange, indicating whether the underlying TLS stream
 * remains cleanly framed and safe to return to a keep-alive pool.
 */
data class TlsExchangeResult(
    val response: ByteArray?,
    val canReuse: Boolean
)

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
    fun exchangeTlsReusable(
        connectIp: String,
        port: Int,
        sniHost: String,
        isIpLiteral: Boolean,
        timeoutMs: Int,
        session: (input: InputStream, write: (ByteArray) -> Unit) -> TlsExchangeResult
    ): ByteArray? = exchangeTls(connectIp, port, sniHost, isIpLiteral, timeoutMs) { input, write ->
        session(input, write).response
    }
    fun cancelAll() {}
}

/**
 * TUN Mode transport: uses plain, UNPROTECTED Java/Kotlin sockets.
 * Because these sockets are NOT passed to VpnService.protect(), Android routes them
 * strictly inside the active tun0 OpenVPN tunnel.
 */
class DirectInTunnelTransport : TunnelDnsTransport {
    private data class TlsPoolKey(
        val connectIp: String,
        val port: Int,
        val sniHost: String,
        val isIpLiteral: Boolean
    )

    private data class PooledTlsSocket(
        val sslSocket: SSLSocket,
        val rawSocket: Socket,
        val lastUsedNs: Long
    )

    companion object {
        private const val MAX_IDLE_PER_KEY = 4
        private const val MAX_IDLE_TOTAL = 16
        private const val TLS_IDLE_TTL_NS = 60_000_000_000L
    }

    private val activeSockets = ConcurrentHashMap.newKeySet<java.io.Closeable>()
    private val poolLock = Any()
    private val idlePool = HashMap<TlsPoolKey, ArrayDeque<PooledTlsSocket>>()
    private val cancelled = AtomicBoolean(false)

    override fun cancelAll() {
        cancelled.set(true)
        clearIdlePool()
        for (s in activeSockets) {
            try { s.close() } catch (_: Exception) {}
        }
        activeSockets.clear()
    }

    private fun clearIdlePool() {
        val toClose = mutableListOf<PooledTlsSocket>()
        synchronized(poolLock) {
            for (deque in idlePool.values) {
                toClose.addAll(deque)
            }
            idlePool.clear()
        }
        for (entry in toClose) {
            closePooled(entry)
        }
    }

    private fun closePooled(entry: PooledTlsSocket) {
        try { entry.sslSocket.close() } catch (_: Exception) {}
        try { entry.rawSocket.close() } catch (_: Exception) {}
    }

    private fun borrowPooled(key: TlsPoolKey, now: Long): PooledTlsSocket? {
        val expired = mutableListOf<PooledTlsSocket>()
        var chosen: PooledTlsSocket? = null
        synchronized(poolLock) {
            if (cancelled.get()) return null
            val deque = idlePool[key] ?: return null
            while (deque.isNotEmpty()) {
                val candidate = deque.removeLast() // LIFO: reuse warmest TLS session
                val stale = now - candidate.lastUsedNs > TLS_IDLE_TTL_NS
                val dead = candidate.sslSocket.isClosed ||
                    !candidate.sslSocket.isConnected ||
                    candidate.sslSocket.isInputShutdown ||
                    candidate.sslSocket.isOutputShutdown ||
                    candidate.rawSocket.isClosed
                if (stale || dead) {
                    expired.add(candidate)
                } else {
                    chosen = candidate
                    break
                }
            }
            if (deque.isEmpty()) {
                idlePool.remove(key)
            }
        }
        for (e in expired) closePooled(e)
        return chosen
    }

    private fun returnPooled(key: TlsPoolKey, entry: PooledTlsSocket) {
        val toClose = mutableListOf<PooledTlsSocket>()
        val accepted: Boolean
        synchronized(poolLock) {
            if (cancelled.get() || entry.sslSocket.isClosed || entry.rawSocket.isClosed ||
                entry.sslSocket.isInputShutdown || entry.sslSocket.isOutputShutdown
            ) {
                accepted = false
            } else {
                val deque = idlePool.getOrPut(key) { ArrayDeque() }
                while (deque.size >= MAX_IDLE_PER_KEY) {
                    toClose.add(deque.removeFirst())
                }
                deque.addLast(entry)
                // Enforce global idle pool bound by evicting oldest entries across keys
                var total = idlePool.values.sumOf { it.size }
                while (total > MAX_IDLE_TOTAL) {
                    var oldestKey: TlsPoolKey? = null
                    var oldestTime = 0L
                    for ((k, d) in idlePool) {
                        val head = d.peekFirst() ?: continue
                        if (oldestKey == null || head.lastUsedNs - oldestTime < 0L) {
                            oldestTime = head.lastUsedNs
                            oldestKey = k
                        }
                    }
                    val evictKey = oldestKey ?: break
                    val evictDeque = idlePool[evictKey] ?: break
                    val evicted = evictDeque.pollFirst() ?: break
                    if (evictDeque.isEmpty()) idlePool.remove(evictKey)
                    toClose.add(evicted)
                    total--
                }
                accepted = true
            }
        }
        for (e in toClose) closePooled(e)
        if (!accepted) closePooled(entry)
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
            val deadlineNs = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutMs.toLong())
            val expectedTxId = if (query.size >= 2) {
                ((query[0].toInt() and 0xFF) shl 8) or (query[1].toInt() and 0xFF)
            } else -1
            socket.send(DatagramPacket(query, query.size))
            val respBuf = ByteArray(4096)
            while (!cancelled.get()) {
                val remNs = deadlineNs - System.nanoTime()
                if (remNs <= 0L) return null
                val remaining = ((remNs + 999_999L) / 1_000_000L).coerceAtMost(Int.MAX_VALUE.toLong()).toInt()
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
    ): ByteArray? = exchangeTlsReusable(connectIp, port, sniHost, isIpLiteral, timeoutMs) { input, write ->
        TlsExchangeResult(session(input, write), canReuse = false)
    }

    override fun exchangeTlsReusable(
        connectIp: String,
        port: Int,
        sniHost: String,
        isIpLiteral: Boolean,
        timeoutMs: Int,
        session: (input: InputStream, write: (ByteArray) -> Unit) -> TlsExchangeResult
    ): ByteArray? {
        if (cancelled.get()) return null
        val key = TlsPoolKey(connectIp, port, sniHost, isIpLiteral)

        // First try an idle keep-alive TLS connection; if it fails (e.g. server closed idle socket), retry once fresh
        val pooled = borrowPooled(key, System.nanoTime())
        if (pooled != null) {
            val reusedResult = runTlsSession(key, pooled.rawSocket, pooled.sslSocket, timeoutMs, isPooled = true, session)
            if (reusedResult != null) return reusedResult
            if (cancelled.get()) return null
        }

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
            if (cancelled.get()) {
                activeSockets.remove(rawSocket)
                try { rawSocket.close() } catch (_: Exception) {}
                return null
            }
            rawSocket.soTimeout = timeoutMs
            rawSocket.connect(InetSocketAddress(addr, port), timeoutMs)
            val tls = factory.createSocket(rawSocket, sniHost, port, true) as SSLSocket
            sslSocket = tls
            activeSockets.add(tls)
            configureTlsSocket(tls, sniHost, isIpLiteral, timeoutMs)
            tls.startHandshake()
            runTlsSession(key, rawSocket, tls, timeoutMs, isPooled = false, session)
        } catch (e: Exception) {
            sslSocket?.let {
                activeSockets.remove(it)
                try { it.close() } catch (_: Exception) {}
            }
            activeSockets.remove(rawSocket)
            try { rawSocket.close() } catch (_: Exception) {}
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
        }
    }

    private fun runTlsSession(
        key: TlsPoolKey,
        rawSocket: Socket,
        tls: SSLSocket,
        timeoutMs: Int,
        isPooled: Boolean,
        session: (input: InputStream, write: (ByteArray) -> Unit) -> TlsExchangeResult
    ): ByteArray? {
        if (isPooled) {
            activeSockets.add(rawSocket)
            activeSockets.add(tls)
        }
        var returnedToPool = false
        return try {
            if (cancelled.get()) return null
            tls.soTimeout = timeoutMs
            rawSocket.soTimeout = timeoutMs
            val out = tls.getOutputStream()
            val result = session(tls.getInputStream()) { bytes ->
                out.write(bytes)
                out.flush()
            }
            if (result.canReuse && result.response != null && !cancelled.get()) {
                activeSockets.remove(tls)
                activeSockets.remove(rawSocket)
                returnedToPool = true
                returnPooled(key, PooledTlsSocket(tls, rawSocket, System.nanoTime()))
            }
            result.response
        } catch (e: Exception) {
            if (!isPooled && !cancelled.get()) {
                val msg = "TLS DNS error: ${e.javaClass.simpleName}: ${e.message}"
                TunnelLogBuffer.log(TunnelLogBuffer.LEVEL_WARN, "DNS", msg)
                if (BuildConfig.DEBUG) {
                    Log.w("DirectDnsTransport", "TLS DNS error to ${key.connectIp}:${key.port} (${key.sniHost}): ${e.javaClass.simpleName}: ${e.message}")
                } else {
                    Log.w("DirectDnsTransport", msg)
                }
            }
            null
        } finally {
            if (!returnedToPool) {
                activeSockets.remove(tls)
                activeSockets.remove(rawSocket)
                try { tls.close() } catch (_: Exception) {}
                try { rawSocket.close() } catch (_: Exception) {}
            }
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
                    (targetAddr != null && com.eliyardo.omnia.settings.AppSettings.isValidIpAddress(remoteHost) &&
                        try { InetAddress.getByName(remoteHost) == targetAddr } catch (_: Exception) { false })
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
        if (cancelled.get()) return null
        val connected = CompletableFuture<Boolean>()
        val responseFuture = CompletableFuture<ByteArray>()
        val lock = Any()
        var lenHi = -1
        var lenLo = -1
        var expectedLen = -1
        var payload: ByteArray? = null
        var filled = 0

        val connId = engine.openConnection(host, port, object : TunnelEngine.TunnelConnectionCallback {
            override fun onConnected(connId: Int) {
                connected.complete(true)
            }

            override fun onDataReceived(connId: Int, data: ByteArray, offset: Int, length: Int) {
                if (responseFuture.isDone || length <= 0 || offset < 0 || offset + length > data.size) return
                engine.acknowledgeData(connId, length)
                var pos = offset
                val end = offset + length
                synchronized(lock) {
                    if (responseFuture.isDone) return
                    while (pos < end && expectedLen < 0) {
                        val b = data[pos++].toInt() and 0xFF
                        if (lenHi < 0) {
                            lenHi = b
                        } else {
                            lenLo = b
                            val exp = (lenHi shl 8) or lenLo
                            if (exp !in 1..65535) {
                                responseFuture.completeExceptionally(IllegalStateException("Invalid TCP DNS length: $exp"))
                                engine.closeConnection(connId)
                                return
                            }
                            expectedLen = exp
                            payload = ByteArray(exp)
                        }
                    }
                    val target = payload ?: return
                    val copyLen = minOf(end - pos, target.size - filled)
                    if (copyLen > 0) {
                        System.arraycopy(data, pos, target, filled, copyLen)
                        filled += copyLen
                    }
                    if (filled == target.size) {
                        responseFuture.complete(target)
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
        activeTcpConnIds.add(connId)
        return try {
            if (cancelled.get()) return null
            if (!connected.get(timeoutMs.toLong(), TimeUnit.MILLISECONDS)) return null
            val framed = frameTcpQuery(query)
            var off = 0
            val deadlineNs = System.nanoTime() + timeoutMs * 1_000_000L
            while (off < framed.size && !cancelled.get()) {
                val sent = engine.sendData(connId, framed, off, framed.size - off)
                when {
                    sent > 0 -> off += sent
                    sent == 0 -> {
                        if (System.nanoTime() > deadlineNs) return null
                        Thread.sleep(10)
                    }
                    else -> return null
                }
            }
            if (off < framed.size || cancelled.get()) return null
            responseFuture.get(timeoutMs.toLong(), TimeUnit.MILLISECONDS)
        } catch (e: Exception) {
            if (!cancelled.get()) {
                val msg = "Proxy TCP DNS failed: ${e.javaClass.simpleName}: ${e.message}"
                Log.w("ProxyDnsTransport", msg)
                TunnelLogBuffer.log(TunnelLogBuffer.LEVEL_WARN, "DNS", msg)
            }
            null
        } finally {
            activeTcpConnIds.remove(connId)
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
        val inboundQueue = LinkedBlockingQueue<ByteArray>()
        val inboundBytes = AtomicLong(0L)
        val maxInboundBytes = 512L * 1024L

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
                    val cur = inboundBytes.addAndGet(length.toLong())
                    if (cur > maxInboundBytes) {
                        inboundBytes.addAndGet(-length.toLong())
                        closed.set(true)
                        engine.closeConnection(connId)
                        try { bridge.close() } catch (_: Exception) {}
                        return
                    }
                    val copy = data.copyOfRange(offset, offset + length)
                    inboundQueue.offer(copy)
                    engine.acknowledgeData(connId, length)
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
                        inboundBytes.addAndGet(-chunk.size.toLong())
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
                    while (!closed.get() && !cancelled.get()) {
                        val n = inp.read(buf)
                        if (n <= 0) break
                        var off = 0
                        val sendDeadlineNs = System.nanoTime() + timeoutMs * 1_000_000L
                        while (off < n && !closed.get() && !cancelled.get()) {
                            val sent = engine.sendData(activeConnId, buf, off, n - off)
                            when {
                                sent > 0 -> off += sent
                                sent == 0 -> {
                                    if (System.nanoTime() > sendDeadlineNs) {
                                        closed.set(true)
                                        break
                                    }
                                    Thread.sleep(5)
                                }
                                else -> {
                                    closed.set(true)
                                    break
                                }
                            }
                        }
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
            pumpOutThread?.interrupt()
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
    private val timeoutMs: Int = DEFAULT_TIMEOUT_MS,
    private val endpointRouteGuard: ((hostname: String, connectIp: String) -> Boolean)? = null
) {
    companion object {
        private const val TAG = "TunnelDnsResolver"
        private const val DEFAULT_TIMEOUT_MS = 5_000
        private const val MIN_CACHE_TTL_MS = 30_000L
        private const val MAX_CACHE_TTL_MS = 3_600_000L
        private const val NEGATIVE_CACHE_TTL_MS = 15_000L
        private const val MIN_WIRE_CACHE_TTL_MS = 5_000L
        private const val MAX_WIRE_CACHE_TTL_MS = 300_000L
        private const val NEGATIVE_WIRE_CACHE_TTL_MS = 30_000L
        private const val MAX_WIRE_CACHE_ENTRIES = 256
        private const val MAX_DOMAIN_CACHE_ENTRIES = 512
        private const val MAX_BOOTSTRAP_CACHE_ENTRIES = 64
        private const val MAX_HTTP_HEADER_BYTES = 16 * 1024
        private const val MAX_DNS_BODY_BYTES = 64 * 1024
        private val HEX_CHUNK_REGEX = Regex("^[0-9a-fA-F]+$")
    }

    private data class CacheEntry(
        val addresses: List<String>,
        val expiresAtNs: Long
    )

    private data class WireCacheEntry(
        val wireResponse: ByteArray,
        val expiresAtNs: Long
    )

    private data class DohHttpResponse(
        val body: ByteArray?,
        val canReuse: Boolean
    )

    private val domainCache = ConcurrentHashMap<String, CacheEntry>()
    private val bootstrapCache = ConcurrentHashMap<String, CacheEntry>()
    private val wireCache = ConcurrentHashMap<String, WireCacheEntry>()

    @Volatile
    private var serverPushedDns: List<String> = emptyList()

    fun updateServerPushedDns(servers: List<String>) {
        val filtered = servers.filter { com.eliyardo.omnia.settings.AppSettings.isValidIpAddress(it) }
        if (filtered != serverPushedDns) {
            serverPushedDns = filtered
            domainCache.clear()
            bootstrapCache.clear()
            wireCache.clear()
        }
    }

    private fun putBoundedCache(
        cache: ConcurrentHashMap<String, CacheEntry>,
        maxEntries: Int,
        key: String,
        entry: CacheEntry,
        nowNs: Long
    ) {
        if (cache.size >= maxEntries) {
            val expiredKeys = cache.entries.filter { nowNs >= it.value.expiresAtNs }.map { it.key }
            for (k in expiredKeys) cache.remove(k)
            while (cache.size >= maxEntries) {
                val oldestKey = cache.entries.minByOrNull { it.value.expiresAtNs }?.key ?: break
                cache.remove(oldestKey)
            }
        }
        cache[key] = entry
    }

    fun clearCaches() {
        domainCache.clear()
        bootstrapCache.clear()
        wireCache.clear()
    }

    fun cancel() {
        transport.cancelAll()
    }

    /**
     * Proactively resolves any hostname-based DoH/DoT endpoints via the bootstrap transport
     * and notifies [endpointRouteGuard] so split-route TUN mode can install /32 routes before queries arrive.
     */
    fun warmBootstrap() {
        val guard = endpointRouteGuard ?: return
        val endpoints = listOfNotNull(config.primary, config.secondary)
        for (ep in endpoints) {
            if ((ep.protocol == DnsProtocol.DOH || ep.protocol == DnsProtocol.DOT) && !ep.isIpLiteral) {
                val ip = resolveConnectIp(ep) ?: continue
                guard(ep.host, ip)
            }
        }
    }

    /**
     * Resolves a domain name to an IP address string using the configured custom DNS protocol.
     * Strictly uses the tunnel transport — never Android's system resolver.
     */
    fun resolveDomain(domain: String, qtype: Int = DnsWireCodec.TYPE_A): String? {
        val normalized = domain.trim().trimEnd('.').lowercase(Locale.ROOT)
        if (normalized.isEmpty()) return null
        if (com.eliyardo.omnia.settings.AppSettings.isValidIpAddress(normalized)) return normalized

        val cacheKey = "$normalized|$qtype"
        val nowNs = System.nanoTime()
        domainCache[cacheKey]?.let { entry ->
            if (nowNs < entry.expiresAtNs) {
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

        val parsed = DnsWireCodec.parseResponse(
            responseWire,
            expectedTxId = txId,
            expectedDomain = normalized,
            expectedQtype = qtype,
            expectedQclass = 1
        ) ?: return null
        val ttlMs = (parsed.minTtlSeconds.toLong() * 1000L).coerceIn(MIN_CACHE_TTL_MS, MAX_CACHE_TTL_MS)
        if (parsed.addresses.isEmpty()) {
            // Only negative-cache authoritative NXDOMAIN (3) or NODATA (0) answers
            if (parsed.rcode == 0 || parsed.rcode == 3) {
                putBoundedCache(domainCache, MAX_DOMAIN_CACHE_ENTRIES, cacheKey, CacheEntry(emptyList(), nowNs + NEGATIVE_CACHE_TTL_MS * 1_000_000L), nowNs)
            }
            return null
        }

        putBoundedCache(domainCache, MAX_DOMAIN_CACHE_ENTRIES, cacheKey, CacheEntry(parsed.addresses, nowNs + ttlMs * 1_000_000L), nowNs)
        return parsed.addresses.firstOrNull()
    }

    /**
     * Forwards a raw RFC 1035 DNS wire query through Primary (then Secondary on failure),
     * serving fresh wire-level cache hits with the caller's transaction ID rewritten.
     */
    fun forwardRawQuery(queryWire: ByteArray): ByteArray? {
        if (queryWire.size < 12) return null
        val clientTxId = ((queryWire[0].toInt() and 0xFF) shl 8) or (queryWire[1].toInt() and 0xFF)
        val question = DnsWireCodec.parseQuestion(queryWire)
        val nowNs = System.nanoTime()
        val cacheKey = buildWireCacheKey(queryWire, question)
        if (cacheKey != null) {
            wireCache[cacheKey]?.let { entry ->
                if (nowNs < entry.expiresAtNs) {
                    return DnsWireCodec.rewriteTransactionId(entry.wireResponse, clientTxId)
                }
                wireCache.remove(cacheKey)
            }
        }

        val primaryResp = queryEndpoint(config.primary, queryWire, clientTxId, question)
        if (primaryResp != null) {
            if (cacheKey != null) storeWireCache(cacheKey, primaryResp, nowNs)
            return DnsWireCodec.rewriteTransactionId(primaryResp, clientTxId)
        }

        val secondary = config.secondary ?: return null
        val secondaryResp = queryEndpoint(secondary, queryWire, clientTxId, question)
        if (secondaryResp != null) {
            if (cacheKey != null) storeWireCache(cacheKey, secondaryResp, nowNs)
            return DnsWireCodec.rewriteTransactionId(secondaryResp, clientTxId)
        }
        return null
    }

    private fun buildWireCacheKey(queryWire: ByteArray, question: DnsWireCodec.ParsedQuestion?): String? {
        // Only cache standard queries (QR=0, OPCODE=0) with a single question
        if ((queryWire[2].toInt() and 0xF8) != 0) return null
        val qdCount = ((queryWire[4].toInt() and 0xFF) shl 8) or (queryWire[5].toInt() and 0xFF)
        if (qdCount != 1) return null
        val q = question ?: return null
        val rd = queryWire[2].toInt() and 0x01
        val adCd = queryWire[3].toInt() and 0x30
        val arCount = ((queryWire[10].toInt() and 0xFF) shl 8) or (queryWire[11].toInt() and 0xFF)
        val hasEdns = if (arCount > 0) 1 else 0
        return "${q.domain.lowercase(Locale.ROOT)}|${q.qtype}|${q.qclass}|$rd|$adCd|$hasEdns"
    }

    private fun storeWireCache(cacheKey: String, responseWire: ByteArray, nowNs: Long) {
        val parsed = DnsWireCodec.parseResponse(responseWire, expectedTxId = null) ?: return
        if (parsed.truncated) return
        val ttlMs = when {
            parsed.addresses.isNotEmpty() ->
                (parsed.minTtlSeconds.toLong() * 1000L).coerceIn(MIN_WIRE_CACHE_TTL_MS, MAX_WIRE_CACHE_TTL_MS)
            parsed.rcode == 0 || parsed.rcode == 3 -> NEGATIVE_WIRE_CACHE_TTL_MS
            else -> return
        }
        if (wireCache.size >= MAX_WIRE_CACHE_ENTRIES) {
            val expiredKeys = wireCache.entries.filter { nowNs >= it.value.expiresAtNs }.map { it.key }
            for (k in expiredKeys) wireCache.remove(k)
            while (wireCache.size >= MAX_WIRE_CACHE_ENTRIES) {
                val oldestKey = wireCache.entries.minByOrNull { it.value.expiresAtNs }?.key ?: break
                wireCache.remove(oldestKey)
            }
        }
        wireCache[cacheKey] = WireCacheEntry(responseWire.copyOf(), nowNs + ttlMs * 1_000_000L)
    }

    private fun queryEndpoint(
        endpoint: DnsEndpoint,
        queryWire: ByteArray,
        expectedTxId: Int,
        question: DnsWireCodec.ParsedQuestion?
    ): ByteArray? {
        val expDomain = question?.domain
        val expQtype = question?.qtype
        val expQclass = question?.qclass
        return when (endpoint.protocol) {
            DnsProtocol.UDP -> queryPlainUdpWithTcpFallback(endpoint.host, endpoint.port, queryWire, expectedTxId, expDomain, expQtype, expQclass)
            DnsProtocol.TCP -> {
                val resp = transport.exchangeTcp(endpoint.host, endpoint.port, queryWire, timeoutMs) ?: return null
                if (DnsWireCodec.parseResponse(resp, expectedTxId, expDomain, expQtype, expQclass) == null) null else resp
            }
            DnsProtocol.DOT -> {
                val resp = queryDot(endpoint, queryWire, expDomain, expQtype, expQclass) ?: return null
                if (DnsWireCodec.parseResponse(resp, expectedTxId, expDomain, expQtype, expQclass) == null) null else resp
            }
            DnsProtocol.DOH -> {
                val resp = queryDoh(endpoint, queryWire, expDomain, expQtype, expQclass) ?: return null
                // RFC 8484 permits txId=0x0000 on DoH responses; validate question/qtype/qclass strictly
                if (DnsWireCodec.parseResponse(resp, null, expDomain, expQtype, expQclass) == null) null else resp
            }
        }
    }

    private fun queryPlainUdpWithTcpFallback(
        host: String,
        port: Int,
        queryWire: ByteArray,
        expectedTxId: Int? = null,
        expectedDomain: String? = null,
        expectedQtype: Int? = null,
        expectedQclass: Int? = null
    ): ByteArray? {
        val udpResp = transport.exchangeUdp(host, port, queryWire, timeoutMs)
        if (udpResp != null) {
            val parsed = DnsWireCodec.parseResponse(udpResp, expectedTxId, expectedDomain, expectedQtype, expectedQclass)
            if (parsed == null) {
                return null
            }
            if (!parsed.truncated) {
                return udpResp
            }
            val tcpResp = transport.exchangeTcp(host, port, queryWire, timeoutMs)
            if (tcpResp != null && DnsWireCodec.parseResponse(tcpResp, expectedTxId, expectedDomain, expectedQtype, expectedQclass) != null) {
                return tcpResp
            }
            return udpResp
        }
        return null
    }

    private fun queryDot(
        endpoint: DnsEndpoint,
        queryWire: ByteArray,
        expectedDomain: String?,
        expectedQtype: Int?,
        expectedQclass: Int?
    ): ByteArray? {
        val connectIp = resolveConnectIp(endpoint) ?: return null
        if (!endpoint.isIpLiteral && endpointRouteGuard != null && !endpointRouteGuard.invoke(endpoint.host, connectIp)) {
            return null
        }
        val expectedTxId = if (queryWire.size >= 2) {
            ((queryWire[0].toInt() and 0xFF) shl 8) or (queryWire[1].toInt() and 0xFF)
        } else null
        val framed = frameTcpQuery(queryWire)
        return transport.exchangeTlsReusable(
            connectIp = connectIp,
            port = endpoint.port,
            sniHost = endpoint.host,
            isIpLiteral = endpoint.isIpLiteral,
            timeoutMs = timeoutMs
        ) { input, write ->
            write(framed)
            val resp = readTcpDnsMessage(input)
            val valid = resp != null && DnsWireCodec.parseResponse(resp, expectedTxId, expectedDomain, expectedQtype, expectedQclass) != null
            // Returning null on invalid/stale pooled DoT reply lets DirectInTunnelTransport retry once fresh
            TlsExchangeResult(if (valid) resp else null, canReuse = valid)
        }
    }

    private fun queryDoh(
        endpoint: DnsEndpoint,
        queryWire: ByteArray,
        expectedDomain: String?,
        expectedQtype: Int?,
        expectedQclass: Int?
    ): ByteArray? {
        val connectIp = resolveConnectIp(endpoint) ?: return null
        if (!endpoint.isIpLiteral && endpointRouteGuard != null && !endpointRouteGuard.invoke(endpoint.host, connectIp)) {
            return null
        }
        val hostHeader = buildHostHeader(endpoint)
        val requestHeader = buildString {
            append("POST ").append(endpoint.path).append(" HTTP/1.1\r\n")
            append("Host: ").append(hostHeader).append("\r\n")
            append("Content-Type: application/dns-message\r\n")
            append("Accept: application/dns-message\r\n")
            append("Content-Length: ").append(queryWire.size).append("\r\n")
            append("Connection: keep-alive\r\n\r\n")
        }.toByteArray(Charsets.US_ASCII)

        return transport.exchangeTlsReusable(
            connectIp = connectIp,
            port = endpoint.port,
            sniHost = endpoint.host,
            isIpLiteral = endpoint.isIpLiteral,
            timeoutMs = timeoutMs
        ) { input, write ->
            write(requestHeader + queryWire)
            val deadlineNs = System.nanoTime() + timeoutMs * 1_000_000L
            val httpResp = readDohHttpResponseWithReuse(input, deadlineNs)
            val body = httpResp.body
            val valid = body != null && DnsWireCodec.parseResponse(body, null, expectedDomain, expectedQtype, expectedQclass) != null
            TlsExchangeResult(if (valid) body else null, canReuse = httpResp.canReuse && valid)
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
        val domain = endpoint.host.lowercase(Locale.ROOT)
        val nowNs = System.nanoTime()
        bootstrapCache[domain]?.let { entry ->
            if (nowNs < entry.expiresAtNs) return entry.addresses.firstOrNull()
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
                else -> queryPlainUdpWithTcpFallback(bHost, bPort, query, txId, domain, DnsWireCodec.TYPE_A, 1)
            } ?: continue
            val parsed = DnsWireCodec.parseResponse(resp, txId, domain, DnsWireCodec.TYPE_A, 1) ?: continue
            val firstIp = parsed.addresses.firstOrNull() ?: continue
            val ttlMs = (parsed.minTtlSeconds.toLong() * 1000L).coerceIn(MIN_CACHE_TTL_MS, MAX_CACHE_TTL_MS)
            putBoundedCache(bootstrapCache, MAX_BOOTSTRAP_CACHE_ENTRIES, domain, CacheEntry(parsed.addresses, nowNs + ttlMs * 1_000_000L), nowNs)
            return firstIp
        }
        return null
    }

    private fun readDohHttpResponseWithReuse(input: InputStream, deadlineNs: Long): DohHttpResponse {
        val headerBuf = ByteArrayOutputStream(512)
        var state = 0 // tracking \r\n\r\n
        while (headerBuf.size() < MAX_HTTP_HEADER_BYTES) {
            if (System.nanoTime() > deadlineNs) return DohHttpResponse(null, canReuse = false)
            val b = input.read()
            if (b < 0) return DohHttpResponse(null, canReuse = false)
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
        if (state != 4) return DohHttpResponse(null, canReuse = false)

        val headerText = headerBuf.toString(Charsets.US_ASCII.name())
        val lines = headerText.split("\r\n")
        val statusLine = lines.firstOrNull() ?: return DohHttpResponse(null, canReuse = false)
        val parts = statusLine.split(' ')
        if (parts.size < 2 || parts[1] != "200") {
            val msg = "DoH HTTP response rejected with status=${parts.getOrNull(1)}"
            Log.w(TAG, msg)
            TunnelLogBuffer.log(TunnelLogBuffer.LEVEL_WARN, "DNS", msg)
            return DohHttpResponse(null, canReuse = false)
        }
        val isHttp11 = parts[0] == "HTTP/1.1"

        var contentLength: Int? = null
        var chunked = false
        var contentType: String? = null
        var connectionClose = false
        for (i in 1 until lines.size) {
            val line = lines[i]
            val colon = line.indexOf(':')
            if (colon <= 0) continue
            val name = line.substring(0, colon).trim().lowercase(Locale.ROOT)
            val value = line.substring(colon + 1).trim()
            if (name == "content-length") {
                val parsedLen = value.toIntOrNull()
                if (parsedLen == null || parsedLen < 0 || parsedLen > MAX_DNS_BODY_BYTES) {
                    return DohHttpResponse(null, canReuse = false)
                }
                if (contentLength != null && contentLength != parsedLen) {
                    return DohHttpResponse(null, canReuse = false) // Conflicting Content-Length
                }
                contentLength = parsedLen
            } else if (name == "transfer-encoding") {
                val coding = value.lowercase(Locale.ROOT)
                if (coding == "chunked") {
                    chunked = true
                } else {
                    return DohHttpResponse(null, canReuse = false) // Unsupported transfer coding
                }
            } else if (name == "content-encoding") {
                if (!value.equals("identity", ignoreCase = true)) {
                    return DohHttpResponse(null, canReuse = false)
                }
            } else if (name == "content-type") {
                contentType = value
            } else if (name == "connection" && value.lowercase(Locale.ROOT).split(',').any { it.trim() == "close" }) {
                connectionClose = true
            }
        }

        if (chunked && contentLength != null) {
            return DohHttpResponse(null, canReuse = false) // Ambiguous framing
        }
        if (contentType != null) {
            val mediaType = contentType.substringBefore(';').trim()
            if (!mediaType.equals("application/dns-message", ignoreCase = true)) {
                return DohHttpResponse(null, canReuse = false)
            }
        }

        val allowReuse = isHttp11 && !connectionClose
        return when {
            chunked -> {
                val body = readChunkedBody(input, deadlineNs)
                DohHttpResponse(body, canReuse = body != null && allowReuse)
            }
            contentLength != null -> {
                if (contentLength <= 0) return DohHttpResponse(null, canReuse = false)
                val body = ByteArray(contentLength)
                if (readFully(input, body, contentLength)) {
                    DohHttpResponse(body, canReuse = allowReuse)
                } else {
                    DohHttpResponse(null, canReuse = false)
                }
            }
            else -> DohHttpResponse(readToEof(input, deadlineNs), canReuse = false)
        }
    }

    private fun readChunkedBody(input: InputStream, deadlineNs: Long): ByteArray? {
        val out = ByteArrayOutputStream(512)
        var sawZeroChunk = false
        while (true) {
            if (System.nanoTime() > deadlineNs) return null
            val line = readAsciiLine(input, deadlineNs) ?: return null
            val semi = line.indexOf(';')
            val sizeStr = (if (semi >= 0) line.substring(0, semi) else line).trim()
            if (!HEX_CHUNK_REGEX.matches(sizeStr)) return null
            val chunkSize = sizeStr.toIntOrNull(16) ?: return null
            if (chunkSize == 0) {
                // Consume optional trailer fields and terminating blank CRLF line so keep-alive stays aligned
                var trailers = 0
                while (trailers < 32) {
                    val trailer = readAsciiLine(input, deadlineNs) ?: return null
                    if (trailer.isEmpty()) {
                        sawZeroChunk = true
                        break
                    }
                    trailers++
                }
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

    private fun readToEof(input: InputStream, deadlineNs: Long): ByteArray? {
        val out = ByteArrayOutputStream(512)
        val buf = ByteArray(2048)
        while (out.size() < MAX_DNS_BODY_BYTES) {
            if (System.nanoTime() > deadlineNs) return null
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

    private fun readAsciiLine(input: InputStream, deadlineNs: Long): String? {
        val sb = StringBuilder()
        while (sb.length < 256) {
            if (System.nanoTime() > deadlineNs) return null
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
