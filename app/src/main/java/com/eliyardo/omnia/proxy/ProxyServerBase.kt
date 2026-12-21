package com.eliyardo.omnia.proxy

import android.util.Log
import com.eliyardo.omnia.dns.TunnelDnsResolver
import com.eliyardo.omnia.settings.AppSettings
import com.eliyardo.omnia.tunnel.TunnelEngine
import kotlinx.coroutines.*
import kotlinx.coroutines.channels.Channel
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.security.MessageDigest
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

/**
 * Shared lifecycle, concurrency, constant-time auth, and bidirectional relay
 * infrastructure for local userspace proxy servers (SOCKS5 and HTTP CONNECT).
 */
abstract class ProxyServerBase(
    protected val tag: String,
    protected val tunnelEngine: TunnelEngine,
    protected val bindAddress: String,
    protected val port: Int,
    protected val authRequired: Boolean,
    protected val authUsername: String,
    protected val authPassword: String,
    @Volatile var remoteDns: Boolean
) {
    companion object {
        const val BUFFER_SIZE = 32768
        const val CONNECT_TIMEOUT_MS = 30_000
        const val PRE_AUTH_TIMEOUT_MS = 5_000
        const val RELAY_IDLE_TIMEOUT_MS = 900_000 // 15-minute idle timeout
        const val MAX_CONCURRENT_CONNECTIONS = 64
        const val POOL_THREADS = MAX_CONCURRENT_CONNECTIONS * 2 + 2
        const val CHANNEL_CAPACITY = 128
    }

    private var serverSocket: ServerSocket? = null
    protected val running = AtomicBoolean(false)
    private val activeConnections = AtomicInteger(0)
    private val activeSockets = ConcurrentHashMap.newKeySet<Socket>()
    private val proxyExecutor = Executors.newFixedThreadPool(POOL_THREADS)
    protected val proxyDispatcher = proxyExecutor.asCoroutineDispatcher()
    protected val scope = CoroutineScope(proxyDispatcher + SupervisorJob())

    val isRunning: Boolean get() = running.get()
    val connectionCount: Int get() = activeConnections.get()

    @Volatile
    var customDnsResolver: TunnelDnsResolver? = null

    /**
     * Resolves a domain target according to DNS mode:
     * - Local DNS (`remoteDns = false`): uses system resolver.
     * - Remote DNS with custom resolver (UDP/TCP/DoH/DoT): resolves strictly inside the tunnel via [customDnsResolver].
     *   Returns null on failure (never falls back to system DNS).
     * - Remote DNS with server-pushed default (`customDnsResolver = null`): returns the domain unchanged
     *   so lwIP resolves it natively through OpenVPN's pushed DNS.
     */
    protected suspend fun resolveTargetHost(host: String): String? {
        if (!remoteDns) {
            return try {
                withContext(Dispatchers.IO) { java.net.InetAddress.getByName(host).hostAddress }
            } catch (_: Exception) {
                null
            }
        }
        if (AppSettings.isValidIpAddress(host)) return host
        val resolver = customDnsResolver ?: return host
        return withContext(Dispatchers.IO) { resolver.resolveDomain(host) }
    }

    protected abstract fun onConnectionLimitReached(clientSocket: Socket)
    protected abstract suspend fun handleClient(clientSocket: Socket)

    fun start(): Boolean {
        if (running.get()) return true

        return try {
            val ss = ServerSocket()
            ss.reuseAddress = true
            ss.bind(InetSocketAddress(bindAddress, port))
            serverSocket = ss
            running.set(true)

            scope.launch {
                Log.i(tag, "Server started on $bindAddress:$port")
                acceptLoop(ss)
            }
            true
        } catch (e: Exception) {
            Log.e(tag, "Failed to start server on $bindAddress:$port", e)
            false
        }
    }

    fun stop() {
        running.set(false)
        try {
            serverSocket?.close()
        } catch (e: Exception) {
            Log.d(tag, "Error closing server socket", e)
        }
        serverSocket = null
        for (sock in activeSockets) {
            try { sock.close() } catch (_: Exception) {}
        }
        activeSockets.clear()
        scope.cancel()
        proxyExecutor.shutdownNow()
        Log.i(tag, "Server stopped")
    }

    private suspend fun acceptLoop(ss: ServerSocket) {
        while (running.get()) {
            try {
                val clientSocket = withContext(proxyDispatcher) { ss.accept() }
                if (activeConnections.get() >= MAX_CONCURRENT_CONNECTIONS) {
                    onConnectionLimitReached(clientSocket)
                    continue
                }
                activeSockets.add(clientSocket)
                activeConnections.incrementAndGet()
                scope.launch {
                    try {
                        handleClient(clientSocket)
                    } catch (e: Exception) {
                        if (running.get()) {
                            Log.d(tag, "Client handler error: ${e.message}")
                        }
                    } finally {
                        try { clientSocket.close() } catch (_: Exception) {}
                        activeSockets.remove(clientSocket)
                        activeConnections.decrementAndGet()
                    }
                }
            } catch (e: Exception) {
                if (running.get()) {
                    Log.e(tag, "Accept error: ${e.message}")
                    delay(100)
                }
            }
        }
    }

    protected fun verifyCredentialsConstantTime(userBytes: ByteArray, passBytes: ByteArray): Boolean {
        if (authUsername.isBlank() || authPassword.isEmpty()) return false
        val userMatches = MessageDigest.isEqual(userBytes, authUsername.toByteArray(Charsets.UTF_8))
        val passMatches = MessageDigest.isEqual(passBytes, authPassword.toByteArray(Charsets.UTF_8))
        return userMatches && passMatches
    }

    protected fun createTunnelConnectionCallback(
        clientSocket: Socket,
        connectedDeferred: CompletableDeferred<Boolean>,
        dataChannel: Channel<ByteArray>,
        connectionClosed: AtomicBoolean,
        label: String
    ): TunnelEngine.TunnelConnectionCallback = object : TunnelEngine.TunnelConnectionCallback {
        override fun onConnected(connId: Int) {
            connectedDeferred.complete(true)
        }

        override fun onDataReceived(connId: Int, data: ByteArray, offset: Int, length: Int) {
            val copy = data.copyOfRange(offset, offset + length)
            val result = dataChannel.trySend(copy)
            if (result.isFailure && !connectionClosed.get()) {
                Log.w(tag, "$label relay channel full or closed (connId=$connId); aborting connection")
                connectionClosed.set(true)
                dataChannel.close()
                tunnelEngine.closeConnection(connId)
                try { clientSocket.close() } catch (_: Exception) {}
            }
        }

        override fun onConnectionClosed(connId: Int, reason: String) {
            connectionClosed.set(true)
            if (!connectedDeferred.isCompleted) connectedDeferred.complete(false)
            dataChannel.close()
        }

        override fun onError(connId: Int, error: String) {
            connectionClosed.set(true)
            if (!connectedDeferred.isCompleted) connectedDeferred.complete(false)
            dataChannel.close()
        }
    }

    protected suspend fun relayBidirectional(
        clientSocket: Socket,
        clientInput: InputStream,
        clientOutput: OutputStream,
        connId: Int,
        dataChannel: Channel<ByteArray>,
        connectionClosed: AtomicBoolean
    ) {
        try {
            coroutineScope {
                val clientToTunnel = launch(proxyDispatcher) {
                    var failed = false
                    try {
                        val buffer = ByteArray(BUFFER_SIZE)
                        while (!connectionClosed.get() && running.get()) {
                            val read = clientInput.read(buffer)
                            if (read <= 0) break
                            val sent = tunnelEngine.sendData(connId, buffer, 0, read)
                            if (sent < 0) {
                                Log.w(tag, "sendData failed / buffer overflow; closing conn $connId")
                                failed = true
                                break
                            }
                        }
                    } catch (_: IOException) {
                        failed = true
                    } finally {
                        // On clean client EOF (TCP half-close), let tunnelToClient finish draining server response
                        if (failed) {
                            tunnelEngine.closeConnection(connId)
                        }
                    }
                }

                val tunnelToClient = launch(proxyDispatcher) {
                    try {
                        for (data in dataChannel) {
                            clientOutput.write(data)
                            clientOutput.flush()
                            tunnelEngine.acknowledgeData(connId, data.size)
                        }
                    } catch (_: IOException) {
                        // Client disconnected
                    } finally {
                        try { clientSocket.close() } catch (_: Exception) {}
                    }
                }

                // Wait for the server->client direction to finish (or client error/disconnect closing socket)
                tunnelToClient.join()
                clientToTunnel.cancel()
            }
        } catch (e: Exception) {
            Log.d(tag, "Relay ended: ${e.message}")
        } finally {
            tunnelEngine.closeConnection(connId)
        }
    }
}
