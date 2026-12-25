package com.eliyardo.omnia.proxy

import android.util.Log
import com.eliyardo.omnia.BuildConfig
import com.eliyardo.omnia.settings.AppSettings
import com.eliyardo.omnia.tunnel.TunnelEngine
import kotlinx.coroutines.*
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.selects.select
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketException
import java.net.SocketTimeoutException
import java.nio.ByteBuffer
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

class Socks5Server(
    tunnelEngine: TunnelEngine,
    bindAddress: String = "127.0.0.1",
    port: Int = AppSettings.DEFAULT_SOCKS5_PORT,
    authRequired: Boolean = false,
    authUsername: String = "",
    authPassword: String = "",
    remoteDns: Boolean = true
) : ProxyServerBase(
    tag = "Socks5Server",
    tunnelEngine = tunnelEngine,
    bindAddress = bindAddress,
    port = port,
    authRequired = authRequired,
    authUsername = authUsername,
    authPassword = authPassword,
    remoteDns = remoteDns
) {
    companion object {
        private const val SOCKS_VERSION: Byte = 0x05
        private const val AUTH_NONE: Byte = 0x00
        private const val AUTH_USERNAME_PASSWORD: Byte = 0x02
        private const val AUTH_NO_ACCEPTABLE: Byte = 0xFF.toByte()
        private const val CMD_CONNECT: Byte = 0x01
        private const val CMD_BIND: Byte = 0x02
        private const val CMD_UDP_ASSOCIATE: Byte = 0x03
        private const val ATYP_IPV4: Byte = 0x01
        private const val ATYP_DOMAIN: Byte = 0x03
        private const val ATYP_IPV6: Byte = 0x04
        private const val REPLY_SUCCESS: Byte = 0x00
        private const val REPLY_GENERAL_FAILURE: Byte = 0x01
        private const val REPLY_HOST_UNREACHABLE: Byte = 0x04
        private const val REPLY_CONNECTION_REFUSED: Byte = 0x05
        private const val REPLY_TTL_EXPIRED: Byte = 0x06
        private const val REPLY_COMMAND_NOT_SUPPORTED: Byte = 0x07
        private const val REPLY_ADDR_TYPE_NOT_SUPPORTED: Byte = 0x08
        private const val MAX_CONCURRENT_UDP_DNS = 8
        const val MAX_CONCURRENT_UDP_ASSOCIATIONS = 16
    }

    // Shared across all UDP ASSOCIATE sessions so concurrent DNS lookups cannot starve workers
    private val sharedUdpDnsSemaphore = Semaphore(MAX_CONCURRENT_UDP_DNS)
    private val activeUdpAssociations = AtomicInteger(0)

    /**
     * Enforces one overall monotonic deadline across the entire SOCKS5 handshake
     * (greeting, RFC 1929 auth, and request) rather than resetting soTimeout on every read.
     */
    internal class DeadlineInputStream(
        private val delegate: InputStream,
        private val deadlineNs: Long,
        private val socket: Socket? = null
    ) : InputStream() {
        private fun applyRemainingTimeout() {
            val remNs = deadlineNs - System.nanoTime()
            if (remNs <= 0L) throw SocketTimeoutException("SOCKS5 handshake deadline exceeded")
            if (socket != null) {
                val remMs = ((remNs + 999_999L) / 1_000_000L).coerceAtMost(Int.MAX_VALUE.toLong()).toInt()
                socket.soTimeout = remMs
            }
        }

        override fun read(): Int {
            applyRemainingTimeout()
            return delegate.read()
        }

        override fun read(b: ByteArray, off: Int, len: Int): Int {
            applyRemainingTimeout()
            return delegate.read(b, off, len)
        }

        override fun available(): Int = delegate.available()
    }

    override fun onConnectionLimitReached(clientSocket: Socket) {
        try {
            val out = clientSocket.getOutputStream()
            out.write(byteArrayOf(SOCKS_VERSION, AUTH_NO_ACCEPTABLE))
            out.flush()
            clientSocket.close()
        } catch (_: Exception) {}
    }

    override suspend fun handleClient(clientSocket: Socket) = withContext(proxyDispatcher) {
        // Enforce a single overall pre-authentication deadline to prevent slow-drip slot exhaustion
        clientSocket.soTimeout = PRE_AUTH_TIMEOUT_MS
        val rawInput = clientSocket.getInputStream()
        val handshakeDeadlineNs = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(PRE_AUTH_TIMEOUT_MS.toLong())
        val handshakeInput = DeadlineInputStream(rawInput, handshakeDeadlineNs, clientSocket)
        val output = clientSocket.getOutputStream()

        val request = try {
            // Step 1: Authentication negotiation
            if (!handleAuth(handshakeInput, output)) return@withContext

            // Step 2: Read request
            readRequest(handshakeInput) ?: run {
                sendReply(output, REPLY_GENERAL_FAILURE)
                return@withContext
            }
        } catch (_: SocketTimeoutException) {
            Log.d(tag, "SOCKS5 handshake deadline exceeded")
            return@withContext
        } catch (_: IOException) {
            return@withContext
        }

        // Step 3: Handle command
        when (request.command) {
            CMD_CONNECT -> handleConnect(clientSocket, rawInput, output, request)
            CMD_UDP_ASSOCIATE -> handleUdpAssociate(clientSocket, rawInput, output, request)
            CMD_BIND -> {
                Log.d(tag, "BIND not supported")
                sendReply(output, REPLY_COMMAND_NOT_SUPPORTED)
            }
            else -> sendReply(output, REPLY_COMMAND_NOT_SUPPORTED)
        }
    }

    internal fun handleAuth(input: InputStream, output: OutputStream): Boolean {
        val version = input.read()
        if (version != SOCKS_VERSION.toInt()) {
            Log.d(tag, "Invalid SOCKS version: $version")
            return false
        }

        val nmethods = input.read()
        if (nmethods <= 0) return false

        val methods = ByteArray(nmethods)
        readFully(input, methods)

        return if (authRequired) {
            if (methods.contains(AUTH_USERNAME_PASSWORD)) {
                output.write(byteArrayOf(SOCKS_VERSION, AUTH_USERNAME_PASSWORD))
                output.flush()
                handleUsernamePasswordAuth(input, output)
            } else {
                output.write(byteArrayOf(SOCKS_VERSION, AUTH_NO_ACCEPTABLE))
                output.flush()
                false
            }
        } else {
            if (methods.contains(AUTH_NONE)) {
                output.write(byteArrayOf(SOCKS_VERSION, AUTH_NONE))
                output.flush()
                true
            } else {
                output.write(byteArrayOf(SOCKS_VERSION, AUTH_NO_ACCEPTABLE))
                output.flush()
                false
            }
        }
    }

    internal fun handleUsernamePasswordAuth(input: InputStream, output: OutputStream): Boolean {
        // Fail-closed: refuse auth if server credentials are not properly configured
        if (authUsername.isBlank() || authPassword.isBlank()) {
            output.write(byteArrayOf(0x01, 0x01))
            output.flush()
            return false
        }

        val authVersion = input.read()
        if (authVersion != 0x01) return false

        val ulen = input.read()
        if (ulen <= 0) return false
        val usernameBytes = ByteArray(ulen)
        readFully(input, usernameBytes)

        val plen = input.read()
        if (plen <= 0) return false
        val passwordBytes = ByteArray(plen)
        readFully(input, passwordBytes)

        val success = verifyCredentialsConstantTime(usernameBytes, passwordBytes)
        output.write(byteArrayOf(0x01, if (success) 0x00 else 0x01))
        output.flush()

        passwordBytes.fill(0)
        return success
    }

    internal data class Socks5Request(
        val command: Byte,
        val addressType: Byte,
        val destAddress: String,
        val destPort: Int
    )

    internal fun readRequest(input: InputStream): Socks5Request? {
        val version = input.read()
        if (version != SOCKS_VERSION.toInt()) return null

        val commandByte = input.read()
        val rsvByte = input.read()
        val atypByte = input.read()
        if (commandByte < 0 || rsvByte < 0 || atypByte < 0) return null
        val command = commandByte.toByte()
        val addressType = atypByte.toByte()

        val destAddress = when (addressType) {
            ATYP_IPV4 -> {
                val addr = ByteArray(4)
                readFully(input, addr)
                InetAddress.getByAddress(addr).hostAddress ?: return null
            }
            ATYP_DOMAIN -> {
                val domainLen = input.read()
                if (domainLen <= 0) return null
                val domain = ByteArray(domainLen)
                readFully(input, domain)
                String(domain, Charsets.US_ASCII)
            }
            ATYP_IPV6 -> {
                val addr = ByteArray(16)
                readFully(input, addr)
                InetAddress.getByAddress(addr).hostAddress ?: return null
            }
            else -> return null
        }

        val portHigh = input.read()
        val portLow = input.read()
        if (portHigh < 0 || portLow < 0) return null
        val destPort = (portHigh shl 8) or portLow
        if (command == CMD_UDP_ASSOCIATE) {
            if (destPort !in 0..65535) return null
        } else {
            if (destPort !in 1..65535) return null
        }

        return Socks5Request(command, addressType, destAddress, destPort)
    }

    private suspend fun handleConnect(
        clientSocket: Socket,
        clientInput: InputStream,
        clientOutput: OutputStream,
        request: Socks5Request
    ) {
        if (BuildConfig.DEBUG) Log.d(tag, "CONNECT ${request.destAddress}:${request.destPort}")

        if (request.addressType == ATYP_IPV6 || request.destAddress.contains(':')) {
            // Proxy mode lwIP stack is IPv4-only (LWIP_IPV6=0)
            sendReply(clientOutput, REPLY_ADDR_TYPE_NOT_SUPPORTED)
            return
        }

        val host = if (request.addressType == ATYP_DOMAIN) {
            resolveTargetHost(request.destAddress) ?: run {
                sendReply(clientOutput, REPLY_HOST_UNREACHABLE)
                return
            }
        } else {
            request.destAddress
        }

        val connectedDeferred = CompletableDeferred<Boolean>()
        val dataQueue = RelayByteQueue(RELAY_MAX_QUEUED_BYTES)
        val connectionClosed = AtomicBoolean(false)
        val sendReadySignal = Channel<Unit>(Channel.CONFLATED)
        val callback = createTunnelConnectionCallback(
            clientSocket, connectedDeferred, dataQueue, connectionClosed, "SOCKS5", sendReadySignal
        )

        val connId = tunnelEngine.openConnection(host, request.destPort, callback)
        if (connId < 0) {
            sendReadySignal.close()
            sendReply(clientOutput, REPLY_GENERAL_FAILURE)
            return
        }

        val connected = try {
            withTimeout(CONNECT_TIMEOUT_MS.toLong()) { connectedDeferred.await() }
        } catch (_: TimeoutCancellationException) {
            sendReadySignal.close()
            tunnelEngine.closeConnection(connId)
            sendReply(clientOutput, REPLY_TTL_EXPIRED)
            return
        } catch (e: CancellationException) {
            sendReadySignal.close()
            tunnelEngine.closeConnection(connId)
            throw e
        }

        if (!connected) {
            sendReadySignal.close()
            tunnelEngine.closeConnection(connId)
            sendReply(clientOutput, REPLY_CONNECTION_REFUSED)
            return
        }

        try {
            sendReply(clientOutput, REPLY_SUCCESS)
            clientSocket.soTimeout = RELAY_READ_TICK_MS
        } catch (e: Exception) {
            sendReadySignal.close()
            tunnelEngine.closeConnection(connId)
            throw e
        }

        relayBidirectional(clientSocket, clientInput, clientOutput, connId, dataQueue, connectionClosed, sendReadySignal)
    }

    private suspend fun handleUdpAssociate(
        clientSocket: Socket,
        clientInput: InputStream,
        clientOutput: OutputStream,
        request: Socks5Request
    ) = withContext(proxyDispatcher) {
        if (activeUdpAssociations.incrementAndGet() > MAX_CONCURRENT_UDP_ASSOCIATIONS) {
            activeUdpAssociations.decrementAndGet()
            Log.w(tag, "UDP ASSOCIATE limit ($MAX_CONCURRENT_UDP_ASSOCIATIONS) reached; rejecting")
            sendReply(clientOutput, REPLY_GENERAL_FAILURE)
            return@withContext
        }
        try {
        Log.d(tag, "UDP ASSOCIATE requested from ${clientSocket.inetAddress?.hostAddress ?: "?"}:${clientSocket.port}")

        val expectedClientPort = request.destPort.takeIf { it > 0 }
        val requestedAddr = if (request.addressType == ATYP_IPV4 || request.addressType == ATYP_IPV6) {
            try { InetAddress.getByName(request.destAddress) } catch (_: Exception) { null }
        } else null
        if (requestedAddr != null && !requestedAddr.isAnyLocalAddress && requestedAddr != clientSocket.inetAddress) {
            Log.w(tag, "UDP ASSOCIATE DST.ADDR ${request.destAddress} does not match TCP control peer")
            sendReply(clientOutput, REPLY_GENERAL_FAILURE)
            return@withContext
        }

        val bindInetAddr = try {
            InetAddress.getByName(bindAddress)
        } catch (_: Exception) {
            InetAddress.getByName("127.0.0.1")
        }

        val relaySocket = try {
            DatagramSocket(0, bindInetAddr)
        } catch (e: Exception) {
            Log.e(tag, "Failed to bind DatagramSocket for UDP ASSOCIATE", e)
            sendReply(clientOutput, REPLY_GENERAL_FAILURE)
            return@withContext
        }

        val advertisedAddr = if (bindInetAddr.isAnyLocalAddress) {
            clientSocket.localAddress.address
        } else {
            bindInetAddr.address
        }

        val associationClosed = AtomicBoolean(false)
        val clientUdpEndpoint = AtomicReference<InetSocketAddress?>(null)
        val idleTimeoutNs = TimeUnit.MILLISECONDS.toNanos(RELAY_IDLE_TIMEOUT_MS)
        val lastActivityTimeNs = AtomicLong(System.nanoTime())
        val udpDnsCache = java.util.Collections.synchronizedMap(
            object : java.util.LinkedHashMap<Pair<Boolean, String>, Pair<String, Long>>(64, 0.75f, true) {
                override fun removeEldestEntry(eldest: MutableMap.MutableEntry<Pair<Boolean, String>, Pair<String, Long>>?): Boolean {
                    return size > 256
                }
            }
        )
        val udpDnsCacheTtlNs = TimeUnit.SECONDS.toNanos(60L)

        data class OutboundUdpPacket(val remoteHost: String, val remotePort: Int, val payload: ByteArray)
        val udpOutboundQueue = Channel<OutboundUdpPacket>(capacity = 64)

        val udpCallback = object : TunnelEngine.TunnelUdpCallback {
            override fun onUdpDataReceived(
                connId: Int,
                remoteHost: String,
                remotePort: Int,
                data: ByteArray,
                offset: Int,
                length: Int
            ) {
                if (associationClosed.get() || relaySocket.isClosed) return
                if (clientUdpEndpoint.get() == null) return
                if (offset < 0 || length < 0 || offset > data.size - length) return
                lastActivityTimeNs.set(System.nanoTime())
                // Enqueue non-blockingly so lwip-loop thread never blocks on DNS or DatagramSocket.send()
                udpOutboundQueue.trySend(
                    OutboundUdpPacket(remoteHost, remotePort, data.copyOfRange(offset, offset + length))
                )
            }

            override fun onUdpClosed(connId: Int, reason: String) {
                associationClosed.set(true)
                udpOutboundQueue.close()
            }
        }

        val connId = tunnelEngine.openUdpConnection(udpCallback)
        if (connId < 0) {
            relaySocket.close()
            sendReply(clientOutput, REPLY_GENERAL_FAILURE)
            return@withContext
        }

        sendReply(clientOutput, REPLY_SUCCESS, advertisedAddr, relaySocket.localPort)
        Log.d(tag, "UDP ASSOCIATE established: relay on ${bindInetAddr.hostAddress}:${relaySocket.localPort}, connId=$connId")

        clientSocket.keepAlive = true
        clientSocket.soTimeout = 30_000
        relaySocket.soTimeout = 30_000

        try {
            coroutineScope {
                val udpOutJob = launch(proxyDispatcher) {
                    for (pkt in udpOutboundQueue) {
                        if (associationClosed.get() || relaySocket.isClosed) break
                        val clientEndpoint = clientUdpEndpoint.get() ?: continue
                        if (!AppSettings.isValidIpAddress(pkt.remoteHost)) continue
                        try {
                            val remoteIp = InetAddress.getByName(pkt.remoteHost)
                            val ipBytes = remoteIp.address
                            val atyp = if (ipBytes.size == 16) ATYP_IPV6 else ATYP_IPV4
                            val headerLen = 4 + ipBytes.size + 2
                            val outPacketBytes = ByteArray(headerLen + pkt.payload.size)
                            outPacketBytes[0] = 0x00
                            outPacketBytes[1] = 0x00
                            outPacketBytes[2] = 0x00 // FRAG = 0
                            outPacketBytes[3] = atyp
                            System.arraycopy(ipBytes, 0, outPacketBytes, 4, ipBytes.size)
                            val portOffset = 4 + ipBytes.size
                            outPacketBytes[portOffset] = ((pkt.remotePort shr 8) and 0xFF).toByte()
                            outPacketBytes[portOffset + 1] = (pkt.remotePort and 0xFF).toByte()
                            System.arraycopy(pkt.payload, 0, outPacketBytes, portOffset + 2, pkt.payload.size)
                            relaySocket.send(DatagramPacket(outPacketBytes, outPacketBytes.size, clientEndpoint))
                        } catch (e: Exception) {
                            if (!associationClosed.get()) {
                                Log.d(tag, "Error relaying UDP packet to client: ${e.message}")
                            }
                        }
                    }
                }

                val udpRelayJob = launch(proxyDispatcher) {
                    try {
                        val inBuf = ByteArray(65536)
                        val packet = DatagramPacket(inBuf, inBuf.size)

                        while (isActive && running.get() && !associationClosed.get() && !relaySocket.isClosed) {
                            try {
                                packet.length = inBuf.size
                                relaySocket.receive(packet)
                                lastActivityTimeNs.set(System.nanoTime())
                            } catch (_: SocketTimeoutException) {
                                if (System.nanoTime() - lastActivityTimeNs.get() > idleTimeoutNs) {
                                    Log.d(tag, "UDP associate relay socket idle timeout exceeded")
                                    break
                                }
                                continue
                            } catch (_: SocketException) {
                                break
                            } catch (e: Exception) {
                                if (running.get() && !associationClosed.get()) {
                                    Log.w(tag, "relaySocket receive error: ${e.message}")
                                }
                                break
                            }

                            if (packet.address != clientSocket.inetAddress) {
                                Log.w(tag, "Dropping UDP packet from unauthorized source: ${packet.address}")
                                continue
                            }
                            if (expectedClientPort != null && packet.port != expectedClientPort) {
                                Log.w(tag, "Dropping UDP packet from unexpected port: ${packet.port}")
                                continue
                            }

                            val currentEndpoint = clientUdpEndpoint.get()
                            if (currentEndpoint == null) {
                                clientUdpEndpoint.compareAndSet(null, InetSocketAddress(packet.address, packet.port))
                            } else if (currentEndpoint.port != packet.port || currentEndpoint.address != packet.address) {
                                Log.w(tag, "Dropping UDP packet from unexpected endpoint: ${packet.address}:${packet.port}")
                                continue
                            }

                            val len = packet.length
                            if (len < 10) continue
                            if ((inBuf[2].toInt() and 0xFF) != 0) continue // FRAG != 0 unsupported

                            when (inBuf[3]) {
                                ATYP_IPV4 -> {
                                    val dstHost = "${inBuf[4].toInt() and 0xFF}.${inBuf[5].toInt() and 0xFF}.${inBuf[6].toInt() and 0xFF}.${inBuf[7].toInt() and 0xFF}"
                                    val dstPort = ((inBuf[8].toInt() and 0xFF) shl 8) or (inBuf[9].toInt() and 0xFF)
                                    val payloadLen = len - 10
                                    if (dstPort > 0 && payloadLen >= 0) {
                                        tunnelEngine.sendUdpData(connId, dstHost, dstPort, inBuf, 10, payloadLen)
                                    }
                                }
                                ATYP_DOMAIN -> {
                                    val domainLen = inBuf[4].toInt() and 0xFF
                                    if (domainLen <= 0 || len < 5 + domainLen + 2) continue
                                    val domain = String(inBuf, 5, domainLen, Charsets.US_ASCII)
                                    if (domain.any { it.code !in 0x21..0x7E }) continue
                                    val portIdx = 5 + domainLen
                                    val dstPort = ((inBuf[portIdx].toInt() and 0xFF) shl 8) or (inBuf[portIdx + 1].toInt() and 0xFF)
                                    val dataOffset = portIdx + 2
                                    val payloadLen = len - dataOffset
                                    if (dstPort <= 0 || payloadLen < 0) continue

                                    // Snapshot remoteDns and resolver once so toggling settings mid-flight cannot mix modes
                                    val useRemoteDns = remoteDns
                                    if (useRemoteDns && AppSettings.isValidIpAddress(domain)) {
                                        if (!domain.contains(':')) {
                                            tunnelEngine.sendUdpData(connId, domain, dstPort, inBuf, dataOffset, payloadLen)
                                        }
                                        continue
                                    }
                                    val resolver = if (useRemoteDns) customDnsResolver else null
                                    val cacheKey = useRemoteDns to domain.lowercase(Locale.ROOT)
                                    val nowNs = System.nanoTime()
                                    val cachedIp = if (resolver == null) {
                                        udpDnsCache[cacheKey]?.takeIf { (nowNs - it.second) < 0L }?.first
                                    } else null
                                    if (cachedIp != null) {
                                        tunnelEngine.sendUdpData(connId, cachedIp, dstPort, inBuf, dataOffset, payloadLen)
                                    } else {
                                        // Acquire shared permit BEFORE copying up to 65 KB and spawning coroutine
                                        if (!sharedUdpDnsSemaphore.tryAcquire()) continue
                                        val payloadCopy = inBuf.copyOfRange(dataOffset, len)
                                        launch(proxyDispatcher) {
                                            try {
                                                if (associationClosed.get()) return@launch
                                                val resolved = if (useRemoteDns) {
                                                    if (resolver != null) resolver.resolveDomain(domain)
                                                    else tunnelEngine.resolveHostname(domain)
                                                } else {
                                                    // lwIP is IPv4-only; filter to IPv4 records
                                                    try {
                                                        InetAddress.getAllByName(domain)
                                                            .firstOrNull { it is Inet4Address }
                                                            ?.hostAddress
                                                    } catch (_: Exception) { null }
                                                }
                                                if (!resolved.isNullOrEmpty() && !associationClosed.get()) {
                                                    if (resolver == null) {
                                                        udpDnsCache[cacheKey] = resolved to (System.nanoTime() + udpDnsCacheTtlNs)
                                                    }
                                                    tunnelEngine.sendUdpData(connId, resolved, dstPort, payloadCopy, 0, payloadCopy.size)
                                                }
                                            } finally {
                                                sharedUdpDnsSemaphore.release()
                                            }
                                        }
                                    }
                                }
                                ATYP_IPV6 -> {
                                    // lwIP is compiled with LWIP_IPV6=0; ignore unsupported IPv6 UDP destinations
                                    Log.d(tag, "Dropping unsupported IPv6 UDP target in IPv4-only Proxy Mode")
                                }
                            }
                        }
                    } finally {
                        associationClosed.set(true)
                        udpOutboundQueue.close()
                        // Close clientSocket so blocking tcpMonitorJob exits immediately
                        try { clientSocket.close() } catch (_: Exception) {}
                    }
                }

                val tcpMonitorJob = launch(proxyDispatcher) {
                    val dummy = ByteArray(64)
                    try {
                        while (isActive && running.get() && !associationClosed.get()) {
                            try {
                                if (clientInput.read(dummy) < 0) {
                                    Log.d(tag, "TCP control connection closed by client (EOF)")
                                    break
                                }
                            } catch (_: SocketTimeoutException) {
                                if (System.nanoTime() - lastActivityTimeNs.get() > idleTimeoutNs) {
                                    Log.d(tag, "UDP associate TCP control connection idle timeout exceeded")
                                    break
                                }
                                continue
                            }
                        }
                    } catch (e: Exception) {
                        Log.d(tag, "TCP control connection terminated: ${e.message}")
                    } finally {
                        associationClosed.set(true)
                        udpOutboundQueue.close()
                        try { relaySocket.close() } catch (_: Exception) {}
                    }
                }

                select<Unit> {
                    tcpMonitorJob.onJoin {}
                    udpRelayJob.onJoin {}
                }

                tcpMonitorJob.cancel()
                udpRelayJob.cancel()
                udpOutboundQueue.close()
                udpOutJob.cancel()
            }
        } catch (e: Exception) {
            Log.d(tag, "UDP association terminated: ${e.message}")
        } finally {
            associationClosed.set(true)
            udpOutboundQueue.close()
            udpDnsCache.clear()
            try { relaySocket.close() } catch (_: Exception) {}
            tunnelEngine.closeUdpConnection(connId)
            try { clientSocket.close() } catch (_: Exception) {}
            Log.d(tag, "UDP association cleaned up for connId=$connId")
        }
        } finally {
            activeUdpAssociations.decrementAndGet()
        }
    }

    private fun sendReply(
        output: OutputStream,
        status: Byte,
        bindAddr: ByteArray = byteArrayOf(0, 0, 0, 0),
        bindPort: Int = 0
    ) {
        val atyp = if (bindAddr.size == 16) ATYP_IPV6 else ATYP_IPV4
        val reply = ByteBuffer.allocate(6 + bindAddr.size)
        reply.put(SOCKS_VERSION)
        reply.put(status)
        reply.put(0x00)
        reply.put(atyp)
        reply.put(bindAddr)
        reply.putShort(bindPort.toShort())
        output.write(reply.array())
        output.flush()
    }

    private fun readFully(input: InputStream, buffer: ByteArray) {
        var offset = 0
        while (offset < buffer.size) {
            val read = input.read(buffer, offset, buffer.size - offset)
            if (read < 0) throw IOException("Unexpected end of stream")
            offset += read
        }
    }
}
