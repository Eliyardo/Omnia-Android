package com.eliyardo.omnia.proxy

import android.util.Log
import com.eliyardo.omnia.BuildConfig
import com.eliyardo.omnia.settings.AppSettings
import com.eliyardo.omnia.tunnel.TunnelEngine
import kotlinx.coroutines.*
import kotlinx.coroutines.channels.Channel
import java.io.BufferedInputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.Socket
import java.net.URI
import java.util.Base64
import java.util.Locale
import java.util.concurrent.atomic.AtomicBoolean

class HttpProxyServer(
    tunnelEngine: TunnelEngine,
    bindAddress: String = "127.0.0.1",
    port: Int = AppSettings.DEFAULT_HTTP_PORT,
    authRequired: Boolean = false,
    authUsername: String = "",
    authPassword: String = "",
    remoteDns: Boolean = true
) : ProxyServerBase(
    tag = "HttpProxyServer",
    tunnelEngine = tunnelEngine,
    bindAddress = bindAddress,
    port = port,
    authRequired = authRequired,
    authUsername = authUsername,
    authPassword = authPassword,
    remoteDns = remoteDns
) {
    companion object {
        private const val MAX_HEADER_SIZE = 8192
    }

    override fun onConnectionLimitReached(clientSocket: Socket) {
        try {
            val out = clientSocket.getOutputStream()
            out.write("HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\n\r\n".toByteArray())
            out.flush()
            clientSocket.close()
        } catch (_: Exception) {}
    }

    override suspend fun handleClient(clientSocket: Socket) = withContext(proxyDispatcher) {
        clientSocket.soTimeout = PRE_AUTH_TIMEOUT_MS
        val input = BufferedInputStream(clientSocket.getInputStream(), BUFFER_SIZE)
        val output = clientSocket.getOutputStream()

        val headerBytes = readHttpHeaders(input) ?: run {
            sendErrorResponse(output, 400, "Bad Request")
            return@withContext
        }

        val headerString = String(headerBytes, Charsets.US_ASCII)
        val lines = headerString.split("\r\n")
        if (lines.isEmpty()) {
            sendErrorResponse(output, 400, "Bad Request")
            return@withContext
        }

        val parts = lines[0].split(" ")
        if (parts.size < 3) {
            sendErrorResponse(output, 400, "Bad Request")
            return@withContext
        }

        val method = parts[0].uppercase(Locale.ROOT)
        val target = parts[1]

        if (authRequired) {
            val authHeader = lines.find { it.startsWith("Proxy-Authorization:", ignoreCase = true) }
            if (!validateAuth(authHeader)) {
                sendErrorResponse(
                    output, 407, "Proxy Authentication Required",
                    "Proxy-Authenticate: Basic realm=\"Omnia\"\r\n"
                )
                return@withContext
            }
        }

        when (method) {
            "CONNECT" -> handleConnect(clientSocket, input, output, target)
            "GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH" -> {
                handlePlainHttp(clientSocket, input, output, method, target, lines)
            }
            else -> sendErrorResponse(output, 405, "Method Not Allowed")
        }
    }

    internal fun validateAuth(authHeader: String?): Boolean {
        if (authHeader == null) return false
        if (authUsername.isBlank() || authPassword.isBlank()) return false

        val parts = authHeader.split(":", limit = 2)
        if (parts.size < 2) return false

        val value = parts[1].trim()
        if (!value.startsWith("Basic ", ignoreCase = true)) return false

        return try {
            val token = value.substring(6).trim()
            if (token.isEmpty() || token.any { it.isWhitespace() }) return false
            val decodedBytes = (try {
                android.util.Base64.decode(token, android.util.Base64.NO_WRAP)
            } catch (_: Throwable) {
                null
            }) ?: Base64.getDecoder().decode(token)

            val decoded = String(decodedBytes, Charsets.UTF_8)
            val colonIndex = decoded.indexOf(':')
            if (colonIndex < 0) return false

            val username = decoded.substring(0, colonIndex)
            val password = decoded.substring(colonIndex + 1)
            if (username.isEmpty() || password.isEmpty()) return false

            verifyCredentialsConstantTime(
                username.toByteArray(Charsets.UTF_8),
                password.toByteArray(Charsets.UTF_8)
            )
        } catch (_: Exception) {
            false
        }
    }

    internal fun parseConnectTarget(target: String): Pair<String, Int>? {
        val (host, port) = if (target.startsWith("[")) {
            val closeBracket = target.indexOf(']')
            if (closeBracket <= 1 || closeBracket + 1 >= target.length || target[closeBracket + 1] != ':') {
                return null
            }
            val h = target.substring(1, closeBracket)
            val p = target.substring(closeBracket + 2).toIntOrNull()
            Pair(h, p)
        } else {
            val colon = target.lastIndexOf(':')
            val h = if (colon >= 0) target.substring(0, colon) else target
            val p = if (colon >= 0) target.substring(colon + 1).toIntOrNull() else null
            Pair(h, p)
        }
        if (host.isBlank() || port == null || port !in 1..65535) return null
        if (host.contains('/') || host.contains('\\') || host.contains('@') || host.any { it.isWhitespace() || it.code < 0x21 }) {
            return null
        }
        return Pair(host, port)
    }

    private suspend fun handleConnect(
        clientSocket: Socket,
        clientInput: InputStream,
        clientOutput: OutputStream,
        target: String
    ) {
        val (host, port) = parseConnectTarget(target) ?: run {
            sendErrorResponse(clientOutput, 400, "Bad Request - invalid host or port")
            return
        }

        if (host.contains(':')) {
            sendErrorResponse(clientOutput, 501, "Not Implemented - IPv6 not supported in Proxy Mode")
            return
        }

        if (BuildConfig.DEBUG) Log.d(tag, "CONNECT $host:$port")

        val resolvedHost = resolveTargetHost(host) ?: run {
            sendErrorResponse(clientOutput, 502, "Bad Gateway - DNS resolution failed")
            return
        }

        val connectedDeferred = CompletableDeferred<Boolean>()
        val dataQueue = RelayByteQueue(RELAY_MAX_QUEUED_BYTES)
        val connectionClosed = AtomicBoolean(false)
        val sendReadySignal = Channel<Unit>(Channel.CONFLATED)
        val callback = createTunnelConnectionCallback(
            clientSocket, connectedDeferred, dataQueue, connectionClosed, "HTTP CONNECT", sendReadySignal
        )

        val connId = tunnelEngine.openConnection(resolvedHost, port, callback)
        if (connId < 0) {
            sendReadySignal.close()
            sendErrorResponse(clientOutput, 502, "Bad Gateway - tunnel connection failed")
            return
        }

        val connected = try {
            withTimeout(CONNECT_TIMEOUT_MS.toLong()) { connectedDeferred.await() }
        } catch (_: TimeoutCancellationException) {
            sendReadySignal.close()
            tunnelEngine.closeConnection(connId)
            sendErrorResponse(clientOutput, 504, "Gateway Timeout")
            return
        } catch (e: CancellationException) {
            sendReadySignal.close()
            tunnelEngine.closeConnection(connId)
            throw e
        }

        if (!connected) {
            sendReadySignal.close()
            tunnelEngine.closeConnection(connId)
            sendErrorResponse(clientOutput, 502, "Bad Gateway - connection refused")
            return
        }

        clientOutput.write("HTTP/1.1 200 Connection Established\r\n\r\n".toByteArray())
        clientOutput.flush()
        clientSocket.soTimeout = RELAY_READ_TICK_MS

        relayBidirectional(clientSocket, clientInput, clientOutput, connId, dataQueue, connectionClosed, sendReadySignal)
    }

    private suspend fun handlePlainHttp(
        clientSocket: Socket,
        clientInput: InputStream,
        clientOutput: OutputStream,
        method: String,
        target: String,
        headerLines: List<String>
    ) {
        val uri = try {
            URI(target)
        } catch (_: Exception) {
            sendErrorResponse(clientOutput, 400, "Bad Request - invalid URI")
            return
        }

        val scheme = uri.scheme?.lowercase(Locale.ROOT)
        if (scheme != "http") {
            sendErrorResponse(clientOutput, 400, "Bad Request - only http:// scheme supported for plain proxy requests")
            return
        }
        val hostRaw = uri.host ?: run {
            sendErrorResponse(clientOutput, 400, "Bad Request - missing host")
            return
        }
        val host = if (hostRaw.startsWith("[") && hostRaw.endsWith("]")) {
            hostRaw.substring(1, hostRaw.length - 1)
        } else hostRaw
        val port = if (uri.port > 0) uri.port else 80
        if (port !in 1..65535) {
            sendErrorResponse(clientOutput, 400, "Bad Request - invalid port")
            return
        }
        val rawPath = uri.rawPath
        val path = (if (rawPath.isNullOrEmpty()) "/" else rawPath) + (if (uri.rawQuery != null) "?${uri.rawQuery}" else "")

        if (host.contains(':')) {
            sendErrorResponse(clientOutput, 501, "Not Implemented - IPv6 not supported in Proxy Mode")
            return
        }

        if (BuildConfig.DEBUG) Log.d(tag, "HTTP $method $host:$port")

        val resolvedHost = resolveTargetHost(host) ?: run {
            sendErrorResponse(clientOutput, 502, "Bad Gateway - DNS resolution failed")
            return
        }

        val connectedDeferred = CompletableDeferred<Boolean>()
        val dataQueue = RelayByteQueue(RELAY_MAX_QUEUED_BYTES)
        val connectionClosed = AtomicBoolean(false)
        val sendReadySignal = Channel<Unit>(Channel.CONFLATED)
        val callback = createTunnelConnectionCallback(
            clientSocket, connectedDeferred, dataQueue, connectionClosed, "Plain HTTP", sendReadySignal
        )

        val connId = tunnelEngine.openConnection(resolvedHost, port, callback)
        if (connId < 0) {
            sendReadySignal.close()
            sendErrorResponse(clientOutput, 502, "Bad Gateway")
            return
        }

        val connected = try {
            withTimeout(CONNECT_TIMEOUT_MS.toLong()) { connectedDeferred.await() }
        } catch (_: TimeoutCancellationException) {
            sendReadySignal.close()
            tunnelEngine.closeConnection(connId)
            sendErrorResponse(clientOutput, 504, "Gateway Timeout")
            return
        } catch (e: CancellationException) {
            sendReadySignal.close()
            tunnelEngine.closeConnection(connId)
            throw e
        }

        if (!connected) {
            sendReadySignal.close()
            tunnelEngine.closeConnection(connId)
            sendErrorResponse(clientOutput, 502, "Bad Gateway")
            return
        }

        val rewrittenRequest = buildRewrittenPlainHttpRequest(method, path, headerLines)
        val reqBytes = rewrittenRequest.toByteArray(Charsets.US_ASCII)
        var reqOff = 0
        val sendDeadlineNs = System.nanoTime() + CONNECT_TIMEOUT_MS * 1_000_000L
        var transferredToRelay = false
        try {
            while (reqOff < reqBytes.size && !connectionClosed.get() && running.get()) {
                val sent = tunnelEngine.sendData(connId, reqBytes, reqOff, reqBytes.size - reqOff)
                when {
                    sent > 0 -> reqOff += sent
                    sent == 0 -> {
                        if (System.nanoTime() > sendDeadlineNs) break
                        withTimeoutOrNull(SEND_BACKPRESSURE_WAIT_MS) { sendReadySignal.receive() }
                    }
                    else -> break
                }
            }
            if (reqOff < reqBytes.size) {
                sendReadySignal.close()
                tunnelEngine.closeConnection(connId)
                sendErrorResponse(clientOutput, 502, "Bad Gateway - failed to send request")
                return
            }
            transferredToRelay = true
        } finally {
            if (!transferredToRelay) {
                sendReadySignal.close()
                tunnelEngine.closeConnection(connId)
            }
        }

        clientSocket.soTimeout = RELAY_READ_TICK_MS
        relayBidirectional(clientSocket, clientInput, clientOutput, connId, dataQueue, connectionClosed, sendReadySignal)
    }

    internal fun buildRewrittenPlainHttpRequest(
        method: String,
        path: String,
        headerLines: List<String>
    ): String {
        val rawVersion = headerLines.firstOrNull()?.split(" ")?.getOrNull(2)?.trim()
        val version = if (rawVersion == "HTTP/1.0" || rawVersion == "HTTP/1.1") rawVersion else "HTTP/1.1"
        val cleanPath = path.replace('\r', ' ').replace('\n', ' ')
        // Collect RFC 9110 §7.6.1 dynamic hop-by-hop header names listed in Connection: headers
        val dynamicHopByHop = mutableSetOf("keep-alive", "te", "trailer", "upgrade", "connection", "transfer-encoding")
        for (i in 1 until headerLines.size) {
            val line = headerLines[i]
            if (line.startsWith("Connection:", ignoreCase = true)) {
                line.substringAfter(':').split(',').forEach { token ->
                    val name = token.trim().lowercase(Locale.ROOT)
                    if (name.isNotEmpty() && name != "content-length" && name != "host") {
                        dynamicHopByHop.add(name)
                    }
                }
            }
        }
        val rewrittenRequest = StringBuilder()
        rewrittenRequest.append("$method $cleanPath $version\r\n")

        for (i in 1 until headerLines.size) {
            val line = headerLines[i]
            if (line.isEmpty()) continue
            // Strip bare CR/LF injection inside any header line
            if (line.contains('\r') || line.contains('\n')) continue
            if (line.startsWith("Proxy-", ignoreCase = true)) continue
            val headerName = line.substringBefore(':').trim().lowercase(Locale.ROOT)
            if (headerName in dynamicHopByHop && headerName != "transfer-encoding") continue
            rewrittenRequest.append("$line\r\n")
        }
        rewrittenRequest.append("Connection: close\r\n\r\n")
        return rewrittenRequest.toString()
    }

    internal fun readHttpHeaders(input: InputStream): ByteArray? {
        val buffer = ByteArray(MAX_HEADER_SIZE)
        var offset = 0
        val deadlineNs = System.nanoTime() + PRE_AUTH_TIMEOUT_MS * 1_000_000L

        while (offset < MAX_HEADER_SIZE - 1) {
            if (System.nanoTime() > deadlineNs) {
                return null // Slowloris timeout protection
            }
            val b = input.read()
            if (b < 0) return null
            buffer[offset++] = b.toByte()

            if (offset >= 4 &&
                buffer[offset - 4] == '\r'.code.toByte() &&
                buffer[offset - 3] == '\n'.code.toByte() &&
                buffer[offset - 2] == '\r'.code.toByte() &&
                buffer[offset - 1] == '\n'.code.toByte()
            ) {
                return buffer.copyOf(offset)
            }
        }

        return null // Header too large
    }

    internal fun buildErrorResponse(code: Int, message: String, extraHeaders: String = ""): String {
        val body = "<html><body><h1>$code $message</h1></body></html>"
        return "HTTP/1.1 $code $message\r\n" +
            "Content-Type: text/html\r\n" +
            "Content-Length: ${body.length}\r\n" +
            "Connection: close\r\n" +
            extraHeaders +
            "\r\n" +
            body
    }

    private fun sendErrorResponse(output: OutputStream, code: Int, message: String, extraHeaders: String = "") {
        val response = buildErrorResponse(code, message, extraHeaders)
        try {
            output.write(response.toByteArray())
            output.flush()
        } catch (_: IOException) {
            // Client may have already disconnected
        }
    }
}
