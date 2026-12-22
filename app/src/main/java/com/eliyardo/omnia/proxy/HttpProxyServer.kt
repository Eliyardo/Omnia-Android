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

        val method = parts[0].uppercase()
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
            val token = value.substring(6)
            val decodedBytes = (try {
                android.util.Base64.decode(token, android.util.Base64.DEFAULT)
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

        if (BuildConfig.DEBUG) Log.d(tag, "CONNECT $host:$port")

        val resolvedHost = resolveTargetHost(host) ?: run {
            sendErrorResponse(clientOutput, 502, "Bad Gateway - DNS resolution failed")
            return
        }

        val connectedDeferred = CompletableDeferred<Boolean>()
        val dataQueue = RelayByteQueue(RELAY_MAX_QUEUED_BYTES)
        val connectionClosed = AtomicBoolean(false)
        val callback = createTunnelConnectionCallback(
            clientSocket, connectedDeferred, dataQueue, connectionClosed, "HTTP CONNECT"
        )

        val connId = tunnelEngine.openConnection(resolvedHost, port, callback)
        if (connId < 0) {
            sendErrorResponse(clientOutput, 502, "Bad Gateway - tunnel connection failed")
            return
        }

        val connected = try {
            withTimeout(CONNECT_TIMEOUT_MS.toLong()) { connectedDeferred.await() }
        } catch (_: TimeoutCancellationException) {
            tunnelEngine.closeConnection(connId)
            sendErrorResponse(clientOutput, 504, "Gateway Timeout")
            return
        }

        if (!connected) {
            tunnelEngine.closeConnection(connId)
            sendErrorResponse(clientOutput, 502, "Bad Gateway - connection refused")
            return
        }

        clientOutput.write("HTTP/1.1 200 Connection Established\r\n\r\n".toByteArray())
        clientOutput.flush()
        clientSocket.soTimeout = RELAY_IDLE_TIMEOUT_MS

        relayBidirectional(clientSocket, clientInput, clientOutput, connId, dataQueue, connectionClosed)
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

        val hostRaw = uri.host ?: run {
            sendErrorResponse(clientOutput, 400, "Bad Request - missing host")
            return
        }
        val host = if (hostRaw.startsWith("[") && hostRaw.endsWith("]")) {
            hostRaw.substring(1, hostRaw.length - 1)
        } else hostRaw
        val port = if (uri.port > 0) uri.port else 80
        val rawPath = uri.rawPath
        val path = (if (rawPath.isNullOrEmpty()) "/" else rawPath) + (if (uri.rawQuery != null) "?${uri.rawQuery}" else "")

        if (BuildConfig.DEBUG) Log.d(tag, "HTTP $method $host:$port")

        val resolvedHost = resolveTargetHost(host) ?: run {
            sendErrorResponse(clientOutput, 502, "Bad Gateway - DNS resolution failed")
            return
        }

        val connectedDeferred = CompletableDeferred<Boolean>()
        val dataQueue = RelayByteQueue(RELAY_MAX_QUEUED_BYTES)
        val connectionClosed = AtomicBoolean(false)
        val callback = createTunnelConnectionCallback(
            clientSocket, connectedDeferred, dataQueue, connectionClosed, "Plain HTTP"
        )

        val connId = tunnelEngine.openConnection(resolvedHost, port, callback)
        if (connId < 0) {
            sendErrorResponse(clientOutput, 502, "Bad Gateway")
            return
        }

        val connected = try {
            withTimeout(CONNECT_TIMEOUT_MS.toLong()) { connectedDeferred.await() }
        } catch (_: TimeoutCancellationException) {
            tunnelEngine.closeConnection(connId)
            sendErrorResponse(clientOutput, 504, "Gateway Timeout")
            return
        }

        if (!connected) {
            tunnelEngine.closeConnection(connId)
            sendErrorResponse(clientOutput, 502, "Bad Gateway")
            return
        }

        val rewrittenRequest = buildRewrittenPlainHttpRequest(method, path, headerLines)
        val sent = tunnelEngine.sendData(connId, rewrittenRequest.toByteArray(Charsets.US_ASCII))
        if (sent < 0) {
            tunnelEngine.closeConnection(connId)
            sendErrorResponse(clientOutput, 502, "Bad Gateway - failed to send request")
            return
        }

        clientSocket.soTimeout = RELAY_IDLE_TIMEOUT_MS
        relayBidirectional(clientSocket, clientInput, clientOutput, connId, dataQueue, connectionClosed)
    }

    internal fun buildRewrittenPlainHttpRequest(
        method: String,
        path: String,
        headerLines: List<String>
    ): String {
        val version = headerLines.firstOrNull()?.split(" ")?.getOrNull(2)?.ifBlank { "HTTP/1.1" } ?: "HTTP/1.1"
        val rewrittenRequest = StringBuilder()
        rewrittenRequest.append("$method $path $version\r\n")

        for (i in 1 until headerLines.size) {
            val line = headerLines[i]
            if (line.isEmpty()) continue
            if (line.startsWith("Proxy-", ignoreCase = true)) continue
            if (line.startsWith("Connection:", ignoreCase = true)) continue
            rewrittenRequest.append("$line\r\n")
        }
        rewrittenRequest.append("Connection: close\r\n\r\n")
        return rewrittenRequest.toString()
    }

    internal fun readHttpHeaders(input: InputStream): ByteArray? {
        val buffer = ByteArray(MAX_HEADER_SIZE)
        var offset = 0
        val deadline = System.currentTimeMillis() + PRE_AUTH_TIMEOUT_MS

        while (offset < MAX_HEADER_SIZE - 1) {
            if (System.currentTimeMillis() > deadline) {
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
