package com.eliyardo.omnia.proxy

import com.eliyardo.omnia.tunnel.TunnelEngine
import kotlinx.coroutines.launch
import org.junit.Assert.*
import org.junit.Test
import java.io.ByteArrayInputStream
import java.util.Base64

class HttpProxyProtocolTest {

    private val engine = TunnelEngine()

    @Test
    fun testConnectRequestParsing() {
        val server = HttpProxyServer(tunnelEngine = engine)
        assertEquals("target.example.com" to 443, server.parseConnectTarget("target.example.com:443"))
        assertEquals("::1" to 443, server.parseConnectTarget("[::1]:443"))
        assertNull(server.parseConnectTarget("[::1]junk:443"))
        assertNull(server.parseConnectTarget(":443"))
        assertNull(server.parseConnectTarget("example.com:0"))
        assertNull(server.parseConnectTarget("example.com:70000"))
        assertNull(server.parseConnectTarget("[::1]"))
        assertNull(server.parseConnectTarget("example.com/path:443"))
        assertNull(server.parseConnectTarget("user@example.com:443"))
        assertNull(server.parseConnectTarget("example.com\\evil:443"))
        assertNull(server.parseConnectTarget("bad host:443"))
    }

    @Test
    fun testHttpProxyAuthenticationSuccess() {
        val user = "proxyuser"
        val pass = "secret123"
        val encoded = Base64.getEncoder().encodeToString("$user:$pass".toByteArray())
        val server = HttpProxyServer(
            tunnelEngine = engine,
            authRequired = true,
            authUsername = user,
            authPassword = pass
        )
        assertTrue(server.validateAuth("Proxy-Authorization: Basic $encoded"))
    }

    @Test
    fun testHttpProxyAuthenticationFailureAndBlankPassword() {
        val encoded = Base64.getEncoder().encodeToString("wronguser:wrongpass".toByteArray())
        val server = HttpProxyServer(
            tunnelEngine = engine,
            authRequired = true,
            authUsername = "proxyuser",
            authPassword = "secret123"
        )
        assertFalse(server.validateAuth("Proxy-Authorization: Basic $encoded"))

        val blankPassServer = HttpProxyServer(
            tunnelEngine = engine,
            authRequired = true,
            authUsername = "proxyuser",
            authPassword = "   "
        )
        val blankEncoded = Base64.getEncoder().encodeToString("proxyuser:   ".toByteArray())
        assertFalse(blankPassServer.validateAuth("Proxy-Authorization: Basic $blankEncoded"))
    }

    @Test
    fun testAuthRequired407ResponseUsesProductionBuilder() {
        val server = HttpProxyServer(tunnelEngine = engine)
        val response = server.buildErrorResponse(
            407,
            "Proxy Authentication Required",
            "Proxy-Authenticate: Basic realm=\"Omnia\"\r\n"
        )
        assertTrue(response.startsWith("HTTP/1.1 407 Proxy Authentication Required\r\n"))
        assertTrue(response.contains("Proxy-Authenticate: Basic realm=\"Omnia\"\r\n"))
        assertTrue(response.contains("Connection: close\r\n"))
    }

    @Test
    fun testReadHttpHeadersReadsCompleteRequestBlock() {
        val server = HttpProxyServer(tunnelEngine = engine)
        val raw = "CONNECT target.example.com:443 HTTP/1.1\r\nHost: target.example.com:443\r\n\r\nEXTRA"
        val headers = server.readHttpHeaders(ByteArrayInputStream(raw.toByteArray(Charsets.US_ASCII)))
        assertNotNull(headers)
        assertEquals(
            "CONNECT target.example.com:443 HTTP/1.1\r\nHost: target.example.com:443\r\n\r\n",
            String(headers!!, Charsets.US_ASCII)
        )
    }

    @Test
    fun testPlainHttpHeaderRewritingUsesRequestLineVersionToken() {
        val raw = "GET http://example.com/test HTTP/1.0 trailing\r\n" +
            "Host: example.com\r\n" +
            "Proxy-Authorization: Basic dXNlcjpwYXNz\r\n" +
            "Proxy-Connection: keep-alive\r\n" +
            "Connection: keep-alive\r\n" +
            "User-Agent: OmniaTest/1.0\r\n" +
            "\r\n"
        val server = HttpProxyServer(tunnelEngine = engine)
        val rewritten = server.buildRewrittenPlainHttpRequest("GET", "/test", raw.split("\r\n"))
        val expected = "GET /test HTTP/1.0\r\n" +
            "Host: example.com\r\n" +
            "User-Agent: OmniaTest/1.0\r\n" +
            "Connection: close\r\n" +
            "\r\n"
        assertEquals(expected, rewritten)
    }

    @Test
    fun testPlainHttpHeaderRewritingStripsDynamicConnectionTokensAndRejectsControlChars() {
        val raw = "GET http://example.com/test HTTP/1.1\r\n" +
            "Host: example.com\r\n" +
            "Connection: keep-alive, X-Custom-Hop\r\n" +
            "X-Custom-Hop: secret\r\n" +
            "Accept: */*\r\n" +
            "\r\n"
        val server = HttpProxyServer(tunnelEngine = engine)
        val rewritten = server.buildRewrittenPlainHttpRequest("GET", "/test", raw.split("\r\n"))
        assertNotNull(rewritten)
        assertFalse(rewritten!!.contains("X-Custom-Hop"))
        assertTrue(rewritten.contains("Accept: */*\r\n"))
        assertTrue(rewritten.endsWith("Connection: close\r\n\r\n"))

        val badVersion = listOf("GET http://example.com/test HTTP/2.0", "Host: example.com", "")
        val rewrittenBadVersion = server.buildRewrittenPlainHttpRequest("GET", "/test", badVersion)
        assertTrue(rewrittenBadVersion.startsWith("GET /test HTTP/1.1\r\n"))

        val bareLf = listOf("GET http://example.com/test HTTP/1.1", "Host: example.com\nInjected: 1", "")
        val rewrittenBareLf = server.buildRewrittenPlainHttpRequest("GET", "/test", bareLf)
        assertFalse(rewrittenBareLf.contains("Injected: 1"))
    }

    @Test
    fun testBuildRewrittenPlainHttpRequestNormalizesHostFromUri() {
        val raw = "GET http://origin.example:8080/items HTTP/1.1\r\n" +
            "Host: spoofed.attacker.example\r\n" +
            "User-Agent: Test/1.0\r\n\r\n"
        val server = HttpProxyServer(tunnelEngine = engine)
        val rewritten = server.buildRewrittenPlainHttpRequest(
            "GET",
            "/items",
            raw.split("\r\n"),
            targetHost = "origin.example",
            targetPort = 8080
        )
        assertTrue(rewritten.contains("Host: origin.example:8080\r\n"))
        assertFalse(rewritten.contains("spoofed.attacker.example"))
    }

    @Test
    fun testParseRequestFramingRejectsAmbiguousOrInvalidHeaders() {
        val server = HttpProxyServer(tunnelEngine = engine)
        assertEquals(
            HttpProxyServer.PlainHttpRequestFraming(contentLength = 5L, isChunked = false),
            server.parseRequestFraming(listOf("POST http://a/ HTTP/1.1", "Content-Length: 5", ""))
        )
        assertEquals(
            HttpProxyServer.PlainHttpRequestFraming(contentLength = null, isChunked = true),
            server.parseRequestFraming(listOf("POST http://a/ HTTP/1.1", "Transfer-Encoding: chunked", ""))
        )
        assertNull(server.parseRequestFraming(listOf("POST http://a/ HTTP/1.1", "Content-Length: 5", "Transfer-Encoding: chunked", "")))
        assertNull(server.parseRequestFraming(listOf("POST http://a/ HTTP/1.1", "Content-Length: 5", "Content-Length: 7", "")))
        assertNull(server.parseRequestFraming(listOf("POST http://a/ HTTP/1.1", "Content-Length: -1", "")))
        assertNull(server.parseRequestFraming(listOf("POST http://a/ HTTP/1.1", "Transfer-Encoding: gzip, chunked", "")))
    }

    @Test
    fun testForwardSingleHttpRequestBodyNeverForwardsPipelinedSecondRequest() = kotlinx.coroutines.runBlocking {
        val server = HttpProxyServer(tunnelEngine = engine)
        val smuggled = "GET http://other.example/secret HTTP/1.1\r\nHost: other.example\r\nProxy-Authorization: Basic c2VjcmV0\r\nCookie: sid=evil\r\n\r\n"

        // 1. Content-Length: 5 -> only "hello" forwarded, pipelined request untouched
        val clStream = ByteArrayInputStream(("hello$smuggled").toByteArray(Charsets.US_ASCII))
        val clOut = java.io.ByteArrayOutputStream()
        val clOk = server.forwardSingleHttpRequestBody(
            clientInput = clStream,
            framing = HttpProxyServer.PlainHttpRequestFraming(contentLength = 5L, isChunked = false),
            sendFn = { buf, off, len -> clOut.write(buf, off, len); len },
            sendReadySignal = kotlinx.coroutines.channels.Channel(kotlinx.coroutines.channels.Channel.CONFLATED),
            connectionClosed = java.util.concurrent.atomic.AtomicBoolean(false),
            isActiveServer = { true }
        )
        assertTrue(clOk)
        assertEquals("hello", clOut.toString(Charsets.US_ASCII.name()))
        assertFalse(clOut.toString(Charsets.US_ASCII.name()).contains("other.example"))

        // 2. Chunked -> only "5\r\nhello\r\n0\r\n\r\n" forwarded, pipelined request untouched
        val chunkedStream = ByteArrayInputStream(("5\r\nhello\r\n0\r\n\r\n$smuggled").toByteArray(Charsets.US_ASCII))
        val chunkedOut = java.io.ByteArrayOutputStream()
        val chunkedOk = server.forwardSingleHttpRequestBody(
            clientInput = chunkedStream,
            framing = HttpProxyServer.PlainHttpRequestFraming(contentLength = null, isChunked = true),
            sendFn = { buf, off, len -> chunkedOut.write(buf, off, len); len },
            sendReadySignal = kotlinx.coroutines.channels.Channel(kotlinx.coroutines.channels.Channel.CONFLATED),
            connectionClosed = java.util.concurrent.atomic.AtomicBoolean(false),
            isActiveServer = { true }
        )
        assertTrue(chunkedOk)
        assertEquals("5\r\nhello\r\n0\r\n\r\n", chunkedOut.toString(Charsets.US_ASCII.name()))
        assertFalse(chunkedOut.toString(Charsets.US_ASCII.name()).contains("other.example"))

        // 3. No body (GET) -> zero bytes forwarded
        val getStream = ByteArrayInputStream(smuggled.toByteArray(Charsets.US_ASCII))
        val getOut = java.io.ByteArrayOutputStream()
        val getOk = server.forwardSingleHttpRequestBody(
            clientInput = getStream,
            framing = HttpProxyServer.PlainHttpRequestFraming(contentLength = null, isChunked = false),
            sendFn = { buf, off, len -> getOut.write(buf, off, len); len },
            sendReadySignal = kotlinx.coroutines.channels.Channel(kotlinx.coroutines.channels.Channel.CONFLATED),
            connectionClosed = java.util.concurrent.atomic.AtomicBoolean(false),
            isActiveServer = { true }
        )
        assertTrue(getOk)
        assertEquals(0, getOut.size())
    }

    @Test
    fun testSlowUploadSurvivesSocketTimeoutTicksWithinIdleLimit() = kotlinx.coroutines.runBlocking {
        val server = HttpProxyServer(tunnelEngine = engine)
        val payload = "hello".toByteArray(Charsets.US_ASCII)
        val pausedStream = object : java.io.InputStream() {
            private var step = 0
            override fun read(): Int {
                val b = ByteArray(1)
                return if (read(b, 0, 1) < 0) -1 else b[0].toInt() and 0xFF
            }
            override fun read(b: ByteArray, off: Int, len: Int): Int {
                return when (step++) {
                    0 -> { b[off] = payload[0]; b[off + 1] = payload[1]; 2 }
                    1 -> throw java.net.SocketTimeoutException("simulated 30s tick")
                    2 -> {
                        val rem = payload.size - 2
                        System.arraycopy(payload, 2, b, off, rem)
                        rem
                    }
                    else -> -1
                }
            }
        }
        val out = java.io.ByteArrayOutputStream()
        val ok = server.forwardSingleHttpRequestBody(
            clientInput = pausedStream,
            framing = HttpProxyServer.PlainHttpRequestFraming(contentLength = 5L, isChunked = false),
            sendFn = { buf, off, len -> out.write(buf, off, len); len },
            sendReadySignal = kotlinx.coroutines.channels.Channel(kotlinx.coroutines.channels.Channel.CONFLATED),
            connectionClosed = java.util.concurrent.atomic.AtomicBoolean(false),
            isActiveServer = { true }
        )
        assertTrue("Upload must survive SocketTimeoutException when within overall idle limit", ok)
        assertEquals("hello", out.toString(Charsets.US_ASCII.name()))
    }

    @Test
    fun testRelaySinglePlainHttpExchangeDeliversDelayedResponseAndEnforcesIdleTimeout() = kotlinx.coroutines.runBlocking {
        val server = HttpProxyServer(tunnelEngine = engine)

        // 1. Delayed response succeeds even when client half-closes (EOF) immediately after request
        val respQueue = RelayByteQueue(1024)
        val respOut = java.io.ByteArrayOutputStream()
        val closed1 = java.util.concurrent.atomic.AtomicBoolean(false)
        val sendReady1 = kotlinx.coroutines.channels.Channel<Unit>(kotlinx.coroutines.channels.Channel.CONFLATED)
        val delayedServerJob = launch(kotlinx.coroutines.Dispatchers.IO) {
            kotlinx.coroutines.delay(120)
            respQueue.trySend("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK".toByteArray(Charsets.US_ASCII))
            respQueue.close()
        }
        val forwarded = java.io.ByteArrayOutputStream()
        try {
            server.relaySinglePlainHttpExchange(
                clientInput = ByteArrayInputStream("GET http://other.example/ HTTP/1.1\r\n\r\n".toByteArray(Charsets.US_ASCII)),
                clientOutput = respOut,
                framing = HttpProxyServer.PlainHttpRequestFraming(contentLength = null, isChunked = false),
                dataQueue = respQueue,
                connectionClosed = closed1,
                sendReadySignal = sendReady1,
                isActiveServer = { true },
                idleTimeoutMs = 2_000L,
                sendFn = { buf, off, len -> forwarded.write(buf, off, len); len },
                ackFn = {},
                abortCloseFn = {},
                closeSocketFn = {},
                dispatcher = kotlinx.coroutines.Dispatchers.IO
            )
            delayedServerJob.join()
        } finally {
            sendReady1.close()
        }
        assertEquals("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK", respOut.toString(Charsets.US_ASCII.name()))
        assertEquals("Pipelined request bytes must be discarded, not forwarded", 0, forwarded.size())

        // 2. Silent server aborts once idle timeout expires even with client still open (ticking timeouts)
        val silentQueue = RelayByteQueue(1024)
        val aborted = java.util.concurrent.atomic.AtomicBoolean(false)
        val closed2 = java.util.concurrent.atomic.AtomicBoolean(false)
        val sendReady2 = kotlinx.coroutines.channels.Channel<Unit>(kotlinx.coroutines.channels.Channel.CONFLATED)
        val tickingClient = object : java.io.InputStream() {
            override fun read(): Int {
                Thread.sleep(30)
                throw java.net.SocketTimeoutException("tick")
            }
            override fun read(b: ByteArray, off: Int, len: Int): Int {
                Thread.sleep(30)
                throw java.net.SocketTimeoutException("tick")
            }
        }
        try {
            server.relaySinglePlainHttpExchange(
                clientInput = tickingClient,
                clientOutput = java.io.ByteArrayOutputStream(),
                framing = HttpProxyServer.PlainHttpRequestFraming(contentLength = null, isChunked = false),
                dataQueue = silentQueue,
                connectionClosed = closed2,
                sendReadySignal = sendReady2,
                isActiveServer = { true },
                idleTimeoutMs = 150L,
                sendFn = { _, _, len -> len },
                ackFn = {},
                abortCloseFn = { aborted.set(true) },
                closeSocketFn = {},
                dispatcher = kotlinx.coroutines.Dispatchers.IO
            )
        } finally {
            sendReady2.close()
        }
        assertTrue("Silent server must abort after idleTimeoutMs", aborted.get())
        assertTrue(closed2.get())
    }
}
