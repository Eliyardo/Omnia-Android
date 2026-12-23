package com.eliyardo.omnia.proxy

import com.eliyardo.omnia.tunnel.TunnelEngine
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
}
