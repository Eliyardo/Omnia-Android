package com.eliyardo.omnia.dns

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.net.InetAddress

class TunnelDnsResolverTest {

    private class FakeTransport(
        var udpHandler: (host: String, port: Int, query: ByteArray) -> ByteArray? = { _, _, _ -> null },
        var tcpHandler: (host: String, port: Int, query: ByteArray) -> ByteArray? = { _, _, _ -> null },
        var tlsHandler: (connectIp: String, port: Int, sniHost: String, isIpLiteral: Boolean, written: ByteArray) -> ByteArray? =
            { _, _, _, _, _ -> null }
    ) : TunnelDnsTransport {
        val udpCalls = mutableListOf<Pair<String, Int>>()
        val tcpCalls = mutableListOf<Pair<String, Int>>()
        val tlsCalls = mutableListOf<Triple<String, Int, String>>()

        override fun exchangeUdp(host: String, port: Int, query: ByteArray, timeoutMs: Int): ByteArray? {
            udpCalls.add(host to port)
            return udpHandler(host, port, query)
        }

        override fun exchangeTcp(host: String, port: Int, query: ByteArray, timeoutMs: Int): ByteArray? {
            tcpCalls.add(host to port)
            return tcpHandler(host, port, query)
        }

        override fun exchangeTls(
            connectIp: String,
            port: Int,
            sniHost: String,
            isIpLiteral: Boolean,
            timeoutMs: Int,
            session: (input: InputStream, write: (ByteArray) -> Unit) -> ByteArray?
        ): ByteArray? {
            tlsCalls.add(Triple(connectIp, port, sniHost))
            val captured = ByteArrayOutputStream()
            var responseBytes: ByteArray? = null
            // First capture write payload, then replay TLS stream
            val dummyInput = ByteArrayInputStream(ByteArray(0))
            // Execute session with lazy input stream backed by tlsHandler output
            val lazyInput = object : InputStream() {
                private var delegate: ByteArrayInputStream? = null
                private fun ensureDelegate(): ByteArrayInputStream {
                    if (delegate == null) {
                        responseBytes = tlsHandler(connectIp, port, sniHost, isIpLiteral, captured.toByteArray())
                        delegate = ByteArrayInputStream(responseBytes ?: ByteArray(0))
                    }
                    return delegate!!
                }
                override fun read(): Int = ensureDelegate().read()
                override fun read(b: ByteArray, off: Int, len: Int): Int = ensureDelegate().read(b, off, len)
            }
            val result = session(lazyInput) { bytes -> captured.write(bytes) }
            // Ensure tlsHandler ran even if session didn't read
            if (responseBytes == null && captured.size() == 0) {
                return dummyInput.let { null }
            }
            return result
        }
    }

    private fun buildAResponse(query: ByteArray, ip: String, ttlSeconds: Int = 120, truncated: Boolean = false): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(query)
        val resp = out.toByteArray()
        resp[2] = (if (truncated) 0x83 else 0x81).toByte()
        resp[3] = 0x80.toByte()
        resp[6] = 0x00
        resp[7] = 0x01

        val ipBytes = InetAddress.getByName(ip).address
        val full = ByteArrayOutputStream()
        full.write(resp)
        full.write(0xC0); full.write(0x0C) // pointer to QNAME at offset 12
        full.write(0x00); full.write(0x01) // TYPE A
        full.write(0x00); full.write(0x01) // CLASS IN
        full.write((ttlSeconds shr 24) and 0xFF)
        full.write((ttlSeconds shr 16) and 0xFF)
        full.write((ttlSeconds shr 8) and 0xFF)
        full.write(ttlSeconds and 0xFF)
        full.write(0x00); full.write(ipBytes.size)
        full.write(ipBytes)
        return full.toByteArray()
    }

    @Test
    fun plainUdp_fallsBackToTcpWhenTruncated() {
        val transport = FakeTransport(
            udpHandler = { _, _, q -> buildAResponse(q, "1.2.3.4", truncated = true) },
            tcpHandler = { _, _, q -> buildAResponse(q, "5.6.7.8", truncated = false) }
        )
        val cfg = DnsConfig(
            protocol = DnsProtocol.UDP,
            primary = DnsEndpoint.parse("1.1.1.1", DnsProtocol.UDP)!!
        )
        val resolver = TunnelDnsResolver(cfg, transport)
        assertEquals("5.6.7.8", resolver.resolveDomain("example.com"))
        assertEquals(listOf("1.1.1.1" to 53), transport.udpCalls)
        assertEquals(listOf("1.1.1.1" to 53), transport.tcpCalls)
    }

    @Test
    fun primaryFailure_failsOverToSecondary() {
        val transport = FakeTransport(
            udpHandler = { host, _, q ->
                if (host == "1.1.1.1") null else buildAResponse(q, "9.8.7.6")
            }
        )
        val cfg = DnsConfig(
            protocol = DnsProtocol.UDP,
            primary = DnsEndpoint.parse("1.1.1.1", DnsProtocol.UDP)!!,
            secondary = DnsEndpoint.parse("9.9.9.9:5353", DnsProtocol.UDP)
        )
        val resolver = TunnelDnsResolver(cfg, transport)
        assertEquals("9.8.7.6", resolver.resolveDomain("failover.example"))
        assertEquals(listOf("1.1.1.1" to 53, "9.9.9.9" to 5353), transport.udpCalls)
    }

    @Test
    fun forwardRawQuery_rewritesTransactionIdBackToClient() {
        // RFC 8484 DoH servers commonly return txId=0x0000; Omnia rewrites it back to the client's txId
        val transport = FakeTransport(
            tlsHandler = { _, _, _, _, _ ->
                val rawQ = DnsWireCodec.buildQuery("example.com", DnsWireCodec.TYPE_A, txId = 0x0000)
                val dnsBody = buildAResponse(rawQ, "93.184.216.34")
                val hdr = "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: ${dnsBody.size}\r\n\r\n"
                    .toByteArray(Charsets.US_ASCII)
                hdr + dnsBody
            }
        )
        val cfg = DnsConfig(
            protocol = DnsProtocol.DOH,
            primary = DnsEndpoint.parse("https://1.1.1.1/dns-query", DnsProtocol.DOH)!!
        )
        val resolver = TunnelDnsResolver(cfg, transport)
        val clientQuery = DnsWireCodec.buildQuery("example.com", DnsWireCodec.TYPE_A, txId = 0xCAFE)
        val resp = resolver.forwardRawQuery(clientQuery)
        assertNotNull(resp)
        assertEquals(0xCA.toByte(), resp!![0])
        assertEquals(0xFE.toByte(), resp[1])
    }

    @Test
    fun resolveDomain_cachesPositiveAndNegativeResults() {
        var transientFail = true
        val transport = FakeTransport(
            udpHandler = { _, _, q ->
                val parsed = DnsWireCodec.parseQuestion(q)
                when (parsed?.domain) {
                    "cached.test" -> buildAResponse(q, "10.20.30.40", ttlSeconds = 300)
                    "transient.test" -> if (transientFail) null else buildAResponse(q, "10.20.30.50")
                    "nxdomain.test" -> {
                        val resp = buildAResponse(q, "0.0.0.0")
                        // Turn into NXDOMAIN (rcode=3, ANCOUNT=0)
                        resp[3] = (0x83).toByte()
                        resp[6] = 0x00; resp[7] = 0x00
                        resp.copyOf(q.size)
                    }
                    else -> null
                }
            }
        )
        val cfg = DnsConfig(
            protocol = DnsProtocol.UDP,
            primary = DnsEndpoint.parse("1.1.1.1", DnsProtocol.UDP)!!
        )
        val resolver = TunnelDnsResolver(cfg, transport)

        // Positive cache
        assertEquals("10.20.30.40", resolver.resolveDomain("cached.test"))
        assertEquals("10.20.30.40", resolver.resolveDomain("cached.test"))
        assertEquals("Positive result should be cached", 1, transport.udpCalls.size)

        // Authoritative NXDOMAIN should be negative-cached
        assertNull(resolver.resolveDomain("nxdomain.test"))
        assertNull(resolver.resolveDomain("nxdomain.test"))
        assertEquals("Authoritative NXDOMAIN should be cached", 2, transport.udpCalls.size)

        // Transport failure (null) must NOT be negative-cached
        assertNull(resolver.resolveDomain("transient.test"))
        transientFail = false
        assertEquals("10.20.30.50", resolver.resolveDomain("transient.test"))
        assertEquals("Transport failure must be retried immediately", 4, transport.udpCalls.size)
    }

    @Test
    fun dot_usesServerPushedBootstrapWhenCustomBootstrapUnset() {
        val transport = FakeTransport(
            udpHandler = { host, _, q ->
                if (host == "10.8.0.1") buildAResponse(q, "9.9.9.9") else null
            },
            tlsHandler = { connectIp, port, sniHost, isIpLiteral, written ->
                assertEquals("9.9.9.9", connectIp)
                assertEquals(853, port)
                assertEquals("dns.quad9.net", sniHost)
                assertEquals(false, isIpLiteral)
                val qLen = ((written[0].toInt() and 0xFF) shl 8) or (written[1].toInt() and 0xFF)
                val rawQ = written.copyOfRange(2, 2 + qLen)
                frameTcpQuery(buildAResponse(rawQ, "149.112.112.112"))
            }
        )
        val cfg = DnsConfig(
            protocol = DnsProtocol.DOT,
            primary = DnsEndpoint.parse("tls://dns.quad9.net", DnsProtocol.DOT)!!
        )
        val resolver = TunnelDnsResolver(cfg, transport)

        // Without any bootstrap DNS or server-pushed DNS, must fail closed (never leak to system DNS)
        assertNull(resolver.resolveDomain("example.com"))
        assertTrue(transport.tlsCalls.isEmpty())

        resolver.clearCaches()
        resolver.updateServerPushedDns(listOf("10.8.0.1"))
        assertEquals("149.112.112.112", resolver.resolveDomain("example.com"))
        assertEquals(listOf("10.8.0.1" to 53), transport.udpCalls)
        assertEquals(1, transport.tlsCalls.size)
    }

    @Test
    fun doh_parsesContentLengthAndChunkedAndRejectsNon200() {
        val query = DnsWireCodec.buildQuery("example.com", DnsWireCodec.TYPE_A, txId = 0x2222)
        val dnsBody = buildAResponse(query, "203.0.113.10")

        // 1. Content-Length response
        val clTransport = FakeTransport(
            tlsHandler = { _, _, _, _, _ ->
                val hdr = "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: ${dnsBody.size}\r\n\r\n"
                    .toByteArray(Charsets.US_ASCII)
                hdr + dnsBody
            }
        )
        val cfg = DnsConfig(
            protocol = DnsProtocol.DOH,
            primary = DnsEndpoint.parse("https://1.1.1.1/dns-query", DnsProtocol.DOH)!!
        )
        val clResp = TunnelDnsResolver(cfg, clTransport).forwardRawQuery(query)
        assertNotNull(clResp)
        assertArrayEquals(dnsBody, clResp)

        // 2. Chunked transfer-encoding response
        val chunkSizeHex = dnsBody.size.toString(16)
        val chunkedPayload = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n$chunkSizeHex\r\n"
            .toByteArray(Charsets.US_ASCII) + dnsBody + "\r\n0\r\n\r\n".toByteArray(Charsets.US_ASCII)
        val chunkTransport = FakeTransport(tlsHandler = { _, _, _, _, _ -> chunkedPayload })
        val chunkResp = TunnelDnsResolver(cfg, chunkTransport).forwardRawQuery(query)
        assertNotNull(chunkResp)
        assertArrayEquals(dnsBody, chunkResp)

        // 3. Non-200 HTTP status rejected
        val errTransport = FakeTransport(
            tlsHandler = { _, _, _, _, _ ->
                "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n".toByteArray(Charsets.US_ASCII)
            }
        )
        assertNull(TunnelDnsResolver(cfg, errTransport).forwardRawQuery(query))

        // 4. Overflowing chunk size (7FFFFFFF after 1+ byte) must be rejected without OOM
        val overflowPayload = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nX\r\n7fffffff\r\n"
            .toByteArray(Charsets.US_ASCII)
        val overflowTransport = FakeTransport(tlsHandler = { _, _, _, _, _ -> overflowPayload })
        assertNull(TunnelDnsResolver(cfg, overflowTransport).forwardRawQuery(query))
    }

    @Test
    fun forwardRawQuery_rejectsMismatchedUdpTransactionId() {
        val query = DnsWireCodec.buildQuery("example.com", DnsWireCodec.TYPE_A, txId = 0x1234)
        val spoofed = buildAResponse(query, "198.51.100.99").also {
            it[0] = 0x99.toByte()
            it[1] = 0x88.toByte()
        }
        val transport = FakeTransport(udpHandler = { _, _, _ -> spoofed })
        val cfg = DnsConfig(
            protocol = DnsProtocol.UDP,
            primary = DnsEndpoint.parse("1.1.1.1", DnsProtocol.UDP)!!
        )
        assertNull(TunnelDnsResolver(cfg, transport).forwardRawQuery(query))
    }

    @Test
    fun dot_usesCustomTcpBootstrapWhenConfigured() {
        val transport = FakeTransport(
            tcpHandler = { host, port, q ->
                if (host == "1.0.0.1" && port == 5353) buildAResponse(q, "8.8.8.8") else null
            },
            tlsHandler = { connectIp, _, _, _, written ->
                assertEquals("8.8.8.8", connectIp)
                val qLen = ((written[0].toInt() and 0xFF) shl 8) or (written[1].toInt() and 0xFF)
                val rawQ = written.copyOfRange(2, 2 + qLen)
                frameTcpQuery(buildAResponse(rawQ, "93.184.216.34"))
            }
        )
        val cfg = DnsConfig(
            protocol = DnsProtocol.DOT,
            primary = DnsEndpoint.parse("dns.google", DnsProtocol.DOT)!!,
            bootstrapProtocol = DnsProtocol.TCP,
            bootstrapEndpoint = DnsEndpoint.parse("1.0.0.1:5353", DnsProtocol.TCP)
        )
        val resolver = TunnelDnsResolver(cfg, transport)
        assertEquals("93.184.216.34", resolver.resolveDomain("example.com"))
        assertEquals(listOf("1.0.0.1" to 5353), transport.tcpCalls)
        assertTrue(transport.udpCalls.isEmpty())
    }

    @Test
    fun directTransport_loopbackUdpAndTcpRoundTrip() {
        val udpServer = java.net.DatagramSocket(0, InetAddress.getLoopbackAddress())
        val udpThread = Thread {
            try {
                val buf = ByteArray(1024)
                val pkt = java.net.DatagramPacket(buf, buf.size)
                udpServer.receive(pkt)
                val q = buf.copyOf(pkt.length)
                val resp = buildAResponse(q, "9.9.9.9")
                udpServer.send(java.net.DatagramPacket(resp, resp.size, pkt.address, pkt.port))
            } catch (_: Exception) {}
        }.apply { start() }

        val tcpServer = java.net.ServerSocket(0, 1, InetAddress.getLoopbackAddress())
        val tcpThread = Thread {
            try {
                tcpServer.accept().use { s ->
                    val q = readTcpDnsMessage(s.getInputStream()) ?: return@use
                    val resp = frameTcpQuery(buildAResponse(q, "149.112.112.112"))
                    s.getOutputStream().write(resp)
                    s.getOutputStream().flush()
                }
            } catch (_: Exception) {}
        }.apply { start() }

        try {
            val transport = DirectInTunnelTransport()
            val q = DnsWireCodec.buildQuery("quad9.test", DnsWireCodec.TYPE_A, txId = 0x1357)

            val udpCfg = DnsConfig(
                protocol = DnsProtocol.UDP,
                primary = DnsEndpoint.parseAuto("127.0.0.1:${udpServer.localPort}")!!
            )
            val udpResp = TunnelDnsResolver(udpCfg, transport, timeoutMs = 2000).forwardRawQuery(q)
            assertNotNull("DirectInTunnelTransport UDP loopback should succeed", udpResp)
            assertEquals(listOf("9.9.9.9"), DnsWireCodec.parseResponse(udpResp!!, expectedTxId = 0x1357)!!.addresses)

            val tcpCfg = DnsConfig(
                protocol = DnsProtocol.TCP,
                primary = DnsEndpoint.parseAuto("tcp://127.0.0.1:${tcpServer.localPort}")!!
            )
            val tcpResp = TunnelDnsResolver(tcpCfg, transport, timeoutMs = 2000).forwardRawQuery(q)
            assertNotNull("DirectInTunnelTransport TCP loopback should succeed", tcpResp)
            assertEquals(listOf("149.112.112.112"), DnsWireCodec.parseResponse(tcpResp!!, expectedTxId = 0x1357)!!.addresses)
        } finally {
            udpServer.close()
            tcpServer.close()
            udpThread.join(1000)
            tcpThread.join(1000)
        }
    }

    @Test
    fun quad9UserConfigs_parseCorrectly() {
        val plain = com.eliyardo.omnia.settings.AppSettings.resolveCustomDnsConfig(
            provider = com.eliyardo.omnia.settings.AppSettings.DNS_PROVIDER_CUSTOM,
            customPrimary = "9.9.9.9",
            customSecondary = "149.112.112.112"
        )
        assertNotNull(plain)
        assertEquals(DnsProtocol.UDP, plain!!.primary.protocol)
        assertEquals("9.9.9.9", plain.primary.host)
        assertEquals(53, plain.primary.port)
        assertEquals("149.112.112.112", plain.secondary!!.host)

        val dohIp = com.eliyardo.omnia.settings.AppSettings.resolveCustomDnsConfig(
            provider = com.eliyardo.omnia.settings.AppSettings.DNS_PROVIDER_CUSTOM,
            customPrimary = "https://9.9.9.9/dns-query",
            customSecondary = "https://149.112.112.112/dns-query"
        )
        assertNotNull(dohIp)
        assertEquals(DnsProtocol.DOH, dohIp!!.primary.protocol)
        assertEquals(true, dohIp.primary.isIpLiteral)
        assertEquals("/dns-query", dohIp.primary.path)

        val dohDomain = com.eliyardo.omnia.settings.AppSettings.resolveCustomDnsConfig(
            provider = com.eliyardo.omnia.settings.AppSettings.DNS_PROVIDER_CUSTOM,
            customPrimary = "https://dns.quad9.net/dns-query",
            customSecondary = "",
            bootstrapRaw = "9.9.9.9"
        )
        assertNotNull(dohDomain)
        assertEquals(DnsProtocol.DOH, dohDomain!!.primary.protocol)
        assertEquals(false, dohDomain.primary.isIpLiteral)
        assertEquals("9.9.9.9", dohDomain.bootstrapEndpoint!!.host)
        assertEquals(DnsProtocol.UDP, dohDomain.bootstrapEndpoint!!.protocol)
    }

    @Test
    fun dot_rejectsMismatchedTxIdAndFallsBackToSecondary() {
        var calls = 0
        val transport = FakeTransport(
            tlsHandler = { _, _, _, _, written ->
                calls++
                val qLen = ((written[0].toInt() and 0xFF) shl 8) or (written[1].toInt() and 0xFF)
                val rawQ = written.copyOfRange(2, 2 + qLen)
                val resp = buildAResponse(rawQ, if (calls == 1) "1.2.3.4" else "5.6.7.8")
                if (calls == 1) {
                    // Corrupt transaction ID on primary DoT reply
                    resp[0] = (resp[0].toInt() xor 0xFF).toByte()
                }
                frameTcpQuery(resp)
            }
        )
        val cfg = DnsConfig(
            protocol = DnsProtocol.DOT,
            primary = DnsEndpoint.parse("tls://1.1.1.1", DnsProtocol.DOT)!!,
            secondary = DnsEndpoint.parse("tls://9.9.9.9", DnsProtocol.DOT)!!
        )
        val resolver = TunnelDnsResolver(cfg, transport)
        assertEquals("5.6.7.8", resolver.resolveDomain("example.com"))
        assertEquals(2, calls)
    }

    @Test
    fun doh_rejectsWrongContentTypeOversizeContentLengthAndUnterminatedChunked() {
        val q = DnsWireCodec.buildQuery("example.com", DnsWireCodec.TYPE_A, txId = 0x1111)
        val dnsBody = buildAResponse(q, "203.0.113.1")
        val hexLen = dnsBody.size.toString(16)
        val badResponses = listOf(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: ${dnsBody.size}\r\n\r\n".toByteArray(Charsets.US_ASCII) + dnsBody,
            "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: 999999\r\n\r\n".toByteArray(Charsets.US_ASCII),
            "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nTransfer-Encoding: chunked\r\n\r\n$hexLen\r\n".toByteArray(Charsets.US_ASCII) + dnsBody + "\r\n".toByteArray(Charsets.US_ASCII),
            "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: ${dnsBody.size}\r\nContent-Length: ${dnsBody.size + 1}\r\n\r\n".toByteArray(Charsets.US_ASCII) + dnsBody,
            "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: ${dnsBody.size}\r\nTransfer-Encoding: chunked\r\n\r\n".toByteArray(Charsets.US_ASCII) + dnsBody
        )
        for (rawResp in badResponses) {
            val transport = FakeTransport(
                tlsHandler = { _, _, _, _, _ -> rawResp }
            )
            val cfg = DnsConfig(
                protocol = DnsProtocol.DOH,
                primary = DnsEndpoint.parse("https://1.1.1.1/dns-query", DnsProtocol.DOH)!!
            )
            val resolver = TunnelDnsResolver(cfg, transport)
            assertNull("Expected malformed DoH response to be rejected", resolver.forwardRawQuery(q))
        }
    }

    @Test
    fun forwardRawQuery_cachesPositiveAndNegativeAndRewritesTxId() {
        var calls = 0
        val transport = FakeTransport(
            udpHandler = { _, _, q ->
                calls++
                val question = DnsWireCodec.parseQuestion(q)
                when (question?.domain) {
                    "wire.example" -> buildAResponse(q, "203.0.113.55", ttlSeconds = 120)
                    "nx.example" -> {
                        val resp = buildAResponse(q, "0.0.0.0")
                        resp[3] = 0x83.toByte() // NXDOMAIN
                        resp[6] = 0x00; resp[7] = 0x00
                        resp.copyOf(q.size)
                    }
                    "servfail.example" -> {
                        val resp = buildAResponse(q, "0.0.0.0")
                        resp[3] = 0x82.toByte() // SERVFAIL
                        resp[6] = 0x00; resp[7] = 0x00
                        resp.copyOf(q.size)
                    }
                    else -> null
                }
            }
        )
        val cfg = DnsConfig(
            protocol = DnsProtocol.UDP,
            primary = DnsEndpoint.parse("1.1.1.1", DnsProtocol.UDP)!!
        )
        val resolver = TunnelDnsResolver(cfg, transport)

        val q1 = DnsWireCodec.buildQuery("wire.example", DnsWireCodec.TYPE_A, txId = 0x0001)
        val q2 = DnsWireCodec.buildQuery("wire.example", DnsWireCodec.TYPE_A, txId = 0xBEEF)
        val r1 = resolver.forwardRawQuery(q1)
        val r2 = resolver.forwardRawQuery(q2)
        assertNotNull(r1)
        assertNotNull(r2)
        assertEquals(0xBE.toByte(), r2!![0])
        assertEquals(0xEF.toByte(), r2[1])
        assertEquals(listOf("203.0.113.55"), DnsWireCodec.parseResponse(r2, expectedTxId = 0xBEEF)!!.addresses)
        assertEquals("Positive wire response should be served from cache", 1, calls)

        // Negative NXDOMAIN cached
        val n1 = DnsWireCodec.buildQuery("nx.example", DnsWireCodec.TYPE_A, txId = 0x1001)
        val n2 = DnsWireCodec.buildQuery("nx.example", DnsWireCodec.TYPE_A, txId = 0x1002)
        assertNotNull(resolver.forwardRawQuery(n1))
        val nr2 = resolver.forwardRawQuery(n2)
        assertNotNull(nr2)
        assertEquals(0x10.toByte(), nr2!![0])
        assertEquals(0x02.toByte(), nr2[1])
        assertEquals("NXDOMAIN should be negative-cached", 2, calls)

        // SERVFAIL must NOT be cached
        val sf = DnsWireCodec.buildQuery("servfail.example", DnsWireCodec.TYPE_A, txId = 0x2001)
        assertNotNull(resolver.forwardRawQuery(sf))
        assertNotNull(resolver.forwardRawQuery(sf))
        assertEquals("SERVFAIL must not be cached", 4, calls)

        // Changing server-pushed DNS invalidates wire cache
        resolver.updateServerPushedDns(listOf("9.9.9.9"))
        assertNotNull(resolver.forwardRawQuery(q1))
        assertEquals("Server DNS change should clear wire cache", 5, calls)

        // explicit clearCaches invalidates wire cache
        resolver.clearCaches()
        assertNotNull(resolver.forwardRawQuery(q1))
        assertEquals("clearCaches should clear wire cache", 6, calls)
    }

    @Test
    fun doh_chunkedWithTrailerIsReusableAndAccepted() {
        val query = DnsWireCodec.buildQuery("trailer.example", DnsWireCodec.TYPE_A, txId = 0x4444)
        val dnsBody = buildAResponse(query, "198.51.100.77")
        val chunkSizeHex = dnsBody.size.toString(16)
        var capturedCanReuse: Boolean? = null
        val transport = object : TunnelDnsTransport {
            override fun exchangeUdp(host: String, port: Int, query: ByteArray, timeoutMs: Int): ByteArray? = null
            override fun exchangeTcp(host: String, port: Int, query: ByteArray, timeoutMs: Int): ByteArray? = null
            override fun exchangeTls(
                connectIp: String,
                port: Int,
                sniHost: String,
                isIpLiteral: Boolean,
                timeoutMs: Int,
                session: (input: InputStream, write: (ByteArray) -> Unit) -> ByteArray?
            ): ByteArray? = null

            override fun exchangeTlsReusable(
                connectIp: String,
                port: Int,
                sniHost: String,
                isIpLiteral: Boolean,
                timeoutMs: Int,
                session: (input: InputStream, write: (ByteArray) -> Unit) -> TlsExchangeResult
            ): ByteArray? {
                val payload = ("HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nTransfer-Encoding: chunked\r\n\r\n" +
                    "$chunkSizeHex\r\n").toByteArray(Charsets.US_ASCII) +
                    dnsBody +
                    "\r\n0\r\nX-Trailer: 1\r\n\r\n".toByteArray(Charsets.US_ASCII)
                val res = session(ByteArrayInputStream(payload)) { }
                capturedCanReuse = res.canReuse
                return res.response
            }
        }
        val cfg = DnsConfig(
            protocol = DnsProtocol.DOH,
            primary = DnsEndpoint.parse("https://1.1.1.1/dns-query", DnsProtocol.DOH)!!
        )
        val resp = TunnelDnsResolver(cfg, transport).forwardRawQuery(query)
        assertArrayEquals(dnsBody, resp)
        assertEquals(true, capturedCanReuse)
    }

    @Test
    fun doh_connectionCloseDisablesKeepAliveReuse() {
        val query = DnsWireCodec.buildQuery("close.example", DnsWireCodec.TYPE_A, txId = 0x5555)
        val dnsBody = buildAResponse(query, "198.51.100.88")
        var capturedCanReuse: Boolean? = null
        val transport = object : TunnelDnsTransport {
            override fun exchangeUdp(host: String, port: Int, query: ByteArray, timeoutMs: Int): ByteArray? = null
            override fun exchangeTcp(host: String, port: Int, query: ByteArray, timeoutMs: Int): ByteArray? = null
            override fun exchangeTls(
                connectIp: String,
                port: Int,
                sniHost: String,
                isIpLiteral: Boolean,
                timeoutMs: Int,
                session: (input: InputStream, write: (ByteArray) -> Unit) -> ByteArray?
            ): ByteArray? = null

            override fun exchangeTlsReusable(
                connectIp: String,
                port: Int,
                sniHost: String,
                isIpLiteral: Boolean,
                timeoutMs: Int,
                session: (input: InputStream, write: (ByteArray) -> Unit) -> TlsExchangeResult
            ): ByteArray? {
                val payload = ("HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\n" +
                    "Content-Length: ${dnsBody.size}\r\nConnection: close\r\n\r\n").toByteArray(Charsets.US_ASCII) +
                    dnsBody
                val res = session(ByteArrayInputStream(payload)) { }
                capturedCanReuse = res.canReuse
                return res.response
            }
        }
        val cfg = DnsConfig(
            protocol = DnsProtocol.DOH,
            primary = DnsEndpoint.parse("https://1.1.1.1/dns-query", DnsProtocol.DOH)!!
        )
        val resp = TunnelDnsResolver(cfg, transport).forwardRawQuery(query)
        assertArrayEquals(dnsBody, resp)
        assertEquals(false, capturedCanReuse)
    }

    @Test
    fun doh_http10DisablesKeepAliveReuse() {
        val query = DnsWireCodec.buildQuery("http10.example", DnsWireCodec.TYPE_A, txId = 0x5556)
        val dnsBody = buildAResponse(query, "198.51.100.89")
        var capturedCanReuse: Boolean? = null
        val transport = object : TunnelDnsTransport {
            override fun exchangeUdp(host: String, port: Int, query: ByteArray, timeoutMs: Int): ByteArray? = null
            override fun exchangeTcp(host: String, port: Int, query: ByteArray, timeoutMs: Int): ByteArray? = null
            override fun exchangeTls(
                connectIp: String,
                port: Int,
                sniHost: String,
                isIpLiteral: Boolean,
                timeoutMs: Int,
                session: (input: InputStream, write: (ByteArray) -> Unit) -> ByteArray?
            ): ByteArray? = null

            override fun exchangeTlsReusable(
                connectIp: String,
                port: Int,
                sniHost: String,
                isIpLiteral: Boolean,
                timeoutMs: Int,
                session: (input: InputStream, write: (ByteArray) -> Unit) -> TlsExchangeResult
            ): ByteArray? {
                val payload = ("HTTP/1.0 200 OK\r\nContent-Type: application/dns-message\r\n" +
                    "Content-Length: ${dnsBody.size}\r\n\r\n").toByteArray(Charsets.US_ASCII) +
                    dnsBody
                val res = session(ByteArrayInputStream(payload)) { }
                capturedCanReuse = res.canReuse
                return res.response
            }
        }
        val cfg = DnsConfig(
            protocol = DnsProtocol.DOH,
            primary = DnsEndpoint.parse("https://1.1.1.1/dns-query", DnsProtocol.DOH)!!
        )
        val resp = TunnelDnsResolver(cfg, transport).forwardRawQuery(query)
        assertArrayEquals(dnsBody, resp)
        assertEquals(false, capturedCanReuse)
    }

    @Test
    fun dnsWireCodec_rejectsNonZeroOpcodeTruncatedRrAndWrongQtype() {
        val q = DnsWireCodec.buildQuery("example.com", DnsWireCodec.TYPE_A, txId = 0x4444)
        val nonZeroOpcode = buildAResponse(q, "203.0.113.2").also {
            it[2] = (0x80 or 0x08).toByte() // QR=1, OPCODE=1 (IQUERY)
        }
        assertNull(
            DnsWireCodec.parseResponse(
                nonZeroOpcode,
                expectedTxId = 0x4444,
                expectedDomain = "example.com",
                expectedQtype = DnsWireCodec.TYPE_A,
                expectedQclass = 1
            )
        )

        // Truncate last byte of answer RDATA
        val truncated = buildAResponse(q, "203.0.113.2").let { it.copyOf(it.size - 1) }
        assertNull(DnsWireCodec.parseResponse(truncated, expectedTxId = 0x4444))

        // Change answer RR type to AAAA (28) while expecting TYPE_A (1)
        val wrongType = buildAResponse(q, "203.0.113.2").also {
            it[q.size + 3] = 28 // type=AAAA (after 2-byte pointer 0xC0 0x0C)
        }
        val parsedWrongType = DnsWireCodec.parseResponse(
            wrongType,
            expectedTxId = 0x4444,
            expectedDomain = "example.com",
            expectedQtype = DnsWireCodec.TYPE_A,
            expectedQclass = 1
        )
        // Must either return null (invalid RDLENGTH=4 for AAAA) or zero addresses
        assertTrue(parsedWrongType == null || parsedWrongType.addresses.isEmpty())
    }

    @Test
    fun isValidIpAddress_rejectsMalformedIpv6AndGarbageWithoutDns() {
        assertTrue(com.eliyardo.omnia.settings.AppSettings.isValidIpAddress("1.1.1.1"))
        assertTrue(com.eliyardo.omnia.settings.AppSettings.isValidIpAddress("2606:4700:4700::1111"))
        assertTrue(com.eliyardo.omnia.settings.AppSettings.isValidIpAddress("::1"))
        assertFalse(com.eliyardo.omnia.settings.AppSettings.isValidIpAddress(":::"))
        assertFalse(com.eliyardo.omnia.settings.AppSettings.isValidIpAddress("1:2"))
        assertFalse(com.eliyardo.omnia.settings.AppSettings.isValidIpAddress("..."))
        assertFalse(com.eliyardo.omnia.settings.AppSettings.isValidIpAddress("999.1.1.1"))
    }

    @Test
    fun hostnameDohAndDot_blockConnectWhenEndpointRouteGuardRejectsUnroutedIp() {
        val guardCalls = mutableListOf<Pair<String, String>>()
        var allowConnect = false
        var tlsCalled = 0
        val transport = FakeTransport(
            udpHandler = { _, _, q -> buildAResponse(q, "9.9.9.9") },
            tlsHandler = { _, _, _, _, written ->
                tlsCalled++
                val hdr = "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\n"
                val q = DnsWireCodec.buildQuery("example.com", DnsWireCodec.TYPE_A, txId = 0x7777)
                if (written.isNotEmpty() && written[0] == 'P'.code.toByte()) {
                    val body = buildAResponse(q, "203.0.113.55")
                    (hdr + "Content-Length: ${body.size}\r\n\r\n").toByteArray(Charsets.US_ASCII) + body
                } else {
                    val qLen = ((written[0].toInt() and 0xFF) shl 8) or (written[1].toInt() and 0xFF)
                    val rawQ = written.copyOfRange(2, 2 + qLen)
                    frameTcpQuery(buildAResponse(rawQ, "203.0.113.56"))
                }
            }
        )

        val dohCfg = DnsConfig(
            protocol = DnsProtocol.DOH,
            primary = DnsEndpoint.parse("https://dns.quad9.net/dns-query", DnsProtocol.DOH)!!
        )
        val dohResolver = TunnelDnsResolver(
            config = dohCfg,
            transport = transport,
            endpointRouteGuard = { host, ip ->
                guardCalls.add(host to ip)
                allowConnect
            }
        )
        dohResolver.updateServerPushedDns(listOf("10.8.0.1"))

        // Guard returns false -> DoH must NOT invoke TLS transport
        dohResolver.warmBootstrap()
        assertEquals(listOf("dns.quad9.net" to "9.9.9.9"), guardCalls)
        assertNull(dohResolver.resolveDomain("example.com"))
        assertEquals("Unrouted DoH IP must never open a TLS socket", 0, tlsCalled)

        // Once route is installed, guard returns true -> DoH succeeds
        allowConnect = true
        assertEquals("203.0.113.55", dohResolver.resolveDomain("example.com"))
        assertEquals(1, tlsCalled)

        // Also verify DoT obeys the guard
        allowConnect = false
        tlsCalled = 0
        val dotCfg = DnsConfig(
            protocol = DnsProtocol.DOT,
            primary = DnsEndpoint.parse("dot://dns.quad9.net", DnsProtocol.DOT)!!
        )
        val dotResolver = TunnelDnsResolver(
            config = dotCfg,
            transport = transport,
            endpointRouteGuard = { _, _ -> allowConnect }
        )
        dotResolver.updateServerPushedDns(listOf("10.8.0.1"))
        assertNull(dotResolver.resolveDomain("example.com"))
        assertEquals("Unrouted DoT IP must never open a TLS socket", 0, tlsCalled)
        allowConnect = true
        assertEquals("203.0.113.56", dotResolver.resolveDomain("example.com"))
        assertEquals(1, tlsCalled)
    }
}
