package com.eliyardo.omnia.dns

import com.eliyardo.omnia.proxy.Socks5Server
import com.eliyardo.omnia.settings.AppSettings
import com.eliyardo.omnia.tunnel.TunnelEngine
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream

class DnsPolicyTest {

    @Test
    fun testServerPushedDnsIsDefault() {
        val defaultResolution = AppSettings.resolveDnsIps(AppSettings.DNS_PROVIDER_SERVER, "", "")
        assertNull("Default DNS provider should be server-pushed (null)", defaultResolution)

        val defaultConfig = AppSettings.resolveCustomDnsConfig(
            provider = AppSettings.DNS_PROVIDER_SERVER,
            protocolId = "doh",
            customPrimary = "https://dns.quad9.net/dns-query",
            customSecondary = "",
            bootstrapProtocolId = "udp",
            bootstrapRaw = ""
        )
        assertNull("Config default must ignore custom fields and return null", defaultConfig)
    }

    @Test
    fun testCustomDnsResolutionValidIps() {
        val custom = AppSettings.resolveDnsIps(AppSettings.DNS_PROVIDER_CUSTOM, "10.0.0.53", "10.0.0.54")
        assertNotNull(custom)
        assertEquals("10.0.0.53", custom!!.first)
        assertEquals("10.0.0.54", custom.second)
    }

    @Test
    fun testCustomDnsWithBlankValuesReturnsNull() {
        val custom = AppSettings.resolveDnsIps(AppSettings.DNS_PROVIDER_CUSTOM, "", "")
        assertNull(custom)
    }

    @Test
    fun testCustomDnsWhitespaceTrimming() {
        val custom = AppSettings.resolveDnsIps(AppSettings.DNS_PROVIDER_CUSTOM, "  192.168.1.1  ", "  192.168.1.254\n")
        assertNotNull(custom)
        assertEquals("192.168.1.1", custom!!.first)
        assertEquals("192.168.1.254", custom.second)
    }

    @Test
    fun testSocks5RemoteDnsPreservesDomainVerbatim() {
        // RFC 1928: SOCKS5 CONNECT with ATYP = 0x03 (Domain name)
        val domain = "leak-test.dnsleaktest.com"
        val domainBytes = domain.toByteArray(Charsets.US_ASCII)

        val stream = ByteArrayOutputStream().apply {
            write(byteArrayOf(0x05, 0x01, 0x00, 0x03)) // VER=5, CMD=CONNECT, RSV=0, ATYP=DOMAIN
            write(domainBytes.size)
            write(domainBytes)
            write(byteArrayOf(0x01, 0xBB.toByte())) // Port 443
        }

        val engine = TunnelEngine()
        val server = Socks5Server(tunnelEngine = engine, remoteDns = true)
        val req = server.readRequest(ByteArrayInputStream(stream.toByteArray()))

        assertNotNull("Request should be parsed by production Socks5Server", req)
        assertEquals("leak-test.dnsleaktest.com", req!!.destAddress)
        assertEquals(443, req.destPort)
        assertEquals(0x03.toByte(), req.addressType)
    }

    @Test
    fun testCustomDnsConfigRejectsDomainForPlainUdpAndTcp() {
        assertNull(
            AppSettings.resolveCustomDnsConfig(
                provider = AppSettings.DNS_PROVIDER_CUSTOM,
                customPrimary = "udp://dns.google",
                customSecondary = ""
            )
        )
        assertNull(
            AppSettings.resolveCustomDnsConfig(
                provider = AppSettings.DNS_PROVIDER_CUSTOM,
                customPrimary = "tcp://one.one.one.one",
                customSecondary = ""
            )
        )
        val bareDomain = AppSettings.resolveCustomDnsConfig(
            provider = AppSettings.DNS_PROVIDER_CUSTOM,
            customPrimary = "dns.google",
            customSecondary = ""
        )
        assertNotNull(bareDomain)
        assertEquals(DnsProtocol.DOT, bareDomain!!.primary.protocol)
    }

    @Test
    fun testCustomDnsConfigAutoDetectsMixedProtocols() {
        val cfg = AppSettings.resolveCustomDnsConfig(
            provider = AppSettings.DNS_PROVIDER_CUSTOM,
            customPrimary = "https://dns.quad9.net/dns-query",
            customSecondary = "1.1.1.1",
            bootstrapRaw = "tcp://9.9.9.9"
        )
        assertNotNull(cfg)
        assertEquals(DnsProtocol.DOH, cfg!!.primary.protocol)
        assertEquals(DnsProtocol.UDP, cfg.secondary!!.protocol)
        assertEquals(DnsProtocol.TCP, cfg.bootstrapEndpoint!!.protocol)
        assertEquals("9.9.9.9", cfg.bootstrapEndpoint!!.host)
        assertEquals(53, cfg.bootstrapEndpoint!!.port)
    }

    @Test
    fun testCustomDnsConfigDropsInvalidSecondaryAndBootstrap() {
        val cfg = AppSettings.resolveCustomDnsConfig(
            provider = AppSettings.DNS_PROVIDER_CUSTOM,
            protocolId = "doh",
            customPrimary = "https://dns.quad9.net/dns-query",
            customSecondary = "not a valid host",
            bootstrapProtocolId = "udp",
            bootstrapRaw = "dns.google" // invalid: bootstrap must be IP literal
        )
        assertNotNull(cfg)
        assertEquals("dns.quad9.net", cfg!!.primary.host)
        assertNull("Invalid secondary must be ignored", cfg.secondary)
        assertNull("Non-IP bootstrap must be ignored to prevent DNS leaks", cfg.bootstrapEndpoint)
    }
}
