package com.eliyardo.omnia.dns

import com.eliyardo.omnia.settings.AppSettings
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class DnsEndpointTest {

    @Test
    fun parsePlainUdp_defaultAndCustomPorts() {
        val def = DnsEndpoint.parse("1.1.1.1", DnsProtocol.UDP)
        assertNotNull(def)
        assertEquals("1.1.1.1", def!!.host)
        assertEquals(53, def.port)
        assertTrue(def.isIpLiteral)

        val custom = DnsEndpoint.parse("9.9.9.9:5353", DnsProtocol.UDP)
        assertNotNull(custom)
        assertEquals("9.9.9.9", custom!!.host)
        assertEquals(5353, custom.port)

        val scheme = DnsEndpoint.parse("udp://8.8.8.8:5300", DnsProtocol.UDP)
        assertNotNull(scheme)
        assertEquals("8.8.8.8", scheme!!.host)
        assertEquals(5300, scheme.port)
    }

    @Test
    fun parsePlainTcp_rejectsDomainsAndAcceptsIpv6() {
        assertNull(DnsEndpoint.parse("dns.google", DnsProtocol.TCP))
        assertNull(DnsEndpoint.parse("https://1.1.1.1", DnsProtocol.TCP))

        val v6Default = DnsEndpoint.parse("2606:4700:4700::1111", DnsProtocol.TCP)
        assertNotNull(v6Default)
        assertEquals("2606:4700:4700::1111", v6Default!!.host)
        assertEquals(53, v6Default.port)
        assertTrue(v6Default.isIpLiteral)

        val v6Custom = DnsEndpoint.parse("[2606:4700:4700::1111]:5353", DnsProtocol.TCP)
        assertNotNull(v6Custom)
        assertEquals("2606:4700:4700::1111", v6Custom!!.host)
        assertEquals(5353, v6Custom.port)
    }

    @Test
    fun parseDoh_supportsDomainIpPortAndPath() {
        val domain = DnsEndpoint.parse("dns.quad9.net", DnsProtocol.DOH)
        assertNotNull(domain)
        assertEquals("dns.quad9.net", domain!!.host)
        assertEquals(443, domain.port)
        assertEquals("/dns-query", domain.path)
        assertFalse(domain.isIpLiteral)

        val full = DnsEndpoint.parse("https://dns.example.com:8443/custom/doh", DnsProtocol.DOH)
        assertNotNull(full)
        assertEquals("dns.example.com", full!!.host)
        assertEquals(8443, full.port)
        assertEquals("/custom/doh", full.path)
        assertFalse(full.isIpLiteral)

        val ipDoh = DnsEndpoint.parse("1.1.1.1:443", DnsProtocol.DOH)
        assertNotNull(ipDoh)
        assertTrue(ipDoh!!.isIpLiteral)
        assertEquals(443, ipDoh.port)
        assertEquals("/dns-query", ipDoh.path)
    }

    @Test
    fun parseDot_supportsDomainIpAndScheme() {
        val domain = DnsEndpoint.parse("tls://dns.quad9.net", DnsProtocol.DOT)
        assertNotNull(domain)
        assertEquals("dns.quad9.net", domain!!.host)
        assertEquals(853, domain.port)
        assertFalse(domain.isIpLiteral)

        val customPort = DnsEndpoint.parse("one.one.one.one:8853", DnsProtocol.DOT)
        assertNotNull(customPort)
        assertEquals(8853, customPort!!.port)

        val ipDot = DnsEndpoint.parse("9.9.9.9", DnsProtocol.DOT)
        assertNotNull(ipDot)
        assertTrue(ipDot!!.isIpLiteral)
        assertEquals(853, ipDot.port)

        assertNull(DnsEndpoint.parse("tls://dns.quad9.net/dns-query", DnsProtocol.DOT))
    }

    @Test
    fun parse_rejectsInvalidInputs() {
        assertNull(DnsEndpoint.parse("", DnsProtocol.UDP))
        assertNull(DnsEndpoint.parse("1.1.1.1:0", DnsProtocol.UDP))
        assertNull(DnsEndpoint.parse("1.1.1.1:70000", DnsProtocol.UDP))
        assertNull(DnsEndpoint.parse("1.1.1.1 53", DnsProtocol.UDP))
        assertNull(DnsEndpoint.parse("ftp://1.1.1.1", DnsProtocol.DOH))
    }

    @Test
    fun resolveCustomDnsConfig_handlesBootstrapCorrectly() {
        assertNull(
            AppSettings.resolveCustomDnsConfig(
                AppSettings.DNS_PROVIDER_SERVER, "doh", "dns.quad9.net", "", "udp", ""
            )
        )

        val cfg = AppSettings.resolveCustomDnsConfig(
            AppSettings.DNS_PROVIDER_CUSTOM, "doh", "dns.quad9.net", "9.9.9.9", "tcp", "tcp://1.1.1.1:5353"
        )
        assertNotNull(cfg)
        assertTrue(cfg!!.requiresBootstrap)
        assertEquals(DnsProtocol.TCP, cfg.bootstrapProtocol)
        assertEquals("1.1.1.1", cfg.bootstrapEndpoint!!.host)
        assertEquals(5353, cfg.bootstrapEndpoint!!.port)

        // Blank bootstrap defaults to null (meaning server-pushed DNS inside tunnel)
        val noBoot = AppSettings.resolveCustomDnsConfig(
            AppSettings.DNS_PROVIDER_CUSTOM, "dot", "dns.quad9.net", "", "udp", ""
        )
        assertNotNull(noBoot)
        assertTrue(noBoot!!.requiresBootstrap)
        assertNull(noBoot.bootstrapEndpoint)
    }

    @Test
    fun parseAuto_detectsProtocolFromSyntax() {
        val udpIp = DnsEndpoint.parseAuto("1.1.1.1")
        assertNotNull(udpIp)
        assertEquals(DnsProtocol.UDP, udpIp!!.protocol)
        assertEquals(53, udpIp.port)

        val udpIpPort = DnsEndpoint.parseAuto("9.9.9.9:5353")
        assertNotNull(udpIpPort)
        assertEquals(DnsProtocol.UDP, udpIpPort!!.protocol)
        assertEquals(5353, udpIpPort.port)

        val tcp = DnsEndpoint.parseAuto("tcp://1.1.1.1:5353")
        assertNotNull(tcp)
        assertEquals(DnsProtocol.TCP, tcp!!.protocol)
        assertEquals(5353, tcp.port)
        assertNull(DnsEndpoint.parseAuto("tcp://dns.google"))

        val dotDomain = DnsEndpoint.parseAuto("dns.quad9.net")
        assertNotNull(dotDomain)
        assertEquals(DnsProtocol.DOT, dotDomain!!.protocol)
        assertEquals(853, dotDomain.port)

        val dotScheme = DnsEndpoint.parseAuto("dot://one.one.one.one:8853")
        assertNotNull(dotScheme)
        assertEquals(DnsProtocol.DOT, dotScheme!!.protocol)
        assertEquals(8853, dotScheme.port)

        val doh = DnsEndpoint.parseAuto("https://dns.quad9.net/dns-query")
        assertNotNull(doh)
        assertEquals(DnsProtocol.DOH, doh!!.protocol)
        assertEquals(443, doh.port)
        assertEquals("/dns-query", doh.path)
    }

    @Test
    fun parseBootstrapAuto_acceptsOnlyUdpAndTcpIps() {
        val udpBoot = DnsEndpoint.parseBootstrapAuto("1.1.1.1:5353")
        assertNotNull(udpBoot)
        assertEquals(DnsProtocol.UDP, udpBoot!!.protocol)
        assertEquals(5353, udpBoot.port)

        val tcpBoot = DnsEndpoint.parseBootstrapAuto("tcp://9.9.9.9")
        assertNotNull(tcpBoot)
        assertEquals(DnsProtocol.TCP, tcpBoot!!.protocol)
        assertEquals(53, tcpBoot.port)

        assertNull(DnsEndpoint.parseBootstrapAuto("dns.google"))
        assertNull(DnsEndpoint.parseBootstrapAuto("https://1.1.1.1/dns-query"))
        assertNull(DnsEndpoint.parseBootstrapAuto("dot://1.1.1.1"))
    }

    @Test
    fun parse_supportsPunycodeTldAndRejectsFragments() {
        val idn = DnsEndpoint.parseAuto("tls://dns.xn--p1ai")
        assertNotNull(idn)
        assertEquals(DnsProtocol.DOT, idn!!.protocol)
        assertEquals("dns.xn--p1ai", idn.host)

        val dohQuery = DnsEndpoint.parseAuto("https://dns.quad9.net?dns=AAAB")
        assertNotNull(dohQuery)
        assertEquals("/dns-query?dns=AAAB", dohQuery!!.path)

        assertNull(DnsEndpoint.parseAuto("https://dns.quad9.net/dns-query#frag"))
        assertNull(DnsEndpoint.parseAuto("dot://dns.quad9.net#frag"))
    }
}
