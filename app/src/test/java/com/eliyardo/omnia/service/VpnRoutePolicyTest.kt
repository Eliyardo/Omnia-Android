package com.eliyardo.omnia.service

import com.eliyardo.omnia.settings.AppSettings
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class VpnRoutePolicyTest {

    @Test
    fun splitRoutesWithoutDnsOrRedirectGateway_routesFallbackDnsIntoTunnel() {
        val plan = VpnRoutePolicy.computePlan(
            assignedIp = "10.8.0.2",
            prefix = 24,
            assignedIpv6 = null,
            ipv6Prefix = 0,
            ipv6Enabled = false,
            pushedDns = emptyList(),
            pushedRoutes = listOf("10.20.0.0/16"),
            rerouteGwIpv4 = false,
            excludedRoutes = emptyList(),
            bypassLanTun = false,
            localSubnets = emptyList(),
            customDnsInterceptActive = false,
            splitTunnelEnabled = false,
            splitTunnelMode = AppSettings.SPLIT_TUNNEL_ALLOWLIST,
            splitTunnelApps = emptySet(),
            appPackageName = "com.eliyardo.omnia"
        )

        assertTrue(plan.usedFallbackDns)
        assertEquals(listOf("8.8.8.8", "8.8.4.4"), plan.dnsServers)
        assertTrue(plan.routes.contains(VpnRoutePolicy.RouteEntry("8.8.8.8", 32)))
        assertTrue(plan.routes.contains(VpnRoutePolicy.RouteEntry("8.8.4.4", 32)))
        assertFalse(plan.routes.contains(VpnRoutePolicy.RouteEntry("0.0.0.0", 0)))
        assertTrue(plan.isIpv6Blackhole)
        assertTrue(plan.routes.contains(VpnRoutePolicy.RouteEntry("::", 0)))
    }

    @Test
    fun customDnsIntercept_addsInterceptIpRouteAndSelfRoutesAllowlist() {
        val plan = VpnRoutePolicy.computePlan(
            assignedIp = "10.8.0.2",
            prefix = 24,
            assignedIpv6 = "fd00:1::2",
            ipv6Prefix = 64,
            ipv6Enabled = true,
            pushedDns = listOf("10.8.0.1"),
            pushedRoutes = emptyList(),
            rerouteGwIpv4 = true,
            excludedRoutes = emptyList(),
            bypassLanTun = true,
            localSubnets = listOf("192.168.1.0/24"),
            customDnsInterceptActive = true,
            splitTunnelEnabled = true,
            splitTunnelMode = AppSettings.SPLIT_TUNNEL_ALLOWLIST,
            splitTunnelApps = setOf("com.example.browser"),
            appPackageName = "com.eliyardo.omnia"
        )

        assertFalse(plan.usedFallbackDns)
        assertFalse(plan.isIpv6Blackhole)
        assertEquals(listOf(VpnRoutePolicy.TUN_DNS_INTERCEPT_IP), plan.dnsServers)
        assertTrue(plan.routes.contains(VpnRoutePolicy.RouteEntry(VpnRoutePolicy.TUN_DNS_INTERCEPT_IP, 32)))
        assertTrue(plan.routes.contains(VpnRoutePolicy.RouteEntry("0.0.0.0", 0)))
        assertTrue(plan.excludedRoutes.contains(VpnRoutePolicy.RouteEntry("192.168.1.0", 24)))
        assertTrue(plan.allowedPackages.contains("com.eliyardo.omnia"))
        assertTrue(plan.allowedPackages.contains("com.example.browser"))
    }

    @Test
    fun customDnsIntercept_ignoresSelfBypassInBypassMode() {
        val plan = VpnRoutePolicy.computePlan(
            assignedIp = "10.8.0.2",
            prefix = 24,
            assignedIpv6 = null,
            ipv6Prefix = 0,
            ipv6Enabled = false,
            pushedDns = listOf("10.8.0.1"),
            pushedRoutes = emptyList(),
            rerouteGwIpv4 = true,
            excludedRoutes = emptyList(),
            bypassLanTun = true,
            localSubnets = emptyList(),
            customDnsInterceptActive = true,
            splitTunnelEnabled = true,
            splitTunnelMode = AppSettings.SPLIT_TUNNEL_BYPASS,
            splitTunnelApps = setOf("com.eliyardo.omnia", "com.example.local"),
            appPackageName = "com.eliyardo.omnia"
        )

        assertFalse(plan.disallowedPackages.contains("com.eliyardo.omnia"))
        assertTrue(plan.disallowedPackages.contains("com.example.local"))
        assertTrue(plan.excludedRoutes.contains(VpnRoutePolicy.RouteEntry("169.254.0.0", 16)))
    }

    @Test
    fun splitRoutes_addHostRoutesForPushedDnsAndCustomUpstreams() {
        val pushedPlan = VpnRoutePolicy.computePlan(
            assignedIp = "10.8.0.2",
            prefix = 24,
            assignedIpv6 = null,
            ipv6Prefix = 0,
            ipv6Enabled = false,
            pushedDns = listOf("10.9.0.1", "2620:fe::fe"),
            pushedRoutes = listOf("10.20.0.0/16"),
            rerouteGwIpv4 = false,
            excludedRoutes = emptyList(),
            bypassLanTun = false,
            localSubnets = emptyList(),
            customDnsInterceptActive = false,
            splitTunnelEnabled = false,
            splitTunnelMode = AppSettings.SPLIT_TUNNEL_ALLOWLIST,
            splitTunnelApps = emptySet(),
            appPackageName = "com.eliyardo.omnia"
        )
        // IPv6 DNS filtered while IPv6 is blackholed; IPv4 pushed DNS gets /32 host route
        assertEquals(listOf("10.9.0.1"), pushedPlan.dnsServers)
        assertTrue(pushedPlan.routes.contains(VpnRoutePolicy.RouteEntry("10.9.0.1", 32)))
        assertFalse(pushedPlan.routes.contains(VpnRoutePolicy.RouteEntry("2620:fe::fe", 128)))

        val customPlan = VpnRoutePolicy.computePlan(
            assignedIp = "10.8.0.2",
            prefix = 24,
            assignedIpv6 = null,
            ipv6Prefix = 0,
            ipv6Enabled = false,
            pushedDns = listOf("10.9.0.1"),
            pushedRoutes = listOf("10.20.0.0/16"),
            rerouteGwIpv4 = false,
            excludedRoutes = emptyList(),
            bypassLanTun = false,
            localSubnets = emptyList(),
            customDnsInterceptActive = true,
            customDnsUpstreamIps = listOf("9.9.9.9", "149.112.112.112"),
            splitTunnelEnabled = false,
            splitTunnelMode = AppSettings.SPLIT_TUNNEL_ALLOWLIST,
            splitTunnelApps = emptySet(),
            appPackageName = "com.eliyardo.omnia"
        )
        assertEquals(listOf(VpnRoutePolicy.TUN_DNS_INTERCEPT_IP), customPlan.dnsServers)
        assertTrue(customPlan.routes.contains(VpnRoutePolicy.RouteEntry(VpnRoutePolicy.TUN_DNS_INTERCEPT_IP, 32)))
        assertTrue(customPlan.routes.contains(VpnRoutePolicy.RouteEntry("9.9.9.9", 32)))
        assertTrue(customPlan.routes.contains(VpnRoutePolicy.RouteEntry("149.112.112.112", 32)))
        assertTrue(customPlan.routes.contains(VpnRoutePolicy.RouteEntry("10.9.0.1", 32)))
    }

    @Test
    fun invalidPushedDns_triggersFallbackAndUnsafeExcludedRoutesAreRejected() {
        val fallbackPlan = VpnRoutePolicy.computePlan(
            assignedIp = "10.8.0.2",
            prefix = 24,
            assignedIpv6 = null,
            ipv6Prefix = 0,
            ipv6Enabled = false,
            pushedDns = listOf("not-an-ip", "999.999.1.1"),
            pushedRoutes = emptyList(),
            rerouteGwIpv4 = false,
            excludedRoutes = emptyList(),
            bypassLanTun = false,
            localSubnets = emptyList(),
            customDnsInterceptActive = false,
            splitTunnelEnabled = false,
            splitTunnelMode = AppSettings.SPLIT_TUNNEL_ALLOWLIST,
            splitTunnelApps = emptySet(),
            appPackageName = "com.eliyardo.omnia"
        )
        assertTrue(fallbackPlan.usedFallbackDns)
        assertEquals(listOf("8.8.8.8", "8.8.4.4"), fallbackPlan.dnsServers)
        assertTrue(fallbackPlan.routes.contains(VpnRoutePolicy.RouteEntry("8.8.8.8", 32)))
        assertTrue(fallbackPlan.routes.contains(VpnRoutePolicy.RouteEntry("8.8.4.4", 32)))

        val plan = VpnRoutePolicy.computePlan(
            assignedIp = "10.8.0.2",
            prefix = 24,
            assignedIpv6 = null,
            ipv6Prefix = 0,
            ipv6Enabled = false,
            pushedDns = emptyList(),
            pushedRoutes = emptyList(),
            rerouteGwIpv4 = false,
            excludedRoutes = listOf(
                "0.0.0.0/0",
                "::/0",
                "10.0.0.1/33",
                "2001:db8::/64",
                "${VpnRoutePolicy.TUN_DNS_INTERCEPT_IP}/32",
                "9.9.9.9/32",
                "192.168.10.0/24"
            ),
            bypassLanTun = false,
            localSubnets = emptyList(),
            customDnsInterceptActive = true,
            customDnsUpstreamIps = listOf("9.9.9.9"),
            splitTunnelEnabled = false,
            splitTunnelMode = AppSettings.SPLIT_TUNNEL_ALLOWLIST,
            splitTunnelApps = emptySet(),
            appPackageName = "com.eliyardo.omnia"
        )

        assertFalse(plan.excludedRoutes.any { it.prefix == 0 })
        assertFalse(plan.excludedRoutes.any { it.prefix > 32 && !it.address.contains(':') })
        assertFalse(plan.excludedRoutes.any { it.address.contains(':') })
        assertFalse(plan.excludedRoutes.any { it.address == VpnRoutePolicy.TUN_DNS_INTERCEPT_IP })
        assertFalse(plan.excludedRoutes.any { it.address == "9.9.9.9" })
        assertTrue(plan.excludedRoutes.contains(VpnRoutePolicy.RouteEntry("192.168.10.0", 24)))
    }

    @Test
    fun splitRoutes_withHostnameDoh_guardsUnroutedIpAndPinsResolvedHostIp() {
        val initialPlan = VpnRoutePolicy.computePlan(
            assignedIp = "10.8.0.2",
            prefix = 24,
            assignedIpv6 = null,
            ipv6Prefix = 0,
            ipv6Enabled = false,
            pushedDns = listOf("10.8.0.1"),
            pushedRoutes = listOf("10.20.0.0/16"),
            rerouteGwIpv4 = false,
            excludedRoutes = emptyList(),
            bypassLanTun = false,
            localSubnets = emptyList(),
            customDnsInterceptActive = true,
            customDnsUpstreamIps = emptyList(),
            resolvedCustomDnsHostIps = emptyList(),
            splitTunnelEnabled = false,
            splitTunnelMode = AppSettings.SPLIT_TUNNEL_ALLOWLIST,
            splitTunnelApps = emptySet(),
            appPackageName = "com.eliyardo.omnia"
        )
        // Before resolving dns.quad9.net -> 9.9.9.9, 9.9.9.9 is NOT covered by split routes
        assertFalse(VpnRoutePolicy.isIpv4CoveredByRoutes("9.9.9.9", initialPlan.routes, initialPlan.excludedRoutes))
        assertTrue(VpnRoutePolicy.isIpv4CoveredByRoutes("10.20.1.5", initialPlan.routes, initialPlan.excludedRoutes))

        // After resolving and rebuilding with resolvedCustomDnsHostIps, /32 is added and protected from exclusions
        val rebuiltPlan = VpnRoutePolicy.computePlan(
            assignedIp = "10.8.0.2",
            prefix = 24,
            assignedIpv6 = null,
            ipv6Prefix = 0,
            ipv6Enabled = false,
            pushedDns = listOf("10.8.0.1"),
            pushedRoutes = listOf("10.20.0.0/16"),
            rerouteGwIpv4 = false,
            excludedRoutes = listOf("9.9.9.9/32"),
            bypassLanTun = false,
            localSubnets = emptyList(),
            customDnsInterceptActive = true,
            customDnsUpstreamIps = emptyList(),
            resolvedCustomDnsHostIps = listOf("9.9.9.9"),
            splitTunnelEnabled = false,
            splitTunnelMode = AppSettings.SPLIT_TUNNEL_ALLOWLIST,
            splitTunnelApps = emptySet(),
            appPackageName = "com.eliyardo.omnia"
        )
        assertTrue(rebuiltPlan.routes.contains(VpnRoutePolicy.RouteEntry("9.9.9.9", 32)))
        assertFalse(rebuiltPlan.excludedRoutes.any { it.address == "9.9.9.9" })
        assertTrue(VpnRoutePolicy.isIpv4CoveredByRoutes("9.9.9.9", rebuiltPlan.routes, rebuiltPlan.excludedRoutes))

        // Excluded route with equal or more specific prefix must fail the coverage check
        assertFalse(
            VpnRoutePolicy.isIpv4CoveredByRoutes(
                "192.168.1.5",
                listOf(VpnRoutePolicy.RouteEntry("0.0.0.0", 0)),
                listOf(VpnRoutePolicy.RouteEntry("192.168.1.0", 24))
            )
        )
    }
}
