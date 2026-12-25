package com.eliyardo.omnia.service

import com.eliyardo.omnia.settings.AppSettings

/**
 * Pure, unit-testable routing, DNS, IPv6 leak-protection, and split-tunnel planner
 * for Android `VpnService.Builder`.
 */
object VpnRoutePolicy {
    const val TUN_DNS_INTERCEPT_IP = "198.18.0.53"
    const val FALLBACK_DNS_IP = "8.8.8.8"
    const val FALLBACK_DNS_SECONDARY_IP = "8.8.4.4"
    const val BLACKHOLE_IPV6 = "fd00::1"

    data class RouteEntry(val address: String, val prefix: Int)

    data class Plan(
        val ipv4Address: String,
        val ipv4Prefix: Int,
        val ipv6Address: String,
        val ipv6Prefix: Int,
        val isIpv6Blackhole: Boolean,
        val routes: List<RouteEntry>,
        val excludedRoutes: List<RouteEntry>,
        val dnsServers: List<String>,
        val usedFallbackDns: Boolean,
        val allowedPackages: Set<String>,
        val disallowedPackages: Set<String>
    )

    fun computePlan(
        assignedIp: String,
        prefix: Int,
        assignedIpv6: String?,
        ipv6Prefix: Int,
        ipv6Enabled: Boolean,
        pushedDns: List<String>,
        pushedRoutes: List<String>,
        rerouteGwIpv4: Boolean,
        excludedRoutes: List<String>,
        bypassLanTun: Boolean,
        localSubnets: List<String>,
        customDnsInterceptActive: Boolean,
        splitTunnelEnabled: Boolean,
        splitTunnelMode: String,
        splitTunnelApps: Set<String>,
        appPackageName: String,
        customDnsUpstreamIps: List<String> = emptyList(),
        resolvedCustomDnsHostIps: List<String> = emptyList(),
        rerouteGwIpv6: Boolean = false
    ): Plan {
        val actualIp = assignedIp.ifEmpty { "10.8.0.2" }
        val actualPrefix = if (prefix in 1..32) prefix else 24

        val usePushedIpv6 = ipv6Enabled && !assignedIpv6.isNullOrBlank()
        val actualV6 = if (usePushedIpv6) assignedIpv6!! else BLACKHOLE_IPV6
        val actualV6Prefix = if (usePushedIpv6) (if (ipv6Prefix in 1..128) ipv6Prefix else 64) else 128
        val isIpv6Blackhole = !usePushedIpv6

        val routes = linkedSetOf<RouteEntry>()
        val hasPushedV6Route = pushedRoutes.any { it.contains(':') }
        if (isIpv6Blackhole || rerouteGwIpv6 || !hasPushedV6Route) {
            routes.add(RouteEntry("::", 0))
        }

        for (r in pushedRoutes) {
            parseCidr(r)?.let { routes.add(it) }
        }
        if (rerouteGwIpv4 || pushedRoutes.isEmpty()) {
            routes.add(RouteEntry("0.0.0.0", 0))
        }

        val excluded = linkedSetOf<RouteEntry>()
        val protectedDnsIps = if (customDnsInterceptActive) {
            buildSet {
                add(TUN_DNS_INTERCEPT_IP)
                addAll(customDnsUpstreamIps.map { it.trim() }.filter { it.isNotEmpty() })
                addAll(resolvedCustomDnsHostIps.map { it.trim() }.filter { it.isNotEmpty() })
            }
        } else emptySet()
        for (ex in excludedRoutes) {
            val parsed = parseCidr(ex) ?: continue
            // Never let server-pushed exclusions punch out default routes or active DNS intercept/upstream routes
            if (parsed.prefix == 0) continue
            if (isIpv6Blackhole && parsed.address.contains(':')) continue
            if (parsed.address in protectedDnsIps) continue
            excluded.add(parsed)
        }
        if (bypassLanTun) {
            val lanList = localSubnets.toMutableList()
            if (lanList.none { !it.contains(':') }) lanList.add("169.254.0.0/16")
            if (lanList.none { it.contains(':') }) lanList.add("fe80::/10")
            for (ex in lanList) {
                val parsed = parseCidr(ex) ?: continue
                if (parsed.prefix == 0) continue
                excluded.add(parsed)
            }
        }

        val dnsServers = mutableListOf<String>()
        var usedFallbackDns = false
        val hostDnsRoutes = linkedSetOf<String>()

        if (customDnsInterceptActive) {
            dnsServers.add(TUN_DNS_INTERCEPT_IP)
            hostDnsRoutes.add(TUN_DNS_INTERCEPT_IP)
            // Route every custom DNS upstream/bootstrap/resolved-host IP literal (and pushed bootstrap DNS) into tun0
            hostDnsRoutes.addAll(customDnsUpstreamIps)
            hostDnsRoutes.addAll(resolvedCustomDnsHostIps)
            hostDnsRoutes.addAll(pushedDns)
        } else if (pushedDns.isNotEmpty()) {
            // Validate every server-pushed DNS entry before suppressing fallback DNS
            val usablePushed = pushedDns.map { it.trim() }.filter { ip ->
                ip.isNotEmpty() && AppSettings.isValidIpAddress(ip) && (!isIpv6Blackhole || !ip.contains(':'))
            }
            dnsServers.addAll(usablePushed)
            hostDnsRoutes.addAll(usablePushed)
        }

        if (dnsServers.isEmpty()) {
            dnsServers.add(FALLBACK_DNS_IP)
            dnsServers.add(FALLBACK_DNS_SECONDARY_IP)
            hostDnsRoutes.add(FALLBACK_DNS_IP)
            hostDnsRoutes.add(FALLBACK_DNS_SECONDARY_IP)
            usedFallbackDns = true
        }

        for (rawIp in hostDnsRoutes) {
            val ip = rawIp.trim()
            if (ip.isEmpty() || !AppSettings.isValidIpAddress(ip)) continue
            if (ip.contains(':')) {
                if (!isIpv6Blackhole) routes.add(RouteEntry(ip, 128))
            } else {
                routes.add(RouteEntry(ip, 32))
            }
        }

        val allowed = mutableSetOf<String>()
        val disallowed = mutableSetOf<String>()
        if (splitTunnelEnabled && splitTunnelApps.isNotEmpty()) {
            if (splitTunnelMode == AppSettings.SPLIT_TUNNEL_ALLOWLIST) {
                allowed.addAll(splitTunnelApps)
                if (customDnsInterceptActive) {
                    allowed.add(appPackageName)
                }
            } else {
                for (pkg in splitTunnelApps) {
                    if (customDnsInterceptActive && pkg == appPackageName) continue
                    disallowed.add(pkg)
                }
            }
        }

        return Plan(
            ipv4Address = actualIp,
            ipv4Prefix = actualPrefix,
            ipv6Address = actualV6,
            ipv6Prefix = actualV6Prefix,
            isIpv6Blackhole = isIpv6Blackhole,
            routes = routes.toList(),
            excludedRoutes = excluded.toList(),
            dnsServers = dnsServers,
            usedFallbackDns = usedFallbackDns,
            allowedPackages = allowed,
            disallowedPackages = disallowed
        )
    }

    /**
     * Returns true iff [ip] is a valid IPv4 literal covered by a route in [routes]
     * that is strictly more specific than any matching entry in [excludedRoutes].
     */
    fun isIpv4CoveredByRoutes(
        ip: String,
        routes: List<RouteEntry>,
        excludedRoutes: List<RouteEntry> = emptyList()
    ): Boolean {
        val target = parseIpv4ToLong(ip) ?: return false
        var bestInclude = -1
        for (entry in routes) {
            if (entry.address.contains(':') || entry.prefix !in 0..32) continue
            val network = parseIpv4ToLong(entry.address) ?: continue
            if (ipv4MatchesPrefix(target, network, entry.prefix) && entry.prefix > bestInclude) {
                bestInclude = entry.prefix
            }
        }
        if (bestInclude < 0) return false
        var bestExclude = -1
        for (entry in excludedRoutes) {
            if (entry.address.contains(':') || entry.prefix !in 0..32) continue
            val network = parseIpv4ToLong(entry.address) ?: continue
            if (ipv4MatchesPrefix(target, network, entry.prefix) && entry.prefix > bestExclude) {
                bestExclude = entry.prefix
            }
        }
        return bestInclude > bestExclude
    }

    private fun parseIpv4ToLong(ip: String): Long? {
        val trimmed = ip.trim()
        val parts = trimmed.split('.')
        if (parts.size != 4) return null
        var result = 0L
        for (p in parts) {
            if (p.isEmpty() || p.length > 3 || !p.all { it in '0'..'9' }) return null
            val v = p.toIntOrNull() ?: return null
            if (v !in 0..255) return null
            result = (result shl 8) or v.toLong()
        }
        return result
    }

    private fun ipv4MatchesPrefix(ip: Long, network: Long, prefix: Int): Boolean {
        if (prefix == 0) return true
        val mask = (0xFFFFFFFFL shl (32 - prefix)) and 0xFFFFFFFFL
        return (ip and mask) == (network and mask)
    }

    internal fun parseCidr(raw: String): RouteEntry? {
        val parts = raw.trim().split("/")
        if (parts.size != 2) return null
        val ip = parts[0].trim()
        val pfx = parts[1].trim().toIntOrNull() ?: return null
        if (!AppSettings.isValidIpAddress(ip)) return null
        val maxPrefix = if (ip.contains(':')) 128 else 32
        if (pfx !in 0..maxPrefix) return null
        return RouteEntry(ip, pfx)
    }
}
