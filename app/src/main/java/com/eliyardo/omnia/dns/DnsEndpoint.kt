package com.eliyardo.omnia.dns

import com.eliyardo.omnia.settings.AppSettings

enum class DnsProtocol(val id: String, val label: String, val defaultPort: Int) {
    UDP("udp", "Plain UDP", 53),
    TCP("tcp", "Plain TCP", 53),
    DOH("doh", "DNS over HTTPS (DoH)", 443),
    DOT("dot", "DNS over TLS (DoT)", 853);

    companion object {
        fun fromId(id: String?): DnsProtocol =
            entries.firstOrNull { it.id.equals(id, ignoreCase = true) } ?: UDP
    }
}

/**
 * Parsed custom DNS server endpoint supporting:
 * - Plain UDP: `ip` or `ip:port` or `[ipv6]:port` (default port 53)
 * - Plain TCP: `ip` or `ip:port` or `[ipv6]:port` (default port 53)
 * - DoT: `host`, `host:port`, `tls://host[:port]`, `ip[:port]`, `[ipv6][:port]` (default port 853)
 * - DoH: `host`, `host:port`, `https://host[:port][/path]`, `ip[:port]`, `[ipv6][:port]` (default port 443)
 */
data class DnsEndpoint(
    val protocol: DnsProtocol,
    val host: String,
    val port: Int,
    val path: String = "/dns-query",
    val isIpLiteral: Boolean = AppSettings.isValidIpAddress(host)
) {
    fun formatDisplay(): String {
        val formattedHost = if (host.contains(':') && !host.startsWith("[")) "[$host]" else host
        return when (protocol) {
            DnsProtocol.UDP -> "$formattedHost:$port (UDP)"
            DnsProtocol.TCP -> "$formattedHost:$port (TCP)"
            DnsProtocol.DOT -> "tls://$formattedHost:$port"
            DnsProtocol.DOH -> {
                val portSuffix = if (port == 443) "" else ":$port"
                "https://$formattedHost$portSuffix$path"
            }
        }
    }

    companion object {
        private val VALID_DOMAIN_REGEX =
            Regex("^(?=.{1,253}$)([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\\.)+([a-zA-Z]{2,63}|xn--[a-zA-Z0-9-]{2,59})$")

        fun isValidDomain(host: String): Boolean = VALID_DOMAIN_REGEX.matches(host)

        fun parseAuto(rawInput: String): DnsEndpoint? {
            val raw = rawInput.trim()
            if (raw.isEmpty()) return null
            if (raw.any { it.isWhitespace() || it.code < 0x20 }) return null

            return when {
                raw.startsWith("https://", ignoreCase = true) -> parse(raw, DnsProtocol.DOH)
                raw.startsWith("dot://", ignoreCase = true) -> parse("tls://" + raw.substring(6), DnsProtocol.DOT)
                raw.startsWith("tls://", ignoreCase = true) -> parse(raw, DnsProtocol.DOT)
                raw.startsWith("tcp://", ignoreCase = true) -> parse(raw, DnsProtocol.TCP)
                raw.startsWith("udp://", ignoreCase = true) -> parse(raw, DnsProtocol.UDP)
                raw.contains("://") -> null
                else -> {
                    // No scheme: IP literal -> Plain UDP, domain name -> DoT
                    val udpAttempt = parse(raw, DnsProtocol.UDP)
                    if (udpAttempt != null) udpAttempt else parse(raw, DnsProtocol.DOT)
                }
            }
        }

        fun parseBootstrapAuto(rawInput: String): DnsEndpoint? {
            val endpoint = parseAuto(rawInput) ?: return null
            return if ((endpoint.protocol == DnsProtocol.UDP || endpoint.protocol == DnsProtocol.TCP) && endpoint.isIpLiteral) {
                endpoint
            } else {
                null
            }
        }

        fun parse(rawInput: String, protocol: DnsProtocol): DnsEndpoint? {
            val raw = rawInput.trim()
            if (raw.isEmpty()) return null
            if (raw.any { it.isWhitespace() || it.code < 0x20 }) return null

            var working = raw
            // Strip optional matching scheme prefix
            when {
                working.startsWith("https://", ignoreCase = true) -> {
                    if (protocol != DnsProtocol.DOH) return null
                    working = working.substring(8)
                }
                working.startsWith("dot://", ignoreCase = true) -> {
                    if (protocol != DnsProtocol.DOT) return null
                    working = working.substring(6)
                }
                working.startsWith("tls://", ignoreCase = true) -> {
                    if (protocol != DnsProtocol.DOT) return null
                    working = working.substring(6)
                }
                working.startsWith("tcp://", ignoreCase = true) -> {
                    if (protocol != DnsProtocol.TCP) return null
                    working = working.substring(6)
                }
                working.startsWith("udp://", ignoreCase = true) -> {
                    if (protocol != DnsProtocol.UDP) return null
                    working = working.substring(6)
                }
                working.contains("://") -> return null
            }

            // Reject fragments everywhere
            if (working.contains('#')) return null

            // Separate optional path/query (DoH only)
            val path: String
            val authority: String
            val slashIdx = working.indexOf('/')
            val queryIdx = working.indexOf('?')
            if (slashIdx >= 0 || queryIdx >= 0) {
                if (protocol != DnsProtocol.DOH) return null
                val splitIdx = when {
                    slashIdx >= 0 && queryIdx >= 0 -> minOf(slashIdx, queryIdx)
                    slashIdx >= 0 -> slashIdx
                    else -> queryIdx
                }
                authority = working.substring(0, splitIdx)
                val rawTail = working.substring(splitIdx)
                path = if (rawTail.startsWith("/")) rawTail else "/dns-query$rawTail"
            } else {
                authority = working
                path = "/dns-query"
            }

            if (authority.isEmpty()) return null

            val host: String
            val port: Int

            if (authority.startsWith("[")) {
                // Bracketed IPv6 literal with optional :port
                val closeIdx = authority.indexOf(']')
                if (closeIdx <= 1) return null
                host = authority.substring(1, closeIdx)
                val remainder = authority.substring(closeIdx + 1)
                port = when {
                    remainder.isEmpty() -> protocol.defaultPort
                    remainder.startsWith(":") -> remainder.substring(1).toIntOrNull() ?: return null
                    else -> return null
                }
            } else {
                val firstColon = authority.indexOf(':')
                val lastColon = authority.lastIndexOf(':')
                if (firstColon >= 0 && firstColon != lastColon) {
                    // Bare IPv6 address without port
                    host = authority
                    port = protocol.defaultPort
                } else if (lastColon >= 0) {
                    host = authority.substring(0, lastColon)
                    val portStr = authority.substring(lastColon + 1)
                    port = portStr.toIntOrNull() ?: return null
                } else {
                    host = authority
                    port = protocol.defaultPort
                }
            }

            if (host.isEmpty() || port !in 1..65535) return null

            val isIp = AppSettings.isValidIpAddress(host)
            // Plain UDP and TCP require an IP literal to guarantee zero bootstrap leaks
            if ((protocol == DnsProtocol.UDP || protocol == DnsProtocol.TCP) && !isIp) {
                return null
            }
            // DoH and DoT accept either an IP literal or a valid domain name
            if ((protocol == DnsProtocol.DOH || protocol == DnsProtocol.DOT) && !isIp && !isValidDomain(host)) {
                return null
            }

            return DnsEndpoint(
                protocol = protocol,
                host = host,
                port = port,
                path = path,
                isIpLiteral = isIp
            )
        }
    }
}
