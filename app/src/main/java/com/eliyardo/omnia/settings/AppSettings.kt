package com.eliyardo.omnia.settings

import android.content.Context
import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.intPreferencesKey
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.core.stringSetPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import com.eliyardo.omnia.dns.DnsConfig
import com.eliyardo.omnia.dns.DnsEndpoint
import com.eliyardo.omnia.dns.DnsProtocol
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.flowOn
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.withContext

private val Context.dataStore: DataStore<Preferences> by preferencesDataStore(name = "settings")

class AppSettings(private val context: Context) {
    
    companion object {
        val THEME_MODE = stringPreferencesKey("theme_mode") // "system", "dark", "light"
        val TUNNEL_MODE = stringPreferencesKey("tunnel_mode") // "proxy" or "tun"
        val SOCKS5_PORT = intPreferencesKey("socks5_port")
        val HTTP_PORT = intPreferencesKey("http_port")
        val PROXY_AUTH_ENABLED = booleanPreferencesKey("proxy_auth_enabled")
        val PROXY_USERNAME = stringPreferencesKey("proxy_username")
        val PROXY_PASSWORD = stringPreferencesKey("proxy_password")
        val DNS_MODE = stringPreferencesKey("dns_mode") // "remote" or "local"
        val DNS_PROVIDER = stringPreferencesKey("dns_provider") // "server" or "custom"
        val CUSTOM_DNS_PROTOCOL = stringPreferencesKey("custom_dns_protocol") // "udp", "tcp", "doh", "dot"
        val CUSTOM_DNS_PRIMARY = stringPreferencesKey("custom_dns_primary")
        val CUSTOM_DNS_SECONDARY = stringPreferencesKey("custom_dns_secondary")
        val CUSTOM_DNS_BOOTSTRAP_PROTOCOL = stringPreferencesKey("custom_dns_bootstrap_protocol") // "udp" or "tcp"
        val CUSTOM_DNS_BOOTSTRAP = stringPreferencesKey("custom_dns_bootstrap")
        val AUTO_RECONNECT = booleanPreferencesKey("auto_reconnect")
        val RECONNECT_DELAY_SECONDS = intPreferencesKey("reconnect_delay_seconds")
        val LOG_LEVEL = intPreferencesKey("log_level")
        val BIND_ADDRESS = stringPreferencesKey("bind_address")
        val ALLOW_LAN = booleanPreferencesKey("allow_lan")
        val IPV6_ENABLED = booleanPreferencesKey("ipv6_enabled")
        val BLOCK_TRAFFIC_ON_DROP = booleanPreferencesKey("block_traffic_on_drop")

        // Protocol Override & Connection Timeout
        val VPN_PROTOCOL_OVERRIDE = stringPreferencesKey("vpn_protocol_override") // "adaptive", "default", "udp", "tcp"
        val CONNECTION_TIMEOUT = intPreferencesKey("connection_timeout") // 0, 10, 30, 60, 120

        // Security & TLS
        val SECURITY_LEVEL = stringPreferencesKey("security_level") // "preferred", "legacy", "insecure"
        val ENFORCE_TLS_1_3 = booleanPreferencesKey("enforce_tls_1_3")

        // UI & Tunnel Controls
        val CONFIRM_ON_DISCONNECT = booleanPreferencesKey("confirm_on_disconnect")
        val CONFIRMATION_MODE = stringPreferencesKey("confirmation_mode") // "none", "disconnect", "reconnect", "all"
        val BATTERY_SAVER = booleanPreferencesKey("battery_saver")
        val CAPTIVE_PORTAL_DETECTION = booleanPreferencesKey("captive_portal_detection")
        val SEAMLESS_TUNNEL = booleanPreferencesKey("seamless_tunnel")
        val SHORTCUT_MINIMIZE = booleanPreferencesKey("shortcut_minimize")
        val BYPASS_LAN_TUN = booleanPreferencesKey("bypass_lan_tun")

        // Upstream HTTP Proxy
        val UPSTREAM_PROXY_ENABLED = booleanPreferencesKey("upstream_proxy_enabled")
        val UPSTREAM_PROXY_HOST = stringPreferencesKey("upstream_proxy_host")
        val UPSTREAM_PROXY_PORT = intPreferencesKey("upstream_proxy_port")
        val UPSTREAM_PROXY_USERNAME = stringPreferencesKey("upstream_proxy_username")
        val UPSTREAM_PROXY_PASSWORD = stringPreferencesKey("upstream_proxy_password")
        val UPSTREAM_PROXY_ALLOW_CLEARTEXT = booleanPreferencesKey("upstream_proxy_allow_cleartext")

        // Split Tunneling (Per-App Routing in TUN mode)
        val SPLIT_TUNNEL_ENABLED = booleanPreferencesKey("split_tunnel_enabled")
        val SPLIT_TUNNEL_MODE = stringPreferencesKey("split_tunnel_mode") // "allowlist" or "bypass"
        val SPLIT_TUNNEL_APPS = stringSetPreferencesKey("split_tunnel_apps")
        
        const val THEME_SYSTEM = "system"
        const val THEME_DARK = "dark"
        const val THEME_LIGHT = "light"

        const val TUNNEL_MODE_PROXY = "proxy"
        const val TUNNEL_MODE_TUN = "tun"

        const val PROTO_ADAPTIVE = "adaptive"
        const val PROTO_DEFAULT = "default"
        const val PROTO_UDP = "udp"
        const val PROTO_TCP = "tcp"

        const val TIMEOUT_10S = 10
        const val TIMEOUT_30S = 30
        const val TIMEOUT_1M = 60
        const val TIMEOUT_2M = 120
        const val TIMEOUT_CONTINUOUS = 0

        const val SECURITY_LEVEL_PREFERRED = "preferred"
        const val SECURITY_LEVEL_LEGACY = "legacy"
        const val SECURITY_LEVEL_INSECURE = "insecure"

        const val DNS_MODE_REMOTE = "remote"
        const val DNS_MODE_LOCAL = "local"

        const val DNS_PROVIDER_SERVER = "server"
        const val DNS_PROVIDER_CUSTOM = "custom"

        const val SPLIT_TUNNEL_ALLOWLIST = "allowlist"
        const val SPLIT_TUNNEL_BYPASS = "bypass"

        const val CONFIRM_NONE = "none"
        const val CONFIRM_DISCONNECT = "disconnect"
        const val CONFIRM_RECONNECT = "reconnect"
        const val CONFIRM_ALL = "all"
        
        const val DEFAULT_SOCKS5_PORT = 10880
        const val DEFAULT_HTTP_PORT = 10890

        private val IPV4_REGEX = Regex("^((25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)\\.){3}(25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)$")
        internal val PROXY_PASSWORD_AAD = "settings:proxy_password".toByteArray(Charsets.UTF_8)
        internal val UPSTREAM_PROXY_PASSWORD_AAD = "settings:upstream_proxy_password".toByteArray(Charsets.UTF_8)

        /**
         * Validates an IPv4 or IPv6 literal strictly without performing any DNS lookup.
         */
        fun isValidIpAddress(ip: String): Boolean {
            val trimmed = ip.trim()
            if (trimmed.isEmpty()) return false
            if (IPV4_REGEX.matches(trimmed)) return true
            if (!trimmed.contains(':')) return false
            val platformCheck = try {
                android.net.InetAddresses.isNumericAddress(trimmed)
            } catch (_: Throwable) {
                false
            }
            if (platformCheck) return true
            return isValidIpv6LiteralPure(trimmed)
        }

        private fun isValidIpv6LiteralPure(input: String): Boolean {
            if (input.contains('%')) {
                val zone = input.substringAfter('%')
                if (zone.isEmpty() || !zone.all { it in 'a'..'z' || it in 'A'..'Z' || it in '0'..'9' || it == '.' || it == '_' || it == '-' }) {
                    return false
                }
            }
            val zoneStripped = input.substringBefore('%')
            if (zoneStripped.isEmpty()) return false
            if (zoneStripped.contains(":::")) return false
            val halves = zoneStripped.split("::")
            if (halves.size > 2) return false
            val leftParts = if (halves[0].isEmpty()) emptyList() else halves[0].split(':')
            val rightParts = if (halves.size == 2 && halves[1].isNotEmpty()) halves[1].split(':') else emptyList()
            val allParts = mutableListOf<String>().apply { addAll(leftParts); addAll(rightParts) }
            if (allParts.isEmpty()) return halves.size == 2 // "::"
            var groupCount = 0
            for (i in allParts.indices) {
                val p = allParts[i]
                if (i == allParts.lastIndex && p.contains('.')) {
                    if (!IPV4_REGEX.matches(p)) return false
                    groupCount += 2
                } else {
                    if (p.isEmpty() || p.length > 4 || !p.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) {
                        return false
                    }
                    groupCount += 1
                }
            }
            return if (halves.size == 2) groupCount < 8 else groupCount == 8
        }

        /**
         * Resolves custom DNS settings into a typed [DnsConfig] using syntax auto-detection:
         * - `ip` or `ip:port` or `udp://ip[:port]` -> Plain UDP (default :53)
         * - `tcp://ip[:port]` -> Plain TCP (default :53)
         * - `domain[:port]` or `dot://host[:port]` or `tls://host[:port]` -> DoT (default :853)
         * - `https://host[:port][/path]` -> DoH (default :443, path /dns-query)
         *
         * `protocolId` and `bootstrapProtocolId` are retained only for API compatibility;
         * syntax auto-detection is authoritative.
         *
         * Returns null when [provider] is [DNS_PROVIDER_SERVER] or when primary is blank/invalid.
         */
        fun resolveCustomDnsConfig(
            provider: String,
            protocolId: String = "",
            customPrimary: String,
            customSecondary: String,
            bootstrapProtocolId: String = "",
            bootstrapRaw: String = ""
        ): DnsConfig? {
            if (provider != DNS_PROVIDER_CUSTOM) return null
            val primary = DnsEndpoint.parseAuto(customPrimary) ?: return null
            val secondary = customSecondary.trim().takeIf { it.isNotEmpty() }
                ?.let { DnsEndpoint.parseAuto(it) }
            val bootstrapEndpoint = bootstrapRaw.trim().takeIf { it.isNotEmpty() }
                ?.let { DnsEndpoint.parseBootstrapAuto(it) }
            val bootstrapProtocol = bootstrapEndpoint?.protocol ?: DnsProtocol.UDP
            return DnsConfig(
                protocol = primary.protocol,
                primary = primary,
                secondary = secondary,
                bootstrapProtocol = bootstrapProtocol,
                bootstrapEndpoint = bootstrapEndpoint
            )
        }

        /**
         * Legacy helper returning plain IPv4/IPv6 pairs only for plain UDP custom DNS
         * (kept for unit-test/compatibility callers). Returns null for server-pushed DNS.
         */
        fun resolveDnsIps(provider: String, customPrimary: String, customSecondary: String): Pair<String, String>? {
            if (provider != DNS_PROVIDER_CUSTOM) return null
            val p = customPrimary.trim()
            if (p.isEmpty() || !isValidIpAddress(p)) return null
            val s = customSecondary.trim().takeIf { isValidIpAddress(it) } ?: p
            return Pair(p, s)
        }
    }
    
    suspend fun readSnapshotPreferences(): Preferences = context.dataStore.data.first()

    val themeMode: Flow<String> = context.dataStore.data.map { it[THEME_MODE] ?: THEME_SYSTEM }
    val tunnelMode: Flow<String> = context.dataStore.data.map { it[TUNNEL_MODE] ?: TUNNEL_MODE_TUN }
    val socks5Port: Flow<Int> = context.dataStore.data.map { it[SOCKS5_PORT] ?: DEFAULT_SOCKS5_PORT }
    val httpPort: Flow<Int> = context.dataStore.data.map { it[HTTP_PORT] ?: DEFAULT_HTTP_PORT }
    val proxyAuthEnabled: Flow<Boolean> = context.dataStore.data.map { it[PROXY_AUTH_ENABLED] ?: false }
    val proxyUsername: Flow<String> = context.dataStore.data.map { it[PROXY_USERNAME] ?: "" }
    private val proxyPasswordResult: Flow<com.eliyardo.omnia.security.KeystoreHelper.DecryptionResult> = context.dataStore.data
        .map { it[PROXY_PASSWORD] ?: "" }
        .distinctUntilChanged()
        .map { raw -> com.eliyardo.omnia.security.KeystoreHelper.decryptWithResultAndLegacyFallback(raw, PROXY_PASSWORD_AAD).first }
        .flowOn(Dispatchers.IO)
    val proxyPassword: Flow<String> = proxyPasswordResult.map { res ->
        if (res is com.eliyardo.omnia.security.KeystoreHelper.DecryptionResult.Success) res.decryptedText else ""
    }
    val proxyPasswordDecryptError: Flow<Boolean> = proxyPasswordResult.map { res ->
        res !is com.eliyardo.omnia.security.KeystoreHelper.DecryptionResult.Success &&
            res !is com.eliyardo.omnia.security.KeystoreHelper.DecryptionResult.Empty
    }
    val dnsMode: Flow<String> = context.dataStore.data.map { it[DNS_MODE] ?: DNS_MODE_REMOTE }
    val dnsProvider: Flow<String> = context.dataStore.data.map { it[DNS_PROVIDER] ?: DNS_PROVIDER_SERVER }
    val customDnsProtocol: Flow<String> = context.dataStore.data.map { it[CUSTOM_DNS_PROTOCOL] ?: DnsProtocol.UDP.id }
    val customDnsPrimary: Flow<String> = context.dataStore.data.map { it[CUSTOM_DNS_PRIMARY] ?: "" }
    val customDnsSecondary: Flow<String> = context.dataStore.data.map { it[CUSTOM_DNS_SECONDARY] ?: "" }
    val customDnsBootstrapProtocol: Flow<String> = context.dataStore.data.map { it[CUSTOM_DNS_BOOTSTRAP_PROTOCOL] ?: DnsProtocol.UDP.id }
    val customDnsBootstrap: Flow<String> = context.dataStore.data.map { it[CUSTOM_DNS_BOOTSTRAP] ?: "" }
    val autoReconnect: Flow<Boolean> = context.dataStore.data.map { it[AUTO_RECONNECT] ?: true }
    val reconnectDelaySeconds: Flow<Int> = context.dataStore.data.map { it[RECONNECT_DELAY_SECONDS] ?: 5 }
    val logLevel: Flow<Int> = context.dataStore.data.map { it[LOG_LEVEL] ?: 3 }
    val bindAddress: Flow<String> = context.dataStore.data.map { it[BIND_ADDRESS] ?: "127.0.0.1" }
    val allowLan: Flow<Boolean> = context.dataStore.data.map { it[ALLOW_LAN] ?: false }
    val ipv6Enabled: Flow<Boolean> = context.dataStore.data.map { it[IPV6_ENABLED] ?: true }
    val blockTrafficOnDrop: Flow<Boolean> = context.dataStore.data.map { it[BLOCK_TRAFFIC_ON_DROP] ?: true }

    val vpnProtocolOverride: Flow<String> = context.dataStore.data.map { it[VPN_PROTOCOL_OVERRIDE] ?: PROTO_ADAPTIVE }
    val connectionTimeout: Flow<Int> = context.dataStore.data.map { it[CONNECTION_TIMEOUT] ?: TIMEOUT_1M }
    val securityLevel: Flow<String> = context.dataStore.data.map { it[SECURITY_LEVEL] ?: SECURITY_LEVEL_PREFERRED }
    val enforceTls13: Flow<Boolean> = context.dataStore.data.map { it[ENFORCE_TLS_1_3] ?: false }
    val confirmOnDisconnect: Flow<Boolean> = context.dataStore.data.map {
        val mode = it[CONFIRMATION_MODE]
        if (mode != null) mode == CONFIRM_DISCONNECT || mode == CONFIRM_ALL
        else it[CONFIRM_ON_DISCONNECT] ?: false
    }
    val confirmationMode: Flow<String> = context.dataStore.data.map {
        it[CONFIRMATION_MODE] ?: if (it[CONFIRM_ON_DISCONNECT] == true) CONFIRM_DISCONNECT else CONFIRM_NONE
    }
    val batterySaver: Flow<Boolean> = context.dataStore.data.map { it[BATTERY_SAVER] ?: false }
    val captivePortalDetection: Flow<Boolean> = context.dataStore.data.map { it[CAPTIVE_PORTAL_DETECTION] ?: true }
    val seamlessTunnel: Flow<Boolean> = context.dataStore.data.map { it[SEAMLESS_TUNNEL] ?: true }
    val shortcutMinimize: Flow<Boolean> = context.dataStore.data.map { it[SHORTCUT_MINIMIZE] ?: true }
    val bypassLanTun: Flow<Boolean> = context.dataStore.data.map { it[BYPASS_LAN_TUN] ?: true }

    val upstreamProxyEnabled: Flow<Boolean> = context.dataStore.data.map { it[UPSTREAM_PROXY_ENABLED] ?: false }
    val upstreamProxyHost: Flow<String> = context.dataStore.data.map { it[UPSTREAM_PROXY_HOST] ?: "" }
    val upstreamProxyPort: Flow<Int> = context.dataStore.data.map { it[UPSTREAM_PROXY_PORT] ?: 8080 }
    val upstreamProxyUsername: Flow<String> = context.dataStore.data.map { it[UPSTREAM_PROXY_USERNAME] ?: "" }
    private val upstreamProxyPasswordResult: Flow<com.eliyardo.omnia.security.KeystoreHelper.DecryptionResult> = context.dataStore.data
        .map { it[UPSTREAM_PROXY_PASSWORD] ?: "" }
        .distinctUntilChanged()
        .map { raw -> com.eliyardo.omnia.security.KeystoreHelper.decryptWithResultAndLegacyFallback(raw, UPSTREAM_PROXY_PASSWORD_AAD).first }
        .flowOn(Dispatchers.IO)
    val upstreamProxyPassword: Flow<String> = upstreamProxyPasswordResult.map { res ->
        if (res is com.eliyardo.omnia.security.KeystoreHelper.DecryptionResult.Success) res.decryptedText else ""
    }
    val upstreamProxyPasswordDecryptError: Flow<Boolean> = upstreamProxyPasswordResult.map { res ->
        res !is com.eliyardo.omnia.security.KeystoreHelper.DecryptionResult.Success &&
            res !is com.eliyardo.omnia.security.KeystoreHelper.DecryptionResult.Empty
    }
    val upstreamProxyAllowCleartext: Flow<Boolean> = context.dataStore.data.map { it[UPSTREAM_PROXY_ALLOW_CLEARTEXT] ?: false }

    val splitTunnelEnabled: Flow<Boolean> = context.dataStore.data.map { it[SPLIT_TUNNEL_ENABLED] ?: false }
    val splitTunnelMode: Flow<String> = context.dataStore.data.map { it[SPLIT_TUNNEL_MODE] ?: SPLIT_TUNNEL_ALLOWLIST }
    val splitTunnelApps: Flow<Set<String>> = context.dataStore.data.map { it[SPLIT_TUNNEL_APPS] ?: emptySet() }
    
    suspend fun setThemeMode(mode: String) {
        context.dataStore.edit { it[THEME_MODE] = mode }
    }

    suspend fun setTunnelMode(mode: String) {
        context.dataStore.edit { it[TUNNEL_MODE] = mode }
    }

    suspend fun setSocks5Port(port: Int) {
        if (port !in 1..65535) return
        context.dataStore.edit { it[SOCKS5_PORT] = port }
    }
    
    suspend fun setHttpPort(port: Int) {
        if (port !in 1..65535) return
        context.dataStore.edit { it[HTTP_PORT] = port }
    }
    
    suspend fun setProxyAuthEnabled(enabled: Boolean) {
        context.dataStore.edit { it[PROXY_AUTH_ENABLED] = enabled }
    }

    suspend fun setProxyUsername(username: String) {
        context.dataStore.edit { it[PROXY_USERNAME] = username.trim() }
    }

    suspend fun setProxyPassword(password: String) {
        val encrypted = if (password.isNotEmpty()) {
            withContext(Dispatchers.IO) {
                com.eliyardo.omnia.security.KeystoreHelper.encrypt(password, aad = PROXY_PASSWORD_AAD)
            }
        } else ""
        context.dataStore.edit { it[PROXY_PASSWORD] = encrypted }
    }

    suspend fun setProxyAuth(enabled: Boolean, username: String? = null, password: String? = null) {
        val encrypted = password?.let { pw ->
            if (pw.isNotEmpty()) {
                withContext(Dispatchers.IO) {
                    com.eliyardo.omnia.security.KeystoreHelper.encrypt(pw, aad = PROXY_PASSWORD_AAD)
                }
            } else ""
        }
        context.dataStore.edit {
            it[PROXY_AUTH_ENABLED] = enabled
            if (username != null) {
                it[PROXY_USERNAME] = username.trim()
            }
            if (encrypted != null) {
                it[PROXY_PASSWORD] = encrypted
            }
        }
    }

    suspend fun setBlockTrafficOnDrop(block: Boolean) {
        context.dataStore.edit { it[BLOCK_TRAFFIC_ON_DROP] = block }
    }
    
    suspend fun setDnsMode(mode: String) {
        context.dataStore.edit { it[DNS_MODE] = mode }
    }

    suspend fun setDnsProvider(provider: String) {
        context.dataStore.edit { it[DNS_PROVIDER] = provider }
    }

    suspend fun setCustomDns(primary: String, secondary: String) {
        context.dataStore.edit {
            it[CUSTOM_DNS_PRIMARY] = primary.trim()
            it[CUSTOM_DNS_SECONDARY] = secondary.trim()
        }
    }

    suspend fun setCustomDnsProtocol(protocol: String) {
        context.dataStore.edit { it[CUSTOM_DNS_PROTOCOL] = protocol }
    }

    suspend fun setCustomDnsBootstrap(protocol: String, endpoint: String) {
        context.dataStore.edit {
            it[CUSTOM_DNS_BOOTSTRAP_PROTOCOL] = protocol
            it[CUSTOM_DNS_BOOTSTRAP] = endpoint.trim()
        }
    }
    
    suspend fun setAutoReconnect(enabled: Boolean) {
        context.dataStore.edit { it[AUTO_RECONNECT] = enabled }
    }
    
    suspend fun setReconnectDelay(seconds: Int) {
        context.dataStore.edit { it[RECONNECT_DELAY_SECONDS] = seconds.coerceAtLeast(1) }
    }
    
    suspend fun setLogLevel(level: Int) {
        context.dataStore.edit { it[LOG_LEVEL] = level }
    }
    
    suspend fun setBindAddress(address: String) {
        context.dataStore.edit { it[BIND_ADDRESS] = address }
    }
    
    suspend fun setAllowLan(enabled: Boolean) {
        context.dataStore.edit {
            it[ALLOW_LAN] = enabled
            it[BIND_ADDRESS] = if (enabled) "0.0.0.0" else "127.0.0.1"
        }
    }
    
    suspend fun setIpv6Enabled(enabled: Boolean) {
        context.dataStore.edit { it[IPV6_ENABLED] = enabled }
    }
    
    suspend fun setSplitTunnelEnabled(enabled: Boolean) {
        context.dataStore.edit { it[SPLIT_TUNNEL_ENABLED] = enabled }
    }

    suspend fun setSplitTunnelMode(mode: String) {
        context.dataStore.edit { it[SPLIT_TUNNEL_MODE] = mode }
    }

    suspend fun toggleSplitTunnelApp(packageName: String) {
        context.dataStore.edit { pref ->
            val current = pref[SPLIT_TUNNEL_APPS] ?: emptySet()
            if (current.contains(packageName)) {
                pref[SPLIT_TUNNEL_APPS] = current - packageName
            } else {
                pref[SPLIT_TUNNEL_APPS] = current + packageName
            }
        }
    }

    suspend fun setSplitTunnelApps(apps: Set<String>) {
        context.dataStore.edit { it[SPLIT_TUNNEL_APPS] = apps }
    }

    suspend fun setVpnProtocolOverride(proto: String) {
        context.dataStore.edit { it[VPN_PROTOCOL_OVERRIDE] = proto }
    }

    suspend fun setConnectionTimeout(seconds: Int) {
        context.dataStore.edit { it[CONNECTION_TIMEOUT] = seconds }
    }

    suspend fun setSecurityLevel(level: String) {
        context.dataStore.edit {
            it[SECURITY_LEVEL] = level
        }
    }

    suspend fun setEnforceTls13(enforce: Boolean) {
        context.dataStore.edit { it[ENFORCE_TLS_1_3] = enforce }
    }

    suspend fun setConfirmOnDisconnect(confirm: Boolean) {
        context.dataStore.edit {
            it[CONFIRM_ON_DISCONNECT] = confirm
            it[CONFIRMATION_MODE] = if (confirm) CONFIRM_DISCONNECT else CONFIRM_NONE
        }
    }

    suspend fun setConfirmationMode(mode: String) {
        context.dataStore.edit {
            it[CONFIRMATION_MODE] = mode
            it[CONFIRM_ON_DISCONNECT] = (mode == CONFIRM_DISCONNECT || mode == CONFIRM_ALL)
        }
    }

    suspend fun setBatterySaver(enabled: Boolean) {
        context.dataStore.edit { it[BATTERY_SAVER] = enabled }
    }

    suspend fun setCaptivePortalDetection(enabled: Boolean) {
        context.dataStore.edit { it[CAPTIVE_PORTAL_DETECTION] = enabled }
    }

    suspend fun setSeamlessTunnel(enabled: Boolean) {
        context.dataStore.edit { it[SEAMLESS_TUNNEL] = enabled }
    }

    suspend fun setShortcutMinimize(enabled: Boolean) {
        context.dataStore.edit { it[SHORTCUT_MINIMIZE] = enabled }
    }

    suspend fun setBypassLanTun(bypass: Boolean) {
        context.dataStore.edit { it[BYPASS_LAN_TUN] = bypass }
    }

    suspend fun setUpstreamProxyEnabled(enabled: Boolean) {
        context.dataStore.edit { it[UPSTREAM_PROXY_ENABLED] = enabled }
    }

    suspend fun setUpstreamProxyHost(host: String) {
        context.dataStore.edit { it[UPSTREAM_PROXY_HOST] = host.trim() }
    }

    suspend fun setUpstreamProxyPort(port: Int) {
        if (port !in 1..65535) return
        context.dataStore.edit { it[UPSTREAM_PROXY_PORT] = port }
    }

    suspend fun setUpstreamProxyUsername(username: String) {
        context.dataStore.edit { it[UPSTREAM_PROXY_USERNAME] = username.trim() }
    }

    suspend fun setUpstreamProxyPassword(password: String) {
        val encrypted = if (password.isNotEmpty()) {
            withContext(Dispatchers.IO) {
                com.eliyardo.omnia.security.KeystoreHelper.encrypt(password, aad = UPSTREAM_PROXY_PASSWORD_AAD)
            }
        } else ""
        context.dataStore.edit { it[UPSTREAM_PROXY_PASSWORD] = encrypted }
    }

    suspend fun setUpstreamProxyAllowCleartext(allowCleartext: Boolean) {
        context.dataStore.edit { it[UPSTREAM_PROXY_ALLOW_CLEARTEXT] = allowCleartext }
    }

    suspend fun setUpstreamProxy(
        enabled: Boolean,
        host: String? = null,
        port: Int? = null,
        username: String? = null,
        password: String? = null,
        allowCleartext: Boolean? = null
    ) {
        val encrypted = password?.let { pw ->
            if (pw.isNotEmpty()) {
                withContext(Dispatchers.IO) {
                    com.eliyardo.omnia.security.KeystoreHelper.encrypt(pw, aad = UPSTREAM_PROXY_PASSWORD_AAD)
                }
            } else ""
        }
        context.dataStore.edit {
            it[UPSTREAM_PROXY_ENABLED] = enabled
            if (host != null) it[UPSTREAM_PROXY_HOST] = host.trim()
            if (port != null && port in 1..65535) it[UPSTREAM_PROXY_PORT] = port
            if (username != null) it[UPSTREAM_PROXY_USERNAME] = username.trim()
            if (encrypted != null) it[UPSTREAM_PROXY_PASSWORD] = encrypted
            if (allowCleartext != null) it[UPSTREAM_PROXY_ALLOW_CLEARTEXT] = allowCleartext
        }
    }
}
