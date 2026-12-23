package com.eliyardo.omnia.service

import com.eliyardo.omnia.profile.OvpnProfile
import com.eliyardo.omnia.security.CredentialStore
import com.eliyardo.omnia.settings.AppSettings
import kotlinx.coroutines.flow.first

/**
 * Immutable snapshot of tunnel-relevant preferences captured right before connecting.
 * Eliminates duplicated DataStore reads across manual connect, Always-on, DNS mode switch,
 * and auto-reconnect paths.
 */
data class ConnectionSettingsSnapshot(
    val isTunMode: Boolean,
    val securityLevel: String,
    val enforceTls13: Boolean,
    val protoOverride: String,
    val connTimeout: Int,
    val ipv6Enabled: Boolean,
    val allowLan: Boolean,
    val bypassLanTun: Boolean,
    val blockTrafficOnDrop: Boolean,
    val splitTunnelEnabled: Boolean,
    val splitTunnelMode: String,
    val splitTunnelApps: Set<String>,
    val batterySaver: Boolean,
    val captivePortalDetection: Boolean,
    val upstreamProxyEnabled: Boolean,
    val upstreamProxyHost: String,
    val upstreamProxyPort: Int,
    val upstreamProxyUser: String,
    val upstreamProxyPass: String,
    val upstreamProxyAllowCleartext: Boolean,
    val upstreamProxyPasswordDecryptError: Boolean,
    val seamlessTunnel: Boolean,
    val isRemoteDns: Boolean
) {
    companion object {
        suspend fun load(settings: AppSettings, forceTunMode: Boolean = false): ConnectionSettingsSnapshot {
            val prefs = settings.readSnapshotPreferences()
            val isTun = forceTunMode || (prefs[AppSettings.TUNNEL_MODE] ?: AppSettings.TUNNEL_MODE_TUN) == AppSettings.TUNNEL_MODE_TUN
            val upstreamEnabled = prefs[AppSettings.UPSTREAM_PROXY_ENABLED] ?: false
            val rawUpstreamPass = if (upstreamEnabled) prefs[AppSettings.UPSTREAM_PROXY_PASSWORD].orEmpty() else ""
            val upstreamPassRes = if (upstreamEnabled && rawUpstreamPass.isNotEmpty()) {
                com.eliyardo.omnia.security.KeystoreHelper.decryptWithResultAndLegacyFallback(
                    rawUpstreamPass, AppSettings.UPSTREAM_PROXY_PASSWORD_AAD
                ).first
            } else {
                com.eliyardo.omnia.security.KeystoreHelper.DecryptionResult.Empty()
            }
            val upstreamPass = if (upstreamPassRes is com.eliyardo.omnia.security.KeystoreHelper.DecryptionResult.Success) {
                upstreamPassRes.decryptedText
            } else ""
            val upstreamDecryptErr = upstreamEnabled &&
                upstreamPassRes !is com.eliyardo.omnia.security.KeystoreHelper.DecryptionResult.Success &&
                upstreamPassRes !is com.eliyardo.omnia.security.KeystoreHelper.DecryptionResult.Empty

            return ConnectionSettingsSnapshot(
                isTunMode = isTun,
                securityLevel = prefs[AppSettings.SECURITY_LEVEL] ?: AppSettings.SECURITY_LEVEL_PREFERRED,
                enforceTls13 = prefs[AppSettings.ENFORCE_TLS_1_3] ?: false,
                protoOverride = prefs[AppSettings.VPN_PROTOCOL_OVERRIDE] ?: AppSettings.PROTO_ADAPTIVE,
                connTimeout = prefs[AppSettings.CONNECTION_TIMEOUT] ?: AppSettings.TIMEOUT_1M,
                ipv6Enabled = prefs[AppSettings.IPV6_ENABLED] ?: true,
                allowLan = prefs[AppSettings.ALLOW_LAN] ?: false,
                bypassLanTun = prefs[AppSettings.BYPASS_LAN_TUN] ?: true,
                blockTrafficOnDrop = prefs[AppSettings.BLOCK_TRAFFIC_ON_DROP] ?: true,
                splitTunnelEnabled = prefs[AppSettings.SPLIT_TUNNEL_ENABLED] ?: false,
                splitTunnelMode = prefs[AppSettings.SPLIT_TUNNEL_MODE] ?: AppSettings.SPLIT_TUNNEL_ALLOWLIST,
                splitTunnelApps = prefs[AppSettings.SPLIT_TUNNEL_APPS] ?: emptySet(),
                batterySaver = prefs[AppSettings.BATTERY_SAVER] ?: false,
                captivePortalDetection = prefs[AppSettings.CAPTIVE_PORTAL_DETECTION] ?: true,
                upstreamProxyEnabled = upstreamEnabled,
                upstreamProxyHost = if (upstreamEnabled) prefs[AppSettings.UPSTREAM_PROXY_HOST].orEmpty() else "",
                upstreamProxyPort = if (upstreamEnabled) (prefs[AppSettings.UPSTREAM_PROXY_PORT] ?: 8080) else 0,
                upstreamProxyUser = if (upstreamEnabled) prefs[AppSettings.UPSTREAM_PROXY_USERNAME].orEmpty() else "",
                upstreamProxyPass = upstreamPass,
                upstreamProxyAllowCleartext = prefs[AppSettings.UPSTREAM_PROXY_ALLOW_CLEARTEXT] ?: false,
                upstreamProxyPasswordDecryptError = upstreamDecryptErr,
                seamlessTunnel = prefs[AppSettings.SEAMLESS_TUNNEL] ?: true,
                isRemoteDns = (prefs[AppSettings.DNS_MODE] ?: AppSettings.DNS_MODE_REMOTE) == AppSettings.DNS_MODE_REMOTE
            )
        }
    }
}

/**
 * Pure policy determining whether Android Always-on VPN startup (`VpnService.SERVICE_INTERFACE`)
 * has everything required to connect without interactive user input.
 */
object AlwaysOnPolicy {
    sealed class Decision {
        data class Ready(
            val profileId: String,
            val username: String?,
            val password: String?,
            val privateKeyPassword: String
        ) : Decision()

        data class NeedsAttention(val reason: String) : Decision()
    }

    fun resolve(profile: OvpnProfile?, savedCreds: CredentialStore.SavedCredentials?): Decision {
        if (profile == null) {
            return Decision.NeedsAttention("No active profile selected. Open Omnia to import or select one.")
        }
        if (profile.isCorrupted) {
            return Decision.NeedsAttention("Active profile cannot be decrypted. Open Omnia to re-import it.")
        }
        if (!profile.staticChallenge.isNullOrBlank()) {
            return Decision.NeedsAttention("One-time verification code required. Open Omnia to connect.")
        }
        val user = profile.inlineUsername?.takeIf { it.isNotBlank() } ?: savedCreds?.username
        val pass = profile.inlinePassword?.takeIf { it.isNotEmpty() } ?: savedCreds?.password
        val keyPass = savedCreds?.privateKeyPassword.orEmpty()

        if (profile.hasAuth && (user.isNullOrBlank() || pass.isNullOrEmpty())) {
            return Decision.NeedsAttention("Saved credentials required for ${profile.name}. Open Omnia to sign in.")
        }
        if (profile.requiresPrivateKeyPassphrase && keyPass.isEmpty()) {
            return Decision.NeedsAttention("Private key passphrase required for ${profile.name}. Open Omnia to unlock.")
        }
        return Decision.Ready(
            profileId = profile.id,
            username = user,
            password = pass,
            privateKeyPassword = keyPass
        )
    }
}
