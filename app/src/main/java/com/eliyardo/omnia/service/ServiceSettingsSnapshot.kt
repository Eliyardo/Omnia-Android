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
    val upstreamProxyEnabled: Boolean,
    val upstreamProxyHost: String,
    val upstreamProxyPort: Int,
    val upstreamProxyUser: String,
    val upstreamProxyPass: String,
    val upstreamProxyAllowCleartext: Boolean,
    val seamlessTunnel: Boolean,
    val isRemoteDns: Boolean
) {
    companion object {
        suspend fun load(settings: AppSettings, forceTunMode: Boolean = false): ConnectionSettingsSnapshot {
            val isTun = forceTunMode || settings.tunnelMode.first() == AppSettings.TUNNEL_MODE_TUN
            val upstreamEnabled = settings.upstreamProxyEnabled.first()
            return ConnectionSettingsSnapshot(
                isTunMode = isTun,
                securityLevel = settings.securityLevel.first(),
                enforceTls13 = settings.enforceTls13.first(),
                protoOverride = settings.vpnProtocolOverride.first(),
                connTimeout = settings.connectionTimeout.first(),
                ipv6Enabled = settings.ipv6Enabled.first(),
                allowLan = settings.allowLan.first(),
                bypassLanTun = settings.bypassLanTun.first(),
                upstreamProxyEnabled = upstreamEnabled,
                upstreamProxyHost = if (upstreamEnabled) settings.upstreamProxyHost.first() else "",
                upstreamProxyPort = if (upstreamEnabled) settings.upstreamProxyPort.first() else 0,
                upstreamProxyUser = if (upstreamEnabled) settings.upstreamProxyUsername.first() else "",
                upstreamProxyPass = if (upstreamEnabled) settings.upstreamProxyPassword.first() else "",
                upstreamProxyAllowCleartext = settings.upstreamProxyAllowCleartext.first(),
                seamlessTunnel = settings.seamlessTunnel.first(),
                isRemoteDns = settings.dnsMode.first() == AppSettings.DNS_MODE_REMOTE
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
