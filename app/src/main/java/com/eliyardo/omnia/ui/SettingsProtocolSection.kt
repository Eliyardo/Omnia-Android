package com.eliyardo.omnia.ui

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.VpnKey
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.onFocusChanged
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import com.eliyardo.omnia.settings.AppSettings

@Composable
internal fun ProtocolSettingsSection(
    vpnProtocolOverride: String,
    connectionTimeout: Int,
    securityLevel: String,
    enforceTls13: Boolean,
    autoReconnect: Boolean,
    reconnectDelayText: String,
    blockTrafficOnDrop: Boolean,
    seamlessTunnel: Boolean,
    batterySaver: Boolean,
    captivePortalDetection: Boolean,
    shortcutMinimize: Boolean,
    confirmationMode: String,
    onProtocolOverrideChange: (String) -> Unit,
    onConnectionTimeoutChange: (Int) -> Unit,
    onSecurityLevelChange: (String) -> Unit,
    onEnforceTls13Change: (Boolean) -> Unit,
    onAutoReconnectChange: (Boolean) -> Unit,
    onReconnectDelayChange: (String) -> Unit,
    onReconnectDelayFocusChanged: (Boolean) -> Unit = {},
    onBlockTrafficOnDropChange: (Boolean) -> Unit,
    onSeamlessTunnelChange: (Boolean) -> Unit,
    onBatterySaverChange: (Boolean) -> Unit,
    onCaptivePortalDetectionChange: (Boolean) -> Unit,
    onShortcutMinimizeChange: (Boolean) -> Unit,
    onConfirmationModeChange: (String) -> Unit
) {
    SettingsSectionCard(
        icon = Icons.Default.VpnKey,
        title = "OpenVPN Core & Protocol",
        subtitle = "Transport protocol, timeouts, security levels & controls"
    ) {
        SettingsRadioGroup(
            title = "VPN Protocol Override",
            subtitle = "Select transport protocol or let engine adapt automatically",
            options = listOf(
                Triple(AppSettings.PROTO_ADAPTIVE, "Adaptive (Default)", "Tries UDP first, seamlessly falls back to TCP"),
                Triple(AppSettings.PROTO_DEFAULT, "Config Default", "Strictly uses the protocol declared in the .ovpn profile"),
                Triple(AppSettings.PROTO_UDP, "Force UDP", "Fastest speed and lowest latency"),
                Triple(AppSettings.PROTO_TCP, "Force TCP", "Bypasses restrictive network firewalls")
            ),
            selectedValue = vpnProtocolOverride,
            onSelect = onProtocolOverrideChange
        )

        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

        SettingsRadioGroup(
            title = "Connection Timeout",
            subtitle = "Maximum time to establish connection before timing out",
            options = listOf(
                Triple(AppSettings.TIMEOUT_10S, "10 Seconds", "Fail fast on unreachable or offline server endpoints"),
                Triple(AppSettings.TIMEOUT_30S, "30 Seconds", "Balanced timeout for mobile cellular networks"),
                Triple(AppSettings.TIMEOUT_1M, "1 Minute (Default)", "Recommended standard OpenVPN handshake timeout"),
                Triple(AppSettings.TIMEOUT_2M, "2 Minutes", "Extended timeout for slow, congested, or high-latency links"),
                Triple(AppSettings.TIMEOUT_CONTINUOUS, "Continuous Retry", "Never time out; keep attempting to connect indefinitely")
            ),
            selectedValue = connectionTimeout,
            onSelect = onConnectionTimeoutChange
        )

        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

        SettingsRadioGroup(
            title = "Cryptographic Security Level",
            subtitle = "Controls cipher strength and legacy algorithm acceptance",
            options = listOf(
                Triple(
                    AppSettings.SECURITY_LEVEL_PREFERRED,
                    "Preferred (Default)",
                    "Modern ciphers only (AES-GCM, ChaCha20-Poly1305). Enforces strong cryptography and strict verification."
                ),
                Triple(
                    AppSettings.SECURITY_LEVEL_LEGACY,
                    "Legacy",
                    "Allows AES-CBC, 3DES, TLS 1.2+, and legacy SHA-1/1024-bit RSA certs. BF-CBC, DES, and MD4 are not bundled."
                ),
                Triple(
                    AppSettings.SECURITY_LEVEL_INSECURE,
                    "Insecure",
                    "Accepts deprecated TLS certificates and weak cipher suites. Not recommended."
                )
            ),
            selectedValue = securityLevel,
            onSelect = onSecurityLevelChange
        )

        if (securityLevel == AppSettings.SECURITY_LEVEL_INSECURE) {
            Card(
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.errorContainer),
                shape = RoundedCornerShape(10.dp)
            ) {
                Row(
                    modifier = Modifier.padding(10.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Icon(
                        imageVector = Icons.Default.Warning,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.onErrorContainer,
                        modifier = Modifier.size(16.dp)
                    )
                    Text(
                        text = "Insecure mode disables strict TLS certificate-profile checks. Use only for trusted legacy servers.",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onErrorContainer
                    )
                }
            }
        }

        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

        SettingsSwitchRow(
            title = "Enforce TLS 1.3",
            subtitle = "Require TLS 1.3 for handshake. Connection will fail if server does not support TLS 1.3.",
            checked = enforceTls13,
            onCheckedChange = onEnforceTls13Change
        )

        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

        SettingsSwitchRow(
            title = "Auto-Reconnect",
            subtitle = "Automatically reconnect if the connection drops unexpectedly",
            checked = autoReconnect,
            onCheckedChange = onAutoReconnectChange
        )

        if (autoReconnect) {
            OutlinedTextField(
                value = reconnectDelayText,
                onValueChange = onReconnectDelayChange,
                label = { Text("Reconnect Delay (seconds)") },
                singleLine = true,
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                modifier = Modifier
                    .fillMaxWidth()
                    .onFocusChanged { onReconnectDelayFocusChanged(it.isFocused) },
                shape = RoundedCornerShape(10.dp)
            )
        }

        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

        SettingsSwitchRow(
            title = "Block Traffic on Drop (Kill Switch)",
            subtitle = "TUN Mode only. Keeps the virtual interface active when the VPN drops unexpectedly to block leaks while the service runs (pair with Android Always-on VPN for reboot persistence).",
            checked = blockTrafficOnDrop,
            onCheckedChange = onBlockTrafficOnDropChange
        )

        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

        SettingsSwitchRow(
            title = "Seamless Tunnel (Persist TUN)",
            subtitle = "TUN Mode only. Keeps the TUN interface active across pauses and reconnects to prevent leak windows during handoffs.",
            checked = seamlessTunnel,
            onCheckedChange = onSeamlessTunnelChange
        )

        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

        SettingsSwitchRow(
            title = "Battery Saver (Pause on Screen Off)",
            subtitle = if (seamlessTunnel || blockTrafficOnDrop) {
                "Pauses tunnel when screen turns off. Note: internet is blocked while paused if Seamless Tunnel or Kill Switch is on."
            } else {
                "Automatically pauses the tunnel when the screen turns off and resumes on wake"
            },
            checked = batterySaver,
            onCheckedChange = onBatterySaverChange
        )

        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

        SettingsSwitchRow(
            title = "Captive Portal Detection",
            subtitle = "Warn when the underlying Wi-Fi requires a login page (uses Android network capability checks, zero extra traffic)",
            checked = captivePortalDetection,
            onCheckedChange = onCaptivePortalDetectionChange
        )

        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

        SettingsSwitchRow(
            title = "Minimize After Shortcut Connect",
            subtitle = "Automatically send app to background when connecting via a pinned home-screen shortcut",
            checked = shortcutMinimize,
            onCheckedChange = onShortcutMinimizeChange
        )

        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

        SettingsRadioGroup(
            title = "Confirmation Dialogs",
            subtitle = "Prompt before disrupting an active VPN session",
            options = listOf(
                Triple(AppSettings.CONFIRM_NONE, "None", "Connect, reconnect, and disconnect immediately"),
                Triple(AppSettings.CONFIRM_DISCONNECT, "On Disconnect", "Ask before disconnecting an active tunnel"),
                Triple(AppSettings.CONFIRM_RECONNECT, "On Reconnect", "Ask before manually reconnecting"),
                Triple(AppSettings.CONFIRM_ALL, "All", "Ask before both disconnecting and reconnecting")
            ),
            selectedValue = confirmationMode,
            onSelect = onConfirmationModeChange
        )
    }
}
