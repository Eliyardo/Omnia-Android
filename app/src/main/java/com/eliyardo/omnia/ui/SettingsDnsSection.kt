package com.eliyardo.omnia.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Dns
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.onFocusChanged
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import com.eliyardo.omnia.dns.DnsEndpoint
import com.eliyardo.omnia.dns.DnsProtocol
import com.eliyardo.omnia.settings.AppSettings

@Composable
fun SettingsDnsSection(
    dnsProvider: String,
    customDnsPrimary: String?,
    customDnsSecondary: String?,
    customDnsBootstrap: String?,
    onProviderChange: (String) -> Unit,
    onProtocolChange: (String) -> Unit,
    onEndpointsChange: (String, String) -> Unit,
    onBootstrapChange: (String, String) -> Unit
) {
    var primaryText by remember { mutableStateOf("") }
    var primaryLoaded by remember { mutableStateOf(false) }
    var primaryFocused by remember { mutableStateOf(false) }
    var pendingPrimary by remember { mutableStateOf<String?>(null) }
    var lastValidPrimary by remember { mutableStateOf("") }
    LaunchedEffect(customDnsPrimary, primaryFocused) {
        val loaded = customDnsPrimary ?: return@LaunchedEffect
        if (pendingPrimary == loaded) pendingPrimary = null
        if (!primaryLoaded || (!primaryFocused && pendingPrimary == null)) {
            primaryText = loaded
            lastValidPrimary = loaded
            primaryLoaded = true
        }
    }

    var secondaryText by remember { mutableStateOf("") }
    var secondaryLoaded by remember { mutableStateOf(false) }
    var secondaryFocused by remember { mutableStateOf(false) }
    var pendingSecondary by remember { mutableStateOf<String?>(null) }
    var lastValidSecondary by remember { mutableStateOf("") }
    LaunchedEffect(customDnsSecondary, secondaryFocused) {
        val loaded = customDnsSecondary ?: return@LaunchedEffect
        if (pendingSecondary == loaded) pendingSecondary = null
        if (!secondaryLoaded || (!secondaryFocused && pendingSecondary == null)) {
            secondaryText = loaded
            lastValidSecondary = loaded
            secondaryLoaded = true
        }
    }

    var bootstrapText by remember { mutableStateOf("") }
    var bootstrapLoaded by remember { mutableStateOf(false) }
    var bootstrapFocused by remember { mutableStateOf(false) }
    var pendingBootstrap by remember { mutableStateOf<String?>(null) }
    LaunchedEffect(customDnsBootstrap, bootstrapFocused) {
        val loaded = customDnsBootstrap ?: return@LaunchedEffect
        if (pendingBootstrap == loaded) pendingBootstrap = null
        if (!bootstrapLoaded || (!bootstrapFocused && pendingBootstrap == null)) {
            bootstrapText = loaded
            bootstrapLoaded = true
        }
    }

    val parsedPrimary = remember(primaryText) { DnsEndpoint.parseAuto(primaryText) }
    val parsedSecondary = remember(secondaryText) {
        if (secondaryText.isBlank()) null else DnsEndpoint.parseAuto(secondaryText)
    }
    val parsedBootstrap = remember(bootstrapText) {
        if (bootstrapText.isBlank()) null else DnsEndpoint.parseBootstrapAuto(bootstrapText)
    }

    val primaryError = primaryText.isNotBlank() && parsedPrimary == null
    val secondaryError = secondaryText.isNotBlank() && parsedSecondary == null
    val bootstrapError = bootstrapText.isNotBlank() && parsedBootstrap == null

    val needsBootstrap = (parsedPrimary != null &&
        (parsedPrimary.protocol == DnsProtocol.DOH || parsedPrimary.protocol == DnsProtocol.DOT) &&
        !parsedPrimary.isIpLiteral) ||
        (parsedSecondary != null &&
            (parsedSecondary.protocol == DnsProtocol.DOH || parsedSecondary.protocol == DnsProtocol.DOT) &&
            !parsedSecondary.isIpLiteral)

    SettingsSectionCard(
        icon = Icons.Default.Dns,
        title = "DNS Resolvers",
        subtitle = "Applies to both Proxy Mode and TUN Mode inside the tunnel"
    ) {
        val dnsOptions = listOf(
            Triple(
                AppSettings.DNS_PROVIDER_SERVER,
                "Config Default (Server Pushed)",
                "Uses DNS servers pushed by your OpenVPN server"
            ),
            Triple(
                AppSettings.DNS_PROVIDER_CUSTOM,
                "Custom DNS",
                "Plain UDP, Plain TCP, DoH, or DoT"
            )
        )

        SettingsRadioGroup(
            title = "Resolver Mode",
            subtitle = "Choose server-pushed default or a custom encrypted/plain resolver",
            options = dnsOptions,
            selectedValue = dnsProvider,
            onSelect = onProviderChange
        )

        if (dnsProvider == AppSettings.DNS_PROVIDER_CUSTOM) {
            Spacer(modifier = Modifier.height(6.dp))
            Column(
                modifier = Modifier.fillMaxWidth(),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                OutlinedTextField(
                    value = primaryText,
                    onValueChange = { v ->
                        primaryText = v
                        val parsed = DnsEndpoint.parseAuto(v)
                        if (v.isBlank() || parsed != null) {
                            lastValidPrimary = v.trim()
                            pendingPrimary = lastValidPrimary
                            parsed?.let { onProtocolChange(it.protocol.id) }
                            onEndpointsChange(lastValidPrimary, lastValidSecondary)
                        }
                    },
                    label = { Text("Primary DNS") },
                    placeholder = { Text("8.8.8.8, tcp://8.8.8.8, dot://host, https://...") },
                    isError = primaryError,
                    singleLine = true,
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri),
                    modifier = Modifier
                        .fillMaxWidth()
                        .onFocusChanged { primaryFocused = it.isFocused },
                    shape = RoundedCornerShape(10.dp)
                )

                OutlinedTextField(
                    value = secondaryText,
                    onValueChange = { v ->
                        secondaryText = v
                        if (v.isBlank() || DnsEndpoint.parseAuto(v) != null) {
                            lastValidSecondary = v.trim()
                            pendingSecondary = lastValidSecondary
                            onEndpointsChange(lastValidPrimary, lastValidSecondary)
                        }
                    },
                    label = { Text("Secondary DNS (Optional)") },
                    placeholder = { Text("Fallback endpoint") },
                    isError = secondaryError,
                    singleLine = true,
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri),
                    modifier = Modifier
                        .fillMaxWidth()
                        .onFocusChanged { secondaryFocused = it.isFocused },
                    shape = RoundedCornerShape(10.dp)
                )
            }

            if (primaryError || secondaryError) {
                Text(
                    text = "Syntax: ip[:port] or udp://ip[:port] (UDP), tcp://ip[:port] (TCP), domain[:port], dot://host[:port], or tls://host[:port] (DoT), https://host[:port][/path] (DoH).",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.error,
                    modifier = Modifier.padding(start = 4.dp, top = 2.dp)
                )
            }
            if (parsedPrimary != null && !secondaryError) {
                Text(
                    text = "Active: ${parsedPrimary.formatDisplay()}" +
                        (parsedSecondary?.let { " · Fallback: ${it.formatDisplay()}" } ?: ""),
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.padding(start = 4.dp, top = 2.dp)
                )
            }

            if (needsBootstrap) {
                Spacer(modifier = Modifier.height(8.dp))
                Surface(
                    shape = RoundedCornerShape(10.dp),
                    color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.55f),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(
                        modifier = Modifier.padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Text(
                            text = "Bootstrap DNS (for domain hostname)",
                            style = MaterialTheme.typography.bodyMedium,
                            fontWeight = FontWeight.Medium
                        )
                        Text(
                            text = "Leave blank to resolve the DoH/DoT domain using OpenVPN server-pushed DNS.",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        OutlinedTextField(
                            value = bootstrapText,
                            onValueChange = { v ->
                                bootstrapText = v
                                val parsed = DnsEndpoint.parseBootstrapAuto(v)
                                if (v.isBlank() || parsed != null) {
                                    pendingBootstrap = v.trim()
                                    onBootstrapChange(
                                        parsed?.protocol?.id ?: DnsProtocol.UDP.id,
                                        v.trim()
                                    )
                                }
                            },
                            label = { Text("Bootstrap DNS (Optional)") },
                            placeholder = { Text("ip[:port] or tcp://ip[:port]") },
                            isError = bootstrapError,
                            singleLine = true,
                            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri),
                            modifier = Modifier
                                .fillMaxWidth()
                                .onFocusChanged { bootstrapFocused = it.isFocused },
                            shape = RoundedCornerShape(10.dp)
                        )
                        if (bootstrapError) {
                            Text(
                                text = "Enter a valid IP[:port] (UDP) or tcp://IP[:port] (TCP).",
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.error
                            )
                        }
                    }
                }
            }

            Spacer(modifier = Modifier.height(6.dp))
            Text(
                text = "Note: If Android's system Private DNS is set to Strict/Hostname, Android may bypass port 53 in TUN Mode (still routed inside the tunnel).",
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(horizontal = 4.dp)
            )
        }
    }
}
