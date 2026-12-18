package com.eliyardo.omnia.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Dns
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import com.eliyardo.omnia.dns.DnsEndpoint
import com.eliyardo.omnia.dns.DnsProtocol
import com.eliyardo.omnia.settings.AppSettings

@Composable
fun SettingsDnsSection(
    dnsProvider: String,
    customDnsProtocol: String,
    customDnsPrimary: String,
    customDnsSecondary: String,
    customDnsBootstrapProtocol: String,
    customDnsBootstrap: String,
    onProviderChange: (String) -> Unit,
    onProtocolChange: (String) -> Unit,
    onEndpointsChange: (String, String) -> Unit,
    onBootstrapChange: (String, String) -> Unit
) {
    val activeProtocol = DnsProtocol.fromId(customDnsProtocol)
    val bootstrapProto = DnsProtocol.fromId(customDnsBootstrapProtocol).let {
        if (it == DnsProtocol.TCP) DnsProtocol.TCP else DnsProtocol.UDP
    }

    var primaryText by remember(customDnsPrimary) { mutableStateOf(customDnsPrimary) }
    var secondaryText by remember(customDnsSecondary) { mutableStateOf(customDnsSecondary) }
    var bootstrapText by remember(customDnsBootstrap) { mutableStateOf(customDnsBootstrap) }

    val parsedPrimary = remember(primaryText, activeProtocol) {
        DnsEndpoint.parse(primaryText, activeProtocol)
    }
    val parsedSecondary = remember(secondaryText, activeProtocol) {
        if (secondaryText.isBlank()) null else DnsEndpoint.parse(secondaryText, activeProtocol)
    }
    val parsedBootstrap = remember(bootstrapText, bootstrapProto) {
        if (bootstrapText.isBlank()) null else DnsEndpoint.parse(bootstrapText, bootstrapProto)
    }

    val primaryError = primaryText.isNotBlank() && parsedPrimary == null
    val secondaryError = secondaryText.isNotBlank() && parsedSecondary == null
    val bootstrapError = bootstrapText.isNotBlank() && parsedBootstrap == null

    val needsBootstrap = (activeProtocol == DnsProtocol.DOH || activeProtocol == DnsProtocol.DOT) &&
        ((parsedPrimary != null && !parsedPrimary.isIpLiteral) ||
            (parsedSecondary != null && !parsedSecondary.isIpLiteral))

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
                "Plain UDP, Plain TCP, DoH, or DoT with optional port"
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
            Text(
                text = "Protocol",
                style = MaterialTheme.typography.bodyMedium,
                fontWeight = FontWeight.Medium
            )
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                val chips = listOf(
                    DnsProtocol.UDP to "UDP",
                    DnsProtocol.TCP to "TCP",
                    DnsProtocol.DOH to "DoH",
                    DnsProtocol.DOT to "DoT"
                )
                chips.forEach { (proto, shortLabel) ->
                    FilterChip(
                        selected = activeProtocol == proto,
                        onClick = { onProtocolChange(proto.id) },
                        label = { Text(shortLabel) }
                    )
                }
            }

            val placeholder = when (activeProtocol) {
                DnsProtocol.UDP -> "e.g. 1.1.1.1 or 1.1.1.1:5353 (default :53)"
                DnsProtocol.TCP -> "e.g. 1.1.1.1 or 1.1.1.1:5353 (default :53)"
                DnsProtocol.DOH -> "e.g. https://dns.quad9.net/dns-query or 1.1.1.1"
                DnsProtocol.DOT -> "e.g. tls://dns.quad9.net or 1.1.1.1:853"
            }

            Column(
                modifier = Modifier.fillMaxWidth(),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                OutlinedTextField(
                    value = primaryText,
                    onValueChange = { v ->
                        primaryText = v
                        if (v.isBlank() || DnsEndpoint.parse(v, activeProtocol) != null) {
                            onEndpointsChange(v.trim(), secondaryText.trim())
                        }
                    },
                    label = { Text("Primary DNS (${activeProtocol.label})") },
                    placeholder = { Text(placeholder) },
                    isError = primaryError,
                    singleLine = true,
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri),
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(10.dp)
                )

                OutlinedTextField(
                    value = secondaryText,
                    onValueChange = { v ->
                        secondaryText = v
                        if (v.isBlank() || DnsEndpoint.parse(v, activeProtocol) != null) {
                            onEndpointsChange(primaryText.trim(), v.trim())
                        }
                    },
                    label = { Text("Secondary DNS (Optional)") },
                    placeholder = { Text("Fallback endpoint") },
                    isError = secondaryError,
                    singleLine = true,
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri),
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(10.dp)
                )
            }

            if (primaryError || secondaryError) {
                val errHint = when (activeProtocol) {
                    DnsProtocol.UDP, DnsProtocol.TCP ->
                        "Plain ${activeProtocol.name} requires an IPv4/IPv6 address (optional :port) to prevent bootstrap leaks."
                    DnsProtocol.DOH ->
                        "Enter a valid domain, https://host[:port][/path], or IP[:port]."
                    DnsProtocol.DOT ->
                        "Enter a valid domain, tls://host[:port], or IP[:port]."
                }
                Text(
                    text = errHint,
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.error,
                    modifier = Modifier.padding(start = 4.dp, top = 2.dp)
                )
            } else if (parsedPrimary != null) {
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
                            text = "Leave blank to resolve the DoH/DoT domain using OpenVPN server-pushed DNS strictly inside the tunnel (prevents ISP DNS leaks).",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            FilterChip(
                                selected = bootstrapProto == DnsProtocol.UDP,
                                onClick = { onBootstrapChange(DnsProtocol.UDP.id, bootstrapText.trim()) },
                                label = { Text("Bootstrap UDP") }
                            )
                            FilterChip(
                                selected = bootstrapProto == DnsProtocol.TCP,
                                onClick = { onBootstrapChange(DnsProtocol.TCP.id, bootstrapText.trim()) },
                                label = { Text("Bootstrap TCP") }
                            )
                        }
                        OutlinedTextField(
                            value = bootstrapText,
                            onValueChange = { v ->
                                bootstrapText = v
                                if (v.isBlank() || DnsEndpoint.parse(v, bootstrapProto) != null) {
                                    onBootstrapChange(bootstrapProto.id, v.trim())
                                }
                            },
                            label = { Text("Bootstrap IP[:port] (Optional)") },
                            placeholder = { Text("Blank = server-pushed DNS inside tunnel") },
                            isError = bootstrapError,
                            singleLine = true,
                            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri),
                            modifier = Modifier.fillMaxWidth(),
                            shape = RoundedCornerShape(10.dp)
                        )
                        if (bootstrapError) {
                            Text(
                                text = "Bootstrap DNS must be a valid IPv4/IPv6 address with optional :port.",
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
