package com.eliyardo.omnia.ui

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.tween
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.shrinkVertically
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.AltRoute
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clipToBounds
import androidx.compose.ui.focus.onFocusChanged
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp

@Composable
internal fun ProxySettingsSection(
    socks5PortText: String,
    httpPortText: String,
    proxyAuthEnabled: Boolean,
    proxyUserText: String,
    proxyPassText: String,
    proxyPasswordDecryptError: Boolean = false,
    upstreamProxyEnabled: Boolean,
    upstreamHostText: String,
    upstreamPortText: String,
    upstreamUserText: String,
    upstreamPassText: String,
    upstreamProxyPasswordDecryptError: Boolean = false,
    upstreamProxyAllowCleartext: Boolean,
    onSocks5PortChange: (String) -> Unit,
    onSocks5PortFocusChanged: (Boolean) -> Unit = {},
    onHttpPortChange: (String) -> Unit,
    onHttpPortFocusChanged: (Boolean) -> Unit = {},
    onResetPorts: () -> Unit,
    onProxyAuthEnabledChange: (Boolean) -> Unit,
    onProxyUsernameChange: (String) -> Unit,
    onProxyUserFocusChanged: (Boolean) -> Unit = {},
    onProxyPasswordChange: (String) -> Unit,
    onProxyPassFocusChanged: (Boolean) -> Unit = {},
    onUpstreamEnabledChange: (Boolean) -> Unit,
    onUpstreamHostChange: (String) -> Unit,
    onUpstreamHostFocusChanged: (Boolean) -> Unit = {},
    onUpstreamPortChange: (String) -> Unit,
    onUpstreamPortFocusChanged: (Boolean) -> Unit = {},
    onUpstreamUserChange: (String) -> Unit,
    onUpstreamUserFocusChanged: (Boolean) -> Unit = {},
    onUpstreamPassChange: (String) -> Unit,
    onUpstreamPassFocusChanged: (Boolean) -> Unit = {},
    onUpstreamCleartextChange: (Boolean) -> Unit
) {
    SettingsSectionCard(
        icon = Icons.AutoMirrored.Filled.AltRoute,
        title = "Proxy Configuration",
        subtitle = "Local listening ports for proxy clients"
    ) {
        val isPortCollision = socks5PortText.trim().isNotEmpty() && socks5PortText.trim() == httpPortText.trim()

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            OutlinedTextField(
                value = socks5PortText,
                onValueChange = onSocks5PortChange,
                label = { Text("SOCKS5 Port") },
                placeholder = { Text("10880") },
                isError = isPortCollision,
                singleLine = true,
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                modifier = Modifier
                    .weight(1f)
                    .onFocusChanged { onSocks5PortFocusChanged(it.isFocused) },
                shape = RoundedCornerShape(10.dp)
            )

            OutlinedTextField(
                value = httpPortText,
                onValueChange = onHttpPortChange,
                label = { Text("HTTP Port") },
                placeholder = { Text("10890") },
                isError = isPortCollision,
                singleLine = true,
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                modifier = Modifier
                    .weight(1f)
                    .onFocusChanged { onHttpPortFocusChanged(it.isFocused) },
                shape = RoundedCornerShape(10.dp)
            )
        }

        if (isPortCollision) {
            Text(
                text = "SOCKS5 and HTTP ports cannot be the same.",
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.error,
                modifier = Modifier.padding(start = 4.dp)
            )
        }

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.End
        ) {
            TextButton(
                onClick = onResetPorts,
                colors = ButtonDefaults.textButtonColors(contentColor = MaterialTheme.colorScheme.onSurfaceVariant)
            ) {
                Text("Reset to Default (10880 / 10890)", style = MaterialTheme.typography.labelSmall)
            }
        }

        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

        SettingsSwitchRow(
            title = "Require Proxy Authentication",
            subtitle = "Require username & password to use the proxy",
            checked = proxyAuthEnabled,
            onCheckedChange = onProxyAuthEnabledChange
        )

        AnimatedVisibility(
            visible = proxyAuthEnabled,
            enter = fadeIn(animationSpec = tween(120)) + expandVertically(
                animationSpec = tween(180, easing = FastOutSlowInEasing),
                expandFrom = Alignment.Top
            ),
            exit = fadeOut(animationSpec = tween(80)) + shrinkVertically(
                animationSpec = tween(180, easing = FastOutSlowInEasing),
                shrinkTowards = Alignment.Top
            )
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .clipToBounds()
                    .padding(top = 6.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                OutlinedTextField(
                    value = proxyUserText,
                    onValueChange = onProxyUsernameChange,
                    label = { Text("Proxy Username") },
                    singleLine = true,
                    modifier = Modifier
                        .fillMaxWidth()
                        .onFocusChanged { onProxyUserFocusChanged(it.isFocused) },
                    shape = RoundedCornerShape(10.dp)
                )

                OutlinedTextField(
                    value = proxyPassText,
                    onValueChange = onProxyPasswordChange,
                    label = { Text("Proxy Password") },
                    singleLine = true,
                    visualTransformation = PasswordVisualTransformation(),
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password, autoCorrectEnabled = false),
                    modifier = Modifier
                        .fillMaxWidth()
                        .onFocusChanged { onProxyPassFocusChanged(it.isFocused) },
                    shape = RoundedCornerShape(10.dp)
                )

                if (proxyPasswordDecryptError) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        modifier = Modifier.padding(top = 2.dp, start = 4.dp)
                    ) {
                        Icon(
                            Icons.Default.Warning,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.error,
                            modifier = Modifier.size(14.dp)
                        )
                        Spacer(modifier = Modifier.width(4.dp))
                        Text(
                            text = "Stored password could not be decrypted. Please re-enter it.",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.error
                        )
                    }
                }

                val authIncomplete = proxyUserText.isBlank() || proxyPassText.isBlank()
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier.padding(top = 2.dp, start = 4.dp)
                ) {
                    Icon(
                        if (authIncomplete) Icons.Default.Info else Icons.Default.CheckCircle,
                        contentDescription = null,
                        tint = if (authIncomplete) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.primary,
                        modifier = Modifier.size(14.dp)
                    )
                    Spacer(modifier = Modifier.width(4.dp))
                    Text(
                        text = if (authIncomplete) {
                            "Enter both username and password to enforce authentication."
                        } else {
                            "Proxy authentication is active and enforced."
                        },
                        style = MaterialTheme.typography.labelSmall,
                        color = if (authIncomplete) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.primary
                    )
                }
            }
        }

        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

        SettingsSwitchRow(
            title = "Upstream HTTP Proxy",
            subtitle = "Route VPN tunnel connection through an upstream HTTP proxy",
            checked = upstreamProxyEnabled,
            onCheckedChange = onUpstreamEnabledChange
        )

        AnimatedVisibility(
            visible = upstreamProxyEnabled,
            enter = fadeIn(animationSpec = tween(120)) + expandVertically(
                animationSpec = tween(180, easing = FastOutSlowInEasing),
                expandFrom = Alignment.Top
            ),
            exit = fadeOut(animationSpec = tween(80)) + shrinkVertically(
                animationSpec = tween(180, easing = FastOutSlowInEasing),
                shrinkTowards = Alignment.Top
            )
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .clipToBounds()
                    .padding(top = 6.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    OutlinedTextField(
                        value = upstreamHostText,
                        onValueChange = onUpstreamHostChange,
                        label = { Text("Proxy Host / IP") },
                        placeholder = { Text("192.168.1.100") },
                        singleLine = true,
                        modifier = Modifier
                            .weight(2f)
                            .onFocusChanged { onUpstreamHostFocusChanged(it.isFocused) },
                        shape = RoundedCornerShape(10.dp)
                    )

                    OutlinedTextField(
                        value = upstreamPortText,
                        onValueChange = onUpstreamPortChange,
                        label = { Text("Port") },
                        placeholder = { Text("8080") },
                        singleLine = true,
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                        modifier = Modifier
                            .weight(1f)
                            .onFocusChanged { onUpstreamPortFocusChanged(it.isFocused) },
                        shape = RoundedCornerShape(10.dp)
                    )
                }

                OutlinedTextField(
                    value = upstreamUserText,
                    onValueChange = onUpstreamUserChange,
                    label = { Text("Username (Optional)") },
                    singleLine = true,
                    modifier = Modifier
                        .fillMaxWidth()
                        .onFocusChanged { onUpstreamUserFocusChanged(it.isFocused) },
                    shape = RoundedCornerShape(10.dp)
                )

                OutlinedTextField(
                    value = upstreamPassText,
                    onValueChange = onUpstreamPassChange,
                    label = { Text("Password (Optional)") },
                    singleLine = true,
                    visualTransformation = PasswordVisualTransformation(),
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password, autoCorrectEnabled = false),
                    modifier = Modifier
                        .fillMaxWidth()
                        .onFocusChanged { onUpstreamPassFocusChanged(it.isFocused) },
                    shape = RoundedCornerShape(10.dp)
                )

                if (upstreamProxyPasswordDecryptError) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        modifier = Modifier.padding(top = 2.dp, start = 4.dp)
                    ) {
                        Icon(
                            Icons.Default.Warning,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.error,
                            modifier = Modifier.size(14.dp)
                        )
                        Spacer(modifier = Modifier.width(4.dp))
                        Text(
                            text = "Stored upstream password could not be decrypted. Please re-enter it.",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.error
                        )
                    }
                }

                SettingsSwitchRow(
                    title = "Allow Cleartext Authentication",
                    subtitle = "Permits HTTP Basic authentication headers to the upstream proxy",
                    checked = upstreamProxyAllowCleartext,
                    onCheckedChange = onUpstreamCleartextChange
                )

                if (upstreamProxyAllowCleartext) {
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
                                text = "Cleartext Basic auth transmits upstream proxy credentials unencrypted over the network.",
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onErrorContainer
                            )
                        }
                    }
                }
            }
        }
    }
}
