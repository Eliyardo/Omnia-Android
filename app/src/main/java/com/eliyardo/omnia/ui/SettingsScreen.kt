package com.eliyardo.omnia.ui

import android.widget.Toast
import androidx.activity.compose.BackHandler
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.tween
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.shrinkVertically
import androidx.compose.animation.slideInHorizontally
import androidx.compose.animation.slideOutHorizontally
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.AltRoute
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.automirrored.filled.ArrowForward
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.clipToBounds
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.eliyardo.omnia.R
import com.eliyardo.omnia.settings.AppSettings
import kotlinx.coroutines.launch

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SettingsScreen(
    viewModel: MainViewModel,
    onBack: () -> Unit,
    modifier: Modifier = Modifier,
    onOpenLogs: () -> Unit = {}
) {
    val scope = rememberCoroutineScope()
    var showSplitTunnelScreen by remember { mutableStateOf(false) }
    var showLicensesDialog by remember { mutableStateOf(false) }

    if (showSplitTunnelScreen) {
        SplitTunnelScreen(
            viewModel = viewModel,
            onBack = { showSplitTunnelScreen = false }
        )
        return
    }

    // Intercept hardware and gesture back buttons to return to main screen
    BackHandler(onBack = onBack)

    val context = LocalContext.current

    val themeMode by viewModel.themeMode.collectAsState()
    val tunnelMode by viewModel.tunnelMode.collectAsState()
    val socks5PortOrNull by viewModel.settings.socks5Port.collectAsState(initial = null)
    val socks5Port = socks5PortOrNull ?: AppSettings.DEFAULT_SOCKS5_PORT
    val httpPortOrNull by viewModel.settings.httpPort.collectAsState(initial = null)
    val httpPort = httpPortOrNull ?: AppSettings.DEFAULT_HTTP_PORT
    val proxyAuthEnabled by viewModel.settings.proxyAuthEnabled.collectAsState(initial = false)
    val proxyUsernameOrNull by viewModel.settings.proxyUsername.collectAsState(initial = null)
    val proxyUsername = proxyUsernameOrNull ?: ""
    val proxyPasswordOrNull by viewModel.settings.proxyPassword.collectAsState(initial = null)
    val proxyPassword = proxyPasswordOrNull ?: ""
    val proxyPasswordDecryptError by viewModel.settings.proxyPasswordDecryptError.collectAsState(initial = false)
    val dnsProvider by viewModel.settings.dnsProvider.collectAsState(initial = AppSettings.DNS_PROVIDER_SERVER)
    val customDnsPrimaryOrNull by viewModel.settings.customDnsPrimary.collectAsState(initial = null)
    val customDnsSecondaryOrNull by viewModel.settings.customDnsSecondary.collectAsState(initial = null)
    val customDnsBootstrapOrNull by viewModel.settings.customDnsBootstrap.collectAsState(initial = null)
    val autoReconnect by viewModel.settings.autoReconnect.collectAsState(initial = true)
    val reconnectDelayOrNull by viewModel.settings.reconnectDelaySeconds.collectAsState(initial = null)
    val allowLan by viewModel.settings.allowLan.collectAsState(initial = false)
    val ipv6Enabled by viewModel.settings.ipv6Enabled.collectAsState(initial = true)
    val blockTrafficOnDrop by viewModel.settings.blockTrafficOnDrop.collectAsState(initial = true)
    val isSplitEnabled by viewModel.settings.splitTunnelEnabled.collectAsState(initial = false)
    val selectedApps by viewModel.settings.splitTunnelApps.collectAsState(initial = emptySet())

    val vpnProtocolOverride by viewModel.settings.vpnProtocolOverride.collectAsState(initial = AppSettings.PROTO_ADAPTIVE)
    val connectionTimeout by viewModel.settings.connectionTimeout.collectAsState(initial = AppSettings.TIMEOUT_1M)
    val securityLevel by viewModel.settings.securityLevel.collectAsState(initial = AppSettings.SECURITY_LEVEL_PREFERRED)
    val enforceTls13 by viewModel.settings.enforceTls13.collectAsState(initial = false)
    val confirmationMode by viewModel.settings.confirmationMode.collectAsState(initial = AppSettings.CONFIRM_NONE)
    val seamlessTunnel by viewModel.settings.seamlessTunnel.collectAsState(initial = true)
    val batterySaver by viewModel.settings.batterySaver.collectAsState(initial = false)
    val captivePortalDetection by viewModel.settings.captivePortalDetection.collectAsState(initial = true)
    val shortcutMinimize by viewModel.settings.shortcutMinimize.collectAsState(initial = true)
    val bypassLanTun by viewModel.settings.bypassLanTun.collectAsState(initial = true)

    val upstreamProxyEnabled by viewModel.settings.upstreamProxyEnabled.collectAsState(initial = false)
    val upstreamProxyHostOrNull by viewModel.settings.upstreamProxyHost.collectAsState(initial = null)
    val upstreamProxyPortOrNull by viewModel.settings.upstreamProxyPort.collectAsState(initial = null)
    val upstreamProxyUsernameOrNull by viewModel.settings.upstreamProxyUsername.collectAsState(initial = null)
    val upstreamProxyPasswordOrNull by viewModel.settings.upstreamProxyPassword.collectAsState(initial = null)
    val upstreamProxyPassword = upstreamProxyPasswordOrNull ?: ""
    val upstreamProxyPasswordDecryptError by viewModel.settings.upstreamProxyPasswordDecryptError.collectAsState(initial = false)
    val upstreamProxyAllowCleartext by viewModel.settings.upstreamProxyAllowCleartext.collectAsState(initial = false)

    var socks5PortText by remember { mutableStateOf(AppSettings.DEFAULT_SOCKS5_PORT.toString()) }
    var socks5PortLoaded by remember { mutableStateOf(false) }
    var socks5PortFocused by remember { mutableStateOf(false) }
    var pendingSocks5Port by remember { mutableStateOf<String?>(null) }
    LaunchedEffect(socks5PortOrNull, socks5PortFocused) {
        val loaded = socks5PortOrNull?.toString() ?: return@LaunchedEffect
        if (pendingSocks5Port == loaded) pendingSocks5Port = null
        if (!socks5PortLoaded || (!socks5PortFocused && pendingSocks5Port == null)) {
            socks5PortText = loaded
            socks5PortLoaded = true
        }
    }

    var httpPortText by remember { mutableStateOf(AppSettings.DEFAULT_HTTP_PORT.toString()) }
    var httpPortLoaded by remember { mutableStateOf(false) }
    var httpPortFocused by remember { mutableStateOf(false) }
    var pendingHttpPort by remember { mutableStateOf<String?>(null) }
    LaunchedEffect(httpPortOrNull, httpPortFocused) {
        val loaded = httpPortOrNull?.toString() ?: return@LaunchedEffect
        if (pendingHttpPort == loaded) pendingHttpPort = null
        if (!httpPortLoaded || (!httpPortFocused && pendingHttpPort == null)) {
            httpPortText = loaded
            httpPortLoaded = true
        }
    }

    var proxyUserText by remember { mutableStateOf("") }
    var proxyUserLoaded by remember { mutableStateOf(false) }
    var proxyUserFocused by remember { mutableStateOf(false) }
    var pendingProxyUser by remember { mutableStateOf<String?>(null) }
    LaunchedEffect(proxyUsernameOrNull, proxyUserFocused) {
        val loaded = proxyUsernameOrNull ?: return@LaunchedEffect
        if (pendingProxyUser == loaded) pendingProxyUser = null
        if (!proxyUserLoaded || (!proxyUserFocused && pendingProxyUser == null)) {
            proxyUserText = loaded
            proxyUserLoaded = true
        }
    }

    var proxyPassText by remember { mutableStateOf("") }
    var proxyPassLoaded by remember { mutableStateOf(false) }
    var proxyPassFocused by remember { mutableStateOf(false) }
    var pendingProxyPass by remember { mutableStateOf<String?>(null) }
    LaunchedEffect(proxyPasswordOrNull, proxyPassFocused) {
        val loaded = proxyPasswordOrNull ?: return@LaunchedEffect
        if (pendingProxyPass == loaded) pendingProxyPass = null
        if (!proxyPassLoaded || (!proxyPassFocused && pendingProxyPass == null)) {
            proxyPassText = loaded
            proxyPassLoaded = true
        }
    }
    LaunchedEffect(proxyPassText, proxyPassLoaded) {
        if (!proxyPassLoaded || pendingProxyPass == null || proxyPassText == proxyPassword) return@LaunchedEffect
        kotlinx.coroutines.delay(300)
        viewModel.settings.setProxyPassword(proxyPassText)
    }

    var reconnectDelayText by remember { mutableStateOf("5") }
    var reconnectDelayLoaded by remember { mutableStateOf(false) }
    var reconnectDelayFocused by remember { mutableStateOf(false) }
    var pendingReconnectDelay by remember { mutableStateOf<String?>(null) }
    LaunchedEffect(reconnectDelayOrNull, reconnectDelayFocused) {
        val loaded = reconnectDelayOrNull?.toString() ?: return@LaunchedEffect
        if (pendingReconnectDelay == loaded) pendingReconnectDelay = null
        if (!reconnectDelayLoaded || (!reconnectDelayFocused && pendingReconnectDelay == null)) {
            reconnectDelayText = loaded
            reconnectDelayLoaded = true
        }
    }

    var upstreamHostText by remember { mutableStateOf("") }
    var upstreamHostLoaded by remember { mutableStateOf(false) }
    var upstreamHostFocused by remember { mutableStateOf(false) }
    var pendingUpstreamHost by remember { mutableStateOf<String?>(null) }
    LaunchedEffect(upstreamProxyHostOrNull, upstreamHostFocused) {
        val loaded = upstreamProxyHostOrNull ?: return@LaunchedEffect
        if (pendingUpstreamHost == loaded) pendingUpstreamHost = null
        if (!upstreamHostLoaded || (!upstreamHostFocused && pendingUpstreamHost == null)) {
            upstreamHostText = loaded
            upstreamHostLoaded = true
        }
    }

    var upstreamPortText by remember { mutableStateOf("8080") }
    var upstreamPortLoaded by remember { mutableStateOf(false) }
    var upstreamPortFocused by remember { mutableStateOf(false) }
    var pendingUpstreamPort by remember { mutableStateOf<String?>(null) }
    LaunchedEffect(upstreamProxyPortOrNull, upstreamPortFocused) {
        val loaded = upstreamProxyPortOrNull?.toString() ?: return@LaunchedEffect
        if (pendingUpstreamPort == loaded) pendingUpstreamPort = null
        if (!upstreamPortLoaded || (!upstreamPortFocused && pendingUpstreamPort == null)) {
            upstreamPortText = loaded
            upstreamPortLoaded = true
        }
    }

    var upstreamUserText by remember { mutableStateOf("") }
    var upstreamUserLoaded by remember { mutableStateOf(false) }
    var upstreamUserFocused by remember { mutableStateOf(false) }
    var pendingUpstreamUser by remember { mutableStateOf<String?>(null) }
    LaunchedEffect(upstreamProxyUsernameOrNull, upstreamUserFocused) {
        val loaded = upstreamProxyUsernameOrNull ?: return@LaunchedEffect
        if (pendingUpstreamUser == loaded) pendingUpstreamUser = null
        if (!upstreamUserLoaded || (!upstreamUserFocused && pendingUpstreamUser == null)) {
            upstreamUserText = loaded
            upstreamUserLoaded = true
        }
    }

    var upstreamPassText by remember { mutableStateOf("") }
    var upstreamPassLoaded by remember { mutableStateOf(false) }
    var upstreamPassFocused by remember { mutableStateOf(false) }
    var pendingUpstreamPass by remember { mutableStateOf<String?>(null) }
    LaunchedEffect(upstreamProxyPasswordOrNull, upstreamPassFocused) {
        val loaded = upstreamProxyPasswordOrNull ?: return@LaunchedEffect
        if (pendingUpstreamPass == loaded) pendingUpstreamPass = null
        if (!upstreamPassLoaded || (!upstreamPassFocused && pendingUpstreamPass == null)) {
            upstreamPassText = loaded
            upstreamPassLoaded = true
        }
    }
    LaunchedEffect(upstreamPassText, upstreamPassLoaded) {
        if (!upstreamPassLoaded || pendingUpstreamPass == null || upstreamPassText == upstreamProxyPassword) return@LaunchedEffect
        kotlinx.coroutines.delay(300)
        viewModel.settings.setUpstreamProxyPassword(upstreamPassText)
    }

    Scaffold(
        modifier = modifier.fillMaxSize(),
        topBar = {
            TopAppBar(
                title = {
                    Column {
                        Text(
                            text = "Settings",
                            style = MaterialTheme.typography.titleLarge,
                            fontWeight = FontWeight.Bold,
                            color = MaterialTheme.colorScheme.onBackground
                        )
                        Text(
                            text = "Configuration & Preferences",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(
                            Icons.AutoMirrored.Filled.ArrowBack,
                            contentDescription = "Back",
                            tint = MaterialTheme.colorScheme.onBackground
                        )
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = MaterialTheme.colorScheme.background
                )
            )
        },
        containerColor = MaterialTheme.colorScheme.background
    ) { innerPadding ->
        Column(
            modifier = modifier
                .fillMaxSize()
                .padding(innerPadding)
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 16.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp)
        ) {
            // ================= SECTION 1: APPEARANCE =================
            SettingsSectionCard(
                icon = Icons.Default.Palette,
                title = "Appearance",
                subtitle = "Choose your color palette"
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(10.dp))
                        .background(MaterialTheme.colorScheme.surfaceVariant)
                        .padding(4.dp),
                    horizontalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    ThemeOptionSegment(
                        label = "System",
                        icon = Icons.Default.BrightnessAuto,
                        isSelected = themeMode == AppSettings.THEME_SYSTEM,
                        modifier = Modifier.weight(1f),
                        onClick = { scope.launch { viewModel.settings.setThemeMode(AppSettings.THEME_SYSTEM) } }
                    )
                    ThemeOptionSegment(
                        label = "Dark",
                        icon = Icons.Default.DarkMode,
                        isSelected = themeMode == AppSettings.THEME_DARK,
                        modifier = Modifier.weight(1f),
                        onClick = { scope.launch { viewModel.settings.setThemeMode(AppSettings.THEME_DARK) } }
                    )
                    ThemeOptionSegment(
                        label = "Light",
                        icon = Icons.Default.LightMode,
                        isSelected = themeMode == AppSettings.THEME_LIGHT,
                        modifier = Modifier.weight(1f),
                        onClick = { scope.launch { viewModel.settings.setThemeMode(AppSettings.THEME_LIGHT) } }
                    )
                }
            }

            // ================= SECTION 2: ROUTING MODE (PROXY vs TUN) =================
            SettingsSectionCard(
                icon = Icons.Default.VpnLock,
                title = "Tunnel Operation Mode",
                subtitle = "Select between userspace proxy or system-wide VPN"
            ) {
                val isTun = tunnelMode == AppSettings.TUNNEL_MODE_TUN
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(10.dp))
                        .background(MaterialTheme.colorScheme.surfaceVariant)
                        .padding(4.dp),
                    horizontalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    // Left: TUN Mode
                    Surface(
                        modifier = Modifier
                            .weight(1f)
                            .clip(RoundedCornerShape(8.dp))
                            .clickable {
                                scope.launch { viewModel.settings.setTunnelMode(AppSettings.TUNNEL_MODE_TUN) }
                            },
                        shape = RoundedCornerShape(8.dp),
                        color = if (isTun) MaterialTheme.colorScheme.surface else Color.Transparent,
                        border = if (isTun) androidx.compose.foundation.BorderStroke(1.dp, MaterialTheme.colorScheme.outline) else null
                    ) {
                        Column(
                            modifier = Modifier.padding(vertical = 10.dp, horizontal = 8.dp),
                            horizontalAlignment = Alignment.CenterHorizontally
                        ) {
                            Text(
                                text = "TUN Mode",
                                style = MaterialTheme.typography.labelMedium,
                                fontWeight = if (isTun) FontWeight.Bold else FontWeight.Medium,
                                color = if (isTun) MaterialTheme.colorScheme.onSurface else MaterialTheme.colorScheme.onSurfaceVariant
                            )
                            Text(
                                text = "System-Wide Routing",
                                style = MaterialTheme.typography.labelSmall,
                                fontSize = 9.sp,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }

                    // Right: Proxy Mode
                    Surface(
                        modifier = Modifier
                            .weight(1f)
                            .clip(RoundedCornerShape(8.dp))
                            .clickable {
                                scope.launch { viewModel.settings.setTunnelMode(AppSettings.TUNNEL_MODE_PROXY) }
                            },
                        shape = RoundedCornerShape(8.dp),
                        color = if (!isTun) MaterialTheme.colorScheme.surface else Color.Transparent,
                        border = if (!isTun) androidx.compose.foundation.BorderStroke(1.dp, MaterialTheme.colorScheme.outline) else null
                    ) {
                        Column(
                            modifier = Modifier.padding(vertical = 10.dp, horizontal = 8.dp),
                            horizontalAlignment = Alignment.CenterHorizontally
                        ) {
                            Text(
                                text = "Proxy Mode",
                                style = MaterialTheme.typography.labelMedium,
                                fontWeight = if (!isTun) FontWeight.Bold else FontWeight.Medium,
                                color = if (!isTun) MaterialTheme.colorScheme.onSurface else MaterialTheme.colorScheme.onSurfaceVariant
                            )
                            Text(
                                text = "SOCKS5 & HTTP",
                                style = MaterialTheme.typography.labelSmall,
                                fontSize = 9.sp,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }
                }

                // If TUN Mode: Show Per-App Routing (Split Tunneling) Button
                if (isTun) {
                    Spacer(modifier = Modifier.height(4.dp))
                    Surface(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(10.dp))
                            .clickable { showSplitTunnelScreen = true },
                        shape = RoundedCornerShape(10.dp),
                        color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.5f),
                        border = androidx.compose.foundation.BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant)
                    ) {
                        Row(
                            modifier = Modifier.padding(12.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Icon(
                                Icons.Default.Apps,
                                contentDescription = null,
                                tint = MaterialTheme.colorScheme.onSurface,
                                modifier = Modifier.size(24.dp)
                            )
                            Spacer(modifier = Modifier.width(12.dp))
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = "Per-App Routing (Split Tunneling)",
                                    style = MaterialTheme.typography.bodyMedium,
                                    fontWeight = FontWeight.Bold,
                                    color = MaterialTheme.colorScheme.onSurface
                                )
                                Text(
                                    text = if (isSplitEnabled) {
                                        "${selectedApps.size} apps configured"
                                    } else {
                                        "All phone apps route through VPN (Tap to configure)"
                                    },
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                            Icon(
                                Icons.AutoMirrored.Filled.ArrowForward,
                                contentDescription = "Open",
                                tint = MaterialTheme.colorScheme.onSurfaceVariant,
                                modifier = Modifier.size(18.dp)
                            )
                        }
                    }

                    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

                    // Bypass Local LAN Switch
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = "Bypass Local LAN",
                                style = MaterialTheme.typography.bodyMedium,
                                fontWeight = FontWeight.SemiBold,
                                color = MaterialTheme.colorScheme.onSurface
                            )
                            Text(
                                text = "Exclude local network traffic (IPv4 private subnets & IPv6 local links) so local devices and printers remain accessible",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                        Switch(
                            checked = bypassLanTun,
                            onCheckedChange = { enabled ->
                                scope.launch { viewModel.settings.setBypassLanTun(enabled) }
                            }
                        )
                    }
                }
            }

            // ================= SECTION 3: PROXY PORTS (PROXY MODE) =================
            ProxySettingsSection(
                socks5PortText = socks5PortText,
                httpPortText = httpPortText,
                proxyAuthEnabled = proxyAuthEnabled,
                proxyUserText = proxyUserText,
                proxyPassText = proxyPassText,
                proxyPasswordDecryptError = proxyPasswordDecryptError,
                upstreamProxyEnabled = upstreamProxyEnabled,
                upstreamHostText = upstreamHostText,
                upstreamPortText = upstreamPortText,
                upstreamUserText = upstreamUserText,
                upstreamPassText = upstreamPassText,
                upstreamProxyPasswordDecryptError = upstreamProxyPasswordDecryptError,
                upstreamProxyAllowCleartext = upstreamProxyAllowCleartext,
                onSocks5PortChange = { v ->
                    socks5PortText = v
                    v.toIntOrNull()?.let { port ->
                        val otherPort = httpPortText.toIntOrNull() ?: httpPort
                        if (port in 1024..65535 && port != otherPort) {
                            pendingSocks5Port = port.toString()
                            scope.launch { viewModel.settings.setSocks5Port(port) }
                        }
                    }
                },
                onSocks5PortFocusChanged = { socks5PortFocused = it },
                onHttpPortChange = { v ->
                    httpPortText = v
                    v.toIntOrNull()?.let { port ->
                        val otherPort = socks5PortText.toIntOrNull() ?: socks5Port
                        if (port in 1024..65535 && port != otherPort) {
                            pendingHttpPort = port.toString()
                            scope.launch { viewModel.settings.setHttpPort(port) }
                        }
                    }
                },
                onHttpPortFocusChanged = { httpPortFocused = it },
                onResetPorts = {
                    socks5PortText = "10880"
                    httpPortText = "10890"
                    pendingSocks5Port = "10880"
                    pendingHttpPort = "10890"
                    scope.launch {
                        viewModel.settings.setSocks5Port(10880)
                        viewModel.settings.setHttpPort(10890)
                    }
                },
                onProxyAuthEnabledChange = { enabled ->
                    scope.launch {
                        viewModel.settings.setProxyAuthEnabled(enabled)
                        if (!enabled && allowLan) {
                            viewModel.settings.setAllowLan(false)
                        }
                    }
                },
                onProxyUsernameChange = { v ->
                    proxyUserText = v
                    pendingProxyUser = v.trim()
                    scope.launch { viewModel.settings.setProxyUsername(v) }
                },
                onProxyUserFocusChanged = { proxyUserFocused = it },
                onProxyPasswordChange = { v ->
                    proxyPassText = v
                    pendingProxyPass = v
                },
                onProxyPassFocusChanged = { focused ->
                    proxyPassFocused = focused
                    if (!focused && pendingProxyPass != null && pendingProxyPass != proxyPassword) {
                        val toSave = pendingProxyPass!!
                        scope.launch { viewModel.settings.setProxyPassword(toSave) }
                    }
                },
                onUpstreamEnabledChange = { enabled ->
                    scope.launch { viewModel.settings.setUpstreamProxyEnabled(enabled) }
                },
                onUpstreamHostChange = { v ->
                    upstreamHostText = v
                    pendingUpstreamHost = v.trim()
                    scope.launch { viewModel.settings.setUpstreamProxyHost(v) }
                },
                onUpstreamHostFocusChanged = { upstreamHostFocused = it },
                onUpstreamPortChange = { v ->
                    upstreamPortText = v
                    v.toIntOrNull()?.let { p ->
                        if (p in 1..65535) {
                            pendingUpstreamPort = p.toString()
                            scope.launch { viewModel.settings.setUpstreamProxyPort(p) }
                        }
                    }
                },
                onUpstreamPortFocusChanged = { upstreamPortFocused = it },
                onUpstreamUserChange = { v ->
                    upstreamUserText = v
                    pendingUpstreamUser = v.trim()
                    scope.launch { viewModel.settings.setUpstreamProxyUsername(v) }
                },
                onUpstreamUserFocusChanged = { upstreamUserFocused = it },
                onUpstreamPassChange = { v ->
                    upstreamPassText = v
                    pendingUpstreamPass = v
                },
                onUpstreamPassFocusChanged = { focused ->
                    upstreamPassFocused = focused
                    if (!focused && pendingUpstreamPass != null && pendingUpstreamPass != upstreamProxyPassword) {
                        val toSave = pendingUpstreamPass!!
                        scope.launch { viewModel.settings.setUpstreamProxyPassword(toSave) }
                    }
                },
                onUpstreamCleartextChange = { allowed ->
                    scope.launch { viewModel.settings.setUpstreamProxyAllowCleartext(allowed) }
                }
            )

            // ================= SECTION 4: DNS CONFIGURATION =================
            SettingsDnsSection(
                dnsProvider = dnsProvider,
                customDnsPrimary = customDnsPrimaryOrNull,
                customDnsSecondary = customDnsSecondaryOrNull,
                customDnsBootstrap = customDnsBootstrapOrNull,
                onProviderChange = { id -> scope.launch { viewModel.settings.setDnsProvider(id) } },
                onProtocolChange = { proto -> scope.launch { viewModel.settings.setCustomDnsProtocol(proto) } },
                onEndpointsChange = { prim, sec -> scope.launch { viewModel.settings.setCustomDns(prim, sec) } },
                onBootstrapChange = { proto, ep -> scope.launch { viewModel.settings.setCustomDnsBootstrap(proto, ep) } }
            )

            // ================= SECTION 5: NETWORK & SHARING =================
            SettingsSectionCard(
                icon = Icons.Default.Router,
                title = "Network & Sharing",
                subtitle = "Local interface and IPv6"
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = "Allow LAN Access",
                            style = MaterialTheme.typography.bodyMedium,
                            fontWeight = FontWeight.SemiBold,
                            color = MaterialTheme.colorScheme.onSurface
                        )
                        Text(
                            text = "Listen on 0.0.0.0 so other devices on Wi-Fi can connect",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    Switch(
                        checked = allowLan,
                        onCheckedChange = { enabled ->
                            scope.launch {
                                viewModel.settings.setAllowLan(enabled)
                            }
                        }
                    )
                }

                if (allowLan) {
                    val isEffectiveLan = proxyAuthEnabled && proxyUserText.isNotBlank() && proxyPassText.isNotBlank() && !proxyPasswordDecryptError
                    Card(
                        colors = CardDefaults.cardColors(
                            containerColor = if (isEffectiveLan) MaterialTheme.colorScheme.primaryContainer else MaterialTheme.colorScheme.errorContainer
                        ),
                        shape = RoundedCornerShape(8.dp)
                    ) {
                        Row(modifier = Modifier.padding(10.dp), verticalAlignment = Alignment.CenterVertically) {
                            Icon(
                                if (isEffectiveLan) Icons.Default.Shield else Icons.Default.Warning,
                                contentDescription = null,
                                tint = if (isEffectiveLan) MaterialTheme.colorScheme.onPrimaryContainer else MaterialTheme.colorScheme.onErrorContainer,
                                modifier = Modifier.size(20.dp)
                            )
                            Spacer(modifier = Modifier.width(8.dp))
                            Text(
                                text = if (isEffectiveLan) {
                                    "LAN sharing active: Bound to 0.0.0.0 with proxy authentication enabled. Note: HTTP Basic and SOCKS5 username/password auth travel unencrypted over your local network — use only on trusted Wi-Fi."
                                } else {
                                    when {
                                        proxyPasswordDecryptError -> "LAN access paused: Bound to 127.0.0.1 because the stored proxy password could not be decrypted. Re-enter it above."
                                        proxyAuthEnabled -> "LAN access paused: Bound to 127.0.0.1 until both proxy username and password are entered above."
                                        else -> "LAN access paused: Bound to 127.0.0.1 until Proxy Authentication (username and password) is enabled above."
                                    }
                                },
                                style = MaterialTheme.typography.labelSmall,
                                color = if (isEffectiveLan) MaterialTheme.colorScheme.onPrimaryContainer else MaterialTheme.colorScheme.onErrorContainer
                            )
                        }
                    }
                }

                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = "IPv6 Support",
                            style = MaterialTheme.typography.bodyMedium,
                            fontWeight = FontWeight.SemiBold,
                            color = MaterialTheme.colorScheme.onSurface
                        )
                        Text(
                            text = "Enable IPv6 packets through the tunnel",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    Switch(
                        checked = ipv6Enabled,
                        onCheckedChange = { enabled ->
                            scope.launch { viewModel.settings.setIpv6Enabled(enabled) }
                        }
                    )
                }
            }

            // ================= SECTION 6: OPENVPN COMPATIBILITY & PROTOCOL =================
            ProtocolSettingsSection(
                vpnProtocolOverride = vpnProtocolOverride,
                connectionTimeout = connectionTimeout,
                securityLevel = securityLevel,
                enforceTls13 = enforceTls13,
                autoReconnect = autoReconnect,
                reconnectDelayText = reconnectDelayText,
                blockTrafficOnDrop = blockTrafficOnDrop,
                seamlessTunnel = seamlessTunnel,
                batterySaver = batterySaver,
                captivePortalDetection = captivePortalDetection,
                shortcutMinimize = shortcutMinimize,
                confirmationMode = confirmationMode,
                onProtocolOverrideChange = { proto -> scope.launch { viewModel.settings.setVpnProtocolOverride(proto) } },
                onConnectionTimeoutChange = { sec -> scope.launch { viewModel.settings.setConnectionTimeout(sec) } },
                onSecurityLevelChange = { level -> scope.launch { viewModel.settings.setSecurityLevel(level) } },
                onEnforceTls13Change = { enabled -> scope.launch { viewModel.settings.setEnforceTls13(enabled) } },
                onAutoReconnectChange = { enabled -> scope.launch { viewModel.settings.setAutoReconnect(enabled) } },
                onReconnectDelayChange = { v ->
                    reconnectDelayText = v
                    v.toIntOrNull()?.let { delay ->
                        if (delay in 1..120) {
                            pendingReconnectDelay = delay.toString()
                            scope.launch { viewModel.settings.setReconnectDelay(delay) }
                        }
                    }
                },
                onReconnectDelayFocusChanged = { reconnectDelayFocused = it },
                onBlockTrafficOnDropChange = { enabled -> scope.launch { viewModel.settings.setBlockTrafficOnDrop(enabled) } },
                onSeamlessTunnelChange = { enabled -> scope.launch { viewModel.settings.setSeamlessTunnel(enabled) } },
                onBatterySaverChange = { enabled -> scope.launch { viewModel.settings.setBatterySaver(enabled) } },
                onCaptivePortalDetectionChange = { enabled -> scope.launch { viewModel.settings.setCaptivePortalDetection(enabled) } },
                onShortcutMinimizeChange = { enabled -> scope.launch { viewModel.settings.setShortcutMinimize(enabled) } },
                onConfirmationModeChange = { mode -> scope.launch { viewModel.settings.setConfirmationMode(mode) } }
            )

            // Quick shortcuts to Connection Logs and System Always-on VPN Settings
            SettingsSectionCard(
                icon = Icons.Default.AdminPanelSettings,
                title = "System & Diagnostics",
                subtitle = "Always-on VPN settings and live connection logs"
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(8.dp))
                        .clickable { onOpenLogs() }
                        .padding(vertical = 8.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = "Connection Logs",
                            style = MaterialTheme.typography.bodyMedium,
                            fontWeight = FontWeight.SemiBold,
                            color = MaterialTheme.colorScheme.onSurface
                        )
                        Text(
                            text = "View, filter, copy, and export live tunnel & DNS logs",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    Icon(
                        imageVector = Icons.AutoMirrored.Filled.ArrowForward,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }

                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(8.dp))
                        .clickable {
                            try {
                                context.startActivity(
                                    android.content.Intent(android.provider.Settings.ACTION_VPN_SETTINGS)
                                )
                            } catch (_: Exception) {
                                Toast.makeText(context, "Unable to open system VPN settings", Toast.LENGTH_SHORT).show()
                            }
                        }
                        .padding(vertical = 8.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = "System Always-on VPN",
                            style = MaterialTheme.typography.bodyMedium,
                            fontWeight = FontWeight.SemiBold,
                            color = MaterialTheme.colorScheme.onSurface
                        )
                        Text(
                            text = "Open Android VPN settings to enable boot auto-connect & lockdown",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    Icon(
                        imageVector = Icons.AutoMirrored.Filled.ArrowForward,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }

            // ================= SECTION 7: ABOUT =================
            Card(
                modifier = Modifier
                    .fillMaxWidth()
                    .border(
                        width = 1.dp,
                        color = MaterialTheme.colorScheme.outline,
                        shape = RoundedCornerShape(16.dp)
                    ),
                shape = RoundedCornerShape(16.dp),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
            ) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(14.dp)
                ) {
                    // Header: Logo + "About Omnia" + Version
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Icon(
                            painter = painterResource(id = R.drawable.ic_omnia_logo),
                            contentDescription = "Omnia Logo",
                            modifier = Modifier.size(38.dp),
                            tint = Color.Unspecified
                        )
                        Spacer(modifier = Modifier.width(12.dp))
                        Column {
                            Text(
                                text = "About Omnia",
                                style = MaterialTheme.typography.titleMedium,
                                fontWeight = FontWeight.Bold,
                                color = MaterialTheme.colorScheme.onSurface
                            )
                            Text(
                                text = "Version ${com.eliyardo.omnia.BuildConfig.VERSION_NAME}" +
                                    if (com.eliyardo.omnia.BuildConfig.DEBUG) " · Debug Build" else "",
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }

                    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

                    // Architecture & Stack Details
                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        AboutDetailRow(
                            label = "Core Engine",
                            value = "OpenVPN 3 Core (C++ / OpenSSL 3.x)"
                        )
                        AboutDetailRow(
                            label = "Proxy Stack",
                            value = "Userspace lwIP TCP/IP + SOCKS5 (TCP/UDP) & HTTP"
                        )
                        AboutDetailRow(
                            label = "Tunnel Engine",
                            value = "Android VpnService + Per-App Split Routing"
                        )
                        AboutDetailRow(
                            label = "SOCKS5 Protocol",
                            value = "RFC 1928 compliant (TCP CONNECT & UDP ASSOCIATE)"
                        )
                        AboutDetailRow(
                            label = "License",
                            value = "GNU AGPLv3 (Free & Open Source)"
                        )
                    }

                    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

                    // GitHub / Source Code row
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(8.dp))
                            .clickable {
                                try {
                                    val intent = android.content.Intent(
                                        android.content.Intent.ACTION_VIEW,
                                        android.net.Uri.parse("https://github.com/Eliyardo/Omnia-Android")
                                    )
                                    context.startActivity(intent)
                                } catch (_: Exception) {
                                    Toast.makeText(context, "No browser available to open link", Toast.LENGTH_SHORT).show()
                                }
                            }
                            .padding(vertical = 4.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Icon(
                                imageVector = Icons.Default.Code,
                                contentDescription = null,
                                tint = MaterialTheme.colorScheme.onSurface,
                                modifier = Modifier.size(18.dp)
                            )
                            Spacer(modifier = Modifier.width(8.dp))
                            Text(
                                text = "Source Code",
                                style = MaterialTheme.typography.labelMedium,
                                fontWeight = FontWeight.SemiBold,
                                color = MaterialTheme.colorScheme.onSurface
                            )
                        }
                        Text(
                            text = "GitHub",
                            style = MaterialTheme.typography.labelSmall,
                            fontWeight = FontWeight.Bold,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }

                    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

                    // Open Source Licenses row
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(8.dp))
                            .clickable { showLicensesDialog = true }
                            .padding(vertical = 4.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Icon(
                                imageVector = Icons.Default.Shield,
                                contentDescription = null,
                                tint = MaterialTheme.colorScheme.onSurface,
                                modifier = Modifier.size(18.dp)
                            )
                            Spacer(modifier = Modifier.width(8.dp))
                            Text(
                                text = "Open Source Licenses",
                                style = MaterialTheme.typography.labelMedium,
                                fontWeight = FontWeight.SemiBold,
                                color = MaterialTheme.colorScheme.onSurface
                            )
                        }
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Text(
                                text = "GNU AGPLv3",
                                style = MaterialTheme.typography.labelSmall,
                                fontWeight = FontWeight.Bold,
                                color = MaterialTheme.colorScheme.primary
                            )
                            Spacer(modifier = Modifier.width(4.dp))
                            Icon(
                                imageVector = Icons.AutoMirrored.Filled.ArrowForward,
                                contentDescription = null,
                                tint = MaterialTheme.colorScheme.onSurfaceVariant,
                                modifier = Modifier.size(14.dp)
                            )
                        }
                    }
                }
            }

            Spacer(modifier = Modifier.height(24.dp))
        }
    }

    if (showLicensesDialog) {
        LicensesDialog(onDismiss = { showLicensesDialog = false })
    }
}

