package com.eliyardo.omnia.service

import android.app.Notification
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Binder
import android.os.Build
import android.os.IBinder
import android.os.ParcelFileDescriptor
import android.util.Log
import androidx.core.app.NotificationCompat
import com.eliyardo.omnia.BuildConfig
import com.eliyardo.omnia.OmniaApp
import com.eliyardo.omnia.R
import com.eliyardo.omnia.dns.DirectInTunnelTransport
import com.eliyardo.omnia.dns.DnsConfig
import com.eliyardo.omnia.dns.DnsProtocol
import com.eliyardo.omnia.dns.ProxyEngineTransport
import com.eliyardo.omnia.dns.TunnelDnsResolver
import com.eliyardo.omnia.profile.ProfileManager
import com.eliyardo.omnia.proxy.HttpProxyServer
import com.eliyardo.omnia.proxy.Socks5Server
import com.eliyardo.omnia.settings.AppSettings
import com.eliyardo.omnia.tunnel.TunnelEngine
import com.eliyardo.omnia.tunnel.TunnelLogBuffer
import com.eliyardo.omnia.tunnel.TunnelState
import com.eliyardo.omnia.tunnel.ProxyState
import com.eliyardo.omnia.ui.MainActivity
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.*
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.util.concurrent.atomic.AtomicReference

class ProxyVpnService : VpnService() {

    companion object {
        private const val TAG = "OmniaVpnService"
        private const val NOTIFICATION_ID = 1
        const val TUN_DNS_INTERCEPT_IP = "198.18.0.53"

        const val ACTION_CONNECT = "com.eliyardo.omnia.action.CONNECT"
        const val ACTION_DISCONNECT = "com.eliyardo.omnia.action.DISCONNECT"
        const val EXTRA_PROFILE_ID = "profile_id"

        @Deprecated("Credentials and raw profile content are decoupled from Intent extras to prevent Binder size limit and logging issues")
        const val EXTRA_PROFILE_CONTENT = "profile_content"
        @Deprecated("Credentials and raw profile content are decoupled from Intent extras to prevent Binder size limit and logging issues")
        const val EXTRA_USERNAME = "username"
        @Deprecated("Credentials and raw profile content are decoupled from Intent extras to prevent Binder size limit and logging issues")
        const val EXTRA_PASSWORD = "password"

        fun createConnectIntent(
            context: Context,
            profileId: String,
            profileContent: String? = null,
            username: String? = null,
            password: String? = null,
            privateKeyPassword: String? = null,
            challengeResponse: String? = null,
            dynamicChallengeCookie: String? = null
        ): Intent {
            // Stage secrets in-memory so they never cross Binder/system boundaries
            ConnectionSessionHolder.stageSession(
                profileId = profileId,
                profileContent = profileContent,
                username = username,
                password = password,
                privateKeyPassword = privateKeyPassword,
                challengeResponse = challengeResponse,
                dynamicChallengeCookie = dynamicChallengeCookie
            )
            return Intent(context, ProxyVpnService::class.java).apply {
                action = ACTION_CONNECT
                putExtra(EXTRA_PROFILE_ID, profileId)
            }
        }

        fun createDisconnectIntent(context: Context): Intent {
            return Intent(context, ProxyVpnService::class.java).apply {
                action = ACTION_DISCONNECT
            }
        }
    }

    private val binder = LocalBinder()
    private var serviceScope = CoroutineScope(Dispatchers.Main + SupervisorJob())

    val tunnelEngine = TunnelEngine()
    private val profileManager by lazy { ProfileManager.getInstance(applicationContext) }
    private var socks5Server: Socks5Server? = null
    private var httpProxyServer: HttpProxyServer? = null
    private val proxyLifecycleMutex = Mutex()
    private var proxyStartJob: Job? = null
    lateinit var settings: AppSettings
    private var vpnInterface: ParcelFileDescriptor? = null

    private val _proxyState = MutableStateFlow(ProxyState())
    val proxyState: StateFlow<ProxyState> = _proxyState.asStateFlow()

    private val _captivePortalDetected = MutableStateFlow(false)
    val captivePortalDetected: StateFlow<Boolean> = _captivePortalDetected.asStateFlow()

    private var screenReceiver: BroadcastReceiver? = null

    // Cached settings with @Volatile for safe cross-thread memory visibility
    @Volatile private var cachedTunnelMode: String = AppSettings.TUNNEL_MODE_TUN
    @Volatile private var cachedSecurityLevel: String = AppSettings.SECURITY_LEVEL_PREFERRED
    @Volatile private var cachedEnforceTls13: Boolean = false
    @Volatile private var cachedVpnProtocolOverride: String = AppSettings.PROTO_ADAPTIVE
    @Volatile private var cachedConnectionTimeout: Int = AppSettings.TIMEOUT_1M
    @Volatile private var cachedIpv6Enabled: Boolean = true
    @Volatile private var cachedAllowLan: Boolean = false
    @Volatile private var cachedBypassLanTun: Boolean = true
    @Volatile private var cachedBlockTrafficOnDrop: Boolean = true
    @Volatile private var cachedUpstreamProxyEnabled: Boolean = false
    @Volatile private var cachedUpstreamProxyHost: String = ""
    @Volatile private var cachedUpstreamProxyPort: Int = 8080
    @Volatile private var cachedUpstreamProxyUsername: String = ""
    @Volatile private var cachedUpstreamProxyPassword: String = ""
    @Volatile private var cachedUpstreamProxyAllowCleartext: Boolean = false
    @Volatile private var isUserInitiatedDisconnect: Boolean = false
    @Volatile private var isKillSwitchBlocking: Boolean = false
    @Volatile private var cachedDnsProvider: String = AppSettings.DNS_PROVIDER_SERVER
    @Volatile private var cachedCustomDnsProtocol: String = DnsProtocol.UDP.id
    @Volatile private var cachedCustomDnsPrimary: String = ""
    @Volatile private var cachedCustomDnsSecondary: String = ""
    @Volatile private var cachedCustomDnsBootstrapProtocol: String = DnsProtocol.UDP.id
    @Volatile private var cachedCustomDnsBootstrap: String = ""
    @Volatile private var cachedServerPushedDns: List<String> = emptyList()
    @Volatile private var activeTunDnsResolver: TunnelDnsResolver? = null
    @Volatile private var activeProxyDnsResolver: TunnelDnsResolver? = null
    @Volatile private var activeTunInterceptEnabled: Boolean = false
    @Volatile private var isInternalReconnect: Boolean = false
    @Volatile private var initialDnsLoaded: Boolean = false
    @Volatile private var cachedSplitTunnelEnabled: Boolean = false
    @Volatile private var cachedSplitTunnelMode: String = AppSettings.SPLIT_TUNNEL_ALLOWLIST
    @Volatile private var cachedSplitTunnelApps: Set<String> = emptySet()
    @Volatile private var cachedBatterySaver: Boolean = false
    @Volatile private var cachedCaptivePortalDetection: Boolean = true
    @Volatile private var cachedSeamlessTunnel: Boolean = true

    private var connectivityCallback: ConnectivityManager.NetworkCallback? = null
    private var connectJob: Job? = null
    private var disconnectJob: Job? = null
    private var reconnectJob: Job? = null
    @Volatile private var sessionGeneration: Long = 0L
    private var reconnectAttempts = 0
    private val MAX_RECONNECT_ATTEMPTS = 5
    private var listenersJob: Job? = null
    private var lastProfileId: String? = null
    private var lastProfileContent: String? = null
    private var lastUsername: String? = null
    private var lastPassword: String? = null
    private var lastPrivateKeyPassword: String? = null

    inner class LocalBinder : Binder() {
        fun getService(): ProxyVpnService = this@ProxyVpnService
    }

    override fun onBind(intent: Intent?): IBinder? {
        if (intent != null && VpnService.SERVICE_INTERFACE == intent.action) {
            return super.onBind(intent)
        }
        return binder
    }

    override fun onRevoke() {
        Log.w(TAG, "VPN permission revoked by system or another VPN application")
        disconnect()
        super.onRevoke()
    }

    private fun ensureServiceScope(): CoroutineScope {
        if (serviceScope.coroutineContext[Job]?.isActive != true) {
            serviceScope = CoroutineScope(Dispatchers.Main + SupervisorJob())
            setupServiceListeners()
        } else if (listenersJob?.isActive != true) {
            setupServiceListeners()
        }
        return serviceScope
    }

    private fun setupCallbacks() {
        tunnelEngine.initialize()
        tunnelEngine.onProtectSocketCallback = { socket ->
            var ok = protect(socket)
            if (BuildConfig.DEBUG) Log.i(TAG, "VpnService.protect(socket=$socket) returned $ok")
            if (!ok) {
                try {
                    val cm = getSystemService(ConnectivityManager::class.java)
                    val activeNet = cm.activeNetwork
                    if (activeNet != null) {
                        val caps = cm.getNetworkCapabilities(activeNet)
                        if (caps != null && !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                            val pfd = ParcelFileDescriptor.fromFd(socket)
                            try {
                                activeNet.bindSocket(pfd.fileDescriptor)
                                ok = true
                                if (BuildConfig.DEBUG) Log.i(TAG, "Bound socket $socket directly to active physical network $activeNet")
                            } finally {
                                val detached = try { pfd.detachFd() } catch (_: Exception) { -1 }
                                if (detached != -1 && detached != socket) {
                                    // If fromFd created a duplicate descriptor, close the duplicate
                                    try { ParcelFileDescriptor.adoptFd(detached).close() } catch (_: Exception) {}
                                }
                                try { pfd.close() } catch (_: Exception) {}
                            }
                        }
                    }
                } catch (e: Exception) {
                    Log.w(TAG, "Fallback physical network bind failed for socket $socket", e)
                }
            }
            ok
        }
        tunnelEngine.onEstablishVpnCallback = { ip, prefix, ipv6, ipv6Prefix, mtu, dns, routes, rerouteGwIpv4, rerouteGwIpv6, excludedRoutes ->
            establishVpnInterface(ip, prefix, ipv6, ipv6Prefix, mtu, dns, routes, rerouteGwIpv4, rerouteGwIpv6, excludedRoutes)
        }
        tunnelEngine.onServerDnsPushedCallback = { servers ->
            val list = servers.toList()
            cachedServerPushedDns = list
            activeTunDnsResolver?.updateServerPushedDns(list)
            activeProxyDnsResolver?.updateServerPushedDns(list)
            if (list.isNotEmpty()) {
                TunnelLogBuffer.log(TunnelLogBuffer.LEVEL_INFO, "DNS", "Server pushed DNS: ${list.joinToString(", ")}")
            }
        }
        tunnelEngine.onTunDnsQueryCallback = { query ->
            val resolver = activeTunDnsResolver
            if (resolver == null) {
                Log.w(TAG, "TUN DNS query received but activeTunDnsResolver is null")
                null
            } else {
                resolver.forwardRawQuery(query)
            }
        }
    }

    private fun setupServiceListeners() {
        listenersJob?.cancel()
        listenersJob = serviceScope.launch {
            launch { settings.tunnelMode.collect { cachedTunnelMode = it } }
            launch { settings.securityLevel.collect { cachedSecurityLevel = it } }
            launch { settings.enforceTls13.collect { cachedEnforceTls13 = it } }
            launch { settings.vpnProtocolOverride.collect { cachedVpnProtocolOverride = it } }
            launch { settings.connectionTimeout.collect { cachedConnectionTimeout = it } }
            launch { settings.ipv6Enabled.collect { cachedIpv6Enabled = it } }
            launch { settings.allowLan.collect { cachedAllowLan = it } }
            launch { settings.bypassLanTun.collect { cachedBypassLanTun = it } }
            launch { settings.blockTrafficOnDrop.collect { cachedBlockTrafficOnDrop = it } }
            launch { settings.upstreamProxyEnabled.collect { cachedUpstreamProxyEnabled = it } }
            launch { settings.upstreamProxyHost.collect { cachedUpstreamProxyHost = it } }
            launch { settings.upstreamProxyPort.collect { cachedUpstreamProxyPort = it } }
            launch { settings.upstreamProxyUsername.collect { cachedUpstreamProxyUsername = it } }
            launch { settings.upstreamProxyPassword.collect { cachedUpstreamProxyPassword = it } }
            launch { settings.upstreamProxyAllowCleartext.collect { cachedUpstreamProxyAllowCleartext = it } }
            launch {
                combine(
                    settings.dnsMode,
                    settings.dnsProvider,
                    settings.customDnsProtocol,
                    settings.customDnsPrimary,
                    settings.customDnsSecondary,
                    settings.customDnsBootstrapProtocol,
                    settings.customDnsBootstrap
                ) { values ->
                    values.toList()
                }.distinctUntilChanged().collect {
                    applyDnsSettings()
                }
            }
            launch { settings.splitTunnelEnabled.collect { cachedSplitTunnelEnabled = it } }
            launch { settings.splitTunnelMode.collect { cachedSplitTunnelMode = it } }
            launch { settings.splitTunnelApps.collect { cachedSplitTunnelApps = it } }
            launch {
                settings.batterySaver.collect { enabled ->
                    cachedBatterySaver = enabled
                    if (!enabled && tunnelEngine.state.value is TunnelState.Paused) {
                        TunnelLogBuffer.log(TunnelLogBuffer.LEVEL_INFO, "BatterySaver", "Battery Saver disabled — resuming tunnel")
                        launch(Dispatchers.IO) { tunnelEngine.resume() }
                    }
                }
            }
            launch {
                settings.captivePortalDetection.collect { enabled ->
                    cachedCaptivePortalDetection = enabled
                    if (!enabled && _captivePortalDetected.value) {
                        _captivePortalDetected.value = false
                        updateNotification(tunnelEngine.state.value, tunnelEngine.stats.value)
                    }
                }
            }
            launch { settings.seamlessTunnel.collect { cachedSeamlessTunnel = it } }
            launch { settings.logLevel.collect { TunnelLogBuffer.minLevel = it } }

            launch {
                tunnelEngine.stats.collect { stats ->
                    if (tunnelEngine.state.value is TunnelState.Connected) {
                        updateNotification(tunnelEngine.state.value, stats)
                    }
                }
            }

            launch {
                tunnelEngine.state.collect { state ->
                    updateNotification(state, tunnelEngine.stats.value)
                    when (state) {
                        is TunnelState.Connected -> {
                            isInternalReconnect = false
                            isKillSwitchBlocking = false
                            reconnectAttempts = 0
                            val isProxyMode = cachedTunnelMode == AppSettings.TUNNEL_MODE_PROXY
                            if (isProxyMode) {
                                startProxyServers()
                            } else {
                                stopProxyServers()
                            }
                        }
                        is TunnelState.Disconnected -> {
                            if (reconnectJob?.isActive != true && !isKillSwitchBlocking) {
                                reconnectAttempts = 0
                            }
                            stopProxyServers()
                        }
                        is TunnelState.Error -> {
                            isInternalReconnect = false
                            stopProxyServers()
                            handleError(state)
                        }
                        else -> {}
                    }
                }
            }
        }
    }

    override fun onCreate() {
        super.onCreate()
        settings = AppSettings(applicationContext)
        ensureServiceScope()
        setupCallbacks()
        registerNetworkCallback()
        registerScreenReceiver()
    }

    private fun registerScreenReceiver() {
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(context: Context?, intent: Intent?) {
                when (intent?.action) {
                    Intent.ACTION_SCREEN_OFF -> {
                        if (cachedBatterySaver && tunnelEngine.state.value is TunnelState.Connected) {
                            TunnelLogBuffer.log(TunnelLogBuffer.LEVEL_INFO, "BatterySaver", "Screen off — pausing tunnel")
                            ensureServiceScope().launch(Dispatchers.IO) { tunnelEngine.pause("screen off") }
                        }
                    }
                    Intent.ACTION_SCREEN_ON -> {
                        // Always resume if paused so toggling Battery Saver off while screen is off cannot strand the tunnel
                        if (tunnelEngine.state.value is TunnelState.Paused) {
                            TunnelLogBuffer.log(TunnelLogBuffer.LEVEL_INFO, "BatterySaver", "Screen on — resuming tunnel")
                            ensureServiceScope().launch(Dispatchers.IO) { tunnelEngine.resume() }
                        }
                    }
                }
            }
        }
        val filter = IntentFilter().apply {
            addAction(Intent.ACTION_SCREEN_OFF)
            addAction(Intent.ACTION_SCREEN_ON)
        }
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                registerReceiver(receiver, filter, Context.RECEIVER_NOT_EXPORTED)
            } else {
                registerReceiver(receiver, filter)
            }
            screenReceiver = receiver
        } catch (e: Exception) {
            Log.w(TAG, "Could not register screen receiver", e)
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        try {
            when (intent?.action) {
                ACTION_CONNECT -> {
                    val connectGen = ++sessionGeneration
                    disconnectJob?.cancel()
                    disconnectJob = null
                    reconnectJob?.cancel()
                    reconnectJob = null
                    isUserInitiatedDisconnect = false
                    isKillSwitchBlocking = false

                    val profileIdExtra = intent.getStringExtra(EXTRA_PROFILE_ID)
                    val stagedSession = ConnectionSessionHolder.consumeSession(profileIdExtra)

                    val reuseInFlightCreds = stagedSession == null &&
                        !profileIdExtra.isNullOrBlank() &&
                        profileIdExtra == lastProfileId
                    val profileId = stagedSession?.profileId ?: profileIdExtra
                    val username = stagedSession?.username
                        ?: @Suppress("DEPRECATION") intent.getStringExtra(EXTRA_USERNAME)
                        ?: if (reuseInFlightCreds) lastUsername else null
                    val password = stagedSession?.password
                        ?: @Suppress("DEPRECATION") intent.getStringExtra(EXTRA_PASSWORD)
                        ?: if (reuseInFlightCreds) lastPassword else null
                    val privateKeyPassword = stagedSession?.privateKeyPassword
                        ?: if (reuseInFlightCreds) lastPrivateKeyPassword.orEmpty() else ""
                    val challengeResponse = stagedSession?.challengeResponse ?: ""
                    val dynamicChallengeCookie = stagedSession?.dynamicChallengeCookie ?: ""

                    var profileContent = stagedSession?.profileContent
                    if (profileContent.isNullOrBlank()) {
                        @Suppress("DEPRECATION")
                        profileContent = intent.getStringExtra(EXTRA_PROFILE_CONTENT)
                            ?: if (reuseInFlightCreds) lastProfileContent else ""
                    }

                    lastProfileId = profileId
                    lastProfileContent = profileContent
                    lastUsername = username
                    lastPassword = password
                    lastPrivateKeyPassword = privateKeyPassword

                    safeStartForeground(createNotification("Connecting..."))

                    val scope = ensureServiceScope()
                    setupCallbacks()

                    connectJob?.cancel()
                    connectJob = scope.launch {
                        if (profileContent.isNullOrBlank() && !profileId.isNullOrBlank()) {
                            profileContent = withContext(Dispatchers.IO) {
                                profileManager.getProfileContent(profileId)
                            }
                            lastProfileContent = profileContent
                        }

                        if (!isActive || isUserInitiatedDisconnect || sessionGeneration != connectGen) return@launch
                        if (profileContent.isNullOrBlank()) {
                            Log.w(TAG, "Profile content missing or unreadable; stopping foreground service")
                            TunnelLogBuffer.log(TunnelLogBuffer.LEVEL_ERROR, "Service", "Profile content missing or unreadable")
                            isInternalReconnect = false
                            withContext(Dispatchers.Main) {
                                if (sessionGeneration == connectGen) {
                                    getSystemService(NotificationManager::class.java)?.cancel(NOTIFICATION_ID)
                                    stopForeground(STOP_FOREGROUND_REMOVE)
                                    stopSelf()
                                }
                            }
                            return@launch
                        }
                        applyDnsSettings()

                        val isTunMode = settings.tunnelMode.first() == AppSettings.TUNNEL_MODE_TUN
                        val securityLevel = settings.securityLevel.first()
                        val enforceTls13 = settings.enforceTls13.first()
                        val protoOverride = settings.vpnProtocolOverride.first()
                        val connTimeout = settings.connectionTimeout.first()
                        val ipv6Enabled = settings.ipv6Enabled.first()
                        val allowLan = settings.allowLan.first()
                        val bypassLanTun = settings.bypassLanTun.first()
                        val upstreamProxyEnabled = settings.upstreamProxyEnabled.first()
                        val upstreamProxyHost = if (upstreamProxyEnabled) settings.upstreamProxyHost.first() else ""
                        val upstreamProxyPort = if (upstreamProxyEnabled) settings.upstreamProxyPort.first() else 0
                        val upstreamProxyUser = if (upstreamProxyEnabled) settings.upstreamProxyUsername.first() else ""
                        val upstreamProxyPass = if (upstreamProxyEnabled) settings.upstreamProxyPassword.first() else ""
                        val upstreamProxyCleartext = settings.upstreamProxyAllowCleartext.first()
                        val seamlessTunnel = settings.seamlessTunnel.first()

                        cachedTunnelMode = if (isTunMode) AppSettings.TUNNEL_MODE_TUN else AppSettings.TUNNEL_MODE_PROXY
                        cachedSecurityLevel = securityLevel
                        cachedEnforceTls13 = enforceTls13
                        cachedVpnProtocolOverride = protoOverride
                        cachedConnectionTimeout = connTimeout
                        cachedIpv6Enabled = ipv6Enabled
                        cachedAllowLan = allowLan
                        cachedBypassLanTun = bypassLanTun
                        cachedUpstreamProxyEnabled = upstreamProxyEnabled
                        cachedUpstreamProxyHost = upstreamProxyHost
                        cachedUpstreamProxyPort = upstreamProxyPort
                        cachedUpstreamProxyUsername = upstreamProxyUser
                        cachedUpstreamProxyPassword = upstreamProxyPass
                        cachedUpstreamProxyAllowCleartext = upstreamProxyCleartext
                        cachedSeamlessTunnel = seamlessTunnel

                        if (BuildConfig.DEBUG) {
                            Log.i(TAG, "Starting connection: isTunMode=$isTunMode secLevel=$securityLevel tls13=$enforceTls13 proto=$protoOverride timeout=$connTimeout ipv6=$ipv6Enabled bypassLanTun=$bypassLanTun")
                        }

                        // Clean up cross-mode state before connecting
                        if (!isTunMode) {
                            try {
                                vpnInterface?.close()
                                vpnInterface = null
                            } catch (e: Exception) {
                                Log.w(TAG, "Could not close stale vpnInterface", e)
                            }
                        } else {
                            stopProxyServers()
                        }

                        val contentToConnect = profileContent
                        if (!contentToConnect.isNullOrEmpty() && isActive && !isUserInitiatedDisconnect) {
                            val activeDnsCfg = if (settings.dnsMode.first() == AppSettings.DNS_MODE_REMOTE) {
                                buildActiveCustomDnsConfig()
                            } else {
                                null
                            }
                            val shouldInterceptTunDns = isTunMode && activeDnsCfg != null
                            val previousTun = activeTunDnsResolver
                            activeTunInterceptEnabled = shouldInterceptTunDns
                            cachedServerPushedDns = emptyList()
                            activeTunDnsResolver = if (shouldInterceptTunDns) {
                                TunnelDnsResolver(activeDnsCfg!!, DirectInTunnelTransport())
                            } else {
                                null
                            }
                            previousTun?.cancel()
                            val keepVpnAliveDuringSwap = isTunMode && vpnInterface != null && !isUserInitiatedDisconnect
                            if (keepVpnAliveDuringSwap) {
                                isInternalReconnect = true
                            }
                            val started = withContext(Dispatchers.IO) {
                                tunnelEngine.connect(
                                    profileContent = contentToConnect,
                                    username = username,
                                    password = password,
                                    isTunMode = isTunMode,
                                    securityLevel = securityLevel,
                                    enforceTls13 = enforceTls13,
                                    protoOverride = protoOverride,
                                    connTimeout = connTimeout,
                                    ipv6Enabled = ipv6Enabled,
                                    bypassLanTun = bypassLanTun,
                                    upstreamProxyHost = upstreamProxyHost,
                                    upstreamProxyPort = upstreamProxyPort,
                                    upstreamProxyUser = upstreamProxyUser,
                                    upstreamProxyPass = upstreamProxyPass,
                                    upstreamProxyAllowCleartext = upstreamProxyCleartext,
                                    interceptDns = shouldInterceptTunDns,
                                    privateKeyPassword = privateKeyPassword,
                                    challengeResponse = challengeResponse,
                                    dynamicChallengeCookie = dynamicChallengeCookie,
                                    seamlessTunnel = seamlessTunnel
                                )
                            }
                            if (keepVpnAliveDuringSwap && !started) {
                                isInternalReconnect = false
                            }
                        }
                    }
                }
                ACTION_DISCONNECT -> {
                    disconnect()
                }
                else -> {
                    // Do not show ongoing notification if idle
                }
            }
        } catch (t: Throwable) {
            Log.e(TAG, "Fatal error in onStartCommand", t)
            saveCrashLog(t)
        }

        // Always return START_NOT_STICKY: Android calls onStartCommand(null) on START_STICKY restart,
        // which cannot safely restore an in-memory staged session or TUN fd. Use system Always-on VPN
        // + lockdown mode for OS-enforced kill-switch persistence across process death.
        return START_NOT_STICKY
    }

    private fun establishVpnInterface(
        assignedIp: String,
        prefix: Int,
        assignedIpv6: String?,
        ipv6Prefix: Int,
        mtu: Int,
        pushedDns: Array<String>,
        pushedRoutes: Array<String>,
        rerouteGwIpv4: Boolean,
        rerouteGwIpv6: Boolean,
        excludedRoutes: Array<String>
    ): Int {
        return try {
            val builder = Builder()
                .setSession("Omnia")
                .setMtu(if (mtu > 0) mtu else 1500)

            val configureIntent = PendingIntent.getActivity(
                this, 0,
                Intent(this, com.eliyardo.omnia.ui.MainActivity::class.java).apply {
                    flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
                },
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
            )
            builder.setConfigureIntent(configureIntent)

            val actualIp = assignedIp.ifEmpty { "10.8.0.2" }
            val actualPrefix = if (prefix in 1..32) prefix else 24
            builder.addAddress(actualIp, actualPrefix)

            // IPv6 Configuration & Leak Prevention (fail-closed)
            // Even if the user disables IPv6 or server provides none, route ::/0 to a dummy blackhole
            // so dual-stack Android devices never leak IPv6 traffic outside the VPN.
            try {
                if (cachedIpv6Enabled && !assignedIpv6.isNullOrBlank()) {
                    val actualIpv6Prefix = if (ipv6Prefix in 1..128) ipv6Prefix else 64
                    builder.addAddress(assignedIpv6, actualIpv6Prefix)
                    builder.addRoute("::", 0)
                    if (BuildConfig.DEBUG) Log.i(TAG, "Configured pushed IPv6 address: $assignedIpv6/$actualIpv6Prefix and route ::/0")
                } else {
                    builder.addAddress("fd00::1", 128)
                    builder.addRoute("::", 0)
                    if (BuildConfig.DEBUG) Log.i(TAG, "Configured IPv6 leak-protection blackhole fd00::1/128 and route ::/0")
                }
            } catch (e: Exception) {
                Log.w(TAG, "Could not configure IPv6 route on VpnService.Builder", e)
            }

            // Server-Pushed & Default Routes
            for (r in pushedRoutes) {
                try {
                    val parts = r.split("/")
                    if (parts.size == 2) {
                        val routeIp = parts[0]
                        val routePrefix = parts[1].toIntOrNull() ?: continue
                        builder.addRoute(routeIp, routePrefix)
                        if (BuildConfig.DEBUG) Log.i(TAG, "Added pushed route: $routeIp/$routePrefix")
                    }
                } catch (e: Exception) {
                    Log.w(TAG, "Failed adding pushed route $r", e)
                }
            }

            // If redirect-gateway is indicated or no specific routes were pushed, install default route
            if (rerouteGwIpv4 || pushedRoutes.isEmpty()) {
                try {
                    builder.addRoute("0.0.0.0", 0)
                    if (BuildConfig.DEBUG) Log.i(TAG, "Added default IPv4 route 0.0.0.0/0 (rerouteGwIpv4=$rerouteGwIpv4, pushedRoutes=${pushedRoutes.size})")
                } catch (e: Exception) {
                    Log.w(TAG, "Failed adding default IPv4 route 0.0.0.0/0", e)
                }
            }

            // API 33+ Excluded Routes (e.g. bypassing local subnets or bypass-dhcp)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                val toExclude = mutableSetOf<String>()
                toExclude.addAll(excludedRoutes)
                if (cachedBypassLanTun) {
                    val localSubnets = getActiveLocalSubnets()
                    if (localSubnets.isNotEmpty()) {
                        toExclude.addAll(localSubnets)
                    } else {
                        // Fallback: exclude link-local only to prevent leaking RFC1918 VPN routes (Claude N6)
                        toExclude.add("169.254.0.0/16")
                        toExclude.add("fe80::/10")
                    }
                }
                for (ex in toExclude) {
                    try {
                        val parts = ex.split("/")
                        if (parts.size == 2) {
                            val addr = java.net.InetAddress.getByName(parts[0])
                            val pfx = parts[1].toIntOrNull() ?: continue
                            builder.excludeRoute(android.net.IpPrefix(addr, pfx))
                            if (BuildConfig.DEBUG) Log.i(TAG, "Excluded route: $ex")
                        }
                    } catch (e: Exception) {
                        Log.w(TAG, "Failed excluding route $ex", e)
                    }
                }
            }

            // DNS Configuration - guarantee at least one valid DNS server is added to prevent DNS leaks
            var dnsAdded = false
            val activeDnsConfig = if (activeTunInterceptEnabled) buildActiveCustomDnsConfig() else null
            if (activeDnsConfig != null) {
                try {
                    builder.addDnsServer(TUN_DNS_INTERCEPT_IP)
                    builder.addRoute(TUN_DNS_INTERCEPT_IP, 32)
                    dnsAdded = true
                    if (BuildConfig.DEBUG) Log.i(TAG, "TUN DNS intercept enabled via $TUN_DNS_INTERCEPT_IP -> ${activeDnsConfig.primary.formatDisplay()}")
                } catch (e: Exception) {
                    Log.w(TAG, "Failed to add TUN DNS intercept IP $TUN_DNS_INTERCEPT_IP", e)
                }
            }

            if (!dnsAdded && pushedDns.isNotEmpty()) {
                pushedDns.forEach { dnsIp ->
                    try {
                        builder.addDnsServer(dnsIp)
                        dnsAdded = true
                    } catch (e: Exception) {
                        Log.w(TAG, "Failed to add pushed DNS server: $dnsIp", e)
                    }
                }
            }

            if (!dnsAdded) {
                Log.w(TAG, "No valid custom or pushed DNS servers; enforcing 1.1.1.1 fallback to prevent DNS leak")
                builder.addDnsServer("1.1.1.1")
            }

            // Per-App Split Tunneling
            if (cachedSplitTunnelEnabled && cachedSplitTunnelApps.isNotEmpty()) {
                if (cachedSplitTunnelMode == AppSettings.SPLIT_TUNNEL_ALLOWLIST) {
                    val allowedApps = if (activeDnsConfig != null) {
                        cachedSplitTunnelApps + packageName
                    } else {
                        cachedSplitTunnelApps
                    }
                    for (pkg in allowedApps) {
                        try {
                            builder.addAllowedApplication(pkg)
                        } catch (e: Exception) {
                            Log.w(TAG, "Could not add allowed app $pkg", e)
                        }
                    }
                    if (activeDnsConfig != null && !cachedSplitTunnelApps.contains(packageName)) {
                        Log.w(TAG, "Included $packageName in allowlist so custom DNS traffic routes through tun0")
                    }
                } else {
                    for (pkg in cachedSplitTunnelApps) {
                        if (activeDnsConfig != null && pkg == packageName) {
                            Log.w(TAG, "Ignoring bypass of $packageName while custom DNS is active to prevent DNS leak")
                            continue
                        }
                        try {
                            builder.addDisallowedApplication(pkg)
                        } catch (e: Exception) {
                            Log.w(TAG, "Could not add disallowed app $pkg", e)
                        }
                    }
                }
            }

            // Establish new VPN interface before closing old blackhole interface to prevent leak window
            val oldInterface = vpnInterface
            val pfd = builder.establish() ?: run {
                Log.e(TAG, "VpnService.Builder.establish() returned null")
                return -1
            }
            vpnInterface = pfd
            isInternalReconnect = false
            try { oldInterface?.close() } catch (_: Exception) {}
            val dupPfd = pfd.dup()
            val fd = dupPfd?.detachFd() ?: -1
            Log.i(TAG, "VpnService.Builder.establish() successful: fd=$fd")
            fd
        } catch (e: Exception) {
            Log.e(TAG, "Failed establishing VpnService builder", e)
            -1
        }
    }

    private fun buildActiveCustomDnsConfig(): DnsConfig? {
        return AppSettings.resolveCustomDnsConfig(
            provider = cachedDnsProvider,
            protocolId = cachedCustomDnsProtocol,
            customPrimary = cachedCustomDnsPrimary,
            customSecondary = cachedCustomDnsSecondary,
            bootstrapProtocolId = cachedCustomDnsBootstrapProtocol,
            bootstrapRaw = cachedCustomDnsBootstrap
        )
    }

    private suspend fun applyDnsSettings() {
        try {
            val dnsMode = settings.dnsMode.first()
            val provider = settings.dnsProvider.first()
            val protocolId = settings.customDnsProtocol.first()
            val prim = settings.customDnsPrimary.first()
            val sec = settings.customDnsSecondary.first()
            val bootProtoId = settings.customDnsBootstrapProtocol.first()
            val bootRaw = settings.customDnsBootstrap.first()

            cachedDnsProvider = provider
            cachedCustomDnsProtocol = protocolId
            cachedCustomDnsPrimary = prim
            cachedCustomDnsSecondary = sec
            cachedCustomDnsBootstrapProtocol = bootProtoId
            cachedCustomDnsBootstrap = bootRaw

            if (dnsMode != AppSettings.DNS_MODE_REMOTE) {
                initialDnsLoaded = true
                activeProxyDnsResolver = null
                socks5Server?.let {
                    it.remoteDns = false
                    it.customDnsResolver = null
                }
                httpProxyServer?.let {
                    it.remoteDns = false
                    it.customDnsResolver = null
                }
                tunnelEngine.setCustomDns(null, null)
                if (cachedTunnelMode == AppSettings.TUNNEL_MODE_TUN && activeTunInterceptEnabled) {
                    scheduleTunDnsModeReconnect()
                } else {
                    activeTunDnsResolver?.cancel()
                    activeTunDnsResolver = null
                }
                return
            }

            val dnsConfig = AppSettings.resolveCustomDnsConfig(
                provider, protocolId, prim, sec, bootProtoId, bootRaw
            )

            val wasInitial = !initialDnsLoaded
            initialDnsLoaded = true

            val isTunConnectedOrConnecting =
                cachedTunnelMode == AppSettings.TUNNEL_MODE_TUN &&
                    (tunnelEngine.state.value is TunnelState.Connected ||
                        tunnelEngine.state.value is TunnelState.Connecting ||
                        tunnelEngine.state.value is TunnelState.Reconnecting)

            if (dnsConfig == null) {
                // Config Default (OpenVPN server-pushed DNS)
                activeProxyDnsResolver = null
                socks5Server?.customDnsResolver = null
                httpProxyServer?.customDnsResolver = null
                tunnelEngine.setCustomDns(null, null)
                if (!wasInitial && isTunConnectedOrConnecting && activeTunInterceptEnabled) {
                    // Do NOT null out activeTunDnsResolver while tun0 still routes to 198.18.0.53
                    scheduleTunDnsModeReconnect()
                } else if (!activeTunInterceptEnabled) {
                    activeTunDnsResolver?.cancel()
                    activeTunDnsResolver = null
                }
            } else {
                // Update Proxy Mode custom resolver (UDP/TCP/DoH/DoT) and remoteDns flag live
                val proxyRes = TunnelDnsResolver(dnsConfig, ProxyEngineTransport(tunnelEngine)).also {
                    it.updateServerPushedDns(cachedServerPushedDns)
                }
                activeProxyDnsResolver = proxyRes
                socks5Server?.let {
                    it.remoteDns = true
                    it.customDnsResolver = proxyRes
                }
                httpProxyServer?.let {
                    it.remoteDns = true
                    it.customDnsResolver = proxyRes
                }

                if (!wasInitial && isTunConnectedOrConnecting && !activeTunInterceptEnabled) {
                    // TUN session was established without DNS shim; reconnect cleanly to attach shim
                    scheduleTunDnsModeReconnect()
                } else {
                    // Update TUN Mode custom resolver live when shim is already active (or before connect)
                    val previousTun = activeTunDnsResolver
                    val tunRes = TunnelDnsResolver(dnsConfig, DirectInTunnelTransport()).also {
                        it.updateServerPushedDns(cachedServerPushedDns)
                    }
                    activeTunDnsResolver = tunRes
                    previousTun?.cancel()
                }

                // For plain UDP on default port 53, also keep lwIP's native DNS updated
                if (dnsConfig.protocol == DnsProtocol.UDP && dnsConfig.primary.port == 53) {
                    val secIp = dnsConfig.secondary?.takeIf { it.port == 53 }?.host ?: dnsConfig.primary.host
                    tunnelEngine.setCustomDns(dnsConfig.primary.host, secIp)
                } else {
                    tunnelEngine.setCustomDns(null, null)
                }
            }
        } catch (e: Exception) {
            Log.w(TAG, "Failed applying DNS settings", e)
        }
    }

    private fun scheduleTunDnsModeReconnect() {
        val targetContent = lastProfileContent ?: return
        if (isUserInitiatedDisconnect) return
        Log.i(TAG, "TUN DNS interception mode changed; reconnecting tunnel to re-establish tun0")
        reconnectJob?.cancel()
        reconnectJob = serviceScope.launch {
            delay(150)
            val isTun = settings.tunnelMode.first() == AppSettings.TUNNEL_MODE_TUN
            if (!isTun || isUserInitiatedDisconnect) return@launch
            val isRemoteDns = settings.dnsMode.first() == AppSettings.DNS_MODE_REMOTE
            val activeDnsCfg = if (isRemoteDns) buildActiveCustomDnsConfig() else null
            val shouldIntercept = activeDnsCfg != null
            val previousTun = activeTunDnsResolver
            activeTunInterceptEnabled = shouldIntercept
            activeTunDnsResolver = if (shouldIntercept) {
                TunnelDnsResolver(activeDnsCfg!!, DirectInTunnelTransport()).also {
                    it.updateServerPushedDns(cachedServerPushedDns)
                }
            } else {
                null
            }
            previousTun?.cancel()
            val securityLevel = settings.securityLevel.first()
            val enforceTls13 = settings.enforceTls13.first()
            val protoOverride = settings.vpnProtocolOverride.first()
            val connTimeout = settings.connectionTimeout.first()
            val ipv6Enabled = settings.ipv6Enabled.first()
            val bypassLanTun = settings.bypassLanTun.first()
            val upstreamProxyEnabled = settings.upstreamProxyEnabled.first()
            val upstreamProxyHost = if (upstreamProxyEnabled) settings.upstreamProxyHost.first() else ""
            val upstreamProxyPort = if (upstreamProxyEnabled) settings.upstreamProxyPort.first() else 0
            val upstreamProxyUser = if (upstreamProxyEnabled) settings.upstreamProxyUsername.first() else ""
            val upstreamProxyPass = if (upstreamProxyEnabled) settings.upstreamProxyPassword.first() else ""
            val upstreamProxyCleartext = settings.upstreamProxyAllowCleartext.first()
            isInternalReconnect = true
            val started = withContext(Dispatchers.IO) {
                tunnelEngine.connect(
                    profileContent = targetContent,
                    username = lastUsername,
                    password = lastPassword,
                    isTunMode = true,
                    securityLevel = securityLevel,
                    enforceTls13 = enforceTls13,
                    protoOverride = protoOverride,
                    connTimeout = connTimeout,
                    ipv6Enabled = ipv6Enabled,
                    bypassLanTun = bypassLanTun,
                    upstreamProxyHost = upstreamProxyHost,
                    upstreamProxyPort = upstreamProxyPort,
                    upstreamProxyUser = upstreamProxyUser,
                    upstreamProxyPass = upstreamProxyPass,
                    upstreamProxyAllowCleartext = upstreamProxyCleartext,
                    interceptDns = shouldIntercept,
                    privateKeyPassword = lastPrivateKeyPassword.orEmpty(),
                    seamlessTunnel = cachedSeamlessTunnel
                )
            }
            if (!started) {
                isInternalReconnect = false
            }
        }
    }

    private fun saveCrashLog(t: Throwable) {
        try {
            val sw = java.io.StringWriter()
            val pw = java.io.PrintWriter(sw)
            t.printStackTrace(pw)
            val logContent = "Service Crash: ${t.message}\n$sw"
            OmniaApp.writeCrashLog(this, logContent)
        } catch (e: Exception) {
            Log.e(TAG, "Failed writing crash log in service", e)
        }
    }

    private fun getActiveLocalSubnets(): List<String> = VpnNetworkUtils.getActiveLocalSubnets(this)

    fun disconnect() {
        val disconnectGen = ++sessionGeneration
        isUserInitiatedDisconnect = true
        isInternalReconnect = false
        isKillSwitchBlocking = false
        connectJob?.cancel()
        connectJob = null
        reconnectJob?.cancel()
        reconnectJob = null
        reconnectAttempts = 0
        val scope = ensureServiceScope()
        disconnectJob?.cancel()
        disconnectJob = scope.launch(Dispatchers.IO) {
            try {
                if (sessionGeneration != disconnectGen) return@launch
                lastProfileId = null
                lastProfileContent = null
                lastUsername = null
                lastPassword = null
                lastPrivateKeyPassword = null
                _captivePortalDetected.value = false
                ConnectionSessionHolder.clear()
                proxyStartJob?.cancel()
                proxyStartJob = null
                stopProxyServersInternal()
                activeTunDnsResolver?.cancel()
                activeTunDnsResolver = null
                activeTunInterceptEnabled = false
                cachedServerPushedDns = emptyList()
                tunnelEngine.disconnect()
                if (sessionGeneration == disconnectGen) {
                    try {
                        vpnInterface?.close()
                        vpnInterface = null
                    } catch (_: Exception) {}
                }
            } catch (e: Exception) {
                Log.e(TAG, "Error in service disconnect()", e)
            } finally {
                withContext(Dispatchers.Main) {
                    if (sessionGeneration == disconnectGen) {
                        try {
                            val nm = getSystemService(NotificationManager::class.java)
                            nm?.cancel(NOTIFICATION_ID)
                            stopForeground(STOP_FOREGROUND_REMOVE)
                            stopSelf()
                        } catch (e: Exception) {
                            Log.e(TAG, "Error stopping foreground service", e)
                        }
                    }
                }
            }
        }
    }

    private fun startProxyServers() {
        proxyStartJob?.cancel()
        proxyStartJob = serviceScope.launch(Dispatchers.IO) {
            proxyLifecycleMutex.withLock {
                if (!isActive || tunnelEngine.state.value !is TunnelState.Connected || cachedTunnelMode != AppSettings.TUNNEL_MODE_PROXY) {
                    Log.d(TAG, "Skipping proxy start: inactive or not connected in proxy mode")
                    return@withLock
                }

                try {
                    socks5Server?.stop()
                    httpProxyServer?.stop()
                } catch (e: Exception) {
                    Log.w(TAG, "Error stopping previous proxy server instance", e)
                } finally {
                    socks5Server = null
                    httpProxyServer = null
                }

                val socks5Port = settings.socks5Port.first()
                val httpPort = settings.httpPort.first()
                val rawAuthEnabled = settings.proxyAuthEnabled.first()
                val authUser = settings.proxyUsername.first()
                val authPass = settings.proxyPassword.first()
                val remoteDns = settings.dnsMode.first() == AppSettings.DNS_MODE_REMOTE
                val rawBindAddr = settings.bindAddress.first()
                val allowLan = settings.allowLan.first()

                if (!isActive) return@withLock

                val effectiveBindAddr = if (allowLan) "0.0.0.0" else rawBindAddr
                if (effectiveBindAddr == "0.0.0.0" && (!rawAuthEnabled || authUser.isBlank() || authPass.isEmpty())) {
                    Log.w(TAG, "LAN access is enabled on 0.0.0.0 without proxy authentication. Any device on the local network can connect.")
                }
                val effectiveAuth = rawAuthEnabled

                val activeDnsCfg = if (remoteDns) buildActiveCustomDnsConfig() else null
                val proxyDnsResolver = activeDnsCfg?.let { cfg ->
                    TunnelDnsResolver(cfg, ProxyEngineTransport(tunnelEngine)).also {
                        it.updateServerPushedDns(cachedServerPushedDns)
                    }
                }
                activeProxyDnsResolver = proxyDnsResolver

                val s5 = Socks5Server(
                    tunnelEngine = tunnelEngine,
                    bindAddress = effectiveBindAddr,
                    port = socks5Port,
                    authRequired = effectiveAuth,
                    authUsername = authUser,
                    authPassword = authPass,
                    remoteDns = remoteDns
                ).also { it.customDnsResolver = proxyDnsResolver }

                val http = HttpProxyServer(
                    tunnelEngine = tunnelEngine,
                    bindAddress = effectiveBindAddr,
                    port = httpPort,
                    authRequired = effectiveAuth,
                    authUsername = authUser,
                    authPassword = authPass,
                    remoteDns = remoteDns
                ).also { it.customDnsResolver = proxyDnsResolver }

                if (!isActive) return@withLock

                val socks5Started = s5.start()
                val httpStarted = http.start()

                if (!isActive) {
                    s5.stop()
                    http.stop()
                    return@withLock
                }

                socks5Server = s5
                httpProxyServer = http

                _proxyState.value = ProxyState(
                    socks5Running = socks5Started,
                    socks5Port = socks5Port,
                    httpRunning = httpStarted,
                    httpPort = httpPort
                )

                Log.i(TAG, "Proxy servers started: SOCKS5=$socks5Started HTTP=$httpStarted")
            }
        }
    }

    private fun stopProxyServers() {
        proxyStartJob?.cancel()
        proxyStartJob = null
        serviceScope.launch(Dispatchers.IO) {
            stopProxyServersInternal()
        }
    }

    private suspend fun stopProxyServersInternal() {
        proxyLifecycleMutex.withLock {
            try {
                socks5Server?.stop()
                httpProxyServer?.stop()
            } catch (e: Exception) {
                Log.w(TAG, "Error stopping proxy servers", e)
            } finally {
                socks5Server = null
                httpProxyServer = null
                activeProxyDnsResolver = null
                _proxyState.value = ProxyState()
            }
        }
    }

    private fun handleError(error: TunnelState.Error) {
        if (!error.isRecoverable) {
            Log.w(TAG, "Unrecoverable tunnel error: ${error.message}")
            return
        }
        if (isUserInitiatedDisconnect) return
        val errorGen = sessionGeneration
        reconnectJob?.cancel()
        reconnectJob = serviceScope.launch {
            val autoReconnect = settings.autoReconnect.first()
            if (!isActive || isUserInitiatedDisconnect || sessionGeneration != errorGen) return@launch
            val targetContent = lastProfileContent ?: lastProfileId?.let {
                withContext(Dispatchers.IO) { profileManager.getProfileContent(it) }
            }
            if (!isActive || isUserInitiatedDisconnect || sessionGeneration != errorGen) return@launch
            if (autoReconnect && targetContent != null) {
                if (reconnectAttempts >= MAX_RECONNECT_ATTEMPTS) {
                    Log.w(TAG, "Max reconnect attempts ($MAX_RECONNECT_ATTEMPTS) reached. Aborting auto-reconnect.")
                    val nm = getSystemService(NotificationManager::class.java)
                    nm?.notify(NOTIFICATION_ID, createNotification("Connection Failed", "Max retries reached. Tap Disconnect."))
                    return@launch
                }
                reconnectAttempts++
                val delaySeconds = settings.reconnectDelaySeconds.first().coerceAtLeast(1)
                val backoffFactor = 1L shl (reconnectAttempts - 1).coerceAtMost(6) // 1, 2, 4, 8, 16...
                val delayMs = (delaySeconds * 1000L * backoffFactor).coerceAtMost(60_000L)
                Log.i(TAG, "Scheduling auto-reconnect attempt $reconnectAttempts in ${delayMs / 1000}s...")
                delay(delayMs)
                if (!isActive || isUserInitiatedDisconnect || sessionGeneration != errorGen) return@launch
                Log.i(TAG, "Executing auto-reconnect attempt $reconnectAttempts...")
                applyDnsSettings()
                val isTun = settings.tunnelMode.first() == AppSettings.TUNNEL_MODE_TUN
                val securityLevel = settings.securityLevel.first()
                val enforceTls13 = settings.enforceTls13.first()
                val protoOverride = settings.vpnProtocolOverride.first()
                val connTimeout = settings.connectionTimeout.first()
                val ipv6Enabled = settings.ipv6Enabled.first()
                val bypassLanTun = settings.bypassLanTun.first()
                val upstreamProxyEnabled = settings.upstreamProxyEnabled.first()
                val upstreamProxyHost = if (upstreamProxyEnabled) settings.upstreamProxyHost.first() else ""
                val upstreamProxyPort = if (upstreamProxyEnabled) settings.upstreamProxyPort.first() else 0
                val upstreamProxyUser = if (upstreamProxyEnabled) settings.upstreamProxyUsername.first() else ""
                val upstreamProxyPass = if (upstreamProxyEnabled) settings.upstreamProxyPassword.first() else ""
                val upstreamProxyCleartext = settings.upstreamProxyAllowCleartext.first()

                val activeDnsCfg = if (settings.dnsMode.first() == AppSettings.DNS_MODE_REMOTE) {
                    buildActiveCustomDnsConfig()
                } else {
                    null
                }
                val shouldInterceptTunDns = isTun && activeDnsCfg != null
                val previousTun = activeTunDnsResolver
                activeTunInterceptEnabled = shouldInterceptTunDns
                cachedServerPushedDns = emptyList()
                activeTunDnsResolver = if (shouldInterceptTunDns) {
                    TunnelDnsResolver(activeDnsCfg!!, DirectInTunnelTransport())
                } else {
                    null
                }
                previousTun?.cancel()
                if (!isActive || isUserInitiatedDisconnect || sessionGeneration != errorGen) return@launch
                withContext(Dispatchers.IO) {
                    tunnelEngine.connect(
                        profileContent = targetContent,
                        username = lastUsername,
                        password = lastPassword,
                        isTunMode = isTun,
                        securityLevel = securityLevel,
                        enforceTls13 = enforceTls13,
                        protoOverride = protoOverride,
                        connTimeout = connTimeout,
                        ipv6Enabled = ipv6Enabled,
                        bypassLanTun = bypassLanTun,
                        upstreamProxyHost = upstreamProxyHost,
                        upstreamProxyPort = upstreamProxyPort,
                        upstreamProxyUser = upstreamProxyUser,
                        upstreamProxyPass = upstreamProxyPass,
                        upstreamProxyAllowCleartext = upstreamProxyCleartext,
                        interceptDns = shouldInterceptTunDns,
                        privateKeyPassword = lastPrivateKeyPassword.orEmpty(),
                        seamlessTunnel = cachedSeamlessTunnel
                    )
                }
            }
        }
    }

    private fun registerNetworkCallback() {
        val cm = getSystemService(ConnectivityManager::class.java) ?: return
        val callback = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                if (BuildConfig.DEBUG) Log.d(TAG, "Default network available: $network")
                try {
                    setUnderlyingNetworks(arrayOf(network))
                } catch (e: Exception) {
                    Log.w(TAG, "Failed to set underlying network", e)
                }
            }

            override fun onLost(network: Network) {
                if (BuildConfig.DEBUG) Log.d(TAG, "Default network lost: $network")
                if (_captivePortalDetected.value) {
                    _captivePortalDetected.value = false
                    updateNotification(tunnelEngine.state.value, tunnelEngine.stats.value)
                }
                try {
                    setUnderlyingNetworks(null)
                } catch (e: Exception) {
                    Log.w(TAG, "Failed to clear underlying network", e)
                }
            }

            override fun onCapabilitiesChanged(network: Network, networkCapabilities: NetworkCapabilities) {
                try {
                    if (!networkCapabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                        setUnderlyingNetworks(arrayOf(network))
                        val isCaptive = cachedCaptivePortalDetection &&
                            networkCapabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL)
                        val prev = _captivePortalDetected.value
                        _captivePortalDetected.value = isCaptive
                        if (isCaptive && !prev) {
                            TunnelLogBuffer.log(
                                TunnelLogBuffer.LEVEL_WARN,
                                "Network",
                                "Captive portal detected on underlying Wi-Fi/network — sign in required"
                            )
                            val nm = getSystemService(NotificationManager::class.java)
                            nm?.notify(
                                NOTIFICATION_ID,
                                createNotification("Captive Portal Detected", "Sign in to Wi-Fi or tap Disconnect")
                            )
                        } else if (!isCaptive && prev) {
                            TunnelLogBuffer.log(
                                TunnelLogBuffer.LEVEL_INFO,
                                "Network",
                                "Captive portal cleared on underlying network"
                            )
                            updateNotification(tunnelEngine.state.value, tunnelEngine.stats.value)
                        }
                    }
                } catch (_: Exception) {}
            }
        }
        connectivityCallback = callback

        try {
            cm.registerDefaultNetworkCallback(callback)
            if (BuildConfig.DEBUG && Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                Log.i(TAG, "Underlying network monitoring active. isAlwaysOn=$isAlwaysOn, isLockdownEnabled=$isLockdownEnabled")
            }
        } catch (e: Exception) {
            Log.w(TAG, "registerDefaultNetworkCallback failed, falling back to general request", e)
            val request = NetworkRequest.Builder()
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .build()
            cm.registerNetworkCallback(request, callback)
        }
    }

    override fun onTimeout(startId: Int, fgsType: Int) {
        Log.w(TAG, "Foreground service timeout received (startId=$startId, fgsType=$fgsType). Stopping cleanly.")
        disconnect()
        stopSelf()
    }

    private fun safeStartForeground(notification: Notification) {
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                startForeground(NOTIFICATION_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
            } else if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                startForeground(NOTIFICATION_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_MANIFEST)
            } else {
                startForeground(NOTIFICATION_ID, notification)
            }
        } catch (e: Exception) {
            Log.e(TAG, "Failed to start foreground with SPECIAL_USE, attempting fallback", e)
            try {
                startForeground(NOTIFICATION_ID, notification)
            } catch (e2: Exception) {
                Log.e(TAG, "Fatal error starting foreground service", e2)
            }
        }
    }

    private fun formatSpeed(bytesPerSec: Long): String = VpnNotificationHelper.formatSpeed(bytesPerSec)
    private fun formatBytes(bytes: Long): String = VpnNotificationHelper.formatBytes(bytes)
    private fun createNotification(status: String, subText: String? = null): Notification =
        VpnNotificationHelper.createNotification(this, status, subText)

    private fun updateNotification(state: TunnelState, stats: TunnelEngine.TrafficStats = tunnelEngine.stats.value) {
        try {
            val nm = getSystemService(NotificationManager::class.java)

            // Manage interface teardown and notification on Disconnected or Error states
            if (state is TunnelState.Disconnected) {
                if (isInternalReconnect && !isUserInitiatedDisconnect && tunnelEngine.authChallenge.value == null) {
                    // Keep vpnInterface and foreground service alive while re-establishing tun0 for DNS/profile swap
                    return
                }
                isInternalReconnect = false
                if (isKillSwitchBlocking && !isUserInitiatedDisconnect) {
                    // OpenVPN 3 core emits Disconnected after Error; keep kill-switch block intact (Claude N5)
                    val errorNotification = createNotification(
                        "VPN Lost — Traffic Blocked",
                        "Kill-switch active. Tap Disconnect to restore network."
                    )
                    nm?.notify(NOTIFICATION_ID, errorNotification)
                    return
                }
                try {
                    vpnInterface?.close()
                    vpnInterface = null
                } catch (_: Exception) {}
                nm?.cancel(NOTIFICATION_ID)
                try {
                    stopForeground(STOP_FOREGROUND_REMOVE)
                } catch (_: Exception) {}
                return
            } else if (state is TunnelState.Error) {
                val isTun = cachedTunnelMode == AppSettings.TUNNEL_MODE_TUN
                if (isTun && cachedBlockTrafficOnDrop && vpnInterface != null && !isUserInitiatedDisconnect) {
                    isKillSwitchBlocking = true
                } else {
                    isKillSwitchBlocking = false
                    try {
                        vpnInterface?.close()
                        vpnInterface = null
                    } catch (_: Exception) {}
                }
                val errorTitle = if (isKillSwitchBlocking) "VPN Lost — Traffic Blocked" else "Connection Error"
                val errorSub = if (isKillSwitchBlocking) "Kill-switch active. Tap Disconnect to restore network." else state.message
                val errorNotification = createNotification(errorTitle, errorSub)
                nm?.notify(NOTIFICATION_ID, errorNotification)
                return
            }

            val (status, subText) = when (state) {
                is TunnelState.Connecting -> Pair("Connecting to OpenVPN...", null)
                is TunnelState.Paused -> Pair("Paused (Battery Saver)", "Wake screen to resume or tap Disconnect.")
                is TunnelState.Connected -> {
                    if (_captivePortalDetected.value) {
                        Pair("Captive Portal Detected", "Sign in to Wi-Fi or tap Disconnect")
                    } else {
                        val modeLabel = if (cachedTunnelMode == AppSettings.TUNNEL_MODE_PROXY) "Proxy Mode" else "System-Wide VPN"
                        val speedStr = "↓ ${formatSpeed(stats.bytesInPerSec)}  ↑ ${formatSpeed(stats.bytesOutPerSec)}"
                        val totalStr = "$modeLabel · ↓ ${formatBytes(stats.bytesIn)}  ↑ ${formatBytes(stats.bytesOut)}"
                        Pair(speedStr, totalStr)
                    }
                }
                is TunnelState.Reconnecting -> Pair("Reconnecting (attempt ${state.attempt})...", null)
                else -> return
            }
            nm?.notify(NOTIFICATION_ID, createNotification(status, subText))
        } catch (e: Exception) {
            Log.e(TAG, "Error updating notification", e)
        }
    }

    override fun onDestroy() {
        screenReceiver?.let {
            try { unregisterReceiver(it) } catch (_: Exception) {}
            screenReceiver = null
        }
        connectivityCallback?.let {
            try {
                getSystemService(ConnectivityManager::class.java).unregisterNetworkCallback(it)
            } catch (_: Exception) {}
        }
        try {
            val nm = getSystemService(NotificationManager::class.java)
            nm?.cancel(NOTIFICATION_ID)
            stopForeground(STOP_FOREGROUND_REMOVE)
        } catch (_: Exception) {}
        connectJob?.cancel()
        connectJob = null
        reconnectJob?.cancel()
        listenersJob?.cancel()
        proxyStartJob?.cancel()
        proxyStartJob = null
        try {
            socks5Server?.stop()
            httpProxyServer?.stop()
        } catch (_: Exception) {}
        socks5Server = null
        httpProxyServer = null
        activeProxyDnsResolver = null
        activeTunDnsResolver?.cancel()
        activeTunDnsResolver = null
        activeTunInterceptEnabled = false
        isInternalReconnect = false
        cachedServerPushedDns = emptyList()
        _proxyState.value = ProxyState()
        lastProfileId = null
        lastProfileContent = null
        lastUsername = null
        lastPassword = null
        lastPrivateKeyPassword = null
        _captivePortalDetected.value = false
        ConnectionSessionHolder.clear()
        tunnelEngine.destroy()
        try {
            vpnInterface?.close()
            vpnInterface = null
        } catch (_: Exception) {}
        serviceScope.coroutineContext[Job]?.cancelChildren()
        super.onDestroy()
    }
}
