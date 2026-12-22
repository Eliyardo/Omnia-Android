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
import com.eliyardo.omnia.BuildConfig
import com.eliyardo.omnia.OmniaApp
import com.eliyardo.omnia.dns.DirectInTunnelTransport
import com.eliyardo.omnia.dns.DnsConfig
import com.eliyardo.omnia.dns.DnsProtocol
import com.eliyardo.omnia.dns.TunnelDnsResolver
import com.eliyardo.omnia.profile.ProfileManager
import com.eliyardo.omnia.security.CredentialStore
import com.eliyardo.omnia.settings.AppSettings
import com.eliyardo.omnia.tunnel.ProxyState
import com.eliyardo.omnia.tunnel.TunnelEngine
import com.eliyardo.omnia.tunnel.TunnelLogBuffer
import com.eliyardo.omnia.tunnel.TunnelState
import com.eliyardo.omnia.ui.MainActivity
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.*
import java.net.InetAddress

class ProxyVpnService : VpnService() {

    companion object {
        private const val TAG = "OmniaVpnService"
        private const val NOTIFICATION_ID = 1
        private const val NOTIFICATION_ID_ATTENTION = 2
        private const val MAX_RECONNECT_ATTEMPTS = 5

        const val TUN_DNS_INTERCEPT_IP = VpnRoutePolicy.TUN_DNS_INTERCEPT_IP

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
    private val credentialStore by lazy { CredentialStore.getInstance(applicationContext) }
    lateinit var settings: AppSettings

    private val proxyManager by lazy {
        ProxyLifecycleManager(
            tunnelEngine = tunnelEngine,
            settings = settings,
            scopeProvider = { ensureServiceScope() },
            isProxyModeActive = { !activeSessionIsTun },
            activeCustomDnsProvider = { buildActiveCustomDnsConfig() },
            pushedDnsProvider = { cachedServerPushedDns }
        )
    }

    val proxyState: StateFlow<ProxyState> get() = proxyManager.proxyState

    private val _captivePortalDetected = MutableStateFlow(false)
    val captivePortalDetected: StateFlow<Boolean> = _captivePortalDetected.asStateFlow()

    private val vpnInterfaceLock = Any()
    private var vpnInterface: ParcelFileDescriptor? = null
    private var screenReceiver: BroadcastReceiver? = null
    private var connectivityCallback: ConnectivityManager.NetworkCallback? = null

    private var connectJob: Job? = null
    private var disconnectJob: Job? = null
    private var reconnectJob: Job? = null
    private var listenersJob: Job? = null

    @Volatile private var sessionGeneration: Long = 0L
    private var reconnectAttempts = 0

    // Cached preferences for synchronous callbacks (VpnService.Builder, receivers, notifications)
    @Volatile private var cachedTunnelMode: String = AppSettings.TUNNEL_MODE_TUN
    @Volatile private var cachedIpv6Enabled: Boolean = true
    @Volatile private var cachedBypassLanTun: Boolean = true
    @Volatile private var cachedBlockTrafficOnDrop: Boolean = true
    @Volatile private var cachedDnsProvider: String = AppSettings.DNS_PROVIDER_SERVER
    @Volatile private var cachedCustomDnsProtocol: String = DnsProtocol.UDP.id
    @Volatile private var cachedCustomDnsPrimary: String = ""
    @Volatile private var cachedCustomDnsSecondary: String = ""
    @Volatile private var cachedCustomDnsBootstrapProtocol: String = DnsProtocol.UDP.id
    @Volatile private var cachedCustomDnsBootstrap: String = ""
    @Volatile private var cachedServerPushedDns: List<String> = emptyList()
    @Volatile private var cachedSplitTunnelEnabled: Boolean = false
    @Volatile private var cachedSplitTunnelMode: String = AppSettings.SPLIT_TUNNEL_ALLOWLIST
    @Volatile private var cachedSplitTunnelApps: Set<String> = emptySet()
    @Volatile private var cachedBatterySaver: Boolean = false
    @Volatile private var cachedCaptivePortalDetection: Boolean = true
    @Volatile private var cachedSeamlessTunnel: Boolean = true

    @Volatile private var isUserInitiatedDisconnect: Boolean = false
    @Volatile private var isKillSwitchBlocking: Boolean = false
    @Volatile private var isAlwaysOnSession: Boolean = false
    @Volatile private var activeSessionIsTun: Boolean = true
    @Volatile private var activeTunDnsResolver: TunnelDnsResolver? = null
    @Volatile private var activeTunInterceptEnabled: Boolean = false
    @Volatile private var isInternalReconnect: Boolean = false
    @Volatile private var initialDnsLoaded: Boolean = false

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

    override fun onCreate() {
        super.onCreate()
        settings = AppSettings(applicationContext)
        ensureServiceScope()
        setupCallbacks()
        registerNetworkCallback()
        registerScreenReceiver()
    }

    override fun onRevoke() {
        Log.w(TAG, "VPN permission revoked by system or another VPN application")
        disconnect()
        super.onRevoke()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        try {
            when (intent?.action) {
                ACTION_CONNECT -> handleConnectIntent(intent)
                VpnService.SERVICE_INTERFACE -> handleAlwaysOnStart()
                ACTION_DISCONNECT -> disconnect()
                else -> {
                    // Idle start; do not show an ongoing notification
                }
            }
        } catch (t: Throwable) {
            Log.e(TAG, "Fatal error in onStartCommand", t)
            saveCrashLog(t)
        }
        // Always-on VPN is handled directly via VpnService.SERVICE_INTERFACE above.
        return START_NOT_STICKY
    }

    private fun handleConnectIntent(intent: Intent) {
        val connectGen = ++sessionGeneration
        isAlwaysOnSession = false
        prepareForNewConnection()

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

        recordSessionMeta(profileId, profileContent, username, password, privateKeyPassword)
        safeStartForeground(createNotification("Connecting..."))
        getSystemService(NotificationManager::class.java)?.cancel(NOTIFICATION_ID_ATTENTION)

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
                abortConnectWithoutProfile(connectGen, "Profile content missing or unreadable")
                return@launch
            }
            applyDnsSettings()
            val snapshot = ConnectionSettingsSnapshot.load(settings)
            cacheSnapshot(snapshot)
            launchTunnelConnection(
                gen = connectGen,
                profileContent = profileContent!!,
                username = username,
                password = password,
                privateKeyPassword = privateKeyPassword,
                challengeResponse = challengeResponse,
                dynamicChallengeCookie = dynamicChallengeCookie,
                snapshot = snapshot
            )
        }
    }

    /**
     * Handles Android System Always-on VPN (`android.net.VpnService` action) on boot or recovery.
     * Always starts in TUN mode (since Android OS VPN requires a `VpnService` interface) and fails
     * closed with a clear attention notification if interactive auth/MFA/profile setup is missing.
     */
    private fun handleAlwaysOnStart() {
        val prevState = tunnelEngine.state.value
        val hadActiveSession = prevState is TunnelState.Connected ||
            prevState is TunnelState.Connecting ||
            prevState is TunnelState.Reconnecting
        val connectGen = ++sessionGeneration
        val scope = ensureServiceScope()
        setupCallbacks()
        connectJob?.cancel()
        connectJob = scope.launch {
            val active = withContext(Dispatchers.IO) {
                profileManager.awaitLoaded()
                profileManager.activeProfile.value
            }
            if (!isActive || sessionGeneration != connectGen) return@launch

            val savedCreds = active?.let { p ->
                withContext(Dispatchers.IO) { credentialStore.load(p.id) }
            }
            if (!isActive || sessionGeneration != connectGen) return@launch

            when (val decision = AlwaysOnPolicy.resolve(active, savedCreds)) {
                is AlwaysOnPolicy.Decision.NeedsAttention -> {
                    // Keep an already-active matching interactive session alive instead of dropping foreground
                    if (hadActiveSession && !isUserInitiatedDisconnect && active != null && active.id == lastProfileId) {
                        TunnelLogBuffer.log(
                            TunnelLogBuffer.LEVEL_INFO,
                            "AlwaysOn",
                            "Keeping active interactive session for ${active.name} running"
                        )
                        return@launch
                    }
                    Log.w(TAG, "Always-on VPN needs attention: ${decision.reason}")
                    TunnelLogBuffer.log(TunnelLogBuffer.LEVEL_WARN, "AlwaysOn", decision.reason)
                    val nm = getSystemService(NotificationManager::class.java)
                    nm?.notify(
                        NOTIFICATION_ID_ATTENTION,
                        VpnNotificationHelper.createAttentionNotification(
                            this@ProxyVpnService,
                            "Always-on VPN needs attention",
                            decision.reason
                        )
                    )
                    if (hadActiveSession) {
                        disconnect()
                    } else {
                        isAlwaysOnSession = false
                        stopForegroundSafely(connectGen)
                    }
                }
                is AlwaysOnPolicy.Decision.Ready -> {
                    isAlwaysOnSession = true
                    prepareForNewConnection()
                    safeStartForeground(createNotification("Starting Always-on VPN..."))
                    TunnelLogBuffer.log(TunnelLogBuffer.LEVEL_INFO, "AlwaysOn", "System Always-on VPN start requested")
                    val content = withContext(Dispatchers.IO) {
                        profileManager.getProfileContent(decision.profileId)
                    }
                    if (!isActive || isUserInitiatedDisconnect || sessionGeneration != connectGen) return@launch
                    if (content.isNullOrBlank()) {
                        isAlwaysOnSession = false
                        abortConnectWithoutProfile(connectGen, "Always-on profile content unreadable")
                        return@launch
                    }
                    recordSessionMeta(
                        decision.profileId, content, decision.username, decision.password, decision.privateKeyPassword
                    )
                    getSystemService(NotificationManager::class.java)?.cancel(NOTIFICATION_ID_ATTENTION)
                    applyDnsSettings()
                    val configuredMode = settings.tunnelMode.first()
                    if (configuredMode == AppSettings.TUNNEL_MODE_PROXY) {
                        TunnelLogBuffer.log(
                            TunnelLogBuffer.LEVEL_INFO,
                            "AlwaysOn",
                            "Overriding Proxy Mode to TUN Mode for Android Always-on VPN"
                        )
                    }
                    val snapshot = ConnectionSettingsSnapshot.load(settings, forceTunMode = true)
                    cacheSnapshot(snapshot)
                    launchTunnelConnection(
                        gen = connectGen,
                        profileContent = content,
                        username = decision.username,
                        password = decision.password,
                        privateKeyPassword = decision.privateKeyPassword,
                        challengeResponse = "",
                        dynamicChallengeCookie = "",
                        snapshot = snapshot
                    )
                }
            }
        }
    }

    private suspend fun launchTunnelConnection(
        gen: Long,
        profileContent: String,
        username: String?,
        password: String?,
        privateKeyPassword: String,
        challengeResponse: String,
        dynamicChallengeCookie: String,
        snapshot: ConnectionSettingsSnapshot
    ) {
        if (BuildConfig.DEBUG) {
            Log.i(
                TAG,
                "Starting connection: isTunMode=${snapshot.isTunMode} secLevel=${snapshot.securityLevel} " +
                    "tls13=${snapshot.enforceTls13} proto=${snapshot.protoOverride} timeout=${snapshot.connTimeout} " +
                    "ipv6=${snapshot.ipv6Enabled} bypassLanTun=${snapshot.bypassLanTun}"
            )
        }

        if (!snapshot.isTunMode) {
            closeVpnInterfaceQuietly()
        } else {
            proxyManager.stopAsync()
        }

        if (isUserInitiatedDisconnect || sessionGeneration != gen) return

        val activeDnsCfg = if (snapshot.isRemoteDns) buildActiveCustomDnsConfig() else null
        val shouldInterceptTunDns = snapshot.isTunMode && activeDnsCfg != null
        val previousTun = activeTunDnsResolver
        activeTunInterceptEnabled = shouldInterceptTunDns
        cachedServerPushedDns = emptyList()
        activeTunDnsResolver = if (shouldInterceptTunDns) {
            TunnelDnsResolver(activeDnsCfg!!, DirectInTunnelTransport())
        } else {
            null
        }
        previousTun?.cancel()

        val keepVpnAliveDuringSwap = snapshot.isTunMode && hasVpnInterface() && !isUserInitiatedDisconnect
        if (keepVpnAliveDuringSwap) {
            isInternalReconnect = true
        }
        val started = withContext(Dispatchers.IO) {
            tunnelEngine.connect(
                profileContent = profileContent,
                username = username,
                password = password,
                isTunMode = snapshot.isTunMode,
                securityLevel = snapshot.securityLevel,
                enforceTls13 = snapshot.enforceTls13,
                protoOverride = snapshot.protoOverride,
                connTimeout = snapshot.connTimeout,
                ipv6Enabled = snapshot.ipv6Enabled,
                bypassLanTun = snapshot.bypassLanTun,
                upstreamProxyHost = snapshot.upstreamProxyHost,
                upstreamProxyPort = snapshot.upstreamProxyPort,
                upstreamProxyUser = snapshot.upstreamProxyUser,
                upstreamProxyPass = snapshot.upstreamProxyPass,
                upstreamProxyAllowCleartext = snapshot.upstreamProxyAllowCleartext,
                interceptDns = shouldInterceptTunDns,
                privateKeyPassword = privateKeyPassword,
                challengeResponse = challengeResponse,
                dynamicChallengeCookie = dynamicChallengeCookie,
                seamlessTunnel = snapshot.seamlessTunnel
            )
        }
        if (keepVpnAliveDuringSwap && !started) {
            isInternalReconnect = false
        }
    }

    private fun prepareForNewConnection() {
        disconnectJob?.cancel()
        disconnectJob = null
        reconnectJob?.cancel()
        reconnectJob = null
        isUserInitiatedDisconnect = false
        isKillSwitchBlocking = false
    }

    private fun recordSessionMeta(
        profileId: String?,
        profileContent: String?,
        username: String?,
        password: String?,
        privateKeyPassword: String
    ) {
        lastProfileId = profileId
        lastProfileContent = profileContent
        lastUsername = username
        lastPassword = password
        lastPrivateKeyPassword = privateKeyPassword
    }

    private fun cacheSnapshot(snapshot: ConnectionSettingsSnapshot) {
        activeSessionIsTun = snapshot.isTunMode
        cachedTunnelMode = if (snapshot.isTunMode) AppSettings.TUNNEL_MODE_TUN else AppSettings.TUNNEL_MODE_PROXY
        cachedIpv6Enabled = snapshot.ipv6Enabled
        cachedBypassLanTun = snapshot.bypassLanTun
        cachedSeamlessTunnel = snapshot.seamlessTunnel
    }

    private suspend fun abortConnectWithoutProfile(gen: Long, message: String) {
        Log.w(TAG, "$message; stopping foreground service")
        TunnelLogBuffer.log(TunnelLogBuffer.LEVEL_ERROR, "Service", message)
        isInternalReconnect = false
        stopForegroundSafely(gen)
    }

    private suspend fun stopForegroundSafely(gen: Long) {
        withContext(Dispatchers.Main) {
            if (sessionGeneration == gen) {
                try {
                    getSystemService(NotificationManager::class.java)?.cancel(NOTIFICATION_ID)
                    stopForeground(STOP_FOREGROUND_REMOVE)
                    stopSelf()
                } catch (e: Exception) {
                    Log.e(TAG, "Error stopping foreground service", e)
                }
            }
        }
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
        tunnelEngine.onProtectSocketCallback = { socket -> protectWithFallback(socket) }
        tunnelEngine.onEstablishVpnCallback = { ip, prefix, ipv6, ipv6Prefix, mtu, dns, routes, rerouteGwIpv4, rerouteGwIpv6, excludedRoutes ->
            establishVpnInterface(ip, prefix, ipv6, ipv6Prefix, mtu, dns, routes, rerouteGwIpv4, rerouteGwIpv6, excludedRoutes)
        }
        tunnelEngine.onGetLocalSubnetsCallback = { ipv6 ->
            if (cachedBypassLanTun) {
                VpnNetworkUtils.getActiveLocalSubnets(this, ipv6Only = ipv6).toTypedArray()
            } else {
                emptyArray()
            }
        }
        tunnelEngine.onServerDnsPushedCallback = { servers ->
            val list = servers.toList()
            cachedServerPushedDns = list
            activeTunDnsResolver?.updateServerPushedDns(list)
            proxyManager.updateServerPushedDns(list)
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

    private fun protectWithFallback(socket: Int): Boolean {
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
        return ok
    }

    private fun setupServiceListeners() {
        listenersJob?.cancel()
        listenersJob = serviceScope.launch {
            launch { settings.tunnelMode.collect { cachedTunnelMode = it } }
            launch { settings.ipv6Enabled.collect { cachedIpv6Enabled = it } }
            launch { settings.bypassLanTun.collect { cachedBypassLanTun = it } }
            launch { settings.blockTrafficOnDrop.collect { cachedBlockTrafficOnDrop = it } }
            launch { settings.splitTunnelEnabled.collect { cachedSplitTunnelEnabled = it } }
            launch { settings.splitTunnelMode.collect { cachedSplitTunnelMode = it } }
            launch { settings.splitTunnelApps.collect { cachedSplitTunnelApps = it } }
            launch { settings.seamlessTunnel.collect { cachedSeamlessTunnel = it } }
            launch { settings.logLevel.collect { TunnelLogBuffer.minLevel = it } }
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
            launch {
                combine(
                    settings.dnsMode,
                    settings.dnsProvider,
                    settings.customDnsProtocol,
                    settings.customDnsPrimary,
                    settings.customDnsSecondary,
                    settings.customDnsBootstrapProtocol,
                    settings.customDnsBootstrap
                ) { values -> values.toList() }
                    .distinctUntilChanged()
                    .collect { applyDnsSettings() }
            }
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
                            if (!activeSessionIsTun) {
                                proxyManager.start()
                            } else {
                                proxyManager.stopAsync()
                            }
                        }
                        is TunnelState.Disconnected -> {
                            if (reconnectJob?.isActive != true && !isKillSwitchBlocking) {
                                reconnectAttempts = 0
                            }
                            proxyManager.stopAsync()
                        }
                        is TunnelState.Error -> {
                            isInternalReconnect = false
                            proxyManager.stopAsync()
                            handleError(state)
                        }
                        else -> {}
                    }
                }
            }
        }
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
            val activeDnsCfg = buildActiveCustomDnsConfig()
            val customUpstreamIps = buildList {
                if (activeDnsCfg != null) {
                    if (activeDnsCfg.primary.isIpLiteral) add(activeDnsCfg.primary.host)
                    activeDnsCfg.secondary?.takeIf { it.isIpLiteral }?.let { add(it.host) }
                    activeDnsCfg.bootstrapEndpoint?.takeIf { it.isIpLiteral }?.let { add(it.host) }
                }
            }
            val plan = VpnRoutePolicy.computePlan(
                assignedIp = assignedIp,
                prefix = prefix,
                assignedIpv6 = assignedIpv6,
                ipv6Prefix = ipv6Prefix,
                ipv6Enabled = cachedIpv6Enabled,
                pushedDns = pushedDns.toList(),
                pushedRoutes = pushedRoutes.toList(),
                rerouteGwIpv4 = rerouteGwIpv4,
                rerouteGwIpv6 = rerouteGwIpv6,
                excludedRoutes = excludedRoutes.toList(),
                bypassLanTun = cachedBypassLanTun,
                localSubnets = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU && cachedBypassLanTun) {
                    VpnNetworkUtils.getActiveLocalSubnets(this)
                } else emptyList(),
                customDnsInterceptActive = activeTunInterceptEnabled && activeDnsCfg != null,
                customDnsUpstreamIps = customUpstreamIps,
                splitTunnelEnabled = cachedSplitTunnelEnabled,
                splitTunnelMode = cachedSplitTunnelMode,
                splitTunnelApps = cachedSplitTunnelApps,
                appPackageName = packageName
            )

            val builder = Builder()
                .setSession("Omnia")
                .setMtu(if (mtu > 0) mtu else 1500)
                .setConfigureIntent(
                    PendingIntent.getActivity(
                        this, 0,
                        Intent(this, MainActivity::class.java).apply {
                            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
                        },
                        PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
                    )
                )
                .addAddress(plan.ipv4Address, plan.ipv4Prefix)

            try {
                builder.addAddress(plan.ipv6Address, plan.ipv6Prefix)
            } catch (e: Exception) {
                Log.w(TAG, "Could not configure IPv6 address on VpnService.Builder", e)
            }

            for (route in plan.routes) {
                try {
                    builder.addRoute(route.address, route.prefix)
                } catch (e: Exception) {
                    Log.w(TAG, "Failed adding route ${route.address}/${route.prefix}", e)
                }
            }

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                for (ex in plan.excludedRoutes) {
                    try {
                        val addr = InetAddress.getByName(ex.address)
                        builder.excludeRoute(android.net.IpPrefix(addr, ex.prefix))
                    } catch (e: Exception) {
                        Log.w(TAG, "Failed excluding route ${ex.address}/${ex.prefix}", e)
                    }
                }
            }

            for (dnsIp in plan.dnsServers) {
                try {
                    builder.addDnsServer(dnsIp)
                } catch (e: Exception) {
                    Log.w(TAG, "Failed adding DNS server $dnsIp", e)
                }
            }
            if (plan.usedFallbackDns) {
                Log.w(TAG, "No valid custom or pushed DNS servers; enforcing ${VpnRoutePolicy.FALLBACK_DNS_IP}/32 fallback route to prevent DNS leak")
            }

            for (pkg in plan.allowedPackages) {
                try { builder.addAllowedApplication(pkg) } catch (e: Exception) {
                    Log.w(TAG, "Could not add allowed app $pkg", e)
                }
            }
            for (pkg in plan.disallowedPackages) {
                try { builder.addDisallowedApplication(pkg) } catch (e: Exception) {
                    Log.w(TAG, "Could not add disallowed app $pkg", e)
                }
            }

            // Establish new interface and dup core fd BEFORE publishing/swapping vpnInterface
            val pfd = builder.establish() ?: run {
                Log.e(TAG, "VpnService.Builder.establish() returned null")
                return -1
            }
            val dupPfd = pfd.dup()
            if (dupPfd == null) {
                try { pfd.close() } catch (_: Exception) {}
                return -1
            }
            val oldInterface: ParcelFileDescriptor?
            synchronized(vpnInterfaceLock) {
                oldInterface = vpnInterface
                vpnInterface = pfd
            }
            isInternalReconnect = false
            try { oldInterface?.close() } catch (_: Exception) {}
            val fd = dupPfd.detachFd()
            Log.i(TAG, "VpnService.Builder.establish() successful: fd=$fd")
            fd
        } catch (e: Exception) {
            Log.e(TAG, "Failed establishing VpnService builder", e)
            -1
        }
    }

    private fun buildActiveCustomDnsConfig(): DnsConfig? = AppSettings.resolveCustomDnsConfig(
        provider = cachedDnsProvider,
        protocolId = cachedCustomDnsProtocol,
        customPrimary = cachedCustomDnsPrimary,
        customSecondary = cachedCustomDnsSecondary,
        bootstrapProtocolId = cachedCustomDnsBootstrapProtocol,
        bootstrapRaw = cachedCustomDnsBootstrap
    )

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
                proxyManager.updateDns(remoteDns = false, dnsConfig = null)
                tunnelEngine.setCustomDns(null, null)
                if (activeSessionIsTun && activeTunInterceptEnabled) {
                    scheduleTunDnsModeReconnect()
                } else {
                    activeTunDnsResolver?.cancel()
                    activeTunDnsResolver = null
                }
                return
            }

            val dnsConfig = AppSettings.resolveCustomDnsConfig(provider, protocolId, prim, sec, bootProtoId, bootRaw)
            val wasInitial = !initialDnsLoaded
            initialDnsLoaded = true

            val isTunConnectedOrConnecting = activeSessionIsTun &&
                (tunnelEngine.state.value is TunnelState.Connected ||
                    tunnelEngine.state.value is TunnelState.Connecting ||
                    tunnelEngine.state.value is TunnelState.Reconnecting)

            if (dnsConfig == null) {
                proxyManager.updateDns(remoteDns = true, dnsConfig = null)
                tunnelEngine.setCustomDns(null, null)
                if (!wasInitial && isTunConnectedOrConnecting && activeTunInterceptEnabled) {
                    scheduleTunDnsModeReconnect()
                } else if (!activeTunInterceptEnabled) {
                    activeTunDnsResolver?.cancel()
                    activeTunDnsResolver = null
                }
                return
            }

            proxyManager.updateDns(remoteDns = true, dnsConfig = dnsConfig)
            if (!wasInitial && isTunConnectedOrConnecting && !activeTunInterceptEnabled) {
                scheduleTunDnsModeReconnect()
            } else {
                val previousTun = activeTunDnsResolver
                activeTunDnsResolver = TunnelDnsResolver(dnsConfig, DirectInTunnelTransport()).also {
                    it.updateServerPushedDns(cachedServerPushedDns)
                }
                previousTun?.cancel()
            }

            if (dnsConfig.protocol == DnsProtocol.UDP && dnsConfig.primary.port == 53) {
                val secIp = dnsConfig.secondary
                    ?.takeIf { it.protocol == DnsProtocol.UDP && it.port == 53 }
                    ?.host ?: dnsConfig.primary.host
                tunnelEngine.setCustomDns(dnsConfig.primary.host, secIp)
            } else {
                tunnelEngine.setCustomDns(null, null)
            }
        } catch (e: Exception) {
            Log.w(TAG, "Failed applying DNS settings", e)
        }
    }

    private fun scheduleTunDnsModeReconnect() {
        val targetContent = lastProfileContent ?: return
        if (isUserInitiatedDisconnect) return
        val gen = sessionGeneration
        Log.i(TAG, "TUN DNS interception mode changed; reconnecting tunnel to re-establish tun0")
        reconnectJob?.cancel()
        reconnectJob = serviceScope.launch {
            delay(150)
            if (!isActive || isUserInitiatedDisconnect || sessionGeneration != gen) return@launch
            val snapshot = ConnectionSettingsSnapshot.load(settings, forceTunMode = isAlwaysOnSession)
            if (!snapshot.isTunMode || isUserInitiatedDisconnect || sessionGeneration != gen) return@launch
            cacheSnapshot(snapshot)
            launchTunnelConnection(
                gen = gen,
                profileContent = targetContent,
                username = lastUsername,
                password = lastPassword,
                privateKeyPassword = lastPrivateKeyPassword.orEmpty(),
                challengeResponse = "",
                dynamicChallengeCookie = "",
                snapshot = snapshot
            )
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
                    getSystemService(NotificationManager::class.java)?.notify(
                        NOTIFICATION_ID,
                        createNotification("Connection Failed", "Max retries reached. Tap Disconnect.")
                    )
                    return@launch
                }
                reconnectAttempts++
                val delaySeconds = settings.reconnectDelaySeconds.first().coerceAtLeast(1)
                val backoffFactor = 1L shl (reconnectAttempts - 1).coerceAtMost(6)
                val delayMs = (delaySeconds * 1000L * backoffFactor).coerceAtMost(60_000L)
                Log.i(TAG, "Scheduling auto-reconnect attempt $reconnectAttempts in ${delayMs / 1000}s...")
                delay(delayMs)
                if (!isActive || isUserInitiatedDisconnect || sessionGeneration != errorGen) return@launch
                applyDnsSettings()
                val snapshot = ConnectionSettingsSnapshot.load(settings, forceTunMode = isAlwaysOnSession)
                cacheSnapshot(snapshot)
                launchTunnelConnection(
                    gen = errorGen,
                    profileContent = targetContent,
                    username = lastUsername,
                    password = lastPassword,
                    privateKeyPassword = lastPrivateKeyPassword.orEmpty(),
                    challengeResponse = "",
                    dynamicChallengeCookie = "",
                    snapshot = snapshot
                )
            }
        }
    }

    fun disconnect() {
        val disconnectGen = ++sessionGeneration
        isUserInitiatedDisconnect = true
        isInternalReconnect = false
        isKillSwitchBlocking = false
        isAlwaysOnSession = false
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
                recordSessionMeta(null, null, null, null, "")
                lastPrivateKeyPassword = null
                _captivePortalDetected.value = false
                ConnectionSessionHolder.clear()
                proxyManager.stopSuspend()
                activeTunDnsResolver?.cancel()
                activeTunDnsResolver = null
                activeTunInterceptEnabled = false
                cachedServerPushedDns = emptyList()
                tunnelEngine.disconnect()
                if (sessionGeneration == disconnectGen) {
                    closeVpnInterfaceQuietly()
                }
            } catch (e: Exception) {
                Log.e(TAG, "Error in service disconnect()", e)
            } finally {
                stopForegroundSafely(disconnectGen)
            }
        }
    }

    private fun hasVpnInterface(): Boolean = synchronized(vpnInterfaceLock) { vpnInterface != null }

    private fun closeVpnInterfaceQuietly() {
        val toClose = synchronized(vpnInterfaceLock) {
            val prev = vpnInterface
            vpnInterface = null
            prev
        }
        try { toClose?.close() } catch (_: Exception) {}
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

    private fun registerNetworkCallback() {
        val cm = getSystemService(ConnectivityManager::class.java) ?: return
        val callback = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                try { setUnderlyingNetworks(arrayOf(network)) } catch (e: Exception) {
                    Log.w(TAG, "Failed to set underlying network", e)
                }
            }

            override fun onLost(network: Network) {
                if (_captivePortalDetected.value) {
                    _captivePortalDetected.value = false
                    updateNotification(tunnelEngine.state.value, tunnelEngine.stats.value)
                }
                try { setUnderlyingNetworks(null) } catch (e: Exception) {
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
                            getSystemService(NotificationManager::class.java)?.notify(
                                NOTIFICATION_ID,
                                createNotification("Captive Portal Detected", "Sign in to Wi-Fi or tap Disconnect")
                            )
                        } else if (!isCaptive && prev) {
                            TunnelLogBuffer.log(TunnelLogBuffer.LEVEL_INFO, "Network", "Captive portal cleared on underlying network")
                            updateNotification(tunnelEngine.state.value, tunnelEngine.stats.value)
                        }
                    }
                } catch (_: Exception) {}
            }
        }
        connectivityCallback = callback
        try {
            cm.registerDefaultNetworkCallback(callback)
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
            try { startForeground(NOTIFICATION_ID, notification) } catch (e2: Exception) {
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
            if (state is TunnelState.Disconnected) {
                if (isInternalReconnect && !isUserInitiatedDisconnect && tunnelEngine.authChallenge.value == null) {
                    return
                }
                isInternalReconnect = false
                if (isKillSwitchBlocking && !isUserInitiatedDisconnect) {
                    nm?.notify(
                        NOTIFICATION_ID,
                        createNotification("VPN Lost — Traffic Blocked", "Kill-switch active. Tap Disconnect to restore network.")
                    )
                    return
                }
                closeVpnInterfaceQuietly()
                nm?.cancel(NOTIFICATION_ID)
                try { stopForeground(STOP_FOREGROUND_REMOVE) } catch (_: Exception) {}
                return
            } else if (state is TunnelState.Error) {
                if (activeSessionIsTun && cachedBlockTrafficOnDrop &&
                    hasVpnInterface() && !isUserInitiatedDisconnect
                ) {
                    isKillSwitchBlocking = true
                } else {
                    isKillSwitchBlocking = false
                    closeVpnInterfaceQuietly()
                }
                val title = if (isKillSwitchBlocking) "VPN Lost — Traffic Blocked" else "Connection Error"
                val sub = if (isKillSwitchBlocking) "Kill-switch active. Tap Disconnect to restore network." else state.message
                nm?.notify(NOTIFICATION_ID, createNotification(title, sub))
                return
            }

            val (status, subText) = when (state) {
                is TunnelState.Connecting -> Pair("Connecting to OpenVPN...", null)
                is TunnelState.Paused -> Pair("Paused (Battery Saver)", "Wake screen to resume or tap Disconnect.")
                is TunnelState.Connected -> {
                    if (_captivePortalDetected.value) {
                        Pair("Captive Portal Detected", "Sign in to Wi-Fi or tap Disconnect")
                    } else {
                        val modeLabel = if (!activeSessionIsTun) "Proxy Mode" else "System-Wide VPN"
                        Pair(
                            "↓ ${formatSpeed(stats.bytesInPerSec)}  ↑ ${formatSpeed(stats.bytesOutPerSec)}",
                            "$modeLabel · ↓ ${formatBytes(stats.bytesIn)}  ↑ ${formatBytes(stats.bytesOut)}"
                        )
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

    private fun saveCrashLog(t: Throwable) {
        try {
            val sw = java.io.StringWriter()
            t.printStackTrace(java.io.PrintWriter(sw))
            OmniaApp.writeCrashLog(this, "Service Crash: ${t.message}\n$sw")
        } catch (e: Exception) {
            Log.e(TAG, "Failed writing crash log in service", e)
        }
    }

    override fun onDestroy() {
        screenReceiver?.let {
            try { unregisterReceiver(it) } catch (_: Exception) {}
            screenReceiver = null
        }
        connectivityCallback?.let {
            try { getSystemService(ConnectivityManager::class.java).unregisterNetworkCallback(it) } catch (_: Exception) {}
        }
        try {
            getSystemService(NotificationManager::class.java)?.cancel(NOTIFICATION_ID)
            stopForeground(STOP_FOREGROUND_REMOVE)
        } catch (_: Exception) {}
        connectJob?.cancel(); connectJob = null
        disconnectJob?.cancel(); disconnectJob = null
        reconnectJob?.cancel(); reconnectJob = null
        listenersJob?.cancel()
        proxyManager.stopImmediate()
        activeTunDnsResolver?.cancel(); activeTunDnsResolver = null
        activeTunInterceptEnabled = false
        isInternalReconnect = false
        isAlwaysOnSession = false
        cachedServerPushedDns = emptyList()
        recordSessionMeta(null, null, null, null, "")
        lastPrivateKeyPassword = null
        _captivePortalDetected.value = false
        ConnectionSessionHolder.clear()
        tunnelEngine.destroy()
        closeVpnInterfaceQuietly()
        serviceScope.coroutineContext[Job]?.cancelChildren()
        super.onDestroy()
    }
}
