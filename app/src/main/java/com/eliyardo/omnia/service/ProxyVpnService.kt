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
    private var serviceScope = CoroutineScope(Dispatchers.Main.immediate + SupervisorJob())
    private var stateEventsJob: Job? = null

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

    private val _usingFallbackDns = MutableStateFlow(false)
    val usingFallbackDns: StateFlow<Boolean> = _usingFallbackDns.asStateFlow()

    private val _activeSessionIsTunFlow = MutableStateFlow(true)
    val activeSessionIsTunFlow: StateFlow<Boolean> = _activeSessionIsTunFlow.asStateFlow()

    fun isKillSwitchBlockingActive(): Boolean = isKillSwitchBlocking

    private val lifecycle = TunnelLifecycleStateMachine()
    private val vpnInterfaceLock = Any()
    private var vpnInterface: ParcelFileDescriptor? = null
    private var screenReceiver: BroadcastReceiver? = null
    private var connectivityCallback: ConnectivityManager.NetworkCallback? = null
    private val networkLock = Any()
    private val availablePhysicalNetworks = LinkedHashMap<Network, NetworkCapabilities>()
    @Volatile private var activePhysicalNetwork: Network? = null
    private var handoverJob: Job? = null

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
    @Volatile private var activeSessionIsRemoteDns: Boolean = true
    @Volatile private var activeTunDnsResolver: TunnelDnsResolver? = null
    @Volatile private var activeTunInterceptEnabled: Boolean = false
    @Volatile private var isInternalReconnect: Boolean = false
    @Volatile private var initialDnsLoaded: Boolean = false

    private data class ActiveSessionMeta(
        val profileId: String? = null,
        val profileContent: String? = null,
        val username: String? = null,
        val password: String? = null,
        val privateKeyPassword: String = ""
    )

    @Volatile private var sessionMeta = ActiveSessionMeta()
    @Volatile private var lastAppliedTunDnsIps: Set<String> = emptySet()
    @Volatile private var lastAppliedCustomDnsConfig: DnsConfig? = null
    @Volatile private var activeTunRoutePlan: VpnRoutePolicy.Plan? = null
    private val customDnsHostIpsLock = Any()
    private val resolvedCustomDnsHostIps = LinkedHashSet<String>()

    private fun createTunDnsResolver(dnsConfig: DnsConfig): TunnelDnsResolver {
        return TunnelDnsResolver(
            config = dnsConfig,
            transport = DirectInTunnelTransport(),
            endpointRouteGuard = { hostname, connectIp -> ensureCustomDnsHostIpRouted(hostname, connectIp) }
        )
    }

    private fun ensureCustomDnsHostIpRouted(hostname: String, connectIp: String): Boolean {
        if (!AppSettings.isValidIpAddress(connectIp) || connectIp.contains(':')) return false
        val plan = activeTunRoutePlan
        if (plan != null && VpnRoutePolicy.isIpv4CoveredByRoutes(connectIp, plan.routes, plan.excludedRoutes)) {
            return true
        }
        val added = synchronized(customDnsHostIpsLock) {
            if (resolvedCustomDnsHostIps.size >= 16 && connectIp !in resolvedCustomDnsHostIps) {
                resolvedCustomDnsHostIps.iterator().let { it.next(); it.remove() }
            }
            resolvedCustomDnsHostIps.add(connectIp)
        }
        if (added) {
            val msg = "Resolved DoH/DoT host $hostname -> $connectIp requires /32 route in split-route TUN mode; rebuilding tun0"
            Log.i(TAG, msg)
            TunnelLogBuffer.log(TunnelLogBuffer.LEVEL_INFO, "DNS", msg)
            scheduleTunDnsModeReconnect(msg)
        }
        // Fail closed: never allow an unprotected socket to connect to an unrouted IP
        return false
    }

    private fun maybeWarmSplitRouteDnsBootstrap() {
        val resolver = activeTunDnsResolver ?: return
        val cfg = buildActiveCustomDnsConfig() ?: return
        val plan = activeTunRoutePlan ?: return
        if (!activeTunInterceptEnabled || !cfg.requiresBootstrap) return
        if (plan.routes.any { it.address == "0.0.0.0" && it.prefix == 0 }) return
        if (cachedServerPushedDns.isEmpty() && cfg.bootstrapEndpoint == null) return
        val gen = sessionGeneration
        ensureServiceScope().launch(Dispatchers.IO) {
            if (isUserInitiatedDisconnect || sessionGeneration != gen) return@launch
            resolver.warmBootstrap()
        }
    }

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
        val prevDisconnect = disconnectJob
        val connectGen = ++sessionGeneration
        isAlwaysOnSession = false
        prepareForNewConnection()

        val prevMeta = sessionMeta
        val profileIdExtra = intent.getStringExtra(EXTRA_PROFILE_ID)
        val stagedSession = ConnectionSessionHolder.consumeSession(profileIdExtra)
        val reuseInFlightCreds = stagedSession == null &&
            !profileIdExtra.isNullOrBlank() &&
            profileIdExtra == prevMeta.profileId

        val profileId = stagedSession?.profileId ?: profileIdExtra
        val username = stagedSession?.username
            ?: @Suppress("DEPRECATION") intent.getStringExtra(EXTRA_USERNAME)
            ?: if (reuseInFlightCreds) prevMeta.username else null
        val password = stagedSession?.password
            ?: @Suppress("DEPRECATION") intent.getStringExtra(EXTRA_PASSWORD)
            ?: if (reuseInFlightCreds) prevMeta.password else null
        val privateKeyPassword = stagedSession?.privateKeyPassword
            ?: if (reuseInFlightCreds) prevMeta.privateKeyPassword else ""
        val challengeResponse = stagedSession?.challengeResponse ?: ""
        val dynamicChallengeCookie = stagedSession?.dynamicChallengeCookie ?: ""

        var profileContent = stagedSession?.profileContent
        if (profileContent.isNullOrBlank()) {
            @Suppress("DEPRECATION")
            profileContent = intent.getStringExtra(EXTRA_PROFILE_CONTENT)
                ?: if (reuseInFlightCreds) prevMeta.profileContent else ""
        }

        recordSessionMeta(profileId, profileContent, username, password, privateKeyPassword)
        if (!safeStartForeground(createNotification("Connecting..."))) {
            abortConnectWithoutProfile(connectGen, "Unable to start foreground service")
            return
        }
        getSystemService(NotificationManager::class.java)?.cancel(NOTIFICATION_ID_ATTENTION)

        val scope = ensureServiceScope()
        setupCallbacks()
        connectJob?.cancel()
        connectJob = scope.launch {
            prevDisconnect?.join()
            if (!isActive || isUserInitiatedDisconnect || sessionGeneration != connectGen) return@launch
            if (profileContent.isNullOrBlank() && !profileId.isNullOrBlank()) {
                profileContent = withContext(Dispatchers.IO) {
                    profileManager.getProfileContent(profileId)
                }
                if (sessionGeneration == connectGen) {
                    recordSessionMeta(profileId, profileContent, username, password, privateKeyPassword)
                }
            }
            if (!isActive || isUserInitiatedDisconnect || sessionGeneration != connectGen) return@launch
            if (profileContent.isNullOrBlank()) {
                abortConnectWithoutProfile(connectGen, "Profile content missing or unreadable")
                return@launch
            }
            applyDnsSettings()
            val snapshot = ConnectionSettingsSnapshot.load(settings)
            if (!isActive || isUserInitiatedDisconnect || sessionGeneration != connectGen) return@launch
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
        val prevDisconnect = disconnectJob
        val prevState = tunnelEngine.state.value
        val hadActiveSession = prevState is TunnelState.Connected ||
            prevState is TunnelState.Connecting ||
            prevState is TunnelState.Reconnecting
        val connectGen = ++sessionGeneration
        val scope = ensureServiceScope()
        setupCallbacks()
        connectJob?.cancel()
        connectJob = scope.launch {
            prevDisconnect?.join()
            if (!isActive || sessionGeneration != connectGen) return@launch
            val active = withContext(Dispatchers.IO) {
                profileManager.awaitLoaded()
                profileManager.activeProfile.value
            }
            if (!isActive || sessionGeneration != connectGen) return@launch

            val credsRes = active?.let { p ->
                withContext(Dispatchers.IO) { credentialStore.loadWithResult(p.id) }
            }
            if (!isActive || sessionGeneration != connectGen) return@launch
            if (credsRes is CredentialStore.LoadResult.DecryptError) {
                getSystemService(NotificationManager::class.java)?.notify(
                    NOTIFICATION_ID_ATTENTION,
                    VpnNotificationHelper.createAttentionNotification(
                        this@ProxyVpnService,
                        "Always-on VPN needs attention",
                        "Saved credentials could not be decrypted. Open Omnia to sign in again."
                    )
                )
                stopForegroundSafely(connectGen)
                return@launch
            }
            val savedCreds = (credsRes as? CredentialStore.LoadResult.Found)?.credentials

            when (val decision = AlwaysOnPolicy.resolve(active, savedCreds)) {
                is AlwaysOnPolicy.Decision.NeedsAttention -> {
                    // Keep an already-active matching interactive session alive instead of dropping foreground
                    if (hadActiveSession && !isUserInitiatedDisconnect && active != null && active.id == sessionMeta.profileId) {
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

        if (snapshot.upstreamProxyEnabled && snapshot.upstreamProxyPasswordDecryptError) {
            val msg = "Upstream proxy password could not be decrypted with Android Keystore; aborting connect."
            Log.e(TAG, msg)
            TunnelLogBuffer.log(TunnelLogBuffer.LEVEL_ERROR, "Proxy", msg)
            abortConnectWithoutProfile(gen, msg)
            return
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
        lastAppliedTunDnsIps = collectCustomDnsIpLiterals(activeDnsCfg)
        cachedServerPushedDns = emptyList()
        if (activeDnsCfg != lastAppliedCustomDnsConfig) {
            synchronized(customDnsHostIpsLock) { resolvedCustomDnsHostIps.clear() }
            lastAppliedCustomDnsConfig = activeDnsCfg
        }
        activeTunDnsResolver = if (shouldInterceptTunDns) {
            createTunDnsResolver(activeDnsCfg!!).also {
                it.updateServerPushedDns(cachedServerPushedDns)
            }
        } else {
            null
        }
        previousTun?.cancel()

        val keepVpnAliveDuringSwap = snapshot.isTunMode && hasVpnInterface() && !isUserInitiatedDisconnect
        if (keepVpnAliveDuringSwap) {
            isInternalReconnect = true
            lifecycle.reduce(TunnelLifecycleStateMachine.Event.SetInternalReconnect(true))
        }
        lifecycle.reduce(TunnelLifecycleStateMachine.Event.StartSession(snapshot.isTunMode))
        lifecycle.reduce(TunnelLifecycleStateMachine.Event.SetBlockTrafficOnDrop(snapshot.blockTrafficOnDrop))
        lifecycle.reduce(TunnelLifecycleStateMachine.Event.SetVpnInterfacePresent(hasVpnInterface()))
        val started = withContext(Dispatchers.IO) {
            if (isUserInitiatedDisconnect || sessionGeneration != gen) return@withContext false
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
            lifecycle.reduce(TunnelLifecycleStateMachine.Event.SetInternalReconnect(false))
        }
    }

    private fun prepareForNewConnection() {
        reconnectJob?.cancel()
        reconnectJob = null
        isUserInitiatedDisconnect = false
        isKillSwitchBlocking = false
        _usingFallbackDns.value = false
    }

    private fun recordSessionMeta(
        profileId: String?,
        profileContent: String?,
        username: String?,
        password: String?,
        privateKeyPassword: String
    ) {
        sessionMeta = ActiveSessionMeta(profileId, profileContent, username, password, privateKeyPassword)
    }

    private fun cacheSnapshot(snapshot: ConnectionSettingsSnapshot) {
        activeSessionIsTun = snapshot.isTunMode
        _activeSessionIsTunFlow.value = snapshot.isTunMode
        activeSessionIsRemoteDns = snapshot.isRemoteDns
        cachedTunnelMode = if (snapshot.isTunMode) AppSettings.TUNNEL_MODE_TUN else AppSettings.TUNNEL_MODE_PROXY
        cachedIpv6Enabled = snapshot.ipv6Enabled
        cachedBypassLanTun = snapshot.bypassLanTun
        cachedBlockTrafficOnDrop = snapshot.blockTrafficOnDrop
        cachedSplitTunnelEnabled = snapshot.splitTunnelEnabled
        cachedSplitTunnelMode = snapshot.splitTunnelMode
        cachedSplitTunnelApps = snapshot.splitTunnelApps
        cachedBatterySaver = snapshot.batterySaver
        cachedCaptivePortalDetection = snapshot.captivePortalDetection
        cachedSeamlessTunnel = snapshot.seamlessTunnel
    }

    private fun abortConnectWithoutProfile(gen: Long, message: String) {
        Log.w(TAG, "$message; stopping foreground service")
        TunnelLogBuffer.log(TunnelLogBuffer.LEVEL_ERROR, "Service", message)
        isInternalReconnect = false
        ensureServiceScope().launch { stopForegroundSafely(gen) }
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
            serviceScope = CoroutineScope(Dispatchers.Main.immediate + SupervisorJob())
            setupServiceListeners()
        } else if (listenersJob?.isActive != true || stateEventsJob?.isActive != true) {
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
            val customActive = cachedDnsProvider == AppSettings.DNS_PROVIDER_CUSTOM && buildActiveCustomDnsConfig() != null
            if (!activeSessionIsTun) {
                _usingFallbackDns.value = activeSessionIsRemoteDns && list.isEmpty() && !customActive
            }
            if (list.isNotEmpty()) {
                TunnelLogBuffer.log(TunnelLogBuffer.LEVEL_INFO, "DNS", "Server pushed DNS: ${list.joinToString(", ")}")
                if (activeSessionIsTun) {
                    maybeWarmSplitRouteDnsBootstrap()
                }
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
                val activeNet = cm.activeNetwork?.takeIf { net ->
                    cm.getNetworkCapabilities(net)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == false
                } ?: activePhysicalNetwork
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
        stateEventsJob?.cancel()
        // Dedicated eager collector on Main.immediate ensures Error -> Disconnected events are never missed
        stateEventsJob = serviceScope.launch(Dispatchers.Main.immediate) {
            tunnelEngine.stateEvents.collect { ev ->
                val actions = lifecycle.reduce(
                    TunnelLifecycleStateMachine.Event.NativeStateChanged(
                        code = ev.code,
                        eventName = ev.eventName,
                        message = ev.message,
                        hasPendingAuthChallenge = tunnelEngine.authChallenge.value != null
                    )
                )
                val snap = lifecycle.snapshot
                isInternalReconnect = snap.isInternalReconnect
                isKillSwitchBlocking = snap.isKillSwitchBlocking
                executeLifecycleActions(actions)
            }
        }
        listenersJob?.cancel()
        listenersJob = serviceScope.launch {
            launch { settings.tunnelMode.collect { cachedTunnelMode = it } }
            launch { settings.ipv6Enabled.collect { cachedIpv6Enabled = it } }
            launch { settings.bypassLanTun.collect { cachedBypassLanTun = it } }
            launch { settings.blockTrafficOnDrop.collect {
                cachedBlockTrafficOnDrop = it
                lifecycle.reduce(TunnelLifecycleStateMachine.Event.SetBlockTrafficOnDrop(it))
            } }
            launch { settings.splitTunnelEnabled.collect { cachedSplitTunnelEnabled = it } }
            launch { settings.splitTunnelMode.collect { cachedSplitTunnelMode = it } }
            launch { settings.splitTunnelApps.collect { cachedSplitTunnelApps = it } }
            launch {
                combine(
                    settings.splitTunnelEnabled,
                    settings.splitTunnelMode,
                    settings.splitTunnelApps
                ) { enabled, mode, apps -> Triple(enabled, mode, apps) }
                    .distinctUntilChanged()
                    .drop(1)
                    .collect {
                        val st = tunnelEngine.state.value
                        if (activeSessionIsTun && !isUserInitiatedDisconnect &&
                            (st is TunnelState.Connected || st is TunnelState.Connecting || st is TunnelState.Reconnecting)
                        ) {
                            scheduleTunDnsModeReconnect("Split-tunnel settings changed; reconnecting tunnel to rebuild routes")
                        }
                    }
            }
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
                resolvedCustomDnsHostIps = synchronized(customDnsHostIpsLock) { resolvedCustomDnsHostIps.toList() },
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
                if (plan.isIpv6Blackhole) {
                    Log.e(TAG, "Aborting TUN establish: mandatory IPv6 blackhole address failed")
                    return -1
                }
            }

            for (route in plan.routes) {
                try {
                    builder.addRoute(route.address, route.prefix)
                } catch (e: Exception) {
                    Log.w(TAG, "Failed adding route ${route.address}/${route.prefix}", e)
                    if ((plan.isIpv6Blackhole && route.address == "::" && route.prefix == 0) ||
                        (route.address == "0.0.0.0" && route.prefix == 0)
                    ) {
                        Log.e(TAG, "Aborting TUN establish: mandatory route ${route.address}/${route.prefix} failed")
                        return -1
                    }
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

            var addedDnsCount = 0
            for (dnsIp in plan.dnsServers) {
                try {
                    builder.addDnsServer(dnsIp)
                    addedDnsCount++
                } catch (e: Exception) {
                    Log.w(TAG, "Failed adding DNS server $dnsIp", e)
                }
            }
            if (addedDnsCount == 0) {
                Log.e(TAG, "Aborting TUN establish: no DNS server could be added to VpnService.Builder")
                return -1
            }
            _usingFallbackDns.value = plan.usedFallbackDns
            if (plan.usedFallbackDns) {
                val msg = "No valid custom or pushed DNS servers; enforcing ${VpnRoutePolicy.FALLBACK_DNS_IP}/32 and ${VpnRoutePolicy.FALLBACK_DNS_SECONDARY_IP}/32 fallback routes"
                Log.w(TAG, msg)
                TunnelLogBuffer.log(TunnelLogBuffer.LEVEL_WARN, "DNS", msg)
            }

            var addedAllowedCount = 0
            for (pkg in plan.allowedPackages) {
                try {
                    builder.addAllowedApplication(pkg)
                    addedAllowedCount++
                } catch (e: Exception) {
                    Log.w(TAG, "Could not add allowed app $pkg", e)
                }
            }
            if (plan.allowedPackages.isNotEmpty() && addedAllowedCount == 0) {
                Log.e(TAG, "Aborting TUN establish: none of the allowlisted apps could be added (refusing to route all apps)")
                return -1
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
            activeTunRoutePlan = plan
            lifecycle.reduce(TunnelLifecycleStateMachine.Event.SetVpnInterfacePresent(true))
            lifecycle.reduce(TunnelLifecycleStateMachine.Event.SetInternalReconnect(false))
            isInternalReconnect = false
            try { oldInterface?.close() } catch (_: Exception) {}
            val fd = dupPfd.detachFd()
            Log.i(TAG, "VpnService.Builder.establish() successful: fd=$fd")
            maybeWarmSplitRouteDnsBootstrap()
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

    private fun collectCustomDnsIpLiterals(cfg: DnsConfig?): Set<String> = buildSet {
        if (cfg != null) {
            if (cfg.primary.isIpLiteral) add(cfg.primary.host)
            cfg.secondary?.takeIf { it.isIpLiteral }?.let { add(it.host) }
            cfg.bootstrapEndpoint?.takeIf { it.isIpLiteral }?.let { add(it.host) }
        }
    }

    private suspend fun applyDnsSettings() {
        try {
            // Single atomic snapshot prevents torn DNS mode/provider/endpoint reads
            val prefs = settings.readSnapshotPreferences()
            val dnsMode = prefs[AppSettings.DNS_MODE] ?: AppSettings.DNS_MODE_REMOTE
            val provider = prefs[AppSettings.DNS_PROVIDER] ?: AppSettings.DNS_PROVIDER_SERVER
            val protocolId = prefs[AppSettings.CUSTOM_DNS_PROTOCOL] ?: DnsProtocol.UDP.id
            val prim = prefs[AppSettings.CUSTOM_DNS_PRIMARY].orEmpty()
            val sec = prefs[AppSettings.CUSTOM_DNS_SECONDARY].orEmpty()
            val bootProtoId = prefs[AppSettings.CUSTOM_DNS_BOOTSTRAP_PROTOCOL] ?: DnsProtocol.UDP.id
            val bootRaw = prefs[AppSettings.CUSTOM_DNS_BOOTSTRAP].orEmpty()

            cachedDnsProvider = provider
            cachedCustomDnsProtocol = protocolId
            cachedCustomDnsPrimary = prim
            cachedCustomDnsSecondary = sec
            cachedCustomDnsBootstrapProtocol = bootProtoId
            cachedCustomDnsBootstrap = bootRaw

            val isTunConnectedOrConnecting = activeSessionIsTun &&
                !isKillSwitchBlocking &&
                (tunnelEngine.state.value is TunnelState.Connected ||
                    tunnelEngine.state.value is TunnelState.Connecting ||
                    tunnelEngine.state.value is TunnelState.Reconnecting)

            if (dnsMode != AppSettings.DNS_MODE_REMOTE) {
                initialDnsLoaded = true
                activeSessionIsRemoteDns = false
                _usingFallbackDns.value = false
                proxyManager.updateDns(remoteDns = false, dnsConfig = null)
                tunnelEngine.setCustomDns(null, null)
                if (isTunConnectedOrConnecting && activeTunInterceptEnabled) {
                    scheduleTunDnsModeReconnect()
                } else {
                    activeTunDnsResolver?.cancel()
                    activeTunDnsResolver = null
                }
                return
            }

            activeSessionIsRemoteDns = true
            val dnsConfig = AppSettings.resolveCustomDnsConfig(provider, protocolId, prim, sec, bootProtoId, bootRaw)
            val wasInitial = !initialDnsLoaded
            initialDnsLoaded = true

            if (dnsConfig == null) {
                if (!activeSessionIsTun) {
                    _usingFallbackDns.value = cachedServerPushedDns.isEmpty()
                }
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

            _usingFallbackDns.value = false
            proxyManager.updateDns(remoteDns = true, dnsConfig = dnsConfig)
            val newUpstreamIps = collectCustomDnsIpLiterals(dnsConfig)
            val configChanged = dnsConfig != lastAppliedCustomDnsConfig
            if (configChanged) {
                synchronized(customDnsHostIpsLock) { resolvedCustomDnsHostIps.clear() }
                lastAppliedCustomDnsConfig = dnsConfig
            }
            val ipsChanged = newUpstreamIps != lastAppliedTunDnsIps
            if (!wasInitial && isTunConnectedOrConnecting && (!activeTunInterceptEnabled || ipsChanged || configChanged)) {
                scheduleTunDnsModeReconnect("Custom DNS configuration changed; reconnecting tunnel to rebuild /32 routes")
            } else {
                lastAppliedTunDnsIps = newUpstreamIps
                val previousTun = activeTunDnsResolver
                activeTunDnsResolver = createTunDnsResolver(dnsConfig).also {
                    it.updateServerPushedDns(cachedServerPushedDns)
                }
                previousTun?.cancel()
            }

            if (dnsConfig.protocol == DnsProtocol.UDP && dnsConfig.primary.port == 53) {
                val secIp = dnsConfig.secondary
                    ?.takeIf { it.protocol == DnsProtocol.UDP && it.port == 53 }
                    ?.host ?: ""
                tunnelEngine.setCustomDns(dnsConfig.primary.host, secIp)
            } else {
                tunnelEngine.setCustomDns(null, null)
            }
        } catch (e: Exception) {
            Log.w(TAG, "Failed applying DNS settings", e)
        }
    }

    private fun scheduleTunDnsModeReconnect(
        reason: String = "TUN DNS interception mode changed; reconnecting tunnel to re-establish tun0"
    ) {
        val meta = sessionMeta
        val targetContent = meta.profileContent ?: return
        if (isUserInitiatedDisconnect || isKillSwitchBlocking) return
        val gen = sessionGeneration
        Log.i(TAG, reason)
        TunnelLogBuffer.log(TunnelLogBuffer.LEVEL_INFO, "Service", reason)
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
                username = meta.username,
                password = meta.password,
                privateKeyPassword = meta.privateKeyPassword,
                challengeResponse = "",
                dynamicChallengeCookie = "",
                snapshot = snapshot
            )
        }
    }

    private fun handleError(error: TunnelState.Error) {
        if (!error.isRecoverable) {
            Log.w(TAG, "Unrecoverable tunnel error: ${error.message}")
            if (!isKillSwitchBlocking) {
                recordSessionMeta(null, null, null, null, "")
            }
            return
        }
        if (isUserInitiatedDisconnect) return
        val errorGen = sessionGeneration
        reconnectJob?.cancel()
        reconnectJob = serviceScope.launch {
            val autoReconnect = settings.autoReconnect.first()
            if (!isActive || isUserInitiatedDisconnect || sessionGeneration != errorGen) return@launch
            val meta = sessionMeta
            val targetContent = meta.profileContent ?: meta.profileId?.let {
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
                    username = meta.username,
                    password = meta.password,
                    privateKeyPassword = meta.privateKeyPassword,
                    challengeResponse = "",
                    dynamicChallengeCookie = "",
                    snapshot = snapshot
                )
            }
        }
    }

    fun disconnect() {
        val disconnectGen = ++sessionGeneration
        lifecycle.reduce(TunnelLifecycleStateMachine.Event.UserDisconnect)
        isUserInitiatedDisconnect = true
        isInternalReconnect = false
        isKillSwitchBlocking = false
        isAlwaysOnSession = false
        _usingFallbackDns.value = false
        handoverJob?.cancel()
        handoverJob = null
        connectJob?.cancel()
        connectJob = null
        reconnectJob?.cancel()
        reconnectJob = null
        reconnectAttempts = 0
        val scope = ensureServiceScope()
        val prevDisconnect = disconnectJob
        disconnectJob = scope.launch(Dispatchers.IO) {
            try {
                prevDisconnect?.join()
                if (sessionGeneration != disconnectGen) return@launch
                recordSessionMeta(null, null, null, null, "")
                lastAppliedTunDnsIps = emptySet()
                lastAppliedCustomDnsConfig = null
                activeTunRoutePlan = null
                synchronized(customDnsHostIpsLock) { resolvedCustomDnsHostIps.clear() }
                _captivePortalDetected.value = false
                ConnectionSessionHolder.clear()
                proxyManager.stopSuspend()
                if (sessionGeneration != disconnectGen) return@launch
                activeTunDnsResolver?.cancel()
                activeTunDnsResolver = null
                activeTunInterceptEnabled = false
                cachedServerPushedDns = emptyList()
                if (sessionGeneration != disconnectGen) return@launch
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
        lifecycle.reduce(TunnelLifecycleStateMachine.Event.SetVpnInterfacePresent(false))
        try { toClose?.close() } catch (_: Exception) {}
    }

    private fun executeLifecycleActions(actions: List<TunnelLifecycleStateMachine.Action>) {
        val nm = getSystemService(NotificationManager::class.java)
        for (action in actions) {
            when (action) {
                is TunnelLifecycleStateMachine.Action.StartProxies -> proxyManager.start()
                is TunnelLifecycleStateMachine.Action.StopProxies -> proxyManager.stopAsync()
                is TunnelLifecycleStateMachine.Action.CloseVpnInterface -> closeVpnInterfaceQuietly()
                is TunnelLifecycleStateMachine.Action.ResetReconnectAttempts -> reconnectAttempts = 0
                is TunnelLifecycleStateMachine.Action.ScheduleReconnect -> {
                    handleError(TunnelState.Error(action.message, isRecoverable = true))
                }
                is TunnelLifecycleStateMachine.Action.ShowNotification -> {
                    if (action.status == "Connecting to OpenVPN..." || action.status == "Reconnecting...") {
                        safeStartForeground(createNotification(action.status, action.subText))
                    } else {
                        nm?.notify(NOTIFICATION_ID, createNotification(action.status, action.subText))
                    }
                }
                is TunnelLifecycleStateMachine.Action.ClearNotificationAndStopForeground -> {
                    // Never let an older session's trailing DISCONNECTED clear an incoming connect's notification
                    if (connectJob?.isActive != true) {
                        nm?.cancel(NOTIFICATION_ID)
                        try { stopForeground(STOP_FOREGROUND_REMOVE) } catch (_: Exception) {}
                    }
                }
            }
        }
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
                try {
                    val caps = cm.getNetworkCapabilities(network) ?: return
                    if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return
                    updatePhysicalNetworks(network, caps, removed = false)
                } catch (e: Exception) {
                    Log.w(TAG, "Failed to handle available physical network", e)
                }
            }

            override fun onLost(network: Network) {
                try {
                    updatePhysicalNetworks(network, caps = null, removed = true)
                } catch (e: Exception) {
                    Log.w(TAG, "Failed to handle lost physical network", e)
                }
            }

            override fun onCapabilitiesChanged(network: Network, networkCapabilities: NetworkCapabilities) {
                try {
                    if (networkCapabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return
                    updatePhysicalNetworks(network, networkCapabilities, removed = false)
                } catch (_: Exception) {}
            }
        }
        connectivityCallback = callback
        // Request ONLY physical internet networks so the VPN never assigns itself as its own underlying network
        val request = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        try {
            cm.registerNetworkCallback(request, callback)
        } catch (e: Exception) {
            Log.w(TAG, "registerNetworkCallback with NOT_VPN failed", e)
        }
    }

    private fun updatePhysicalNetworks(network: Network, caps: NetworkCapabilities?, removed: Boolean) {
        val previous: Network?
        val selected: Network?
        val selectedCaps: NetworkCapabilities?
        synchronized(networkLock) {
            previous = activePhysicalNetwork
            if (removed || caps == null) {
                availablePhysicalNetworks.remove(network)
            } else {
                availablePhysicalNetworks[network] = caps
            }
            var bestNet: Network? = null
            var bestScore = Int.MIN_VALUE
            var bestCaps: NetworkCapabilities? = null
            for ((net, netCaps) in availablePhysicalNetworks) {
                val score = PhysicalNetworkSelector.score(
                    PhysicalNetworkSelector.Info(
                        hasEthernet = netCaps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET),
                        hasWifi = netCaps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI),
                        hasCellular = netCaps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR),
                        isValidated = netCaps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED),
                        isNotMetered = netCaps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)
                    )
                )
                if (score > bestScore) {
                    bestScore = score
                    bestNet = net
                    bestCaps = netCaps
                }
            }
            selected = bestNet
            selectedCaps = bestCaps
            activePhysicalNetwork = selected
        }

        if (selected != previous) {
            try {
                setUnderlyingNetworks(selected?.let { arrayOf(it) } ?: emptyArray())
            } catch (e: Exception) {
                Log.w(TAG, "Failed to update underlying network", e)
            }
            // Trigger seamless core reconnect only when the selected primary physical network switches
            if (previous != null && selected != null &&
                !isUserInitiatedDisconnect &&
                tunnelEngine.state.value is TunnelState.Connected
            ) {
                val handoverGen = sessionGeneration
                handoverJob?.cancel()
                handoverJob = ensureServiceScope().launch {
                    delay(300)
                    if (!isActive || isUserInitiatedDisconnect || sessionGeneration != handoverGen) return@launch
                    if (tunnelEngine.state.value is TunnelState.Connected) {
                        TunnelLogBuffer.log(
                            TunnelLogBuffer.LEVEL_INFO,
                            "Network",
                            "Primary physical network changed; requesting tunnel reconnect"
                        )
                        withContext(Dispatchers.IO) { tunnelEngine.reconnectCore() }
                    }
                }
            }
        }

        val isCaptive = cachedCaptivePortalDetection &&
            selectedCaps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL) == true
        val prevCaptive = _captivePortalDetected.value
        _captivePortalDetected.value = isCaptive
        val curState = tunnelEngine.state.value
        val isActiveSession = curState is TunnelState.Connected ||
            curState is TunnelState.Connecting ||
            curState is TunnelState.Reconnecting
        if (isCaptive && !prevCaptive) {
            TunnelLogBuffer.log(
                TunnelLogBuffer.LEVEL_WARN,
                "Network",
                "Captive portal detected on underlying Wi-Fi/network — sign in required"
            )
            if (isActiveSession) {
                getSystemService(NotificationManager::class.java)?.notify(
                    NOTIFICATION_ID,
                    createNotification("Captive Portal Detected", "Sign in to Wi-Fi or tap Disconnect")
                )
            }
        } else if (!isCaptive && prevCaptive) {
            TunnelLogBuffer.log(TunnelLogBuffer.LEVEL_INFO, "Network", "Captive portal cleared on underlying network")
            if (isActiveSession) {
                updateNotification(curState, tunnelEngine.stats.value)
            } else {
                getSystemService(NotificationManager::class.java)?.cancel(NOTIFICATION_ID)
            }
        }
    }

    internal object PhysicalNetworkSelector {
        data class Info(
            val hasEthernet: Boolean,
            val hasWifi: Boolean,
            val hasCellular: Boolean,
            val isValidated: Boolean,
            val isNotMetered: Boolean
        )

        fun score(info: Info): Int {
            var score = 0
            if (info.isValidated) score += 100
            if (info.isNotMetered) score += 20
            score += when {
                info.hasEthernet -> 30
                info.hasWifi -> 25
                info.hasCellular -> 10
                else -> 0
            }
            return score
        }
    }

    override fun onTimeout(startId: Int, fgsType: Int) {
        Log.w(TAG, "Foreground service timeout received (startId=$startId, fgsType=$fgsType). Stopping cleanly.")
        disconnect() // stopForegroundSafely() calls stopSelf() once async teardown completes
    }

    private fun safeStartForeground(notification: Notification): Boolean {
        return try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                startForeground(NOTIFICATION_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
            } else if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                startForeground(NOTIFICATION_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_MANIFEST)
            } else {
                startForeground(NOTIFICATION_ID, notification)
            }
            true
        } catch (e: Exception) {
            Log.e(TAG, "Failed to start foreground with SPECIAL_USE, attempting fallback", e)
            try {
                startForeground(NOTIFICATION_ID, notification)
                true
            } catch (e2: Exception) {
                Log.e(TAG, "Fatal error starting foreground service", e2)
                false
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
            if (isKillSwitchBlocking && !isUserInitiatedDisconnect) {
                nm?.notify(
                    NOTIFICATION_ID,
                    createNotification("VPN Lost — Traffic Blocked", "Kill-switch active. Tap Disconnect to restore network.")
                )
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
                        val dnsNote = if (_usingFallbackDns.value) " · Fallback DNS" else ""
                        Pair(
                            "↓ ${formatSpeed(stats.bytesInPerSec)}  ↑ ${formatSpeed(stats.bytesOutPerSec)}",
                            "$modeLabel$dnsNote · ↓ ${formatBytes(stats.bytesIn)}  ↑ ${formatBytes(stats.bytesOut)}"
                        )
                    }
                }
                is TunnelState.Reconnecting -> Pair("Reconnecting...", state.reason.ifBlank { null })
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
        handoverJob?.cancel(); handoverJob = null
        stateEventsJob?.cancel(); stateEventsJob = null
        listenersJob?.cancel()
        synchronized(networkLock) {
            availablePhysicalNetworks.clear()
            activePhysicalNetwork = null
        }
        _usingFallbackDns.value = false
        proxyManager.stopImmediate()
        activeTunDnsResolver?.cancel(); activeTunDnsResolver = null
        activeTunInterceptEnabled = false
        lastAppliedTunDnsIps = emptySet()
        lastAppliedCustomDnsConfig = null
        activeTunRoutePlan = null
        synchronized(customDnsHostIpsLock) { resolvedCustomDnsHostIps.clear() }
        isInternalReconnect = false
        isAlwaysOnSession = false
        cachedServerPushedDns = emptyList()
        recordSessionMeta(null, null, null, null, "")
        _captivePortalDetected.value = false
        ConnectionSessionHolder.clear()
        val engineToDestroy = tunnelEngine
        val vpnToClose = synchronized(vpnInterfaceLock) {
            val prev = vpnInterface
            vpnInterface = null
            prev
        }
        lifecycle.reduce(TunnelLifecycleStateMachine.Event.SetVpnInterfacePresent(false))
        // Tear down native threads and TUN fd off the Main thread to prevent ANR on handleLock/pthread_join
        Thread({
            try { engineToDestroy.destroy() } catch (e: Exception) { Log.e(TAG, "Error destroying TunnelEngine", e) }
            try { vpnToClose?.close() } catch (_: Exception) {}
        }, "omnia-engine-destroy").apply { isDaemon = true; start() }
        serviceScope.coroutineContext[Job]?.cancelChildren()
        super.onDestroy()
    }
}
