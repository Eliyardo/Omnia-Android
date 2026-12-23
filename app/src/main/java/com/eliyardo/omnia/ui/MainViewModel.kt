package com.eliyardo.omnia.ui

import android.app.Application
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.net.Uri
import android.os.IBinder
import android.util.Log
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.eliyardo.omnia.profile.OvpnProfile
import com.eliyardo.omnia.profile.ProfileManager
import com.eliyardo.omnia.profile.ProfileUrlFetcher
import com.eliyardo.omnia.profile.ProfileValidationResult
import com.eliyardo.omnia.security.CredentialStore
import com.eliyardo.omnia.service.ProxyVpnService
import com.eliyardo.omnia.settings.AppSettings
import com.eliyardo.omnia.tunnel.AuthChallengeRequest
import com.eliyardo.omnia.tunnel.ProxyState
import com.eliyardo.omnia.tunnel.TunnelConnectionInfo
import com.eliyardo.omnia.tunnel.TunnelEngine
import com.eliyardo.omnia.tunnel.TunnelLogBuffer
import com.eliyardo.omnia.OmniaApp
import com.eliyardo.omnia.tunnel.TunnelState
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.*
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File

class MainViewModel(application: Application) : AndroidViewModel(application) {

    companion object {
        private const val TAG = "MainViewModel"
    }

    val profileManager = ProfileManager.getInstance(application)
    val credentialStore = CredentialStore.getInstance(application)
    val settings = AppSettings(application)

    val tunnelMode: StateFlow<String> = settings.tunnelMode.stateIn(
        scope = viewModelScope,
        started = SharingStarted.Eagerly,
        initialValue = AppSettings.TUNNEL_MODE_TUN
    )

    val themeMode: StateFlow<String> = settings.themeMode.stateIn(
        scope = viewModelScope,
        started = SharingStarted.Eagerly,
        initialValue = AppSettings.THEME_SYSTEM
    )

    @android.annotation.SuppressLint("StaticFieldLeak") // Bound service reference cleared in onServiceDisconnected/onCleared
    private var service: ProxyVpnService? = null
    private var bound = false
    private var bindRequested = false

    private val _crashLog = MutableStateFlow<String?>(null)
    val crashLog: StateFlow<String?> = _crashLog.asStateFlow()

    private val _tunnelState = MutableStateFlow<TunnelState>(TunnelState.Disconnected)
    val tunnelState: StateFlow<TunnelState> = _tunnelState.asStateFlow()

    private val _proxyState = MutableStateFlow(ProxyState())
    val proxyState: StateFlow<ProxyState> = _proxyState.asStateFlow()

    private val _importResult = MutableStateFlow<ProfileValidationResult?>(null)
    val importResult: StateFlow<ProfileValidationResult?> = _importResult.asStateFlow()

    data class StagedProfileImport(
        val uri: Uri,
        val fileName: String,
        val rawContent: String,
        val remoteHost: String,
        val remotePort: Int,
        val protocol: String,
        val hasAuth: Boolean,
        val hasCa: Boolean,
        val hasPkcs12: Boolean = false,
        val caFingerprint: String? = null,
        val warnings: List<String>
    )

    private val _stagedImport = MutableStateFlow<StagedProfileImport?>(null)
    val stagedImport: StateFlow<StagedProfileImport?> = _stagedImport.asStateFlow()

    private val _trafficStats = MutableStateFlow(TunnelEngine.TrafficStats())
    val trafficStats: StateFlow<TunnelEngine.TrafficStats> = _trafficStats.asStateFlow()

    private val _connectionInfo = MutableStateFlow<TunnelConnectionInfo?>(null)
    val connectionInfo: StateFlow<TunnelConnectionInfo?> = _connectionInfo.asStateFlow()

    private val _authChallenge = MutableStateFlow<AuthChallengeRequest?>(null)
    val authChallenge: StateFlow<AuthChallengeRequest?> = _authChallenge.asStateFlow()

    private val _captivePortalDetected = MutableStateFlow(false)
    val captivePortalDetected: StateFlow<Boolean> = _captivePortalDetected.asStateFlow()

    private val _usingFallbackDns = MutableStateFlow(false)
    val usingFallbackDns: StateFlow<Boolean> = _usingFallbackDns.asStateFlow()

    private val _activeSessionIsTun = MutableStateFlow(false)
    val activeSessionIsTun: StateFlow<Boolean> = _activeSessionIsTun.asStateFlow()

    private val _shouldMinimize = MutableStateFlow(false)
    val shouldMinimize: StateFlow<Boolean> = _shouldMinimize.asStateFlow()

    private val _importFromUrlLoading = MutableStateFlow(false)
    val importFromUrlLoading: StateFlow<Boolean> = _importFromUrlLoading.asStateFlow()

    private val _importUrlError = MutableStateFlow<String?>(null)
    val importUrlError: StateFlow<String?> = _importUrlError.asStateFlow()

    private val _showCredentialsDialog = MutableStateFlow(false)
    val showCredentialsDialog: StateFlow<Boolean> = _showCredentialsDialog.asStateFlow()

    private data class PendingConnectCreds(
        val username: String?,
        val password: String?,
        val privateKeyPassword: String?,
        val challengeResponse: String?,
        val dynamicChallengeCookie: String?,
        val fromShortcut: Boolean
    )

    private var lastConnectProfileId: String? = null
    private var lastConnectUsername: String? = null
    private var lastConnectPassword: String? = null
    private var lastConnectKeyPassword: String? = null
    private var pendingConsentCreds: PendingConnectCreds? = null
    private var pendingShortcutConnect: Boolean = false

    private fun clearCachedConnectCreds() {
        lastConnectProfileId = null
        lastConnectUsername = null
        lastConnectPassword = null
        lastConnectKeyPassword = null
    }

    private val _errorMessage = MutableStateFlow<String?>(null)
    val errorMessage: StateFlow<String?> = _errorMessage.asStateFlow()

    private val _vpnConsentIntent = MutableStateFlow<Intent?>(null)
    val vpnConsentIntent: StateFlow<Intent?> = _vpnConsentIntent.asStateFlow()

    private val serviceCollectJobs = mutableListOf<Job>()

    fun clearVpnConsent() {
        _vpnConsentIntent.value = null
    }

    private val serviceConnection = object : ServiceConnection {
        override fun onServiceConnected(name: ComponentName?, binder: IBinder?) {
            val localBinder = binder as? ProxyVpnService.LocalBinder ?: return
            service = localBinder.getService()
            bound = true

            // Cancel any previous collection jobs before launching new ones
            serviceCollectJobs.forEach { it.cancel() }
            serviceCollectJobs.clear()

            serviceCollectJobs.add(viewModelScope.launch {
                service?.tunnelEngine?.state?.collect { state ->
                    _tunnelState.value = state
                }
            })
            serviceCollectJobs.add(viewModelScope.launch {
                service?.proxyState?.collect { state ->
                    _proxyState.value = state
                }
            })
            serviceCollectJobs.add(viewModelScope.launch {
                service?.tunnelEngine?.stats?.collect { stats ->
                    _trafficStats.value = stats
                }
            })
            serviceCollectJobs.add(viewModelScope.launch {
                service?.tunnelEngine?.connectionInfo?.collect { info ->
                    _connectionInfo.value = info
                }
            })
            serviceCollectJobs.add(viewModelScope.launch {
                service?.tunnelEngine?.authChallenge?.collect { req ->
                    if (req != null) {
                        _authChallenge.value = req
                    } else if (_authChallenge.value?.type != "static_challenge") {
                        _authChallenge.value = null
                    }
                }
            })
            serviceCollectJobs.add(viewModelScope.launch {
                service?.captivePortalDetected?.collect { detected ->
                    _captivePortalDetected.value = detected
                }
            })
            serviceCollectJobs.add(viewModelScope.launch {
                service?.usingFallbackDns?.collect { fallback ->
                    _usingFallbackDns.value = fallback
                }
            })
            serviceCollectJobs.add(viewModelScope.launch {
                service?.activeSessionIsTunFlow?.collect { isTun ->
                    _activeSessionIsTun.value = isTun
                }
            })
        }

        override fun onServiceDisconnected(name: ComponentName?) {
            serviceCollectJobs.forEach { it.cancel() }
            serviceCollectJobs.clear()
            service = null
            bound = false
            clearCachedConnectCreds()
            pendingConsentCreds = null
            pendingShortcutConnect = false
            _authChallenge.value = null
            _trafficStats.value = TunnelEngine.TrafficStats()
            _tunnelState.value = TunnelState.Disconnected
            _connectionInfo.value = null
            _captivePortalDetected.value = false
            _usingFallbackDns.value = false
            _activeSessionIsTun.value = false
            _proxyState.value = ProxyState()
        }
    }

    init {
        checkPreviousCrash()
        bindToService()
    }

    private fun checkPreviousCrash() {
        try {
            val file = File(getApplication<Application>().filesDir, OmniaApp.CRASH_LOG_FILE)
            if (file.exists()) {
                val content = file.readText()
                if (content.isNotBlank()) {
                    _crashLog.value = content
                }
            }
        } catch (e: Exception) {
            Log.e(TAG, "Error reading crash log", e)
        }
    }

    fun clearCrashLog() {
        try {
            val file = File(getApplication<Application>().filesDir, OmniaApp.CRASH_LOG_FILE)
            if (file.exists()) {
                file.delete()
            }
        } catch (e: Exception) {
            Log.e(TAG, "Error clearing crash log", e)
        }
        _crashLog.value = null
    }

    private fun bindToService() {
        val context = getApplication<Application>()
        val intent = Intent(context, ProxyVpnService::class.java)
        bindRequested = try {
            context.bindService(intent, serviceConnection, Context.BIND_AUTO_CREATE)
        } catch (e: Exception) {
            Log.d(TAG, "Service not available yet", e)
            false
        }
    }

    fun stageExternalImport(uri: Uri) {
        viewModelScope.launch(Dispatchers.IO) {
            try {
                val cr = getApplication<Application>().contentResolver
                var name = "imported.ovpn"
                cr.query(uri, null, null, null, null)?.use { cursor ->
                    val idx = cursor.getColumnIndex(android.provider.OpenableColumns.DISPLAY_NAME)
                    if (idx >= 0 && cursor.moveToFirst()) {
                        val n = cursor.getString(idx)
                        if (!n.isNullOrBlank()) name = n
                    }
                }

                val buffer = ByteArray(1024 * 1024 + 1)
                var total = 0
                cr.openInputStream(uri)?.use { stream ->
                    while (total < buffer.size) {
                        val read = stream.read(buffer, total, buffer.size - total)
                        if (read < 0) break
                        total += read
                    }
                } ?: run {
                    _errorMessage.value = "Cannot open external profile URI"
                    return@launch
                }

                if (total > 1024 * 1024) {
                    _errorMessage.value = "External profile exceeds 1 MB safety limit"
                    return@launch
                }

                val content = String(buffer, 0, total, Charsets.UTF_8)
                val parser = com.eliyardo.omnia.profile.OvpnParser()
                val parsed = parser.parse(content, name)

                if (parsed.errors.isNotEmpty()) {
                    _errorMessage.value = "Invalid profile: ${parsed.errors.joinToString(", ")}"
                    return@launch
                }

                val p = parsed.profile ?: run {
                    _errorMessage.value = "Could not parse profile"
                    return@launch
                }

                val sanitizedName = name
                    .replace(Regex("[/\\\\:*?\"<>|\\x00-\\x1F]"), "_")
                    .take(64)
                    .ifEmpty { "imported.ovpn" }

                _stagedImport.value = StagedProfileImport(
                    uri = uri,
                    fileName = sanitizedName,
                    rawContent = content,
                    remoteHost = p.remoteHost,
                    remotePort = p.remotePort,
                    protocol = p.protocol,
                    hasAuth = p.hasAuth,
                    hasCa = p.hasCa,
                    hasPkcs12 = p.hasPkcs12,
                    caFingerprint = p.caFingerprint,
                    warnings = parsed.warnings
                )
            } catch (e: Exception) {
                Log.e(TAG, "Failed staging external import", e)
                _errorMessage.value = "Import preview failed: ${e.message}"
            }
        }
    }

    fun confirmStagedImport() {
        val staged = _stagedImport.value ?: return
        _stagedImport.value = null
        viewModelScope.launch {
            // Import directly from the in-memory parsed & verified content (eliminates TOCTOU - M1)
            val result = profileManager.importProfileContent(staged.rawContent, staged.fileName)
            _importResult.value = result
            if (result.errors.isNotEmpty()) {
                _errorMessage.value = result.errors.joinToString("\n")
            }
        }
    }

    fun cancelStagedImport() {
        _stagedImport.value = null
    }

    fun importProfile(uri: Uri) {
        viewModelScope.launch {
            val result = profileManager.importProfile(uri)
            _importResult.value = result
            if (result.errors.isNotEmpty()) {
                _errorMessage.value = result.errors.joinToString("\n")
            }
        }
    }

    fun clearImportResult() {
        _importResult.value = null
    }

    fun clearError() {
        _errorMessage.value = null
    }

    fun clearImportUrlError() {
        _importUrlError.value = null
    }

    fun importProfileFromUrl(rawUrl: String, onDone: (Boolean) -> Unit = {}) {
        if (_importFromUrlLoading.value) return
        viewModelScope.launch {
            _importFromUrlLoading.value = true
            _importUrlError.value = null
            try {
                val res = withContext(Dispatchers.IO) { ProfileUrlFetcher.fetch(rawUrl) }
                when (res) {
                    is ProfileUrlFetcher.Result.Failure -> {
                        _importUrlError.value = res.message
                        onDone(false)
                    }
                    is ProfileUrlFetcher.Result.Success -> {
                        val parsed = withContext(Dispatchers.IO) {
                            com.eliyardo.omnia.profile.OvpnParser().parse(res.content, res.fileName)
                        }
                        if (parsed.errors.isNotEmpty() || parsed.profile == null) {
                            _importUrlError.value = "Invalid profile: ${parsed.errors.joinToString(", ")}"
                            onDone(false)
                        } else {
                            val p = parsed.profile
                            _stagedImport.value = StagedProfileImport(
                                uri = Uri.parse(rawUrl.trim()),
                                fileName = res.fileName,
                                rawContent = res.content,
                                remoteHost = p.remoteHost,
                                remotePort = p.remotePort,
                                protocol = p.protocol,
                                hasAuth = p.hasAuth,
                                hasCa = p.hasCa,
                                hasPkcs12 = p.hasPkcs12,
                                caFingerprint = p.caFingerprint,
                                warnings = parsed.warnings
                            )
                            onDone(true)
                        }
                    }
                }
            } finally {
                _importFromUrlLoading.value = false
            }
        }
    }

    fun consumeMinimize() {
        _shouldMinimize.value = false
    }

    fun hasSavedCredentials(profileId: String): Boolean = credentialStore.hasAnySavedEntry(profileId)

    fun clearSavedCredentials(profileId: String) {
        if (lastConnectProfileId == profileId) {
            clearCachedConnectCreds()
        }
        viewModelScope.launch(Dispatchers.IO) {
            credentialStore.clear(profileId)
        }
    }

    fun connectByShortcut(profileId: String) {
        viewModelScope.launch {
            withContext(Dispatchers.IO) { profileManager.awaitLoaded() }
            val target = profileManager.profiles.value.find { it.id == profileId }
            if (target == null) {
                _errorMessage.value = "Shortcut profile no longer exists"
                return@launch
            }
            profileManager.setActiveProfile(profileId)
            connect(fromShortcut = true)
        }
    }

    fun connect(
        username: String? = null,
        password: String? = null,
        privateKeyPassword: String? = null,
        challengeResponse: String? = null,
        dynamicChallengeCookie: String? = null,
        fromShortcut: Boolean = false
    ) {
        try {
            val profile = profileManager.activeProfile.value ?: run {
                _errorMessage.value = "No profile selected"
                return
            }

            if (profile.isCorrupted) {
                _errorMessage.value = "Selected profile is corrupted (${profile.decryptionError ?: "decryption failed"}). Please delete and re-import this profile."
                return
            }

            viewModelScope.launch {
                val loadResult = withContext(Dispatchers.IO) { credentialStore.loadWithResult(profile.id) }
                val saved = (loadResult as? CredentialStore.LoadResult.Found)?.credentials
                val resolvedUser = username ?: profile.inlineUsername?.takeIf { it.isNotBlank() } ?: saved?.username
                val resolvedPass = password ?: profile.inlinePassword?.takeIf { it.isNotEmpty() } ?: saved?.password
                val resolvedKeyPass = privateKeyPassword ?: saved?.privateKeyPassword?.takeIf { it.isNotEmpty() }

                val needsUserPass = profile.hasAuth && (resolvedUser.isNullOrBlank() || resolvedPass.isNullOrEmpty())
                val needsKeyPass = profile.requiresPrivateKeyPassphrase && resolvedKeyPass.isNullOrEmpty()
                val needsStaticChallenge = !profile.staticChallenge.isNullOrBlank() && challengeResponse.isNullOrEmpty()

                if (needsUserPass || needsKeyPass) {
                    if (loadResult is CredentialStore.LoadResult.DecryptError) {
                        _errorMessage.value = "${loadResult.message}. Please re-enter your credentials."
                    }
                    pendingShortcutConnect = fromShortcut
                    _showCredentialsDialog.value = true
                    return@launch
                }
                if (needsStaticChallenge) {
                    pendingShortcutConnect = fromShortcut
                    lastConnectProfileId = profile.id
                    lastConnectUsername = resolvedUser
                    lastConnectPassword = resolvedPass
                    lastConnectKeyPassword = resolvedKeyPass
                    _authChallenge.value = AuthChallengeRequest(
                        type = "static_challenge",
                        prompt = profile.staticChallenge ?: "Enter verification code",
                        echo = profile.staticChallengeEcho,
                        cookie = ""
                    )
                    return@launch
                }

                val content = withContext(Dispatchers.IO) {
                    profileManager.getProfileContent(profile.id)
                } ?: run {
                    _errorMessage.value = "Cannot read profile"
                    return@launch
                }

                val isTun = settings.tunnelMode.first() == AppSettings.TUNNEL_MODE_TUN
                if (isTun) {
                    val prepareIntent = android.net.VpnService.prepare(getApplication())
                    if (prepareIntent != null) {
                        pendingShortcutConnect = fromShortcut
                        pendingConsentCreds = PendingConnectCreds(
                            username = resolvedUser,
                            password = resolvedPass,
                            privateKeyPassword = resolvedKeyPass,
                            challengeResponse = challengeResponse,
                            dynamicChallengeCookie = dynamicChallengeCookie,
                            fromShortcut = fromShortcut
                        )
                        _vpnConsentIntent.value = prepareIntent
                        return@launch
                    }
                }

                val context = getApplication<Application>()
                val intent = ProxyVpnService.createConnectIntent(
                    context = context,
                    profileId = profile.id,
                    profileContent = content,
                    username = resolvedUser,
                    password = resolvedPass,
                    privateKeyPassword = resolvedKeyPass,
                    challengeResponse = challengeResponse,
                    dynamicChallengeCookie = dynamicChallengeCookie
                )
                try {
                    context.startForegroundService(intent)
                    lastConnectProfileId = profile.id
                    lastConnectUsername = resolvedUser
                    lastConnectPassword = resolvedPass
                    lastConnectKeyPassword = resolvedKeyPass
                    TunnelLogBuffer.log(TunnelLogBuffer.LEVEL_INFO, "UI", "Connecting to ${profile.name}")
                    if ((fromShortcut || pendingShortcutConnect) && settings.shortcutMinimize.first()) {
                        _shouldMinimize.value = true
                    }
                    pendingShortcutConnect = false
                } catch (e: Throwable) {
                    pendingShortcutConnect = false
                    clearCachedConnectCreds()
                    Log.e(TAG, "Failed to start foreground service", e)
                    _errorMessage.value = "Failed to start service: ${e.message}"
                }

                if (!bound && !bindRequested) bindToService()
            }
        } catch (t: Throwable) {
            Log.e(TAG, "Fatal error in connect()", t)
            saveCrashLog(t)
            _errorMessage.value = "Connect error: ${t.message}"
        }
    }

    fun resumePendingConsentConnect() {
        val pending = pendingConsentCreds
        pendingConsentCreds = null
        if (pending != null) {
            connect(
                username = pending.username,
                password = pending.password,
                privateKeyPassword = pending.privateKeyPassword,
                challengeResponse = pending.challengeResponse,
                dynamicChallengeCookie = pending.dynamicChallengeCookie,
                fromShortcut = pending.fromShortcut
            )
        } else {
            connect()
        }
    }

    fun clearPendingConsentConnect() {
        pendingConsentCreds = null
        pendingShortcutConnect = false
    }

    fun reconnect() {
        val activeId = profileManager.activeProfile.value?.id
        val sameProfile = activeId != null && activeId == lastConnectProfileId
        connect(
            username = if (sameProfile) lastConnectUsername else null,
            password = if (sameProfile) lastConnectPassword else null,
            privateKeyPassword = if (sameProfile) lastConnectKeyPassword else null
        )
    }

    fun submitAuthChallenge(response: String, rememberKeyPassphrase: Boolean = false) {
        val req = _authChallenge.value ?: return
        _authChallenge.value = null
        service?.tunnelEngine?.clearAuthChallenge()

        val profile = profileManager.activeProfile.value ?: return
        when (req.type) {
            "private_key_password" -> {
                if (rememberKeyPassphrase && response.isNotEmpty()) {
                    viewModelScope.launch(Dispatchers.IO) {
                        credentialStore.save(profile.id, privateKeyPassword = response)
                    }
                }
                connect(
                    username = lastConnectUsername,
                    password = lastConnectPassword,
                    privateKeyPassword = response,
                    fromShortcut = pendingShortcutConnect
                )
            }
            "static_challenge" -> {
                connect(
                    username = lastConnectUsername,
                    password = lastConnectPassword,
                    privateKeyPassword = lastConnectKeyPassword,
                    challengeResponse = response,
                    fromShortcut = pendingShortcutConnect
                )
            }
            "dynamic_challenge" -> {
                connect(
                    username = lastConnectUsername,
                    password = lastConnectPassword,
                    privateKeyPassword = lastConnectKeyPassword,
                    challengeResponse = response,
                    dynamicChallengeCookie = req.cookie,
                    fromShortcut = pendingShortcutConnect
                )
            }
        }
    }

    fun dismissAuthChallenge() {
        _authChallenge.value = null
        service?.tunnelEngine?.clearAuthChallenge()
        pendingShortcutConnect = false
    }

    private fun saveCrashLog(t: Throwable) {
        try {
            val sw = java.io.StringWriter()
            val pw = java.io.PrintWriter(sw)
            t.printStackTrace(pw)
            val logContent = TunnelLogBuffer.sanitizeMultiline("ViewModel Crash: ${t.message}\n$sw")
            OmniaApp.writeCrashLog(getApplication(), logContent)
            val bytes = logContent.toByteArray(Charsets.UTF_8)
            _crashLog.value = if (bytes.size > OmniaApp.MAX_CRASH_LOG_BYTES) {
                String(bytes, 0, OmniaApp.MAX_CRASH_LOG_BYTES, Charsets.UTF_8)
            } else {
                logContent
            }
        } catch (e: Exception) {
            Log.e(TAG, "Failed to write crash log", e)
        }
    }

    fun connectWithCredentials(
        username: String,
        password: String,
        privateKeyPassword: String = "",
        remember: Boolean = false
    ) {
        _showCredentialsDialog.value = false
        val profile = profileManager.activeProfile.value
        if (remember && profile != null) {
            viewModelScope.launch(Dispatchers.IO) {
                credentialStore.save(
                    profileId = profile.id,
                    username = username.takeIf { it.isNotBlank() },
                    password = password.takeIf { it.isNotEmpty() },
                    privateKeyPassword = privateKeyPassword.takeIf { it.isNotEmpty() }
                )
            }
        }
        connect(
            username = username.takeIf { it.isNotBlank() },
            password = password.takeIf { it.isNotEmpty() },
            privateKeyPassword = privateKeyPassword.takeIf { it.isNotEmpty() },
            fromShortcut = pendingShortcutConnect
        )
    }

    fun dismissCredentialsDialog() {
        _showCredentialsDialog.value = false
        pendingShortcutConnect = false
    }

    fun disconnect() {
        pendingShortcutConnect = false
        pendingConsentCreds = null
        clearCachedConnectCreds()
        val context = getApplication<Application>()
        val intentSent = try {
            val intent = ProxyVpnService.createDisconnectIntent(context)
            context.startService(intent) != null
        } catch (e: Exception) {
            Log.e(TAG, "Failed sending disconnect intent", e)
            false
        }
        if (!intentSent) {
            viewModelScope.launch(Dispatchers.IO) {
                try {
                    service?.disconnect()
                } catch (e: Exception) {
                    Log.e(TAG, "Error requesting service disconnect", e)
                }
            }
        }
    }

    fun selectProfile(profileId: String) {
        if (lastConnectProfileId != profileId) {
            clearCachedConnectCreds()
            pendingConsentCreds = null
        }
        profileManager.setActiveProfile(profileId)
    }

    fun updateProfile(
        id: String,
        name: String,
        host: String,
        port: Int,
        proto: String,
        username: String?,
        password: String?
    ) {
        if (lastConnectProfileId == id) {
            clearCachedConnectCreds()
        }
        viewModelScope.launch {
            val success = profileManager.updateProfile(id, name, host, port, proto, username, password)
            if (!success) {
                _errorMessage.value = "Failed to update profile"
            }
        }
    }

    fun deleteProfile(profileId: String) {
        if (lastConnectProfileId == profileId) {
            clearCachedConnectCreds()
            pendingConsentCreds = null
        }
        viewModelScope.launch {
            profileManager.deleteProfile(profileId)
        }
    }

    override fun onCleared() {
        serviceCollectJobs.forEach { it.cancel() }
        serviceCollectJobs.clear()
        clearCachedConnectCreds()
        pendingConsentCreds = null
        pendingShortcutConnect = false
        _authChallenge.value = null
        _trafficStats.value = TunnelEngine.TrafficStats()
        _activeSessionIsTun.value = false
        if (bindRequested || bound) {
            try {
                getApplication<Application>().unbindService(serviceConnection)
            } catch (e: Exception) {
                Log.d(TAG, "Error unbinding service", e)
            }
            bindRequested = false
            bound = false
        }
        service = null
        super.onCleared()
    }
}
