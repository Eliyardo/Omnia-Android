package com.eliyardo.omnia.service

import android.annotation.SuppressLint
import android.app.PendingIntent
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.graphics.drawable.Icon
import android.net.VpnService
import android.os.Build
import android.os.IBinder
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import android.util.Log
import android.widget.Toast
import androidx.annotation.RequiresApi
import com.eliyardo.omnia.R
import com.eliyardo.omnia.profile.ProfileManager
import com.eliyardo.omnia.security.CredentialStore
import com.eliyardo.omnia.settings.AppSettings
import com.eliyardo.omnia.tunnel.TunnelState
import com.eliyardo.omnia.ui.MainActivity
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.first

@RequiresApi(Build.VERSION_CODES.N)
class OmniaTileService : TileService() {

    companion object {
        private const val TAG = "OmniaTileService"
    }

    private val serviceScope = CoroutineScope(Dispatchers.Main + SupervisorJob())
    private val profileManager by lazy { ProfileManager.getInstance(applicationContext) }
    private val settings by lazy { AppSettings(applicationContext) }
    private var proxyService: ProxyVpnService? = null
    private var isBound = false
    private var bindRequested = false
    private var stateCollectJob: Job? = null
    private var clickJob: Job? = null

    private val serviceConnection = object : ServiceConnection {
        override fun onServiceConnected(name: ComponentName?, binder: IBinder?) {
            val localBinder = binder as? ProxyVpnService.LocalBinder ?: return
            proxyService = localBinder.getService()
            isBound = true

            stateCollectJob?.cancel()
            stateCollectJob = serviceScope.launch {
                proxyService?.tunnelEngine?.state?.collect { state ->
                    updateTileState(state)
                }
            }
        }

        override fun onServiceDisconnected(name: ComponentName?) {
            stateCollectJob?.cancel()
            stateCollectJob = null
            proxyService = null
            isBound = false
            updateTileState(TunnelState.Disconnected)
        }
    }

    override fun onStartListening() {
        super.onStartListening()
        if (!bindRequested) {
            try {
                // Bind without BIND_AUTO_CREATE so opening Quick Settings never boots libomnia when idle
                val intent = Intent(this, ProxyVpnService::class.java)
                bindRequested = bindService(intent, serviceConnection, 0)
            } catch (e: Exception) {
                bindRequested = false
                Log.w(TAG, "Could not bind to service in onStartListening", e)
            }
        }
        if (!isBound) {
            updateTileState(TunnelState.Disconnected)
        }
    }

    override fun onStopListening() {
        stateCollectJob?.cancel()
        stateCollectJob = null
        unbindIfNeeded()
        super.onStopListening()
    }

    private fun unbindIfNeeded() {
        if (bindRequested || isBound) {
            try {
                unbindService(serviceConnection)
            } catch (_: Exception) {}
            bindRequested = false
            isBound = false
            proxyService = null
        }
    }

    override fun onClick() {
        super.onClick()
        if (clickJob?.isActive == true) return
        val currentService = proxyService
        val currentState = currentService?.tunnelEngine?.state?.value
        val shouldDisconnect = currentService != null &&
            (currentState is TunnelState.Connected ||
                currentState is TunnelState.Connecting ||
                currentState is TunnelState.Reconnecting ||
                currentState is TunnelState.Paused ||
                currentService.isKillSwitchBlockingActive())

        if (shouldDisconnect) {
            val disconnectIntent = ProxyVpnService.createDisconnectIntent(this)
            try {
                startService(disconnectIntent)
                updateTileState(TunnelState.Disconnected)
            } catch (e: Exception) {
                Log.e(TAG, "Error starting disconnect intent", e)
            }
            return
        }

        // Currently disconnected or non-blocking Error -> Connect with active profile
        clickJob = serviceScope.launch {
            val (active, isTun) = withContext(Dispatchers.IO) {
                profileManager.awaitLoaded()
                val active = profileManager.activeProfile.value
                val isTun = settings.tunnelMode.first() == AppSettings.TUNNEL_MODE_TUN
                Pair(active, isTun)
            }

            if (active == null) {
                // Open app so user can import/select a profile
                val launchIntent = Intent(applicationContext, MainActivity::class.java).apply {
                    flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP
                }
                launchActivityAndCollapseTile(launchIntent)
                Toast.makeText(applicationContext, "Please select an Omnia profile first", Toast.LENGTH_SHORT).show()
                return@launch
            }

            if (active.isCorrupted) {
                Toast.makeText(
                    applicationContext,
                    "Selected profile is corrupted (${active.decryptionError ?: "decryption failed"}). Please re-import it.",
                    Toast.LENGTH_SHORT
                ).show()
                return@launch
            }

            val credsRes = withContext(Dispatchers.IO) {
                CredentialStore.getInstance(applicationContext).loadWithResult(active.id)
            }
            if (credsRes is CredentialStore.LoadResult.DecryptError) {
                val launchIntent = Intent(applicationContext, MainActivity::class.java).apply {
                    flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP
                }
                launchActivityAndCollapseTile(launchIntent)
                Toast.makeText(applicationContext, "Saved credentials unreadable. Please re-enter in Omnia.", Toast.LENGTH_SHORT).show()
                return@launch
            }
            val savedCreds = (credsRes as? CredentialStore.LoadResult.Found)?.credentials
            val effectiveUser = active.inlineUsername?.takeIf { it.isNotBlank() } ?: savedCreds?.username
            val effectivePass = active.inlinePassword?.takeIf { it.isNotEmpty() } ?: savedCreds?.password
            val effectiveKeyPass = savedCreds?.privateKeyPassword?.takeIf { it.isNotEmpty() }

            val missingAuth = active.hasAuth && (effectiveUser.isNullOrBlank() || effectivePass.isNullOrEmpty())
            val missingKeyPass = active.requiresPrivateKeyPassphrase && effectiveKeyPass.isNullOrEmpty()
            val missingChallenge = !active.staticChallenge.isNullOrBlank()
            if (missingAuth || missingKeyPass || missingChallenge) {
                val launchIntent = Intent(applicationContext, MainActivity::class.java).apply {
                    flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP
                }
                launchActivityAndCollapseTile(launchIntent)
                Toast.makeText(applicationContext, "Authentication required. Please connect via app.", Toast.LENGTH_SHORT).show()
                return@launch
            }

            if (isTun) {
                val prepareIntent = VpnService.prepare(applicationContext)
                if (prepareIntent != null) {
                    // Need user consent for VPN
                    val launchIntent = Intent(applicationContext, MainActivity::class.java).apply {
                        flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP
                    }
                    launchActivityAndCollapseTile(launchIntent)
                    return@launch
                }
            }

            val content = withContext(Dispatchers.IO) {
                profileManager.getProfileContent(active.id)
            }
            if (content.isNullOrBlank()) {
                Toast.makeText(applicationContext, "Profile content unavailable", Toast.LENGTH_SHORT).show()
                return@launch
            }

            val connectIntent = ProxyVpnService.createConnectIntent(
                context = applicationContext,
                profileId = active.id,
                profileContent = content,
                username = effectiveUser,
                password = effectivePass,
                privateKeyPassword = effectiveKeyPass
            )

            try {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                    startForegroundService(connectIntent)
                } else {
                    startService(connectIntent)
                }
                updateTileState(TunnelState.Connecting())
            } catch (e: Exception) {
                Log.e(TAG, "Error launching VPN from Quick Settings tile", e)
                Toast.makeText(applicationContext, "Failed to start tunnel: ${e.message}", Toast.LENGTH_SHORT).show()
            }
        }
    }

    private fun updateTileState(state: TunnelState) {
        val tile = qsTile ?: return
        tile.icon = Icon.createWithResource(this, R.drawable.ic_notification)
        tile.label = "Omnia"

        when (state) {
            is TunnelState.Connected -> {
                tile.state = Tile.STATE_ACTIVE
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    tile.subtitle = "Connected"
                }
            }
            is TunnelState.Paused -> {
                tile.state = Tile.STATE_ACTIVE
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    tile.subtitle = "Paused"
                }
            }
            is TunnelState.Connecting, is TunnelState.Reconnecting -> {
                tile.state = Tile.STATE_ACTIVE
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    tile.subtitle = "Connecting..."
                }
            }
            else -> {
                tile.state = Tile.STATE_INACTIVE
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    tile.subtitle = "Disconnected"
                }
            }
        }

        tile.updateTile()
    }

    @SuppressLint("StartActivityAndCollapseDeprecated")
    private fun launchActivityAndCollapseTile(intent: Intent) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            val pending = PendingIntent.getActivity(
                applicationContext, 0, intent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
            )
            startActivityAndCollapse(pending)
        } else {
            @Suppress("DEPRECATION")
            startActivityAndCollapse(intent)
        }
    }

    override fun onDestroy() {
        stateCollectJob?.cancel()
        stateCollectJob = null
        unbindIfNeeded()
        serviceScope.cancel()
        super.onDestroy()
    }
}
