package com.eliyardo.omnia.service

/**
 * Classifies OpenVPN 3 Core event names structurally rather than by message substrings.
 * Timeouts and transient transport errors remain recoverable so app-level exponential backoff
 * runs after core retries exhaust; auth/cert/config failures fail fast without retry loops.
 */
object TunnelEventClassifier {
    private val RECOVERABLE_ERROR_EVENTS = setOf(
        "CONNECTION_TIMEOUT",
        "INACTIVE_TIMEOUT",
        "TRANSPORT_ERROR",
        "TUN_ERROR",
        "CLIENT_RESTART",
        "RECONNECTING",
        "PROXY_ERROR",
        "TUN_SETUP_FAILED",
        "TUN_IFACE_CREATE",
        "TUN_IFACE_DISABLED",
        "RELAY_ERROR",
        "NETWORK_EOF_ERROR",
        "NETWORK_RECV_ERROR",
        "NETWORK_SEND_ERROR",
        "RESOLVE_ERROR"
    )

    fun isRecoverableError(eventName: String): Boolean {
        val normalized = eventName.trim().uppercase()
        return normalized in RECOVERABLE_ERROR_EVENTS
    }
}

/**
 * Pure, unit-testable state machine governing VPN tunnel lifecycle, kill-switch retention,
 * proxy start/stop, and reconnect scheduling.
 *
 * Key safety invariants:
 * 1. A native `DISCONNECTED` arriving after `ERROR` or `KILL_SWITCH_BLOCKED` never overwrites
 *    the error state or tears down the kill-switch TUN interface.
 * 2. Only explicit user disconnect, revocation, or an error when kill-switch is inactive/disabled
 *    closes the VPN interface.
 */
class TunnelLifecycleStateMachine {

    enum class Phase {
        DISCONNECTED,
        CONNECTING,
        CONNECTED,
        RECONNECTING,
        PAUSED,
        ERROR,
        KILL_SWITCH_BLOCKED
    }

    data class Snapshot(
        val phase: Phase = Phase.DISCONNECTED,
        val activeSessionIsTun: Boolean = true,
        val blockTrafficOnDrop: Boolean = true,
        val hasVpnInterface: Boolean = false,
        val isUserInitiatedDisconnect: Boolean = false,
        val isInternalReconnect: Boolean = false,
        val isKillSwitchBlocking: Boolean = false,
        val lastErrorMessage: String? = null,
        val lastErrorRecoverable: Boolean = false
    )

    sealed class Event {
        data class StartSession(val isTunMode: Boolean) : Event()
        object UserDisconnect : Event()
        data class NativeStateChanged(
            val code: Int,
            val eventName: String,
            val message: String,
            val hasPendingAuthChallenge: Boolean = false
        ) : Event()
        data class SetBlockTrafficOnDrop(val enabled: Boolean) : Event()
        data class SetVpnInterfacePresent(val present: Boolean) : Event()
        data class SetInternalReconnect(val active: Boolean) : Event()
    }

    sealed class Action {
        object StartProxies : Action()
        object StopProxies : Action()
        object CloseVpnInterface : Action()
        object ResetReconnectAttempts : Action()
        data class ScheduleReconnect(val eventName: String, val message: String) : Action()
        data class ShowNotification(val status: String, val subText: String?) : Action()
        object ClearNotificationAndStopForeground : Action()
    }

    @Volatile
    var snapshot: Snapshot = Snapshot()
        private set

    private val lock = Any()

    fun reduce(event: Event): List<Action> = synchronized(lock) {
        val actions = mutableListOf<Action>()
        val s = snapshot
        when (event) {
            is Event.StartSession -> {
                val keepKillSwitch = event.isTunMode &&
                    s.isKillSwitchBlocking &&
                    s.hasVpnInterface &&
                    s.blockTrafficOnDrop
                snapshot = s.copy(
                    phase = if (keepKillSwitch) Phase.KILL_SWITCH_BLOCKED else Phase.CONNECTING,
                    activeSessionIsTun = event.isTunMode,
                    isUserInitiatedDisconnect = false,
                    isKillSwitchBlocking = keepKillSwitch,
                    lastErrorMessage = if (keepKillSwitch) s.lastErrorMessage else null,
                    lastErrorRecoverable = if (keepKillSwitch) s.lastErrorRecoverable else false
                )
            }
            is Event.UserDisconnect -> {
                snapshot = s.copy(
                    phase = Phase.DISCONNECTED,
                    isUserInitiatedDisconnect = true,
                    isInternalReconnect = false,
                    isKillSwitchBlocking = false,
                    lastErrorMessage = null,
                    lastErrorRecoverable = false
                )
                actions.add(Action.ResetReconnectAttempts)
                actions.add(Action.StopProxies)
            }
            is Event.SetBlockTrafficOnDrop -> {
                snapshot = s.copy(blockTrafficOnDrop = event.enabled)
            }
            is Event.SetVpnInterfacePresent -> {
                snapshot = s.copy(hasVpnInterface = event.present)
            }
            is Event.SetInternalReconnect -> {
                snapshot = s.copy(isInternalReconnect = event.active)
            }
            is Event.NativeStateChanged -> handleNative(s, event, actions)
        }
        actions
    }

    private fun handleNative(s: Snapshot, ev: Event.NativeStateChanged, actions: MutableList<Action>) {
        when (ev.code) {
            0 -> { // DISCONNECTED / DYNAMIC_CHALLENGE / NEED_CREDS
                // Intermediate teardown signal emitted before native thread join completes
                if (ev.eventName == "DISCONNECTING") {
                    return
                }
                if (s.isInternalReconnect && !s.isUserInitiatedDisconnect && !ev.hasPendingAuthChallenge) {
                    return
                }
                if (s.isKillSwitchBlocking && !s.isUserInitiatedDisconnect) {
                    snapshot = s.copy(isInternalReconnect = false)
                    actions.add(Action.StopProxies)
                    actions.add(
                        Action.ShowNotification(
                            "VPN Lost — Traffic Blocked",
                            "Kill-switch active. Tap Disconnect to restore network."
                        )
                    )
                    return
                }
                // Never let a trailing native DISCONNECTED clear an active non-user Error state
                if (s.phase == Phase.ERROR && !s.isUserInitiatedDisconnect && !ev.hasPendingAuthChallenge) {
                    snapshot = s.copy(isInternalReconnect = false)
                    actions.add(Action.StopProxies)
                    return
                }
                snapshot = s.copy(
                    phase = Phase.DISCONNECTED,
                    isInternalReconnect = false,
                    isKillSwitchBlocking = false,
                    hasVpnInterface = false
                )
                actions.add(Action.StopProxies)
                actions.add(Action.ResetReconnectAttempts)
                actions.add(Action.CloseVpnInterface)
                actions.add(Action.ClearNotificationAndStopForeground)
            }
            1 -> { // CONNECTING
                // Never let late CONNECTING/CONNECTED/RECONNECTING/PAUSED resurrect a user-disconnected session
                if (s.isUserInitiatedDisconnect) return
                snapshot = s.copy(
                    phase = if (s.isKillSwitchBlocking) Phase.KILL_SWITCH_BLOCKED else Phase.CONNECTING
                )
                actions.add(Action.ShowNotification("Connecting to OpenVPN...", null))
            }
            2 -> { // CONNECTED
                if (s.isUserInitiatedDisconnect) return
                snapshot = s.copy(
                    phase = Phase.CONNECTED,
                    isInternalReconnect = false,
                    isKillSwitchBlocking = false,
                    lastErrorMessage = null,
                    lastErrorRecoverable = false
                )
                actions.add(Action.ResetReconnectAttempts)
                if (s.activeSessionIsTun) {
                    actions.add(Action.StopProxies)
                } else {
                    actions.add(Action.StartProxies)
                }
            }
            3 -> { // RECONNECTING
                if (s.isUserInitiatedDisconnect) return
                snapshot = s.copy(
                    phase = if (s.isKillSwitchBlocking) Phase.KILL_SWITCH_BLOCKED else Phase.RECONNECTING
                )
                actions.add(Action.ShowNotification("Reconnecting...", ev.message.ifBlank { null }))
            }
            5 -> { // PAUSED
                if (s.isUserInitiatedDisconnect) return
                snapshot = s.copy(
                    phase = if (s.isKillSwitchBlocking) Phase.KILL_SWITCH_BLOCKED else Phase.PAUSED
                )
                actions.add(Action.ShowNotification("Paused (Battery Saver)", "Wake screen to resume or tap Disconnect."))
            }
            4 -> { // ERROR
                val recoverable = TunnelEventClassifier.isRecoverableError(ev.eventName)
                val keepKillSwitch = s.activeSessionIsTun &&
                    s.blockTrafficOnDrop &&
                    s.hasVpnInterface &&
                    !s.isUserInitiatedDisconnect
                snapshot = s.copy(
                    phase = if (keepKillSwitch) Phase.KILL_SWITCH_BLOCKED else Phase.ERROR,
                    isInternalReconnect = false,
                    isKillSwitchBlocking = keepKillSwitch,
                    hasVpnInterface = if (keepKillSwitch) s.hasVpnInterface else false,
                    lastErrorMessage = ev.message,
                    lastErrorRecoverable = recoverable
                )
                actions.add(Action.StopProxies)
                if (!keepKillSwitch) {
                    actions.add(Action.CloseVpnInterface)
                }
                val title = if (keepKillSwitch) "VPN Lost — Traffic Blocked" else "Connection Error"
                val sub = if (keepKillSwitch) "Kill-switch active. Tap Disconnect to restore network." else ev.message
                actions.add(Action.ShowNotification(title, sub))
                if (recoverable && !s.isUserInitiatedDisconnect) {
                    actions.add(Action.ScheduleReconnect(ev.eventName, ev.message))
                }
            }
        }
    }
}
