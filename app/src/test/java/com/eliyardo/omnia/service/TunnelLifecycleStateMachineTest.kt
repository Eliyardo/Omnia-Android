package com.eliyardo.omnia.service

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class TunnelLifecycleStateMachineTest {

    @Test
    fun eventClassifier_treatsTimeoutsAndTransportErrorsAsRecoverable() {
        val recoverable = listOf(
            "CONNECTION_TIMEOUT",
            "INACTIVE_TIMEOUT",
            "TRANSPORT_ERROR",
            "TUN_ERROR",
            "NETWORK_EOF_ERROR",
            "connection_timeout"
        )
        for (ev in recoverable) {
            assertTrue("Expected $ev to be recoverable", TunnelEventClassifier.isRecoverableError(ev))
        }

        val fatal = listOf(
            "AUTH_FAILED",
            "CERT_VERIFY_FAIL",
            "CLIENT_SETUP",
            "UNKNOWN_CUSTOM_EVENT",
            ""
        )
        for (ev in fatal) {
            assertFalse("Expected $ev to be unrecoverable", TunnelEventClassifier.isRecoverableError(ev))
        }
    }

    @Test
    fun errorWithKillSwitch_followedByTrailingDisconnected_preservesInterfaceAndSchedulesReconnect() {
        val sm = TunnelLifecycleStateMachine()
        sm.reduce(TunnelLifecycleStateMachine.Event.SetBlockTrafficOnDrop(true))
        sm.reduce(TunnelLifecycleStateMachine.Event.StartSession(isTunMode = true))
        sm.reduce(TunnelLifecycleStateMachine.Event.SetVpnInterfacePresent(true))
        sm.reduce(TunnelLifecycleStateMachine.Event.NativeStateChanged(2, "CONNECTED", "Connected"))

        val errorActions = sm.reduce(
            TunnelLifecycleStateMachine.Event.NativeStateChanged(
                code = 4,
                eventName = "CONNECTION_TIMEOUT",
                message = "Timed out"
            )
        )
        assertEquals(TunnelLifecycleStateMachine.Phase.KILL_SWITCH_BLOCKED, sm.snapshot.phase)
        assertTrue(sm.snapshot.isKillSwitchBlocking)
        assertTrue(errorActions.contains(TunnelLifecycleStateMachine.Action.StopProxies))
        assertFalse(
            "Kill-switch must keep tun0 open on unexpected drop",
            errorActions.contains(TunnelLifecycleStateMachine.Action.CloseVpnInterface)
        )
        assertTrue(
            "Recoverable timeout must still schedule app-level reconnect",
            errorActions.any { it is TunnelLifecycleStateMachine.Action.ScheduleReconnect && it.eventName == "CONNECTION_TIMEOUT" }
        )

        val trailingDisconnectActions = sm.reduce(
            TunnelLifecycleStateMachine.Event.NativeStateChanged(0, "DISCONNECTED", "Stopped")
        )
        assertEquals(TunnelLifecycleStateMachine.Phase.KILL_SWITCH_BLOCKED, sm.snapshot.phase)
        assertTrue(sm.snapshot.isKillSwitchBlocking)
        assertFalse(
            "Trailing DISCONNECTED must never close kill-switch interface",
            trailingDisconnectActions.contains(TunnelLifecycleStateMachine.Action.CloseVpnInterface)
        )
        assertFalse(
            "Trailing DISCONNECTED must never clear kill-switch foreground notification",
            trailingDisconnectActions.contains(TunnelLifecycleStateMachine.Action.ClearNotificationAndStopForeground)
        )
    }

    @Test
    fun errorWithoutKillSwitch_followedByTrailingDisconnected_staysErrorAndClosesOnce() {
        val sm = TunnelLifecycleStateMachine()
        sm.reduce(TunnelLifecycleStateMachine.Event.SetBlockTrafficOnDrop(false))
        sm.reduce(TunnelLifecycleStateMachine.Event.StartSession(isTunMode = true))
        sm.reduce(TunnelLifecycleStateMachine.Event.SetVpnInterfacePresent(true))

        val errorActions = sm.reduce(
            TunnelLifecycleStateMachine.Event.NativeStateChanged(4, "AUTH_FAILED", "Bad password")
        )
        assertEquals(TunnelLifecycleStateMachine.Phase.ERROR, sm.snapshot.phase)
        assertTrue(errorActions.contains(TunnelLifecycleStateMachine.Action.CloseVpnInterface))
        assertFalse(errorActions.any { it is TunnelLifecycleStateMachine.Action.ScheduleReconnect })

        val trailingActions = sm.reduce(
            TunnelLifecycleStateMachine.Event.NativeStateChanged(0, "DISCONNECTED", "Stopped")
        )
        assertEquals(TunnelLifecycleStateMachine.Phase.ERROR, sm.snapshot.phase)
        assertFalse(trailingActions.contains(TunnelLifecycleStateMachine.Action.CloseVpnInterface))
        assertFalse(trailingActions.contains(TunnelLifecycleStateMachine.Action.ClearNotificationAndStopForeground))
    }

    @Test
    fun userDisconnect_clearsKillSwitchAndAllowsDisconnectedToCloseInterface() {
        val sm = TunnelLifecycleStateMachine()
        sm.reduce(TunnelLifecycleStateMachine.Event.SetBlockTrafficOnDrop(true))
        sm.reduce(TunnelLifecycleStateMachine.Event.StartSession(isTunMode = true))
        sm.reduce(TunnelLifecycleStateMachine.Event.SetVpnInterfacePresent(true))
        sm.reduce(TunnelLifecycleStateMachine.Event.NativeStateChanged(4, "TRANSPORT_ERROR", "Lost"))
        assertTrue(sm.snapshot.isKillSwitchBlocking)

        val userActions = sm.reduce(TunnelLifecycleStateMachine.Event.UserDisconnect)
        assertFalse(sm.snapshot.isKillSwitchBlocking)
        assertTrue(userActions.contains(TunnelLifecycleStateMachine.Action.ResetReconnectAttempts))
        assertTrue(userActions.contains(TunnelLifecycleStateMachine.Action.StopProxies))

        val disconnectActions = sm.reduce(
            TunnelLifecycleStateMachine.Event.NativeStateChanged(0, "DISCONNECTED", "Stopped")
        )
        assertEquals(TunnelLifecycleStateMachine.Phase.DISCONNECTED, sm.snapshot.phase)
        assertTrue(disconnectActions.contains(TunnelLifecycleStateMachine.Action.CloseVpnInterface))
        assertTrue(disconnectActions.contains(TunnelLifecycleStateMachine.Action.ClearNotificationAndStopForeground))
    }

    @Test
    fun connectedAction_startsProxiesOnlyInProxyMode() {
        val proxySm = TunnelLifecycleStateMachine()
        proxySm.reduce(TunnelLifecycleStateMachine.Event.StartSession(isTunMode = false))
        val proxyActions = proxySm.reduce(
            TunnelLifecycleStateMachine.Event.NativeStateChanged(2, "CONNECTED", "OK")
        )
        assertTrue(proxyActions.contains(TunnelLifecycleStateMachine.Action.StartProxies))
        assertFalse(proxyActions.contains(TunnelLifecycleStateMachine.Action.StopProxies))

        val tunSm = TunnelLifecycleStateMachine()
        tunSm.reduce(TunnelLifecycleStateMachine.Event.StartSession(isTunMode = true))
        val tunActions = tunSm.reduce(
            TunnelLifecycleStateMachine.Event.NativeStateChanged(2, "CONNECTED", "OK")
        )
        assertTrue(tunActions.contains(TunnelLifecycleStateMachine.Action.StopProxies))
        assertFalse(tunActions.contains(TunnelLifecycleStateMachine.Action.StartProxies))
    }

    @Test
    fun internalReconnect_suppressesIntermediateDisconnectedUnlessAuthChallengePending() {
        val sm = TunnelLifecycleStateMachine()
        sm.reduce(TunnelLifecycleStateMachine.Event.StartSession(isTunMode = true))
        sm.reduce(TunnelLifecycleStateMachine.Event.SetVpnInterfacePresent(true))
        sm.reduce(TunnelLifecycleStateMachine.Event.SetInternalReconnect(true))

        val suppressed = sm.reduce(
            TunnelLifecycleStateMachine.Event.NativeStateChanged(0, "DISCONNECTED", "Restarting")
        )
        assertTrue("Expected intermediate DISCONNECTED to be suppressed", suppressed.isEmpty())

        val authPrompt = sm.reduce(
            TunnelLifecycleStateMachine.Event.NativeStateChanged(
                code = 0,
                eventName = "DYNAMIC_CHALLENGE",
                message = "Enter OTP",
                hasPendingAuthChallenge = true
            )
        )
        assertTrue(authPrompt.contains(TunnelLifecycleStateMachine.Action.CloseVpnInterface))
    }

    @Test
    fun startSessionDuringAutoReconnect_preservesActiveKillSwitchAndIgnoresDisconnecting() {
        val sm = TunnelLifecycleStateMachine()
        sm.reduce(TunnelLifecycleStateMachine.Event.SetBlockTrafficOnDrop(true))
        sm.reduce(TunnelLifecycleStateMachine.Event.StartSession(isTunMode = true))
        sm.reduce(TunnelLifecycleStateMachine.Event.SetVpnInterfacePresent(true))
        sm.reduce(TunnelLifecycleStateMachine.Event.NativeStateChanged(2, "CONNECTED", "Connected"))
        sm.reduce(TunnelLifecycleStateMachine.Event.NativeStateChanged(4, "CONNECTION_TIMEOUT", "Lost"))
        assertTrue(sm.snapshot.isKillSwitchBlocking)

        // Auto-reconnect starts a new tunnel attempt while tun0 is still open
        sm.reduce(TunnelLifecycleStateMachine.Event.StartSession(isTunMode = true))
        assertTrue("Kill-switch must stay active until CONNECTED or UserDisconnect", sm.snapshot.isKillSwitchBlocking)
        assertEquals(TunnelLifecycleStateMachine.Phase.KILL_SWITCH_BLOCKED, sm.snapshot.phase)

        // Intermediate DISCONNECTING emitted before native join must do nothing
        val midTeardown = sm.reduce(
            TunnelLifecycleStateMachine.Event.NativeStateChanged(0, "DISCONNECTING", "Disconnecting...")
        )
        assertTrue("DISCONNECTING must be ignored", midTeardown.isEmpty())

        // Even if reconnect emits DISCONNECTED before succeeding, kill-switch keeps tun0 open
        val failedReconnect = sm.reduce(
            TunnelLifecycleStateMachine.Event.NativeStateChanged(0, "DISCONNECTED", "Stopped")
        )
        assertFalse(failedReconnect.contains(TunnelLifecycleStateMachine.Action.CloseVpnInterface))
        assertTrue(sm.snapshot.isKillSwitchBlocking)

        // Once reconnected, kill-switch clears cleanly
        sm.reduce(TunnelLifecycleStateMachine.Event.NativeStateChanged(2, "CONNECTED", "Connected"))
        assertFalse(sm.snapshot.isKillSwitchBlocking)
        assertEquals(TunnelLifecycleStateMachine.Phase.CONNECTED, sm.snapshot.phase)
    }

    @Test
    fun physicalNetworkSelector_prefersValidatedAndHigherTierTransports() {
        val validatedEthernet = ProxyVpnService.PhysicalNetworkSelector.score(
            ProxyVpnService.PhysicalNetworkSelector.Info(hasEthernet = true, hasWifi = false, hasCellular = false, isValidated = true, isNotMetered = true)
        )
        val validatedWifi = ProxyVpnService.PhysicalNetworkSelector.score(
            ProxyVpnService.PhysicalNetworkSelector.Info(hasEthernet = false, hasWifi = true, hasCellular = false, isValidated = true, isNotMetered = true)
        )
        val validatedCell = ProxyVpnService.PhysicalNetworkSelector.score(
            ProxyVpnService.PhysicalNetworkSelector.Info(hasEthernet = false, hasWifi = false, hasCellular = true, isValidated = true, isNotMetered = false)
        )
        val unvalidatedWifi = ProxyVpnService.PhysicalNetworkSelector.score(
            ProxyVpnService.PhysicalNetworkSelector.Info(hasEthernet = false, hasWifi = true, hasCellular = false, isValidated = false, isNotMetered = true)
        )
        assertTrue(validatedEthernet > validatedWifi)
        assertTrue(validatedWifi > validatedCell)
        assertTrue(validatedCell > unvalidatedWifi)
    }

    @Test
    fun userDisconnect_ignoresLateConnectingStatesAndKillSwitchPreservesOnConnecting() {
        val sm = TunnelLifecycleStateMachine()
        sm.reduce(TunnelLifecycleStateMachine.Event.StartSession(isTunMode = true))
        sm.reduce(TunnelLifecycleStateMachine.Event.UserDisconnect)
        for (code in listOf(1, 2, 3, 5)) {
            val actions = sm.reduce(TunnelLifecycleStateMachine.Event.NativeStateChanged(code, "LATE", "late"))
            assertTrue("Expected late state $code after UserDisconnect to be ignored", actions.isEmpty())
            assertEquals(TunnelLifecycleStateMachine.Phase.DISCONNECTED, sm.snapshot.phase)
            assertTrue(sm.snapshot.isUserInitiatedDisconnect)
        }

        val ksSm = TunnelLifecycleStateMachine()
        ksSm.reduce(TunnelLifecycleStateMachine.Event.SetBlockTrafficOnDrop(true))
        ksSm.reduce(TunnelLifecycleStateMachine.Event.StartSession(isTunMode = true))
        ksSm.reduce(TunnelLifecycleStateMachine.Event.SetVpnInterfacePresent(true))
        ksSm.reduce(TunnelLifecycleStateMachine.Event.NativeStateChanged(4, "TRANSPORT_ERROR", "drop"))
        assertEquals(TunnelLifecycleStateMachine.Phase.KILL_SWITCH_BLOCKED, ksSm.snapshot.phase)
        for (code in listOf(1, 3, 5)) {
            ksSm.reduce(TunnelLifecycleStateMachine.Event.NativeStateChanged(code, "RETRY", "retry"))
            assertEquals(TunnelLifecycleStateMachine.Phase.KILL_SWITCH_BLOCKED, ksSm.snapshot.phase)
            assertTrue(ksSm.snapshot.isKillSwitchBlocking)
        }
    }
}
