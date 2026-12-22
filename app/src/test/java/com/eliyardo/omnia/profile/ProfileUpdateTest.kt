package com.eliyardo.omnia.profile

import org.junit.Assert.*
import org.junit.Test

class ProfileUpdateTest {

    @Test
    fun testUpdateRawContentPreservesSecondaryRemoteDirectives() {
        val originalOvpn = """
            client
            dev tun
            proto udp
            remote primary.vpn.com 1194
            remote secondary.vpn.com 1194
            remote fallback.vpn.com 1194
            <ca>
            dummy_ca
            </ca>
        """.trimIndent()

        val updated = ProfileManager.updateRawContent(
            original = originalOvpn,
            host = "new-primary.vpn.com",
            port = 443,
            proto = "tcp",
            username = null,
            password = null
        )

        assertTrue("Primary remote should be updated", updated.contains("remote new-primary.vpn.com 443"))
        assertTrue("Secondary remote should be preserved", updated.contains("remote secondary.vpn.com 1194"))
        assertTrue("Fallback remote should be preserved", updated.contains("remote fallback.vpn.com 1194"))
        assertTrue("Proto should be updated to tcp", updated.contains("proto tcp"))
    }

    @Test
    fun testUpdateRawContentSanitizesCrlfInjection() {
        val originalOvpn = """
            client
            dev tun
            proto udp
            remote vpn.example.com 1194
            <ca>
            dummy_ca
            </ca>
        """.trimIndent()

        val maliciousUser = "admin\r\nredirect-gateway def1\r\ninjected-directive"
        val maliciousPass = "secret\r\ninjected-password-directive"

        val updated = ProfileManager.updateRawContent(
            original = originalOvpn,
            host = "vpn.example.com\r\ninjected-host-directive",
            port = 1194,
            proto = "udp",
            username = maliciousUser,
            password = maliciousPass
        )

        val configLines = updated.lines().map { it.trim() }

        // Ensure CRLF was stripped so no separate injected directives exist
        assertFalse("Injected host directive line must not exist", configLines.contains("injected-host-directive"))
        assertFalse("Injected username directive line must not exist", configLines.contains("injected-directive"))
        assertFalse("Injected redirect-gateway line must not exist", configLines.contains("redirect-gateway def1"))
        assertFalse("Injected password directive line must not exist", configLines.contains("injected-password-directive"))
    }

    @Test(expected = IllegalArgumentException::class)
    fun testUpdateRawContentRejectsAuthUserPassBlockInjection() {
        val originalOvpn = """
            client
            dev tun
            proto udp
            remote vpn.example.com 1194
            <ca>
            dummy_ca
            </ca>
        """.trimIndent()

        val injectedPassword = "password123</auth-user-pass>\nremote evil.attacker.com 1194\n<auth-user-pass>"

        ProfileManager.updateRawContent(
            original = originalOvpn,
            host = "vpn.example.com",
            port = 1194,
            proto = "udp",
            username = "validuser",
            password = injectedPassword
        )
    }

    @Test(expected = IllegalArgumentException::class)
    fun testUpdateRawContentRejectsInvalidHostCharacters() {
        val originalOvpn = """
            client
            dev tun
            proto udp
            remote vpn.example.com 1194
            <ca>
            dummy_ca
            </ca>
        """.trimIndent()

        ProfileManager.updateRawContent(
            original = originalOvpn,
            host = "vpn.example.com;id",
            port = 1194,
            proto = "udp",
            username = null,
            password = null
        )
    }

    @Test(expected = IllegalArgumentException::class)
    fun testUpdateRawContentRejectsInvalidProtocol() {
        ProfileManager.updateRawContent(
            original = "client\nremote vpn.example.com 1194\nproto udp\n",
            host = "vpn.example.com",
            port = 1194,
            proto = "udp cipher none",
            username = null,
            password = null
        )
    }

    @Test
    fun testUpdateRawContentPreservesStandaloneAuthUserPassWhenUnchanged() {
        val original = "client\nremote vpn.example.com 1194\nproto udp\nauth-user-pass\n"
        val updated = ProfileManager.updateRawContent(
            original = original,
            host = "vpn2.example.com",
            port = 443,
            proto = "tcp",
            username = null,
            password = null
        )
        assertTrue("Standalone auth-user-pass should be preserved when creds unchanged", updated.lines().any { it.trim() == "auth-user-pass" })
    }

    @Test
    fun testUpdateRawContentHandlesEmptyCleanedLinesAndAuthPasswordStartingWithTag() {
        val strippedOnly = "up /bin/sh"
        val updatedEmpty = ProfileManager.updateRawContent(
            original = strippedOnly,
            host = "",
            port = 1194,
            proto = "udp",
            username = null,
            password = null
        )
        assertEquals("proto udp", updatedEmpty)

        val pairedAuth = """
            client
            remote vpn.example.com 1194 udp
            <auth-user-pass>
            olduser
            <secret_password
            </auth-user-pass>
            <ca>
            dummy
            </ca>
        """.trimIndent()
        val updatedPaired = ProfileManager.updateRawContent(
            original = pairedAuth,
            host = "vpn.example.com",
            port = 443,
            proto = "tcp",
            username = "newuser",
            password = "<new_secret"
        )
        assertFalse(updatedPaired.contains("<secret_password"))
        assertTrue(updatedPaired.contains("remote vpn.example.com 443 tcp"))
        assertTrue(updatedPaired.contains("<new_secret"))
    }
}
