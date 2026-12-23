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
    fun testUpdateRawContentRejectsCrlfInjection() {
        val originalOvpn = """
            client
            dev tun
            proto udp
            remote vpn.example.com 1194
            <ca>
            dummy_ca
            </ca>
        """.trimIndent()

        listOf(
            { ProfileManager.updateRawContent(originalOvpn, "vpn.example.com\r\ninjected", 1194, "udp", null, null) },
            { ProfileManager.updateRawContent(originalOvpn, "vpn.example.com", 1194, "udp", "admin\r\ninjected", "pass") },
            { ProfileManager.updateRawContent(originalOvpn, "vpn.example.com", 1194, "udp", "admin", "secret\r\ninjected") },
            { ProfileManager.updateRawContent(originalOvpn, "vpn.example.com", 1194, "udp", "admin", "pw</auth-user-pass >") },
            { ProfileManager.updateRawContent(originalOvpn, "vpn.example.com", 0, "udp", null, null) },
            { ProfileManager.updateRawContent(originalOvpn, "vpn.example.com", 70000, "udp", null, null) }
        ).forEachIndexed { idx, block ->
            try {
                block()
                fail("Expected IllegalArgumentException for case $idx")
            } catch (_: IllegalArgumentException) {
                // expected
            }
        }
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

    @Test
    fun testUpdateRawContentPreservesInlineBlocksAndInlineAuthWhenUnchanged() {
        val original = """
            client
            remote	old.example.com	1194	udp4
            proto udp4
            <ca>
            remote inside.ca 9999
            up /should/stay/inside/ca
            </ca>
            <auth-user-pass>
            saveduser
            savedpass
            </auth-user-pass>
        """.trimIndent()

        val updated = ProfileManager.updateRawContent(
            original = original,
            host = "new.example.com",
            port = 8443,
            proto = "tcp4",
            username = null,
            password = null
        )

        assertTrue(updated.contains("remote new.example.com 8443 tcp4"))
        assertTrue(updated.contains("proto tcp4"))
        assertTrue("Directives inside <ca> must be untouched", updated.contains("remote inside.ca 9999"))
        assertTrue("Directives inside <ca> must be untouched", updated.contains("up /should/stay/inside/ca"))
        assertTrue("Inline auth block must be preserved verbatim when null/null", updated.contains("saveduser\nsavedpass"))
        assertEquals(1, Regex("(?i)<auth-user-pass>").findAll(updated).count())
    }
}
