package com.eliyardo.omnia.service

import com.eliyardo.omnia.profile.OvpnProfile
import com.eliyardo.omnia.security.CredentialStore
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class AlwaysOnPolicyTest {

    private fun baseProfile(
        hasAuth: Boolean = false,
        inlineUsername: String? = null,
        inlinePassword: String? = null,
        requiresKeyPass: Boolean = false,
        staticChallenge: String? = null,
        isCorrupted: Boolean = false
    ) = OvpnProfile(
        id = "p-1",
        name = "Home VPN",
        rawContent = "",
        remoteHost = "vpn.example.com",
        remotePort = 1194,
        protocol = "udp",
        hasAuth = hasAuth,
        inlineUsername = inlineUsername,
        inlinePassword = inlinePassword,
        requiresPrivateKeyPassphrase = requiresKeyPass,
        staticChallenge = staticChallenge,
        isCorrupted = isCorrupted
    )

    @Test
    fun resolve_blocksWhenProfileMissingOrCorrupted() {
        assertTrue(AlwaysOnPolicy.resolve(null, null) is AlwaysOnPolicy.Decision.NeedsAttention)
        assertTrue(AlwaysOnPolicy.resolve(baseProfile(isCorrupted = true), null) is AlwaysOnPolicy.Decision.NeedsAttention)
    }

    @Test
    fun resolve_blocksOnStaticChallengeOrMissingInteractiveAuth() {
        assertTrue(AlwaysOnPolicy.resolve(baseProfile(staticChallenge = "Enter OTP"), null) is AlwaysOnPolicy.Decision.NeedsAttention)
        assertTrue(AlwaysOnPolicy.resolve(baseProfile(hasAuth = true), null) is AlwaysOnPolicy.Decision.NeedsAttention)
        assertTrue(AlwaysOnPolicy.resolve(baseProfile(requiresKeyPass = true), null) is AlwaysOnPolicy.Decision.NeedsAttention)
    }

    @Test
    fun resolve_readyForCertOnlyInlineAndSavedCredentials() {
        val certOnly = AlwaysOnPolicy.resolve(baseProfile(), null)
        assertTrue(certOnly is AlwaysOnPolicy.Decision.Ready)

        val inline = AlwaysOnPolicy.resolve(
            baseProfile(hasAuth = true, inlineUsername = "alice", inlinePassword = "secret"),
            null
        ) as AlwaysOnPolicy.Decision.Ready
        assertEquals("alice", inline.username)
        assertEquals("secret", inline.password)

        val saved = AlwaysOnPolicy.resolve(
            baseProfile(hasAuth = true, requiresKeyPass = true),
            CredentialStore.SavedCredentials(username = "bob", password = "pw", privateKeyPassword = "kp")
        ) as AlwaysOnPolicy.Decision.Ready
        assertEquals("bob", saved.username)
        assertEquals("pw", saved.password)
        assertEquals("kp", saved.privateKeyPassword)
    }
}
