package com.eliyardo.omnia.profile

import org.junit.Assert.*
import org.junit.Before
import org.junit.Test

class OvpnParserTest {

    private lateinit var parser: OvpnParser

    @Before
    fun setUp() {
        parser = OvpnParser()
    }

    @Test
    fun testParseValidProfile() {
        val sampleOvpn = """
            client
            dev tun
            proto udp
            remote vpn.example.com 1194
            resolv-retry infinite
            nobind
            persist-key
            persist-tun
            remote-cert-tls server
            cipher AES-256-GCM
            auth SHA256
            verb 3
            <ca>
            -----BEGIN CERTIFICATE-----
            MIIB/TCCAWagAwIBAgIUQ...
            -----END CERTIFICATE-----
            </ca>
            <cert>
            -----BEGIN CERTIFICATE-----
            MIICATCCAaegAwIBAgIUe...
            -----END CERTIFICATE-----
            </cert>
            <key>
            -----BEGIN PRIVATE KEY-----
            MIIEvgIBADANBgkqhkiG9...
            -----END PRIVATE KEY-----
            </key>
        """.trimIndent()

        val result = parser.parse(sampleOvpn, "client-profile.ovpn")

        assertNotNull("Result profile should not be null", result.profile)
        assertTrue("Result errors should be empty", result.errors.isEmpty())
        val profile = result.profile!!

        assertEquals("client-profile", profile.name)
        assertEquals("vpn.example.com", profile.remoteHost)
        assertEquals(1194, profile.remotePort)
        assertEquals("udp", profile.protocol)
        assertTrue("Has CA certificate", profile.hasCa)
        assertTrue("Has Client certificate", profile.hasCert)
        assertTrue("Has Private key", profile.hasKey)
        assertTrue("Profile is valid", profile.isValid)
    }

    @Test
    fun testParseProfileMissingCaFailsValidation() {
        val ovpnWithoutCa = """
            client
            dev tun
            proto tcp
            remote 192.168.1.100 443
            <cert>
            -----BEGIN CERTIFICATE-----
            MIIC...
            -----END CERTIFICATE-----
            </cert>
        """.trimIndent()

        val result = parser.parse(ovpnWithoutCa, "insecure.ovpn")

        assertNull("Profile without CA should not be accepted", result.profile)
        assertTrue("Should have error about missing CA",
            result.errors.any { it.contains("CA certificate", ignoreCase = true) })
    }

    @Test
    fun testParseProfileMissingRemoteFailsValidation() {
        val ovpnWithoutRemote = """
            client
            dev tun
            proto udp
            <ca>
            -----BEGIN CERTIFICATE-----
            MIIB...
            -----END CERTIFICATE-----
            </ca>
        """.trimIndent()

        val result = parser.parse(ovpnWithoutRemote, "no-remote.ovpn")

        assertNull("Profile without remote should not be accepted", result.profile)
        assertTrue("Should have error about remote directive",
            result.errors.any { it.contains("remote", ignoreCase = true) })
    }

    @Test
    fun testParseProfileWithAuthUserPass() {
        val ovpnWithAuth = """
            client
            dev tun
            proto udp
            remote vpn.server.org 1194
            auth-user-pass
            <ca>
            -----BEGIN CERTIFICATE-----
            MIIB...
            -----END CERTIFICATE-----
            </ca>
        """.trimIndent()

        val result = parser.parse(ovpnWithAuth, "userpass.ovpn")

        assertNotNull(result.profile)
        val profile = result.profile!!
        assertTrue("Profile should indicate auth-user-pass requirement", profile.hasAuth)
    }

    @Test
    fun testParseProfileWithTlsCryptAndTlsAuth() {
        val ovpnWithTlsCrypt = """
            client
            dev tun
            proto udp
            remote vpn.crypto.org 1194
            <ca>
            -----BEGIN CERTIFICATE-----
            MIIB...
            -----END CERTIFICATE-----
            </ca>
            <tls-crypt>
            -----BEGIN OpenVPN Static key V1-----
            24da...
            -----END OpenVPN Static key V1-----
            </tls-crypt>
        """.trimIndent()

        val result = parser.parse(ovpnWithTlsCrypt, "tlscrypt.ovpn")

        assertNotNull(result.profile)
        assertTrue(result.profile!!.hasTlsCrypt)
    }

    @Test
    fun testParseProfileWithUnsupportedDirectivesReportsWarnings() {
        val ovpnWithScripts = """
            client
            dev tun
            proto udp
            remote vpn.scripts.org 1194
            up /etc/openvpn/update-resolv-conf
            down /etc/openvpn/update-resolv-conf
            script-security 2
            plugin /usr/lib/openvpn/plugin.so
            <ca>
            -----BEGIN CERTIFICATE-----
            MIIB...
            -----END CERTIFICATE-----
            </ca>
        """.trimIndent()

        val result = parser.parse(ovpnWithScripts, "scripts.ovpn")

        assertNotNull(result.profile)
        assertTrue("Unsupported directives should be recorded", result.unsupportedDirectives.isNotEmpty())
        assertTrue("up should be in unsupported", result.unsupportedDirectives.contains("up"))
        assertTrue("down should be in unsupported", result.unsupportedDirectives.contains("down"))
        assertTrue("script-security should be in unsupported", result.unsupportedDirectives.contains("script-security"))
    }

    @Test
    fun testEmptyProfileReturnsError() {
        val result = parser.parse("   \n\n  ", "empty.ovpn")
        assertNull(result.profile)
        assertTrue(result.errors.any { it.contains("empty", ignoreCase = true) })
    }

    @Test
    fun testParseSampleLegacyProfileWithInlineAuth() {
        val sampleOvpn = """
            client
            dev tun
            proto tcp
            nobind
            persist-key
            persist-tun
            remote-cert-tls server
            cipher AES-128-CBC
            data-ciphers AES-128-CBC
            data-ciphers-fallback AES-128-CBC
            auth SHA1
            redirect-gateway autolocal
            verb 3
            remote vpn.routeros.example 1194
            <ca>
            -----BEGIN CERTIFICATE-----
            MIIDmjCCAoKgAwIBAgIIeXd8HESsTvowDQYJKoZIhvcNAQELBQAwWDELMAkGA1UE
            -----END CERTIFICATE-----
            </ca>
            <cert>
            -----BEGIN CERTIFICATE-----
            MIIDdDCCAlygAwIBAgIIGLOK36nO0BkwDQYJKoZIhvcNAQELBQAwWDELMAkGA1UE
            -----END CERTIFICATE-----
            </cert>
            <key>
            -----BEGIN RSA PRIVATE KEY-----
            MIIEowIBAAKCAQEAuq/qe9cnFom6DtR/D/bn6Ecqm+D9dwp+11+iv+i2BdVb097C
            -----END RSA PRIVATE KEY-----
            </key>
            <auth-user-pass>
            sampleUser123
            samplePassword456
            </auth-user-pass>
        """.trimIndent()

        val result = parser.parse(sampleOvpn, "routeros.ovpn")

        assertNotNull("Profile should be parsed", result.profile)
        assertTrue("No errors expected", result.errors.isEmpty())
        val profile = result.profile!!

        assertEquals("vpn.routeros.example", profile.remoteHost)
        assertEquals(1194, profile.remotePort)
        assertEquals("tcp", profile.protocol)
        assertTrue("Has CA", profile.hasCa)
        assertTrue("Has Cert", profile.hasCert)
        assertTrue("Has Key", profile.hasKey)
        assertTrue("Has Auth", profile.hasAuth)
        assertTrue("Has Inline Credentials", profile.hasInlineCredentials)
        assertEquals("sampleUser123", profile.inlineUsername)
        assertEquals("samplePassword456", profile.inlinePassword)
        assertTrue("Profile is valid", profile.isValid)
    }

    @Test
    fun testExternalCaFileFailsWithHelpfulError() {
        val ovpnWithExternalCa = """
            client
            dev tun
            proto udp
            remote vpn.example.com 1194
            ca ca.crt
        """.trimIndent()

        val result = parser.parse(ovpnWithExternalCa, "external.ovpn")
        assertNull("Profile with external CA should fail validation", result.profile)
        assertTrue("Should explain that external CA files are not accessible on Android",
            result.errors.any { it.contains("external CA file") && it.contains("inline") })
    }

    @Test
    fun testMissingRemoteCertTlsTriggersWarning() {
        val ovpnWithoutCertCheck = """
            client
            dev tun
            proto udp
            remote vpn.example.com 1194
            <ca>
            -----BEGIN CERTIFICATE-----
            MIIB...
            -----END CERTIFICATE-----
            </ca>
        """.trimIndent()

        val result = parser.parse(ovpnWithoutCertCheck, "no-check.ovpn")
        assertNotNull(result.profile)
        assertTrue("Should warn about missing remote-cert-tls or verify-x509-name",
            result.warnings.any { it.contains("remote-cert-tls") || it.contains("verify-x509-name") })
    }

    @Test
    fun testUnclosedInlineBlockIsRejected() {
        val badProfile = """
            client
            dev tun
            remote vpn.example.com 1194
            <ca>
            -----BEGIN CERTIFICATE-----
            MIIB...
        """.trimIndent()
        val result = parser.parse(badProfile, "unclosed.ovpn")
        assertNull(result.profile)
        assertTrue(result.errors.any { it.contains("Unclosed inline block", ignoreCase = true) })
    }

    @Test
    fun testEncryptedPrivateKeyAndStaticChallengeDetected() {
        val profileText = """
            client
            dev tun
            remote vpn.example.com 1194
            static-challenge "Enter OTP code" 1
            <ca>
            -----BEGIN CERTIFICATE-----
            MIIB...
            -----END CERTIFICATE-----
            </ca>
            <key>
            -----BEGIN ENCRYPTED PRIVATE KEY-----
            MIIFD...
            -----END ENCRYPTED PRIVATE KEY-----
            </key>
        """.trimIndent()
        val result = parser.parse(profileText, "mfa.ovpn")
        assertNotNull(result.profile)
        val p = result.profile!!
        assertTrue(p.requiresPrivateKeyPassphrase)
        assertEquals("Enter OTP code", p.staticChallenge)
        assertTrue(p.staticChallengeEcho)
    }

    @Test
    fun testTagLikePasswordInsideAuthUserPassDoesNotHijackInlineBlock() {
        val ovpn = """
            client
            remote vpn.example.com 1194
            <ca>
            -----BEGIN CERTIFICATE-----
            MIIB...
            -----END CERTIFICATE-----
            </ca>
            <auth-user-pass>
            myuser
            <key>not_really_a_key
            </auth-user-pass>
        """.trimIndent()
        val result = parser.parse(ovpn, "tagpass.ovpn")
        assertNotNull(result.profile)
        val p = result.profile!!
        assertFalse("Tag-like password must not set hasKey", p.hasKey)
        assertEquals("myuser", p.inlineUsername)
        assertEquals("<key>not_really_a_key", p.inlinePassword)
    }

    @Test
    fun testPkcs12OnlyProfileIsValidWithoutCaTag() {
        val ovpn = """
            client
            dev tun
            proto udp
            remote vpn.example.com 1194
            remote-cert-tls server
            <pkcs12>
            MIIK...base64...
            </pkcs12>
        """.trimIndent()
        val result = parser.parse(ovpn, "bundle.ovpn")
        assertNotNull("PKCS#12-only profile should be valid", result.profile)
        assertTrue("No CA error should be emitted", result.errors.isEmpty())
        val p = result.profile!!
        assertFalse(p.hasCa)
        assertTrue(p.hasPkcs12)
        assertTrue(p.isValid)
    }

    @Test
    fun testConnectionBlocksParseWithoutMismatchedTagWarning() {
        val ovpn = """
            client
            dev tun
            remote-cert-tls server
            <connection>
            remote primary.example.com 443 tcp
            </connection>
            <connection>
            remote backup.example.com 1194 udp
            </connection>
            <ca>
            -----BEGIN CERTIFICATE-----
            MIIB...
            -----END CERTIFICATE-----
            </ca>
        """.trimIndent()
        val result = parser.parse(ovpn, "multi-conn.ovpn")
        assertNotNull(result.profile)
        assertTrue("Expected no closing-tag warnings, got: ${result.warnings}",
            result.warnings.none { it.contains("closing tag", ignoreCase = true) })
        val p = result.profile!!
        assertEquals("primary.example.com", p.remoteHost)
        assertEquals(443, p.remotePort)
        assertEquals("tcp", p.protocol)
    }

    @Test
    fun testUnclosedAndStrayConnectionTagsReported() {
        val unclosed = """
            client
            <connection>
            remote vpn.example.com 1194
            <ca>
            -----BEGIN CERTIFICATE-----
            MIIB...
            -----END CERTIFICATE-----
            </ca>
        """.trimIndent()
        val unclosedResult = parser.parse(unclosed, "unclosed-conn.ovpn")
        assertNull(unclosedResult.profile)
        assertTrue(unclosedResult.errors.any { it.contains("connection", ignoreCase = true) })

        val stray = """
            client
            remote vpn.example.com 1194
            </connection>
            <ca>
            -----BEGIN CERTIFICATE-----
            MIIB...
            -----END CERTIFICATE-----
            </ca>
        """.trimIndent()
        val strayResult = parser.parse(stray, "stray-conn.ovpn")
        assertNotNull(strayResult.profile)
        assertTrue(strayResult.warnings.any { it.contains("</connection>", ignoreCase = true) })
    }

    @Test
    fun testClosingKeyTagPasswordPreservedVerbatim() {
        val ovpn = """
            client
            remote vpn.example.com 1194
            <ca>
            MIIB...
            </ca>
            <auth-user-pass>
            alice
            </key>secret
            </auth-user-pass>
        """.trimIndent()
        val result = parser.parse(ovpn, "keytag.ovpn")
        assertNotNull(result.profile)
        assertEquals("alice", result.profile!!.inlineUsername)
        assertEquals("</key>secret", result.profile!!.inlinePassword)
        assertTrue(result.warnings.none { it.contains("mismatched", ignoreCase = true) })
    }

    @Test
    fun testEmptyCaAndPkcs12AndInvalidPortOrProtoRejected() {
        val emptyCa = "client\nremote vpn.example.com 1194\n<ca>\n   \n</ca>\n"
        assertNull(parser.parse(emptyCa, "empty-ca.ovpn").profile)

        val emptyP12 = "client\nremote vpn.example.com 1194\n<pkcs12>\n</pkcs12>\n"
        assertNull(parser.parse(emptyP12, "empty-p12.ovpn").profile)

        val badPort = "client\nremote vpn.example.com 70000\n<ca>\nMIIB...\n</ca>\n"
        assertNull(parser.parse(badPort, "bad-port.ovpn").profile)

        val badProto = "client\nremote vpn.example.com 1194\nproto sctp\n<ca>\nMIIB...\n</ca>\n"
        assertNull(parser.parse(badProto, "bad-proto.ovpn").profile)
    }

    @Test
    fun testMultiCertCaBundleFingerprintAndSecondConnectionScoping() {
        val singleCert = """
            client
            remote-cert-tls server
            <connection>
            remote primary.example.com 443 tcp
            </connection>
            <connection>
            remote backup.example.com 1194 udp
            port 9999
            proto udp
            </connection>
            <ca>
            AQID
            </ca>
        """.trimIndent()
        val twoCerts = singleCert.replace("</ca>", "BAUG\n</ca>")

        val r1 = parser.parse(singleCert, "one.ovpn")
        val r2 = parser.parse(twoCerts, "two.ovpn")
        assertNotNull(r1.profile)
        assertNotNull(r2.profile)
        assertEquals(443, r1.profile!!.remotePort)
        assertEquals("tcp", r1.profile!!.protocol)
        assertNotEquals(
            "Appending a second CA cert must change CA bundle fingerprint",
            r1.profile!!.caFingerprint,
            r2.profile!!.caFingerprint
        )
    }

    @Test
    fun testTurkishLocaleParsesDirectivesAndProtocols() {
        val prev = java.util.Locale.getDefault()
        try {
            java.util.Locale.setDefault(java.util.Locale("tr", "TR"))
            val ovpn = """
                CLIENT
                REMOTE vpn.example.com 1194 TCP
                CIPHER AES-256-GCM
                REMOTE-CERT-TLS server
                <CA>
                MIIB...
                </CA>
            """.trimIndent()
            val result = parser.parse(ovpn, "turkish.ovpn")
            assertNotNull("Expected valid profile under Turkish locale: ${result.errors}", result.profile)
            assertEquals("tcp", result.profile!!.protocol)
        } finally {
            java.util.Locale.setDefault(prev)
        }
    }

    @Test
    fun testCrlVerifyInlineAcceptedAndExternalOrEmptyRejected() {
        val inlineCrl = """
            client
            remote vpn.example.com 1194
            remote-cert-tls server
            <ca>
            AQID
            </ca>
            <crl-verify>
            -----BEGIN X509 CRL-----
            MIIB...
            -----END X509 CRL-----
            </crl-verify>
        """.trimIndent()
        val okRes = parser.parse(inlineCrl, "inline-crl.ovpn")
        assertNotNull("Inline <crl-verify> must be accepted: ${okRes.errors}", okRes.profile)
        assertTrue(okRes.profile!!.rawContent.contains("<crl-verify>"))

        val updated = ProfileManager.updateRawContent(inlineCrl, "vpn2.example.com", 443, "tcp", null, null)
        assertTrue("ProfileManager.updateRawContent must preserve inline <crl-verify>", updated.contains("-----BEGIN X509 CRL-----"))

        val externalCrl = "client\nremote vpn.example.com 1194\n<ca>\nAQID\n</ca>\ncrl-verify crl.pem\n"
        val extRes = parser.parse(externalCrl, "ext-crl.ovpn")
        assertNull("External crl-verify file must be rejected as an error", extRes.profile)
        assertTrue(extRes.errors.any { it.contains("crl-verify", ignoreCase = true) })

        val emptyCrl = "client\nremote vpn.example.com 1194\n<ca>\nAQID\n</ca>\n<crl-verify>\n  \n</crl-verify>\n"
        assertNull(parser.parse(emptyCrl, "empty-crl.ovpn").profile)

        val bareCrl = "client\nremote vpn.example.com 1194\n<ca>\nAQID\n</ca>\ncrl-verify\n"
        assertNull(parser.parse(bareCrl, "bare-crl.ovpn").profile)
    }
}
