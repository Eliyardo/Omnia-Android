package com.eliyardo.omnia.tunnel

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class TunnelLogBufferTest {

    @Test
    fun sanitize_redactsSecretsAndFlattensNewlines() {
        val raw = "auth line\npassword=mySecret123 username=alice token:abcXYZ cookie=CRV1:foo:bar\r\nok"
        val cleaned = TunnelLogBuffer.sanitize(raw)
        assertFalse(cleaned.contains("mySecret123"))
        assertFalse(cleaned.contains("alice"))
        assertFalse(cleaned.contains("abcXYZ"))
        assertFalse(cleaned.contains("CRV1:foo:bar"))
        assertFalse(cleaned.contains('\n'))
        assertTrue(cleaned.contains("password=[REDACTED]"))
        assertTrue(cleaned.contains("username=[REDACTED]"))
        assertTrue(cleaned.contains("token:[REDACTED]"))
        assertTrue(cleaned.contains("cookie=[REDACTED]"))

        val challengeRaw = "CRV1:R,E:base64state123 SCRV1:b64u:b64p Authorization: Basic dXNlcjpwYXNz https://bob:pw@vpn.example.com/a"
        val challengeClean = TunnelLogBuffer.sanitize(challengeRaw)
        assertFalse(challengeClean.contains("base64state123"))
        assertFalse(challengeClean.contains("b64u"))
        assertFalse(challengeClean.contains("b64p"))
        assertFalse(challengeClean.contains("dXNlcjpwYXNz"))
        assertFalse(challengeClean.contains("bob:pw"))
        assertTrue(challengeClean.contains("CRV1:[REDACTED]"))
        assertTrue(challengeClean.contains("SCRV1:[REDACTED]"))
        assertTrue(challengeClean.contains("Authorization: Basic [REDACTED]"))
        assertTrue(challengeClean.contains("https://[REDACTED]@vpn.example.com/a"))

        val edgeRaw = "access_token=abc123 vpn_password=\"my secret pass\" auth-token tok999 Cookie: sid=xyz; other=1 https://u:p@ss@host.example/x"
        val edgeClean = TunnelLogBuffer.sanitize(edgeRaw)
        assertFalse(edgeClean.contains("abc123"))
        assertFalse(edgeClean.contains("my secret pass"))
        assertFalse(edgeClean.contains("tok999"))
        assertFalse(edgeClean.contains("xyz"))
        assertFalse(edgeClean.contains("other=1"))
        assertFalse(edgeClean.contains("p@ss"))

        val extended = "Proxy-Authorization: Basic dXNlcjpwYXNz Authorization: Digest username=\"bob\", response=\"deadbeef\""
        val extendedClean = TunnelLogBuffer.sanitize(extended)
        assertFalse(extendedClean.contains("dXNlcjpwYXNz"))
        assertFalse(extendedClean.contains("deadbeef"))
        assertTrue(extendedClean.contains("Proxy-Authorization: Basic [REDACTED]"))
        assertTrue(extendedClean.contains("Authorization: Digest [REDACTED]"))

        val preTruncated = "password=\"a\\\"b secret\" " + "x".repeat(600) + " api_key=superSecretTail"
        val preTruncatedClean = TunnelLogBuffer.sanitize(preTruncated)
        assertFalse(preTruncatedClean.contains("secret"))
        assertFalse(preTruncatedClean.contains("superSecretTail"))

        val multiline = TunnelLogBuffer.sanitizeMultiline("line1 password=alpha\nline2 token=beta")
        assertTrue(multiline.contains('\n'))
        assertFalse(multiline.contains("alpha"))
        assertFalse(multiline.contains("beta"))
    }

    @Test
    fun ringBuffer_capsSizeFiltersAndClears() {
        val prevLevel = TunnelLogBuffer.minLevel
        try {
            TunnelLogBuffer.clear()
            TunnelLogBuffer.minLevel = TunnelLogBuffer.LEVEL_DEBUG

            repeat(TunnelLogBuffer.MAX_ENTRIES + 25) { idx ->
                TunnelLogBuffer.log(TunnelLogBuffer.LEVEL_INFO, "Test", "msg-$idx")
            }
            TunnelLogBuffer.log(TunnelLogBuffer.LEVEL_ERROR, "Test", "boom")

            val entries = TunnelLogBuffer.entries.value
            assertEquals(TunnelLogBuffer.MAX_ENTRIES, entries.size)
            assertEquals("boom", entries.last().message)

            val errorsOnly = TunnelLogBuffer.exportText(TunnelLogBuffer.LEVEL_ERROR)
            assertTrue(errorsOnly.contains("boom"))
            assertFalse(errorsOnly.contains("msg-"))

            TunnelLogBuffer.clear()
            assertTrue(TunnelLogBuffer.entries.value.isEmpty())
        } finally {
            TunnelLogBuffer.minLevel = prevLevel
            TunnelLogBuffer.clear()
        }
    }
}
