package com.eliyardo.omnia.profile

import java.io.ByteArrayOutputStream
import java.net.HttpURLConnection
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.URI
import java.net.URL

/**
 * Fetches an .ovpn configuration strictly over HTTPS with hard size, redirect, and timeout bounds.
 * Zero extra dependencies or permissions required.
 */
object ProfileUrlFetcher {
    private const val MAX_BYTES = 1024 * 1024 // 1 MB cap matching ProfileManager
    private const val CONNECT_TIMEOUT_MS = 10_000
    private const val READ_TIMEOUT_MS = 15_000
    private const val MAX_REDIRECTS = 3

    sealed class Result {
        data class Success(val fileName: String, val content: String) : Result()
        data class Failure(val message: String) : Result()
    }

    fun validateHttpsUrl(rawUrl: String): URI? {
        val trimmed = rawUrl.trim()
        if (trimmed.isEmpty() || trimmed.any { it.isWhitespace() || it.code < 0x20 }) return null
        return try {
            val uri = URI(trimmed)
            if (!"https".equals(uri.scheme, ignoreCase = true)) return null
            if (uri.host.isNullOrBlank()) return null
            if (uri.userInfo != null) return null // Reject embedded credentials in URL
            val host = uri.host.removePrefix("[").removeSuffix("]")
            if (isDisallowedIpLiteral(host)) return null
            uri
        } catch (_: Exception) {
            null
        }
    }

    internal fun isDisallowedAddress(addr: InetAddress): Boolean {
        if (addr.isAnyLocalAddress || addr.isLoopbackAddress || addr.isLinkLocalAddress ||
            addr.isSiteLocalAddress || addr.isMulticastAddress
        ) {
            return true
        }
        val bytes = addr.address
        if (addr is Inet4Address && bytes.size == 4) {
            val b0 = bytes[0].toInt() and 0xFF
            val b1 = bytes[1].toInt() and 0xFF
            // Block 0.0.0.0/8 and CGNAT 100.64.0.0/10
            if (b0 == 0 || (b0 == 100 && b1 in 64..127)) return true
        }
        if (addr is Inet6Address && bytes.size == 16) {
            val b0 = bytes[0].toInt() and 0xFF
            // Block IPv6 Unique Local fc00::/7
            if ((b0 and 0xFE) == 0xFC) return true
        }
        return false
    }

    private fun isDisallowedIpLiteral(host: String): Boolean {
        val isV4Literal = Regex("^\\d{1,3}(\\.\\d{1,3}){3}$").matches(host)
        val isV6Literal = host.contains(':')
        if (!isV4Literal && !isV6Literal) return false
        return try {
            isDisallowedAddress(InetAddress.getByName(host))
        } catch (_: Exception) {
            true
        }
    }

    fun deriveFileName(uri: URI): String {
        val rawSegment = uri.path
            ?.substringAfterLast('/')
            ?.trim()
            ?.takeIf { it.isNotEmpty() }
            ?: uri.host
            ?: "remote.ovpn"
        val sanitized = rawSegment
            .replace(Regex("[^\\p{L}\\p{N}._\\-]"), "_")
            .take(64)
            .ifEmpty { "remote.ovpn" }
        return if (sanitized.endsWith(".ovpn", ignoreCase = true) || sanitized.endsWith(".conf", ignoreCase = true)) {
            sanitized
        } else {
            "$sanitized.ovpn"
        }
    }

    fun fetch(rawUrl: String): Result {
        var currentUri = validateHttpsUrl(rawUrl)
            ?: return Result.Failure("Enter a valid https:// URL without embedded credentials.")

        for (hop in 0..MAX_REDIRECTS) {
            val hostToCheck = currentUri.host?.removePrefix("[")?.removeSuffix("]")
                ?: return Result.Failure("Invalid URL host.")
            try {
                val resolvedAddrs = InetAddress.getAllByName(hostToCheck)
                if (resolvedAddrs.isEmpty() || resolvedAddrs.any { isDisallowedAddress(it) }) {
                    return Result.Failure("Private, loopback, or local network URLs are blocked.")
                }
            } catch (e: Exception) {
                return Result.Failure("Could not resolve host: ${e.message ?: "error"}")
            }

            var conn: HttpURLConnection? = null
            try {
                conn = (URL(currentUri.toString()).openConnection() as? HttpURLConnection)
                    ?: return Result.Failure("Unsupported connection type.")
                conn.instanceFollowRedirects = false
                conn.connectTimeout = CONNECT_TIMEOUT_MS
                conn.readTimeout = READ_TIMEOUT_MS
                conn.requestMethod = "GET"
                conn.setRequestProperty("Accept", "application/x-openvpn-profile, text/plain, */*")

                val code = conn.responseCode
                if (code in 300..399) {
                    val location = conn.getHeaderField("Location")?.trim()
                        ?: return Result.Failure("Redirect response missing Location header.")
                    val resolved = try {
                        currentUri.resolve(location)
                    } catch (_: Exception) {
                        return Result.Failure("Invalid redirect URL.")
                    }
                    if (!"https".equals(resolved.scheme, ignoreCase = true) ||
                        resolved.host.isNullOrBlank() ||
                        resolved.userInfo != null
                    ) {
                        return Result.Failure("Redirect to non-HTTPS or credentialed URL blocked.")
                    }
                    currentUri = resolved
                    continue
                }

                if (code != HttpURLConnection.HTTP_OK) {
                    return Result.Failure("Server returned HTTP $code.")
                }

                val declaredLength = conn.contentLengthLong
                if (declaredLength > MAX_BYTES) {
                    return Result.Failure("Remote profile exceeds 1 MB safety limit.")
                }

                val out = ByteArrayOutputStream()
                conn.inputStream.use { input ->
                    val buf = ByteArray(8192)
                    while (true) {
                        val read = input.read(buf)
                        if (read < 0) break
                        if (out.size() + read > MAX_BYTES) {
                            return Result.Failure("Remote profile exceeds 1 MB safety limit.")
                        }
                        out.write(buf, 0, read)
                    }
                }

                val text = out.toString(Charsets.UTF_8.name())
                if (text.isBlank()) {
                    return Result.Failure("Downloaded profile is empty.")
                }
                return Result.Success(deriveFileName(currentUri), text)
            } catch (e: Exception) {
                return Result.Failure("Download failed: ${e.javaClass.simpleName}: ${e.message ?: "error"}")
            } finally {
                try { conn?.disconnect() } catch (_: Exception) {}
            }
        }
        return Result.Failure("Too many redirects.")
    }
}
