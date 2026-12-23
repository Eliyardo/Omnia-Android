package com.eliyardo.omnia.profile

import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URI
import java.util.Locale
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/**
 * Fetches an .ovpn configuration strictly over HTTPS with hard size, redirect, deadline,
 * and IP-pinned TLS bounds to prevent DNS rebinding SSRF.
 */
object ProfileUrlFetcher {
    private const val MAX_BYTES = 1024 * 1024 // 1 MB cap matching ProfileManager
    private const val MAX_HEADER_BYTES = 16 * 1024
    private const val CONNECT_TIMEOUT_MS = 10_000
    private const val READ_TIMEOUT_MS = 15_000
    private const val MAX_REDIRECTS = 3
    private val HEX_CHUNK_REGEX = Regex("^[0-9a-fA-F]+$")

    sealed class Result {
        data class Success(val fileName: String, val content: String) : Result()
        data class Failure(val message: String) : Result()
    }

    fun validateHttpsUrl(rawUrl: String): URI? {
        val trimmed = rawUrl.trim()
        if (trimmed.isEmpty() || trimmed.any { it.code !in 0x21..0x7E }) return null
        return try {
            val uri = URI(trimmed)
            if (!"https".equals(uri.scheme, ignoreCase = true)) return null
            if (uri.host.isNullOrBlank()) return null
            if (uri.userInfo != null) return null // Reject embedded credentials in URL
            val port = if (uri.port > 0) uri.port else 443
            if (port !in 1..65535) return null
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
            val b2 = bytes[2].toInt() and 0xFF
            val b3 = bytes[3].toInt() and 0xFF
            if (b0 == 0) return true                                          // 0.0.0.0/8
            if (b0 == 100 && b1 in 64..127) return true                       // CGNAT 100.64.0.0/10
            if (b0 == 192 && b1 == 0 && b2 == 0) return true                  // IETF protocol 192.0.0.0/24
            if (b0 == 198 && b1 in 18..19) return true                        // Benchmarking 198.18.0.0/15
            if (b0 == 255 && b1 == 255 && b2 == 255 && b3 == 255) return true // Broadcast
        }
        if (addr is Inet6Address && bytes.size == 16) {
            val b0 = bytes[0].toInt() and 0xFF
            val b1 = bytes[1].toInt() and 0xFF
            val b2 = bytes[2].toInt() and 0xFF
            val b3 = bytes[3].toInt() and 0xFF
            if ((b0 and 0xFE) == 0xFC) return true                                // ULA fc00::/7
            if (b0 == 0x20 && b1 == 0x02) return true                             // 6to4 2002::/16
            if (b0 == 0x20 && b1 == 0x01 && b2 == 0x00 && b3 == 0x00) return true // Teredo 2001::/32
            if (b0 == 0x00 && b1 == 0x64 && b2 == 0xFF && b3 == 0x9B &&
                (4..11).all { bytes[it].toInt() == 0 }
            ) return true                                                         // NAT64 64:ff9b::/96
            if ((0..11).all { bytes[it].toInt() == 0 }) return true               // IPv4-compatible ::/96
        }
        return false
    }

    private fun isDisallowedIpLiteral(host: String): Boolean {
        val isStdV4 = Regex("^\\d{1,3}(\\.\\d{1,3}){3}$").matches(host)
        val isAltV4 = Regex("^(0x[0-9a-fA-F]+|\\d+)(\\.(0x[0-9a-fA-F]+|\\d+)){0,3}$").matches(host) &&
            (host.startsWith("0x", ignoreCase = true) ||
                !host.contains('.') ||
                host.split('.').any { it.length > 1 && it.startsWith('0') })
        if (isAltV4) return true // Block ambiguous decimal/hex/octal IPv4 literals
        val isV6Literal = host.contains(':')
        if (!isStdV4 && !isV6Literal) return false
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
            val port = if (currentUri.port > 0) currentUri.port else 443
            val pinnedAddr = try {
                val resolvedAddrs = InetAddress.getAllByName(hostToCheck)
                if (resolvedAddrs.isEmpty() || resolvedAddrs.any { isDisallowedAddress(it) }) {
                    return Result.Failure("Private, loopback, or local network URLs are blocked.")
                }
                resolvedAddrs.first()
            } catch (e: Exception) {
                return Result.Failure("Could not resolve host: ${e.message ?: "error"}")
            }

            val rawSocket = Socket()
            var sslSocket: SSLSocket? = null
            try {
                val deadlineNs = System.nanoTime() + READ_TIMEOUT_MS * 1_000_000L
                rawSocket.soTimeout = READ_TIMEOUT_MS
                // Connect directly to the already-validated IP to prevent DNS rebinding TOCTOU SSRF
                rawSocket.connect(InetSocketAddress(pinnedAddr, port), CONNECT_TIMEOUT_MS)
                val isIp = com.eliyardo.omnia.settings.AppSettings.isValidIpAddress(hostToCheck)
                val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
                val tls = factory.createSocket(rawSocket, hostToCheck, port, true) as SSLSocket
                sslSocket = tls
                tls.soTimeout = READ_TIMEOUT_MS
                val params = tls.sslParameters
                params.endpointIdentificationAlgorithm = "HTTPS"
                if (!isIp) {
                    try { params.serverNames = listOf(SNIHostName(hostToCheck)) } catch (_: Exception) {}
                }
                tls.sslParameters = params
                tls.startHandshake()

                val rawPath = currentUri.rawPath.orEmpty().ifEmpty { "/" }
                val target = rawPath + (if (currentUri.rawQuery != null) "?${currentUri.rawQuery}" else "")
                val hostHeader = buildString {
                    if (hostToCheck.contains(':')) append('[').append(hostToCheck).append(']') else append(hostToCheck)
                    if (port != 443) append(':').append(port)
                }
                val req = buildString {
                    append("GET ").append(target).append(" HTTP/1.1\r\n")
                    append("Host: ").append(hostHeader).append("\r\n")
                    append("Accept: application/x-openvpn-profile, text/plain, */*\r\n")
                    append("Connection: close\r\n\r\n")
                }.toByteArray(Charsets.US_ASCII)
                tls.getOutputStream().apply {
                    write(req)
                    flush()
                }

                val inp = tls.getInputStream()
                val headerBytes = readHeaders(inp, deadlineNs)
                    ?: return Result.Failure("Invalid or timed-out HTTP response headers.")
                val lines = String(headerBytes, Charsets.US_ASCII).split("\r\n")
                val statusParts = lines.firstOrNull()?.split(' ') ?: emptyList()
                val code = statusParts.getOrNull(1)?.toIntOrNull()
                    ?: return Result.Failure("Malformed HTTP status line.")

                var location: String? = null
                var declaredLength: Long? = null
                var chunked = false
                for (i in 1 until lines.size) {
                    val line = lines[i]
                    val colon = line.indexOf(':')
                    if (colon <= 0) continue
                    val name = line.substring(0, colon).trim().lowercase(Locale.ROOT)
                    val value = line.substring(colon + 1).trim()
                    when (name) {
                        "location" -> location = value
                        "content-length" -> declaredLength = value.toLongOrNull()
                        "transfer-encoding" -> if (value.contains("chunked", ignoreCase = true)) chunked = true
                    }
                }

                if (code in 300..399) {
                    val loc = location?.takeIf { it.isNotEmpty() }
                        ?: return Result.Failure("Redirect response missing Location header.")
                    val resolved = try {
                        currentUri.resolve(loc)
                    } catch (_: Exception) {
                        return Result.Failure("Invalid redirect URL.")
                    }
                    val validatedRedirect = validateHttpsUrl(resolved.toString())
                        ?: return Result.Failure("Redirect to disallowed, non-HTTPS, or credentialed URL blocked.")
                    currentUri = validatedRedirect
                    continue
                }

                if (code != 200) {
                    return Result.Failure("Server returned HTTP $code.")
                }

                if (declaredLength != null && declaredLength > MAX_BYTES) {
                    return Result.Failure("Remote profile exceeds 1 MB safety limit.")
                }

                val bodyBytes = when {
                    chunked -> readChunkedBounded(inp, deadlineNs)
                        ?: return Result.Failure("Remote profile exceeds 1 MB limit or transfer was invalid.")
                    declaredLength != null -> {
                        if (declaredLength <= 0L) return Result.Failure("Downloaded profile is empty.")
                        readFixedBounded(inp, declaredLength.toInt(), deadlineNs)
                            ?: return Result.Failure("Incomplete response body.")
                    }
                    else -> readToEofBounded(inp, deadlineNs)
                        ?: return Result.Failure("Remote profile exceeds 1 MB safety limit.")
                }

                val text = String(bodyBytes, Charsets.UTF_8)
                if (text.isBlank()) {
                    return Result.Failure("Downloaded profile is empty.")
                }
                return Result.Success(deriveFileName(currentUri), text)
            } catch (e: Exception) {
                return Result.Failure("Download failed: ${e.javaClass.simpleName}: ${e.message ?: "error"}")
            } finally {
                try { sslSocket?.close() } catch (_: Exception) {}
                try { rawSocket.close() } catch (_: Exception) {}
            }
        }
        return Result.Failure("Too many redirects.")
    }

    private fun checkDeadline(deadlineNs: Long): Boolean = System.nanoTime() <= deadlineNs

    private fun readHeaders(inp: InputStream, deadlineNs: Long): ByteArray? {
        val out = ByteArrayOutputStream(512)
        var state = 0
        while (out.size() < MAX_HEADER_BYTES) {
            if (!checkDeadline(deadlineNs)) return null
            val b = inp.read()
            if (b < 0) return null
            out.write(b)
            state = when (state) {
                0 -> if (b == '\r'.code) 1 else 0
                1 -> if (b == '\n'.code) 2 else if (b == '\r'.code) 1 else 0
                2 -> if (b == '\r'.code) 3 else 0
                3 -> if (b == '\n'.code) 4 else if (b == '\r'.code) 1 else 0
                else -> 0
            }
            if (state == 4) return out.toByteArray()
        }
        return null
    }

    private fun readFixedBounded(inp: InputStream, length: Int, deadlineNs: Long): ByteArray? {
        val target = ByteArray(length)
        var offset = 0
        while (offset < length) {
            if (!checkDeadline(deadlineNs)) return null
            val n = inp.read(target, offset, length - offset)
            if (n < 0) return null
            offset += n
        }
        return target
    }

    private fun readToEofBounded(inp: InputStream, deadlineNs: Long): ByteArray? {
        val out = ByteArrayOutputStream(4096)
        val buf = ByteArray(8192)
        while (true) {
            if (!checkDeadline(deadlineNs)) return null
            val n = inp.read(buf)
            if (n < 0) return out.toByteArray()
            if (out.size() + n > MAX_BYTES) return null
            out.write(buf, 0, n)
        }
    }

    private fun readChunkedBounded(inp: InputStream, deadlineNs: Long): ByteArray? {
        val out = ByteArrayOutputStream(4096)
        while (true) {
            if (!checkDeadline(deadlineNs)) return null
            val line = readAsciiLine(inp, deadlineNs) ?: return null
            val sizeToken = line.substringBefore(';').trim()
            if (!HEX_CHUNK_REGEX.matches(sizeToken)) return null
            val chunkSize = sizeToken.toIntOrNull(16) ?: return null
            if (chunkSize == 0) {
                return out.toByteArray()
            }
            if (chunkSize > MAX_BYTES - out.size()) return null
            val chunk = readFixedBounded(inp, chunkSize, deadlineNs) ?: return null
            out.write(chunk)
            if (inp.read() != '\r'.code || inp.read() != '\n'.code) return null
        }
    }

    private fun readAsciiLine(inp: InputStream, deadlineNs: Long): String? {
        val sb = StringBuilder()
        while (sb.length < 256) {
            if (!checkDeadline(deadlineNs)) return null
            val b = inp.read()
            if (b < 0) return null
            if (b == '\n'.code) {
                if (sb.isNotEmpty() && sb[sb.length - 1] == '\r') sb.setLength(sb.length - 1)
                return sb.toString()
            }
            sb.append(b.toChar())
        }
        return null
    }
}
