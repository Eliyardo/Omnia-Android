package com.eliyardo.omnia.tunnel

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

data class TunnelLogEntry(
    val id: Long,
    val timestampMs: Long,
    val level: Int, // 1=ERROR, 2=WARN, 3=INFO, 4=DEBUG
    val tag: String,
    val message: String
) {
    val levelLabel: String
        get() = when {
            level <= 1 -> "ERR"
            level == 2 -> "WRN"
            level == 3 -> "INF"
            else -> "DBG"
        }

    fun formatLine(): String {
        val ts = TunnelLogBuffer.formatTime(timestampMs)
        return "$ts [$levelLabel/$tag] $message"
    }
}

/**
 * Bounded, thread-safe in-memory ring buffer for live tunnel and DNS diagnostics.
 * Automatically sanitizes credential-like key=value patterns before storing.
 */
object TunnelLogBuffer {
    const val MAX_ENTRIES = 500
    const val LEVEL_ERROR = 1
    const val LEVEL_WARN = 2
    const val LEVEL_INFO = 3
    const val LEVEL_DEBUG = 4

    private val TIME_FORMAT = object : ThreadLocal<SimpleDateFormat>() {
        override fun initialValue(): SimpleDateFormat = SimpleDateFormat("HH:mm:ss.SSS", Locale.US)
    }

    internal fun formatTime(timestampMs: Long): String = TIME_FORMAT.get()!!.format(Date(timestampMs))

    private val CHALLENGE_REGEX = Regex("(?i)\\b(s?crv1):\\S+")
    private val AUTH_HEADER_MULTI_REGEX = Regex("(?i)\\b((?:proxy-)?authorization\\s*:\\s*(?:digest|ntlm|negotiate))\\s+[^\\r\\n]+")
    private val AUTH_HEADER_SINGLE_REGEX = Regex("(?i)\\b((?:proxy-)?authorization\\s*:\\s*(?:basic|bearer|token|apikey))\\s+\\S+")
    private val COOKIE_HEADER_REGEX = Regex("(?i)\\b(set-cookie|cookie)\\s*:\\s*[^\\r\\n]+")
    private val URL_USERINFO_REGEX = Regex("(://)[^\\s/]+@")
    private val SPACE_CRED_REGEX = Regex(
        "(?i)\\b(auth-token|username|password|passphrase|passwd|proxy-password|private-key-password|challenge-response|secret|token|cookie|api_?key|otp|pin|pwd|session_?id|sid|bearer)\\s+(?:\"(?:\\\\.|[^\"\\\\])*\"|'(?:\\\\.|[^'\\\\])*'|[^\\s=:,;]+)"
    )
    private val REDACT_REGEX = Regex(
        "(?i)([a-z0-9_.-]*(?:password|passphrase|passwd|proxy_?pass|private_?key|pkey|username|secret|token|cookie|api_?key|session_?id|sid|otp|pin|pwd|hmac|credential|challenge|response|\\bauth|\\bpass))\\s*([=:])\\s*(?:\"(?:\\\\.|[^\"\\\\])*\"|'(?:\\\\.|[^'\\\\])*'|[^\\s,;]+)"
    )

    private val lock = Any()
    private val ring = ArrayDeque<TunnelLogEntry>(MAX_ENTRIES)
    private var nextId = 1L

    private val _entries = MutableStateFlow<List<TunnelLogEntry>>(emptyList())
    val entries: StateFlow<List<TunnelLogEntry>> = _entries.asStateFlow()

    @Volatile
    var minLevel: Int = LEVEL_INFO

    fun log(level: Int, tag: String, message: String) {
        if (level > minLevel && level > LEVEL_WARN) return
        val sanitized = sanitize(message)
        synchronized(lock) {
            if (ring.size >= MAX_ENTRIES) {
                ring.removeFirst()
            }
            ring.addLast(
                TunnelLogEntry(
                    id = nextId++,
                    timestampMs = System.currentTimeMillis(),
                    level = level.coerceIn(LEVEL_ERROR, LEVEL_DEBUG),
                    tag = tag,
                    message = sanitized
                )
            )
            _entries.value = ring.toList()
        }
    }

    fun clear() {
        synchronized(lock) {
            ring.clear()
            _entries.value = emptyList()
        }
    }

    fun exportText(maxLevel: Int = LEVEL_DEBUG): String {
        val list = synchronized(lock) { ring.filter { it.level <= maxLevel } }
        return list.joinToString("\n") { it.formatLine() }
    }

    internal fun sanitize(raw: String): String {
        val singleLine = raw.replace('\r', ' ').replace('\n', ' ').trim()
        val preCap = if (singleLine.length > 4096) singleLine.take(4096) else singleLine
        val redacted = applyRedactions(preCap)
        return if (redacted.length > 512) redacted.take(512) + "..." else redacted
    }

    internal fun sanitizeMultiline(raw: String): String =
        raw.lineSequence().joinToString("\n") { applyRedactions(it) }

    private fun applyRedactions(line: String): String {
        val noChallenge = CHALLENGE_REGEX.replace(line) { "${it.groupValues[1]}:[REDACTED]" }
        val noAuthMulti = AUTH_HEADER_MULTI_REGEX.replace(noChallenge) { "${it.groupValues[1]} [REDACTED]" }
        val noAuthHeader = AUTH_HEADER_SINGLE_REGEX.replace(noAuthMulti) { "${it.groupValues[1]} [REDACTED]" }
        val noUserInfo = URL_USERINFO_REGEX.replace(noAuthHeader) { "${it.groupValues[1]}[REDACTED]@" }
        val noKv = REDACT_REGEX.replace(noUserInfo) { match ->
            "${match.groupValues[1]}${match.groupValues[2]}[REDACTED]"
        }
        val noCookieHeader = COOKIE_HEADER_REGEX.replace(noKv) { "${it.groupValues[1]}: [REDACTED]" }
        return SPACE_CRED_REGEX.replace(noCookieHeader) { "${it.groupValues[1]} [REDACTED]" }
    }
}
