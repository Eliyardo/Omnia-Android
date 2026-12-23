package com.eliyardo.omnia.dns

import java.io.ByteArrayOutputStream
import java.net.InetAddress
import java.security.SecureRandom
import java.util.Locale

/**
 * Pure-Kotlin RFC 1035 DNS wire-format encoder and safe bounded decoder.
 */
object DnsWireCodec {
    const val TYPE_A = 1
    const val TYPE_CNAME = 5
    const val TYPE_AAAA = 28
    private const val CLASS_IN = 1
    private const val HEADER_SIZE = 12
    private const val MAX_COMPRESSION_JUMPS = 16

    private val random = SecureRandom()

    data class ParsedQuestion(
        val domain: String,
        val qtype: Int,
        val qclass: Int,
        val txId: Int
    )

    data class ParsedResponse(
        val txId: Int,
        val rcode: Int,
        val truncated: Boolean,
        val addresses: List<String>,
        val minTtlSeconds: Int
    )

    fun nextTxId(): Int = random.nextInt(0x10000)

    fun buildQuery(domain: String, qtype: Int = TYPE_A, txId: Int = nextTxId()): ByteArray {
        val clean = domain.trim().trimEnd('.')
        require(clean.isNotEmpty() && clean.length <= 253) { "Invalid domain name" }

        val out = ByteArrayOutputStream(64)
        // Header (12 bytes)
        out.write((txId shr 8) and 0xFF)
        out.write(txId and 0xFF)
        out.write(0x01) // Flags: RD=1 (recursion desired)
        out.write(0x00)
        out.write(0x00); out.write(0x01) // QDCOUNT = 1
        out.write(0x00); out.write(0x00) // ANCOUNT = 0
        out.write(0x00); out.write(0x00) // NSCOUNT = 0
        out.write(0x00); out.write(0x00) // ARCOUNT = 0

        // QNAME labels
        for (label in clean.split('.')) {
            require(label.all { it.code in 0x21..0x7E }) { "DNS label must be printable ASCII" }
            val bytes = label.toByteArray(Charsets.US_ASCII)
            require(bytes.isNotEmpty() && bytes.size <= 63) { "Invalid DNS label length" }
            out.write(bytes.size)
            out.write(bytes)
        }
        out.write(0x00) // Root terminator

        // QTYPE & QCLASS
        out.write((qtype shr 8) and 0xFF)
        out.write(qtype and 0xFF)
        out.write((CLASS_IN shr 8) and 0xFF)
        out.write(CLASS_IN and 0xFF)

        return out.toByteArray()
    }

    fun parseQuestion(wire: ByteArray): ParsedQuestion? {
        if (wire.size < HEADER_SIZE + 5) return null
        val txId = readU16(wire, 0)
        val qdCount = readU16(wire, 4)
        if (qdCount < 1) return null

        val (domain, nextOffset) = readName(wire, HEADER_SIZE) ?: return null
        if (nextOffset + 4 > wire.size) return null
        val qtype = readU16(wire, nextOffset)
        val qclass = readU16(wire, nextOffset + 2)
        return ParsedQuestion(domain, qtype, qclass, txId)
    }

    fun parseResponse(
        wire: ByteArray,
        expectedTxId: Int? = null,
        expectedDomain: String? = null,
        expectedQtype: Int? = null,
        expectedQclass: Int? = null
    ): ParsedResponse? {
        if (wire.size < HEADER_SIZE) return null

        val txId = readU16(wire, 0)
        if (expectedTxId != null && txId != expectedTxId) return null

        val flags = readU16(wire, 2)
        val isResponse = (flags and 0x8000) != 0
        val opcode = (flags and 0x7800) shr 11
        if (!isResponse || opcode != 0) return null

        val truncated = (flags and 0x0200) != 0
        val rcode = flags and 0x000F
        val qdCount = readU16(wire, 4)
        val anCount = readU16(wire, 6)

        var offset = HEADER_SIZE
        // Parse/skip questions and validate against expected query when provided
        if ((expectedDomain != null || expectedQtype != null || expectedQclass != null) && qdCount != 1) {
            return null
        }
        for (i in 0 until qdCount) {
            val (qDomain, afterName) = readName(wire, offset) ?: return null
            if (afterName + 4 > wire.size) return null
            val qtype = readU16(wire, afterName)
            val qclass = readU16(wire, afterName + 2)
            if (expectedDomain != null && !qDomain.trimEnd('.').equals(expectedDomain.trimEnd('.'), ignoreCase = true)) {
                return null
            }
            if (expectedQtype != null && qtype != expectedQtype) return null
            if (expectedQclass != null && qclass != expectedQclass) return null
            offset = afterName + 4 // QTYPE + QCLASS
        }

        val addresses = mutableListOf<String>()
        var minTtl = Int.MAX_VALUE

        for (i in 0 until anCount) {
            offset = skipName(wire, offset) ?: return null
            if (offset + 10 > wire.size) return null

            val rtype = readU16(wire, offset)
            val rclass = readU16(wire, offset + 2)
            val ttl = readU32(wire, offset + 4).coerceAtLeast(0L).coerceAtMost(Int.MAX_VALUE.toLong()).toInt()
            val rdLength = readU16(wire, offset + 8)
            offset += 10

            if (offset + rdLength > wire.size) return null

            if (rclass == CLASS_IN && rtype == TYPE_CNAME && ttl < minTtl) {
                minTtl = ttl
            }
            val typeAllowed = when (expectedQtype) {
                TYPE_A -> rtype == TYPE_A && rdLength == 4
                TYPE_AAAA -> rtype == TYPE_AAAA && rdLength == 16
                else -> (rtype == TYPE_A && rdLength == 4) || (rtype == TYPE_AAAA && rdLength == 16)
            }
            if (rclass == CLASS_IN && typeAllowed) {
                val ipBytes = wire.copyOfRange(offset, offset + rdLength)
                val ipStr = try {
                    InetAddress.getByAddress(ipBytes).hostAddress
                } catch (_: Exception) {
                    null
                }
                if (ipStr != null) {
                    addresses.add(ipStr)
                    if (ttl < minTtl) minTtl = ttl
                }
            }
            offset += rdLength
        }

        return ParsedResponse(
            txId = txId,
            rcode = rcode,
            truncated = truncated,
            addresses = addresses,
            minTtlSeconds = if (minTtl == Int.MAX_VALUE) 60 else minTtl
        )
    }

    fun rewriteTransactionId(wire: ByteArray, txId: Int): ByteArray {
        if (wire.size < 2) return wire
        val copy = wire.copyOf()
        copy[0] = ((txId shr 8) and 0xFF).toByte()
        copy[1] = (txId and 0xFF).toByte()
        return copy
    }

    private fun readU16(buf: ByteArray, offset: Int): Int =
        ((buf[offset].toInt() and 0xFF) shl 8) or (buf[offset + 1].toInt() and 0xFF)

    private fun readU32(buf: ByteArray, offset: Int): Long =
        ((buf[offset].toLong() and 0xFF) shl 24) or
            ((buf[offset + 1].toLong() and 0xFF) shl 16) or
            ((buf[offset + 2].toLong() and 0xFF) shl 8) or
            (buf[offset + 3].toLong() and 0xFF)

    private fun skipName(buf: ByteArray, startOffset: Int): Int? {
        var offset = startOffset
        var jumps = 0
        while (offset < buf.size) {
            val len = buf[offset].toInt() and 0xFF
            if (len == 0) return offset + 1
            if ((len and 0xC0) == 0xC0) {
                if (offset + 1 >= buf.size) return null
                val ptr = ((len and 0x3F) shl 8) or (buf[offset + 1].toInt() and 0xFF)
                if (ptr < HEADER_SIZE || ptr >= offset) return null
                return offset + 2
            }
            if ((len and 0xC0) != 0) return null // Reserved label type
            offset += 1 + len
            if (++jumps > 128) return null
        }
        return null
    }

    private fun readName(buf: ByteArray, startOffset: Int): Pair<String, Int>? {
        val labels = mutableListOf<String>()
        var expandedLen = 0
        var offset = startOffset
        var nextOffset = -1
        var jumps = 0
        while (offset < buf.size) {
            val len = buf[offset].toInt() and 0xFF
            if (len == 0) {
                if (nextOffset < 0) nextOffset = offset + 1
                return Pair(labels.joinToString("."), nextOffset)
            }
            if ((len and 0xC0) == 0xC0) {
                if (offset + 1 >= buf.size) return null
                val ptr = ((len and 0x3F) shl 8) or (buf[offset + 1].toInt() and 0xFF)
                // RFC 1035 compression pointers must refer backward to a prior message body offset
                if (ptr < HEADER_SIZE || ptr >= offset) return null
                if (nextOffset < 0) nextOffset = offset + 2
                offset = ptr
                if (++jumps > MAX_COMPRESSION_JUMPS) return null
                continue
            }
            if ((len and 0xC0) != 0) return null
            offset += 1
            if (offset + len > buf.size) return null
            expandedLen += len + 1
            if (expandedLen > 255) return null
            labels.add(String(buf, offset, len, Charsets.US_ASCII))
            offset += len
        }
        return null
    }
}
