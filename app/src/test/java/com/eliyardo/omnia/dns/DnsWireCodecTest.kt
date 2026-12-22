package com.eliyardo.omnia.dns

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream

class DnsWireCodecTest {

    @Test
    fun buildAndParseQuestion_roundTrip() {
        val wire = DnsWireCodec.buildQuery("example.com", DnsWireCodec.TYPE_A, txId = 0x1234)
        val q = DnsWireCodec.parseQuestion(wire)
        assertNotNull(q)
        assertEquals(0x1234, q!!.txId)
        assertEquals("example.com", q.domain)
        assertEquals(DnsWireCodec.TYPE_A, q.qtype)
        assertEquals(1, q.qclass)
    }

    @Test
    fun parseResponse_decodesCompressedARecordAndTtl() {
        val query = DnsWireCodec.buildQuery("example.com", DnsWireCodec.TYPE_A, txId = 0xABCD)
        val out = ByteArrayOutputStream()
        out.write(query)
        val resp = out.toByteArray()
        // Set QR=1, RA=1 (0x8180) and ANCOUNT=1
        resp[2] = 0x81.toByte()
        resp[3] = 0x80.toByte()
        resp[6] = 0x00
        resp[7] = 0x01

        val answer = ByteArrayOutputStream()
        answer.write(resp)
        // Compressed pointer to offset 12 (0xC00C)
        answer.write(0xC0); answer.write(0x0C)
        // TYPE A (1), CLASS IN (1)
        answer.write(0x00); answer.write(0x01)
        answer.write(0x00); answer.write(0x01)
        // TTL = 300s (0x0000012C)
        answer.write(0x00); answer.write(0x00); answer.write(0x01); answer.write(0x2C)
        // RDLENGTH = 4, RDATA = 93.184.216.34
        answer.write(0x00); answer.write(0x04)
        answer.write(93); answer.write(184); answer.write(216); answer.write(34)

        val parsed = DnsWireCodec.parseResponse(answer.toByteArray(), expectedTxId = 0xABCD)
        assertNotNull(parsed)
        assertEquals(0, parsed!!.rcode)
        assertFalse(parsed.truncated)
        assertEquals(listOf("93.184.216.34"), parsed.addresses)
        assertEquals(300, parsed.minTtlSeconds)
    }

    @Test
    fun parseResponse_decodesCompressedAaaaRecord() {
        val query = DnsWireCodec.buildQuery("ipv6.example", DnsWireCodec.TYPE_AAAA, txId = 0x5678)
        val resp = query.copyOf()
        resp[2] = 0x81.toByte()
        resp[3] = 0x80.toByte()
        resp[6] = 0x00
        resp[7] = 0x01

        val ipv6Bytes = java.net.InetAddress.getByName("2606:2800:220:1:248:1893:25c8:1946").address
        val answer = ByteArrayOutputStream()
        answer.write(resp)
        answer.write(0xC0); answer.write(0x0C) // pointer to offset 12
        answer.write(0x00); answer.write(0x1C) // TYPE AAAA (28)
        answer.write(0x00); answer.write(0x01) // CLASS IN (1)
        answer.write(0x00); answer.write(0x00); answer.write(0x00); answer.write(0x3C) // TTL = 60s
        answer.write(0x00); answer.write(0x10) // RDLENGTH = 16
        answer.write(ipv6Bytes)

        val parsed = DnsWireCodec.parseResponse(answer.toByteArray(), expectedTxId = 0x5678)
        assertNotNull(parsed)
        assertEquals(listOf("2606:2800:220:1:248:1893:25c8:1946"), parsed!!.addresses)
        assertEquals(60, parsed.minTtlSeconds)
    }

    @Test
    fun parseResponse_detectsTruncatedFlagAndTxIdMismatch() {
        val query = DnsWireCodec.buildQuery("example.com", DnsWireCodec.TYPE_A, txId = 0x0042)
        query[2] = 0x83.toByte() // QR=1, TC=1, RD=1
        query[3] = 0x80.toByte()

        assertNull(DnsWireCodec.parseResponse(query, expectedTxId = 0x0099))
        val parsed = DnsWireCodec.parseResponse(query, expectedTxId = 0x0042)
        assertNotNull(parsed)
        assertTrue(parsed!!.truncated)
    }

    @Test
    fun parseQuestion_rejectsCompressionPointerLoop() {
        val loop = byteArrayOf(
            0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0xC0.toByte(), 0x0C, 0x00, 0x01, 0x00, 0x01
        )
        assertNull(DnsWireCodec.parseQuestion(loop))
    }

    @Test
    fun rewriteTransactionId_replacesFirstTwoBytes() {
        val query = DnsWireCodec.buildQuery("example.com", DnsWireCodec.TYPE_A, txId = 0x1111)
        val rewritten = DnsWireCodec.rewriteTransactionId(query, 0xBEEF)
        assertEquals(0xBE.toByte(), rewritten[0])
        assertEquals(0xEF.toByte(), rewritten[1])
    }

    @Test(expected = IllegalArgumentException::class)
    fun buildQuery_rejectsNonAsciiLabels() {
        DnsWireCodec.buildQuery("tést.example.com", DnsWireCodec.TYPE_A, txId = 1)
    }

    @Test
    fun parseQuestion_rejectsExpandedNameOver255Bytes() {
        val out = ByteArrayOutputStream()
        // Header (12 bytes)
        out.write(byteArrayOf(0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00))
        // Start with 60-byte label at offset 12, then jump backwards to itself? No, chain 5 x 55-byte labels via pointers
        val base = out.size()
        out.write(55); out.write(ByteArray(55) { 'a'.code.toByte() })
        out.write(0xC0); out.write(base) // Self-referential pointer that stays <= MAX_COMPRESSION_JUMPS before hitting >255B
        out.write(byteArrayOf(0x00, 0x01, 0x00, 0x01))
        assertNull(DnsWireCodec.parseQuestion(out.toByteArray()))
    }
}
