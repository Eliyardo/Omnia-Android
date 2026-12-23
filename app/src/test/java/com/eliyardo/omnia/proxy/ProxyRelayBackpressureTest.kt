package com.eliyardo.omnia.proxy

import com.eliyardo.omnia.tunnel.TunnelEngine
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.net.Socket
import java.net.SocketTimeoutException
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

class ProxyRelayBackpressureTest {

    private fun newServer(): Socks5Server = Socks5Server(tunnelEngine = TunnelEngine(), authRequired = false)

    @Test
    fun relayStreams_handles50MbUploadWithPartialWritesAndBackpressureSignals() = runBlocking {
        val totalBytes = 50 * 1024 * 1024
        val server = newServer()
        val dataQueue = RelayByteQueue()
        val closed = AtomicBoolean(false)
        val sendReady = Channel<Unit>(Channel.CONFLATED)
        val shutdownWriteCount = AtomicInteger(0)
        val receivedBytes = AtomicInteger(0)
        val expectedSum = (0 until totalBytes).fold(0L) { acc, i -> acc + (i % 251) }
        var actualSum = 0L
        var mismatchIndex = -1
        val sendCalls = AtomicInteger(0)
        val backpressurePauses = AtomicInteger(0)
        val scheduler: ScheduledExecutorService = Executors.newSingleThreadScheduledExecutor()

        val clientInput = object : InputStream() {
            private var pos = 0
            override fun read(): Int {
                if (pos >= totalBytes) return -1
                return pos++ % 251
            }

            override fun read(b: ByteArray, off: Int, len: Int): Int {
                if (pos >= totalBytes) return -1
                val count = minOf(len, totalBytes - pos)
                for (i in 0 until count) {
                    b[off + i] = ((pos + i) % 251).toByte()
                }
                pos += count
                return count
            }
        }
        val clientOutput = ByteArrayOutputStream()

        try {
            server.relayStreams(
                clientInput = clientInput,
                clientOutput = clientOutput,
                dataQueue = dataQueue,
                connectionClosed = closed,
                sendReadySignal = sendReady,
                isActiveServer = { true },
                idleTimeoutMs = 10_000L,
                sendFn = { buf, off, len ->
                    val call = sendCalls.incrementAndGet()
                    // Periodically simulate full lwIP send buffer (0) and wake via sendReadySignal
                    if (call % 500 == 0) {
                        backpressurePauses.incrementAndGet()
                        scheduler.schedule({ sendReady.trySend(Unit) }, 1, TimeUnit.MILLISECONDS)
                        0
                    } else {
                        val accept = minOf(len, 16 * 1024)
                        val startIdx = receivedBytes.get()
                        for (i in 0 until accept) {
                            val actualByte = buf[off + i].toInt() and 0xFF
                            val expectedByte = (startIdx + i) % 251
                            if (mismatchIndex == -1 && actualByte != expectedByte) {
                                mismatchIndex = startIdx + i
                            }
                            actualSum += actualByte
                        }
                        receivedBytes.addAndGet(accept)
                        accept
                    }
                },
                shutdownWriteFn = {
                    shutdownWriteCount.incrementAndGet()
                    // Once upload finishes cleanly and half-closes, server sends final reply then FIN
                    dataQueue.trySend("OK".toByteArray(Charsets.US_ASCII))
                    dataQueue.close()
                },
                ackFn = {},
                abortCloseFn = { closed.set(true); dataQueue.closeAndDrain() },
                closeSocketFn = {},
                dispatcher = Dispatchers.IO
            )
        } finally {
            scheduler.shutdownNow()
            sendReady.close()
            server.stop()
        }

        assertEquals("Byte integrity mismatch at index $mismatchIndex", -1, mismatchIndex)
        assertEquals("All 50 MB must be delivered", totalBytes, receivedBytes.get())
        assertEquals("Checksum mismatch", expectedSum, actualSum)
        assertTrue("Expected real backpressure pauses to occur", backpressurePauses.get() > 0)
        assertEquals("Clean EOF must half-close TX exactly once", 1, shutdownWriteCount.get())
        assertArrayEquals("Server reply after half-close must arrive intact", "OK".toByteArray(Charsets.US_ASCII), clientOutput.toByteArray())
    }

    @Test
    fun relayStreams_survivesOneWayServerDownloadWhileClientReadTimesOut() = runBlocking {
        val server = newServer()
        val dataQueue = RelayByteQueue()
        val closed = AtomicBoolean(false)
        val sendReady = Channel<Unit>(Channel.CONFLATED)
        val clientOutput = ByteArrayOutputStream()
        val aborted = AtomicBoolean(false)
        val readTicks = AtomicInteger(0)

        val clientInput = object : InputStream() {
            override fun read(): Int = throw SocketTimeoutException("tick")
            override fun read(b: ByteArray, off: Int, len: Int): Int {
                readTicks.incrementAndGet()
                Thread.sleep(25)
                throw SocketTimeoutException("tick")
            }
        }

        val expectedBuilder = StringBuilder()
        val feeder = launch(Dispatchers.IO) {
            repeat(24) { i ->
                delay(25)
                val piece = "chunk$i-"
                expectedBuilder.append(piece)
                dataQueue.trySend(piece.toByteArray(Charsets.US_ASCII))
            }
            delay(25)
            dataQueue.close()
        }

        try {
            server.relayStreams(
                clientInput = clientInput,
                clientOutput = clientOutput,
                dataQueue = dataQueue,
                connectionClosed = closed,
                sendReadySignal = sendReady,
                isActiveServer = { true },
                idleTimeoutMs = 400L, // Shorter than total download duration (~625ms) with generous per-chunk margin
                sendFn = { _, _, len -> len },
                shutdownWriteFn = {},
                ackFn = {},
                abortCloseFn = { aborted.set(true); closed.set(true); dataQueue.closeAndDrain() },
                closeSocketFn = {},
                dispatcher = Dispatchers.IO
            )
            feeder.join()
        } finally {
            sendReady.close()
            server.stop()
        }

        assertTrue("Expected multiple client read timeout ticks", readTicks.get() >= 3)
        assertTrue("Active server->client download must NOT be aborted", !aborted.get())
        assertEquals(
            expectedBuilder.toString(),
            clientOutput.toString(Charsets.US_ASCII.name())
        )
    }

    @Test
    fun relayStreams_abortsWhenBothDirectionsIdlePastTimeout() = runBlocking {
        val server = newServer()
        val dataQueue = RelayByteQueue()
        val closed = AtomicBoolean(false)
        val sendReady = Channel<Unit>(Channel.CONFLATED)
        val aborted = AtomicBoolean(false)

        val clientInput = object : InputStream() {
            override fun read(): Int = throw SocketTimeoutException("idle")
            override fun read(b: ByteArray, off: Int, len: Int): Int {
                Thread.sleep(25)
                throw SocketTimeoutException("idle")
            }
        }

        try {
            server.relayStreams(
                clientInput = clientInput,
                clientOutput = ByteArrayOutputStream(),
                dataQueue = dataQueue,
                connectionClosed = closed,
                sendReadySignal = sendReady,
                isActiveServer = { true },
                idleTimeoutMs = 60L,
                sendFn = { _, _, len -> len },
                shutdownWriteFn = {},
                ackFn = {},
                abortCloseFn = { aborted.set(true); closed.set(true); dataQueue.closeAndDrain() },
                closeSocketFn = {},
                dispatcher = Dispatchers.IO
            )
        } finally {
            sendReady.close()
            server.stop()
        }

        assertTrue("Connection idle in both directions must abort", aborted.get())
        assertTrue("connectionClosed must be set after idle abort", closed.get())
    }

    @Test
    fun resolveTargetHost_rejectsIpv6LiteralsInRemoteDnsMode() = runBlocking {
        val probe = object : ProxyServerBase(
            tag = "TestProxy",
            tunnelEngine = TunnelEngine(),
            bindAddress = "127.0.0.1",
            port = 0,
            authRequired = false,
            authUsername = "",
            authPassword = "",
            remoteDns = true
        ) {
            override fun onConnectionLimitReached(clientSocket: Socket) {}
            override suspend fun handleClient(clientSocket: Socket) {}
            suspend fun resolve(host: String): String? = resolveTargetHost(host)
        }
        try {
            assertNull(probe.resolve("2001:db8::1"))
            assertNull(probe.resolve("::1"))
            assertEquals("1.1.1.1", probe.resolve("1.1.1.1"))
            assertEquals("example.com", probe.resolve("example.com"))
        } finally {
            probe.stop()
        }
    }

    @Test
    fun relayStreams_abortsWhenSendBackpressureStallsPastIdleTimeout() = runBlocking {
        val server = newServer()
        val dataQueue = RelayByteQueue()
        val closed = AtomicBoolean(false)
        val sendReady = Channel<Unit>(Channel.CONFLATED)
        val aborted = AtomicBoolean(false)

        val clientInput = object : InputStream() {
            private var sentFirst = false
            override fun read(): Int = -1
            override fun read(b: ByteArray, off: Int, len: Int): Int {
                if (sentFirst) return -1
                sentFirst = true
                b[off] = 42
                return 1
            }
        }

        try {
            server.relayStreams(
                clientInput = clientInput,
                clientOutput = ByteArrayOutputStream(),
                dataQueue = dataQueue,
                connectionClosed = closed,
                sendReadySignal = sendReady,
                isActiveServer = { true },
                idleTimeoutMs = 80L,
                sendFn = { _, _, _ -> 0 }, // Permanently full send buffer
                shutdownWriteFn = {},
                ackFn = {},
                abortCloseFn = { aborted.set(true); closed.set(true); dataQueue.closeAndDrain() },
                closeSocketFn = {},
                dispatcher = Dispatchers.IO
            )
        } finally {
            sendReady.close()
            server.stop()
        }

        assertTrue("Stalled send backpressure must abort after idle timeout", aborted.get())
        assertTrue(closed.get())
    }
}
