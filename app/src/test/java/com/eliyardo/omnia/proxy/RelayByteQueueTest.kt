package com.eliyardo.omnia.proxy

import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class RelayByteQueueTest {

    @Test
    fun smallSegments_exceedOldChunkLimitWithoutDropping() = runBlocking {
        // 1,000 chunks x 64 bytes = 64 KB (< 512 KB byte cap, far above old 128-chunk limit)
        val queue = RelayByteQueue()
        repeat(1000) {
            assertTrue("Chunk $it should fit under byte cap", queue.trySend(ByteArray(64) { 1 }))
        }
        assertEquals(64_000L, queue.currentBytes)
        queue.close()

        var consumedChunks = 0
        var consumedBytes = 0L
        queue.consumeEach { chunk ->
            consumedChunks++
            consumedBytes += chunk.size
        }
        assertEquals(1000, consumedChunks)
        assertEquals(64_000L, consumedBytes)
        assertEquals(0L, queue.currentBytes)
    }

    @Test
    fun byteCap_rejectsOverflowAndFreesAfterDrain() = runBlocking {
        val queue = RelayByteQueue(maxBytes = 1000L)
        assertTrue(queue.trySend(ByteArray(600)))
        assertFalse(queue.trySend(ByteArray(401))) // Would exceed 1000 B
        assertTrue(queue.trySend(ByteArray(400)))  // Exactly fills 1000 B
        assertFalse(queue.trySend(ByteArray(1)))
        assertEquals(1000L, queue.currentBytes)

        queue.closeAndDrain()
        assertEquals(0L, queue.currentBytes)
        assertFalse(queue.trySend(ByteArray(1))) // Closed rejects new offers
    }

    @Test
    fun oversizeSingleChunk_isRejectedCleanly() {
        val queue = RelayByteQueue(maxBytes = 512L)
        assertFalse(queue.trySend(ByteArray(1024)))
        assertEquals(0L, queue.currentBytes)
    }

    @Test
    fun concurrentClose_neverLeavesNegativeBytes() = runBlocking {
        repeat(20) {
            val queue = RelayByteQueue(maxBytes = 10_000L)
            val start = java.util.concurrent.CountDownLatch(1)
            val producers = (0 until 4).map {
                Thread {
                    start.await()
                    repeat(100) {
                        queue.trySend(ByteArray(100))
                    }
                }
            }
            val closer = Thread {
                start.await()
                Thread.yield()
                queue.closeAndDrain()
            }
            producers.forEach { it.start() }
            closer.start()
            start.countDown()
            producers.forEach { it.join() }
            closer.join()
            // Drain once more after all producers joined to account for in-flight trySend calls
            queue.closeAndDrain()
            assertEquals(0L, queue.currentBytes)
            assertFalse(queue.trySend(ByteArray(1)))
        }
    }
}
