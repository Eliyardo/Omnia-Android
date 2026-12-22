package com.eliyardo.omnia.proxy

import kotlinx.coroutines.channels.Channel
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

/**
 * Byte-bounded async queue for proxying lwIP TCP segments to the local socket.
 *
 * Bounding by total queued bytes (instead of a fixed chunk count) prevents bursts of small
 * TCP segments (< 730 B) from tripping backpressure aborts before lwIP's 93,440 B receive
 * window fills under deferred `tcp_recved()` flow control.
 */
class RelayByteQueue(val maxBytes: Long = DEFAULT_MAX_BYTES) {
    companion object {
        const val DEFAULT_MAX_BYTES: Long = 512L * 1024L // 512 KB (~5.6x lwIP TCP_WND)
    }

    private val channel = Channel<ByteArray>(Channel.UNLIMITED)
    private val queuedBytes = AtomicLong(0L)
    private val closed = AtomicBoolean(false)

    val currentBytes: Long get() = queuedBytes.get()

    /**
     * Enqueues [data] if the queue is open and adding [data.size] stays within [maxBytes].
     */
    fun trySend(data: ByteArray): Boolean {
        if (closed.get()) return false
        val len = data.size.toLong()
        while (true) {
            val cur = queuedBytes.get()
            if (cur > maxBytes - len) {
                return false
            }
            if (queuedBytes.compareAndSet(cur, cur + len)) {
                break
            }
        }
        val sent = channel.trySend(data)
        if (sent.isFailure) {
            queuedBytes.addAndGet(-len)
            return false
        }
        return true
    }

    /**
     * Iterates over all enqueued chunks until the queue is closed and drained,
     * decrementing [currentBytes] as each chunk is consumed.
     */
    suspend fun consumeEach(block: suspend (ByteArray) -> Unit) {
        for (chunk in channel) {
            queuedBytes.addAndGet(-chunk.size.toLong())
            block(chunk)
        }
    }

    /**
     * Marks the queue closed; callers can still drain any previously queued chunks.
     */
    fun close() {
        if (closed.compareAndSet(false, true)) {
            channel.close()
        }
    }

    /**
     * Closes the queue and discards all pending chunks, resetting [currentBytes] to 0.
     */
    fun closeAndDrain() {
        close()
        while (true) {
            val item = channel.tryReceive().getOrNull() ?: break
            queuedBytes.addAndGet(-item.size.toLong())
        }
    }
}
