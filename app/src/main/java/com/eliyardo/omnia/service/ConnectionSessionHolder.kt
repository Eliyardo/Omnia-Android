package com.eliyardo.omnia.service

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import java.util.concurrent.atomic.AtomicReference

/**
 * Temporary staging area for active connection credentials and profile payloads.
 *
 * This prevents:
 * 1. Intent logging by Android system server and dumpsys.
 * 2. android.os.TransactionTooLargeException from Binder buffer exhaustion on large .ovpn profiles.
 * 3. Residual credential retention in the Android system transaction record.
 */
object ConnectionSessionHolder {
    private const val SESSION_TTL_NS = 30_000_000_000L
    private const val SESSION_TTL_MS = 30_000L
    private val cleanupScope = CoroutineScope(Dispatchers.Default + SupervisorJob())
    @Volatile private var cleanupJob: Job? = null

    data class Session(
        val profileId: String,
        val profileContent: String? = null,
        val username: String? = null,
        val password: String? = null,
        val privateKeyPassword: String? = null,
        val challengeResponse: String? = null,
        val dynamicChallengeCookie: String? = null,
        val createdAtNanos: Long = System.nanoTime()
    )

    private val sessionRef = AtomicReference<Session?>(null)

    fun stageSession(
        profileId: String,
        profileContent: String? = null,
        username: String? = null,
        password: String? = null,
        privateKeyPassword: String? = null,
        challengeResponse: String? = null,
        dynamicChallengeCookie: String? = null
    ) {
        val session = Session(
            profileId = profileId,
            profileContent = profileContent,
            username = username,
            password = password,
            privateKeyPassword = privateKeyPassword,
            challengeResponse = challengeResponse,
            dynamicChallengeCookie = dynamicChallengeCookie
        )
        sessionRef.set(session)
        cleanupJob?.cancel()
        // Automatic cleanup after TTL using WeakReference so consumed secrets are not pinned on the heap
        val weakSession = java.lang.ref.WeakReference(session)
        cleanupJob = cleanupScope.launch {
            delay(SESSION_TTL_MS + 1000L)
            weakSession.get()?.let { expired ->
                sessionRef.compareAndSet(expired, null)
            }
        }
    }

    fun consumeSession(expectedProfileId: String?): Session? {
        val current = sessionRef.get() ?: return null
        if (System.nanoTime() - current.createdAtNanos > SESSION_TTL_NS) {
            sessionRef.compareAndSet(current, null)
            return null
        }
        if (expectedProfileId == null || current.profileId == expectedProfileId) {
            if (sessionRef.compareAndSet(current, null)) {
                cleanupJob?.cancel()
                cleanupJob = null
                return current
            }
        }
        return null
    }

    fun clear() {
        cleanupJob?.cancel()
        cleanupJob = null
        sessionRef.set(null)
    }
}
