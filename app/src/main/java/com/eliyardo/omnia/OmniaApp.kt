package com.eliyardo.omnia

import android.app.Application
import android.app.NotificationChannel
import android.app.NotificationManager
import android.os.Build
import android.util.Log
import java.io.File
import java.io.PrintWriter
import java.io.StringWriter

class OmniaApp : Application() {
    
    companion object {
        private const val TAG = "OmniaApp"
        const val NOTIFICATION_CHANNEL_ID = "omnia_service"
        const val CRASH_LOG_FILE = "last_crash.txt"
        const val MAX_CRASH_LOG_BYTES = 32768 // 32 KB cap to prevent unbounded file growth

        fun writeCrashLog(context: android.content.Context, log: String) {
            try {
                val crashFile = File(context.filesDir, CRASH_LOG_FILE)
                val sanitized = com.eliyardo.omnia.tunnel.TunnelLogBuffer.sanitizeMultiline(log)
                val bytes = sanitized.toByteArray(Charsets.UTF_8)
                val capped = if (bytes.size > MAX_CRASH_LOG_BYTES) {
                    var end = MAX_CRASH_LOG_BYTES
                    while (end > 0 && (bytes[end].toInt() and 0xC0) == 0x80) end--
                    String(bytes, 0, end, Charsets.UTF_8)
                } else {
                    sanitized
                }
                crashFile.writeText(capped, Charsets.UTF_8)
            } catch (e: Exception) {
                Log.e(TAG, "Failed writing crash log", e)
            }
        }
    }
    
    override fun onCreate() {
        super.onCreate()
        setupCrashHandler()
        createNotificationChannel()
    }

    private fun setupCrashHandler() {
        val defaultHandler = Thread.getDefaultUncaughtExceptionHandler()
        Thread.setDefaultUncaughtExceptionHandler { thread, throwable ->
            try {
                val sw = StringWriter()
                val pw = PrintWriter(sw)
                throwable.printStackTrace(pw)
                val stackTrace = sw.toString()

                val sanitizedTrace = com.eliyardo.omnia.tunnel.TunnelLogBuffer.sanitizeMultiline(stackTrace)
                val sanitizedMsg = com.eliyardo.omnia.tunnel.TunnelLogBuffer.sanitize(throwable.message.orEmpty())
                Log.e(TAG, "FATAL CRASH on thread ${thread.name}: $sanitizedTrace")

                val logContent = "Thread: ${thread.name}\nTime: ${System.currentTimeMillis()}\nError: $sanitizedMsg\n\n$sanitizedTrace"
                writeCrashLog(this@OmniaApp, logContent)
            } catch (e: Exception) {
                Log.e(TAG, "Failed to save crash log", e)
            } finally {
                if (defaultHandler != null) {
                    defaultHandler.uncaughtException(thread, throwable)
                } else {
                    android.os.Process.killProcess(android.os.Process.myPid())
                }
            }
        }
    }
    
    private fun createNotificationChannel() {
        val channel = NotificationChannel(
            NOTIFICATION_CHANNEL_ID,
            getString(R.string.notification_channel_name),
            NotificationManager.IMPORTANCE_LOW
        ).apply {
            description = getString(R.string.notification_channel_description)
            setShowBadge(false)
        }
        val notificationManager = getSystemService(NotificationManager::class.java)
        notificationManager?.createNotificationChannel(channel)
    }
}
