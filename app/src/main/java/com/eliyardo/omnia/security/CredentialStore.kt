package com.eliyardo.omnia.security

import android.content.Context
import android.util.Log

/**
 * Per-profile credential store encrypted via Android Keystore AES-256-GCM.
 * Keeps saved username, password, and private-key passphrase separate from the raw .ovpn file.
 */
class CredentialStore(context: Context) {

    data class SavedCredentials(
        val username: String = "",
        val password: String = "",
        val privateKeyPassword: String = ""
    ) {
        val hasUserPass: Boolean get() = username.isNotBlank() && password.isNotEmpty()
        val hasKeyPass: Boolean get() = privateKeyPassword.isNotEmpty()
        val isEmpty: Boolean get() = username.isBlank() && password.isEmpty() && privateKeyPassword.isEmpty()
    }

    companion object {
        private const val TAG = "CredentialStore"
        private const val PREFS_NAME = "omnia_saved_creds"

        @Volatile
        private var instance: CredentialStore? = null

        fun getInstance(context: Context): CredentialStore {
            return instance ?: synchronized(this) {
                instance ?: CredentialStore(context.applicationContext).also { instance = it }
            }
        }
    }

    private val prefs = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    private fun userKey(profileId: String) = "u_$profileId"
    private fun passKey(profileId: String) = "p_$profileId"
    private fun keyPassKey(profileId: String) = "k_$profileId"

    fun save(
        profileId: String,
        username: String? = null,
        password: String? = null,
        privateKeyPassword: String? = null
    ): Boolean {
        return try {
            val editor = prefs.edit()
            if (username != null) {
                editor.putString(userKey(profileId), if (username.isNotBlank()) KeystoreHelper.encrypt(username.trim()) else "")
            }
            if (password != null) {
                editor.putString(passKey(profileId), if (password.isNotEmpty()) KeystoreHelper.encrypt(password) else "")
            }
            if (privateKeyPassword != null) {
                editor.putString(keyPassKey(profileId), if (privateKeyPassword.isNotEmpty()) KeystoreHelper.encrypt(privateKeyPassword) else "")
            }
            editor.apply()
            true
        } catch (e: Exception) {
            Log.e(TAG, "Failed to encrypt/save credentials in Keystore", e)
            false
        }
    }

    fun load(profileId: String): SavedCredentials? {
        val uRaw = prefs.getString(userKey(profileId), null)
        val pRaw = prefs.getString(passKey(profileId), null)
        val kRaw = prefs.getString(keyPassKey(profileId), null)
        if (uRaw == null && pRaw == null && kRaw == null) return null

        val u = decryptField(uRaw, "username")
        val p = decryptField(pRaw, "password")
        val k = decryptField(kRaw, "key passphrase")

        val creds = SavedCredentials(username = u, password = p, privateKeyPassword = k)
        return if (creds.isEmpty) null else creds
    }

    fun hasCredentials(profileId: String): Boolean = load(profileId) != null

    /** Fast existence check without running Keystore decryption on the caller thread. */
    fun hasAnySavedEntry(profileId: String): Boolean {
        return !prefs.getString(userKey(profileId), null).isNullOrEmpty() ||
            !prefs.getString(passKey(profileId), null).isNullOrEmpty() ||
            !prefs.getString(keyPassKey(profileId), null).isNullOrEmpty()
    }

    fun clear(profileId: String) {
        prefs.edit()
            .remove(userKey(profileId))
            .remove(passKey(profileId))
            .remove(keyPassKey(profileId))
            .apply()
    }

    private fun decryptField(raw: String?, label: String): String {
        if (raw.isNullOrEmpty()) return ""
        return when (val res = KeystoreHelper.decryptWithResult(raw)) {
            is KeystoreHelper.DecryptionResult.Success -> res.decryptedText
            is KeystoreHelper.DecryptionResult.Empty -> ""
            is KeystoreHelper.DecryptionResult.TagMismatch -> {
                Log.w(TAG, "Failed to decrypt saved $label: ${res.message}")
                ""
            }
            is KeystoreHelper.DecryptionResult.KeyInvalidated -> {
                Log.w(TAG, "Saved $label key invalidated: ${res.message}")
                ""
            }
            is KeystoreHelper.DecryptionResult.Failure -> {
                Log.w(TAG, "Failed to decrypt saved $label: ${res.message}")
                ""
            }
        }
    }
}
