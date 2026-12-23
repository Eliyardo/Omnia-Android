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

    sealed class LoadResult {
        data class Found(val credentials: SavedCredentials) : LoadResult()
        data object Empty : LoadResult()
        data class DecryptError(val message: String) : LoadResult()
    }

    private val prefs = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    private fun userKey(profileId: String) = "u_$profileId"
    private fun passKey(profileId: String) = "p_$profileId"
    private fun keyPassKey(profileId: String) = "k_$profileId"
    private fun slotAad(profileId: String, slot: String): ByteArray =
        "cred:$profileId:$slot".toByteArray(Charsets.UTF_8)

    fun save(
        profileId: String,
        username: String? = null,
        password: String? = null,
        privateKeyPassword: String? = null
    ): Boolean {
        return try {
            val editor = prefs.edit()
            if (username != null) {
                editor.putString(
                    userKey(profileId),
                    if (username.isNotBlank()) KeystoreHelper.encrypt(username.trim(), aad = slotAad(profileId, "u")) else ""
                )
            }
            if (password != null) {
                editor.putString(
                    passKey(profileId),
                    if (password.isNotEmpty()) KeystoreHelper.encrypt(password, aad = slotAad(profileId, "p")) else ""
                )
            }
            if (privateKeyPassword != null) {
                editor.putString(
                    keyPassKey(profileId),
                    if (privateKeyPassword.isNotEmpty()) KeystoreHelper.encrypt(privateKeyPassword, aad = slotAad(profileId, "k")) else ""
                )
            }
            editor.apply()
            true
        } catch (e: Exception) {
            Log.e(TAG, "Failed to encrypt/save credentials in Keystore", e)
            false
        }
    }

    fun loadWithResult(profileId: String): LoadResult {
        val uRaw = prefs.getString(userKey(profileId), null)
        val pRaw = prefs.getString(passKey(profileId), null)
        val kRaw = prefs.getString(keyPassKey(profileId), null)
        if (uRaw == null && pRaw == null && kRaw == null) return LoadResult.Empty

        val (u, uErr, uLegacy) = decryptField(uRaw, profileId, "u", "username")
        val (p, pErr, pLegacy) = decryptField(pRaw, profileId, "p", "password")
        val (k, kErr, kLegacy) = decryptField(kRaw, profileId, "k", "key passphrase")

        val firstErr = uErr ?: pErr ?: kErr
        if (firstErr != null) {
            return LoadResult.DecryptError(firstErr)
        }

        // Transparently migrate legacy aad=null entries to domain-bound AAD ciphertexts
        if (uLegacy || pLegacy || kLegacy) {
            save(
                profileId = profileId,
                username = if (uLegacy) u else null,
                password = if (pLegacy) p else null,
                privateKeyPassword = if (kLegacy) k else null
            )
        }

        val creds = SavedCredentials(username = u, password = p, privateKeyPassword = k)
        return if (creds.isEmpty) LoadResult.Empty else LoadResult.Found(creds)
    }

    fun load(profileId: String): SavedCredentials? = when (val res = loadWithResult(profileId)) {
        is LoadResult.Found -> res.credentials
        else -> null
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

    private fun decryptField(raw: String?, profileId: String, slot: String, label: String): Triple<String, String?, Boolean> {
        if (raw.isNullOrEmpty()) return Triple("", null, false)
        val (res, usedLegacy) = KeystoreHelper.decryptWithResultAndLegacyFallback(raw, slotAad(profileId, slot))
        return when (res) {
            is KeystoreHelper.DecryptionResult.Success -> Triple(res.decryptedText, null, usedLegacy)
            is KeystoreHelper.DecryptionResult.Empty -> Triple("", null, false)
            is KeystoreHelper.DecryptionResult.TagMismatch -> {
                Log.w(TAG, "Failed to decrypt saved $label: ${res.message}")
                Triple("", "Saved $label failed integrity check", false)
            }
            is KeystoreHelper.DecryptionResult.KeyInvalidated -> {
                Log.w(TAG, "Saved $label key invalidated: ${res.message}")
                Triple("", "Keystore key for saved $label was invalidated", false)
            }
            is KeystoreHelper.DecryptionResult.Failure -> {
                Log.w(TAG, "Failed to decrypt saved $label: ${res.message}")
                Triple("", "Failed to decrypt saved $label", false)
            }
        }
    }
}
