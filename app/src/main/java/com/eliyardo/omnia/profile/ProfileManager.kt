package com.eliyardo.omnia.profile

import android.content.Context
import android.net.Uri
import android.util.Log
import com.eliyardo.omnia.security.KeystoreHelper
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.util.Locale

class ProfileManager(private val context: Context) {

    companion object {
        private const val TAG = "ProfileManager"
        private const val PROFILES_DIR = "profiles"
        private const val ACTIVE_PROFILE_FILE = "active_profile_id"
        private const val MAX_PROFILE_BYTES = 1024 * 1024 // 1 MB cap to prevent OOM
        private val AUTH_USER_PASS_TAG_REGEX = Regex("(?i)<\\s*/?\\s*auth-user-pass\\s*>")
        private val INLINE_OPEN_TAG_REGEX = Regex("^<\\s*([a-z0-9-]+)\\s*>$")
        private val INLINE_CLOSE_TAG_REGEX = Regex("^<\\s*/\\s*([a-z0-9-]+)\\s*>$")
        private val NON_AUTH_INLINE_TAGS = setOf(
            "ca", "cert", "key", "tls-auth", "tls-crypt", "tls-crypt-v2",
            "dh", "extra-certs", "pkcs12", "secret", "crl-verify", "http-proxy-user-pass"
        )
        private val WHITESPACE_REGEX = Regex("\\s+")
        private val VALID_HOST_REGEX = Regex("^[a-zA-Z0-9._:\\[\\]-]+$")
        private val VALID_PROTOCOLS = setOf("udp", "tcp", "udp4", "tcp4", "udp6", "tcp6", "udp-client", "tcp-client")

        @android.annotation.SuppressLint("StaticFieldLeak") // Holds applicationContext only
        @Volatile
        private var instance: ProfileManager? = null

        fun getInstance(context: Context): ProfileManager {
            return instance ?: synchronized(this) {
                instance ?: ProfileManager(context.applicationContext).also { instance = it }
            }
        }

        fun updateRawContent(
            original: String,
            host: String,
            port: Int,
            proto: String,
            username: String?,
            password: String?
        ): String {
            // Reject line breaks, whitespace in host, invalid port/proto, and inline block tags instead of silently mutating input
            if (host.contains('\r') || host.contains('\n')) {
                throw IllegalArgumentException("Server hostname cannot contain line breaks")
            }
            val safeHost = host.trim()
            if (safeHost.isNotBlank() && (safeHost.any { it.isWhitespace() } || !VALID_HOST_REGEX.matches(safeHost))) {
                throw IllegalArgumentException("Invalid server hostname or IP address")
            }
            if (safeHost.isNotBlank() && port !in 1..65535) {
                throw IllegalArgumentException("Port must be between 1 and 65535")
            }
            if (proto.contains('\r') || proto.contains('\n')) {
                throw IllegalArgumentException("Protocol cannot contain line breaks")
            }
            val safeProto = proto.trim().lowercase(Locale.ROOT)
            if (safeProto.isNotBlank() && safeProto !in VALID_PROTOCOLS) {
                throw IllegalArgumentException("Invalid protocol: $safeProto")
            }
            if (username != null && (username.contains('\r') || username.contains('\n'))) {
                throw IllegalArgumentException("Username cannot contain line breaks")
            }
            if (password != null && (password.contains('\r') || password.contains('\n'))) {
                throw IllegalArgumentException("Password cannot contain line breaks")
            }
            val safeUsername = username?.trim()
            val safePassword = password
            if (safeUsername != null && AUTH_USER_PASS_TAG_REGEX.containsMatchIn(safeUsername)) {
                throw IllegalArgumentException("Username cannot contain inline <auth-user-pass> tags")
            }
            if (safePassword != null && AUTH_USER_PASS_TAG_REGEX.containsMatchIn(safePassword)) {
                throw IllegalArgumentException("Password cannot contain inline <auth-user-pass> tags")
            }

            val lines = original.lines()
            var remoteUpdated = false
            var protoUpdated = false
            var hadStandaloneAuth = false
            var hadInlineAuth = false
            val preserveExistingAuth = safeUsername == null && safePassword == null
            val cleanedLines = mutableListOf<String>()

            var inNonAuthInlineTag: String? = null
            var i = 0
            while (i < lines.size) {
                val line = lines[i]
                val trimmed = line.trim()
                val lower = trimmed.lowercase(Locale.ROOT)

                // Preserve non-auth inline blocks (certificates, keys, etc.) verbatim without directive matching
                if (inNonAuthInlineTag != null) {
                    cleanedLines.add(line)
                    val closeMatch = INLINE_CLOSE_TAG_REGEX.matchEntire(lower)
                    if (closeMatch != null && closeMatch.groupValues[1] == inNonAuthInlineTag) {
                        inNonAuthInlineTag = null
                    }
                    i++
                    continue
                }

                val openMatch = INLINE_OPEN_TAG_REGEX.matchEntire(lower)
                if (openMatch != null) {
                    val tag = openMatch.groupValues[1]
                    if (tag in NON_AUTH_INLINE_TAGS) {
                        inNonAuthInlineTag = tag
                        cleanedLines.add(line)
                        i++
                        continue
                    }
                    if (tag == "auth-user-pass") {
                        hadInlineAuth = true
                        // Find closing tag for this specific block
                        var closeIdx = -1
                        for (j in i + 1 until lines.size) {
                            val closeCandidate = lines[j].trim().lowercase(Locale.ROOT)
                            val closeMatch = INLINE_CLOSE_TAG_REGEX.matchEntire(closeCandidate)
                            if (closeMatch != null && closeMatch.groupValues[1] == "auth-user-pass") {
                                closeIdx = j
                                break
                            }
                        }
                        if (closeIdx >= 0) {
                            if (preserveExistingAuth) {
                                for (j in i..closeIdx) cleanedLines.add(lines[j])
                            }
                            i = closeIdx + 1
                            continue
                        } else {
                            // Unclosed <auth-user-pass>: stop skipping before next tag or remote/proto directive
                            var endIdx = i + 1
                            while (endIdx < lines.size) {
                                val t = lines[endIdx].trim()
                                val firstToken = t.split(WHITESPACE_REGEX, limit = 2)[0]
                                    .lowercase(Locale.ROOT)
                                    .removePrefix("--")
                                if (t.startsWith("<") || firstToken == "remote" || firstToken == "proto") {
                                    break
                                }
                                endIdx++
                            }
                            if (preserveExistingAuth) {
                                for (j in i until endIdx) cleanedLines.add(lines[j])
                            }
                            i = endIdx
                            continue
                        }
                    }
                }

                // Skip stray closing auth-user-pass tag when not preserving an existing block
                val strayClose = INLINE_CLOSE_TAG_REGEX.matchEntire(lower)
                if (strayClose != null && strayClose.groupValues[1] == "auth-user-pass") {
                    i++
                    continue
                }

                if (trimmed.isEmpty() || trimmed.startsWith("#") || trimmed.startsWith(";") || trimmed.startsWith("<")) {
                    cleanedLines.add(line)
                    i++
                    continue
                }

                val tokens = trimmed.split(WHITESPACE_REGEX)
                val directive = tokens[0].lowercase(Locale.ROOT).removePrefix("--")

                // Update only the primary remote directive; preserve subsequent remotes for failover
                if (directive == "remote") {
                    if (!remoteUpdated && safeHost.isNotBlank()) {
                        val existingRemoteProto = tokens.getOrNull(3)?.lowercase(Locale.ROOT)
                            ?.takeIf { it.startsWith("udp") || it.startsWith("tcp") }
                        val remoteProtoSuffix = when {
                            safeProto.isNotBlank() && existingRemoteProto != null -> " $safeProto"
                            existingRemoteProto != null -> " $existingRemoteProto"
                            else -> ""
                        }
                        cleanedLines.add("remote $safeHost $port$remoteProtoSuffix")
                        remoteUpdated = true
                    } else {
                        cleanedLines.add(line)
                    }
                    i++
                    continue
                }

                // Update primary proto directive; preserve others
                if (directive == "proto") {
                    if (!protoUpdated && safeProto.isNotBlank()) {
                        cleanedLines.add("proto $safeProto")
                        protoUpdated = true
                    } else {
                        cleanedLines.add(line)
                    }
                    i++
                    continue
                }

                // Strip unsupported directives
                if (directive in OvpnParser.UNSUPPORTED_DIRECTIVES) {
                    i++
                    continue
                }

                // Handle standalone auth-user-pass (exact token match so other directives prefixed with auth-user-pass are preserved)
                if (directive == "auth-user-pass") {
                    hadStandaloneAuth = true
                    i++
                    continue
                }

                cleanedLines.add(line)
                i++
            }

            // If remote was not in the file, prepend it
            if (!remoteUpdated && safeHost.isNotBlank()) {
                cleanedLines.add(0, "remote $safeHost $port")
            }

            // If proto was not in the file, add it safely even when cleanedLines is empty
            if (!protoUpdated && safeProto.isNotBlank()) {
                cleanedLines.add(if (cleanedLines.isNotEmpty()) 1 else 0, "proto $safeProto")
            }

            // Add updated credentials if username provided; preserve standalone auth-user-pass when unchanged (null)
            if (!safeUsername.isNullOrBlank()) {
                cleanedLines.add("<auth-user-pass>")
                cleanedLines.add(safeUsername)
                cleanedLines.add(safePassword ?: "")
                cleanedLines.add("</auth-user-pass>")
            } else if (preserveExistingAuth && hadStandaloneAuth && !hadInlineAuth) {
                cleanedLines.add("auth-user-pass")
            }

            return cleanedLines.joinToString("\n")
        }
    }

    private val parser = OvpnParser()
    private val profilesDir = File(context.filesDir, PROFILES_DIR)
    private val profileMagic = byteArrayOf(0x4F, 0x4D, 0x4E, 0x49, 0x41, 0x5F, 0x45, 0x4E, 0x43, 0x01) // "OMNIA_ENC\u0001"

    private val _profiles = MutableStateFlow<List<OvpnProfile>>(emptyList())
    val profiles: StateFlow<List<OvpnProfile>> = _profiles.asStateFlow()

    private val _activeProfile = MutableStateFlow<OvpnProfile?>(null)
    val activeProfile: StateFlow<OvpnProfile?> = _activeProfile.asStateFlow()

    private val mutex = Mutex()
    private val loadedDeferred = CompletableDeferred<Unit>()

    init {
        profilesDir.mkdirs()
        CoroutineScope(Dispatchers.IO).launch {
            loadProfiles()
        }
    }

    suspend fun awaitLoaded() {
        loadedDeferred.await()
    }

    @Synchronized
    fun loadProfiles() {
        try {
            val loaded = mutableListOf<OvpnProfile>()
            val metaFiles = profilesDir.listFiles { _, name -> name.endsWith(".meta") } ?: emptyArray()

            for (metaFile in metaFiles) {
                try {
                    val id = metaFile.nameWithoutExtension
                    val contentFile = File(profilesDir, "$id.ovpn")
                    if (!contentFile.exists()) {
                        metaFile.delete()
                        continue
                    }

                    val metaLines = metaFile.readLines()
                    val name = metaLines.getOrNull(0) ?: "Unknown"
                    val importedAt = metaLines.getOrNull(1)?.toLongOrNull() ?: 0L

                    val content = readEncryptedProfile(id)

                    if (content != null) {
                        val result = parser.parse(content, name)
                        val profile = result.profile
                        if (profile != null) {
                            loaded.add(profile.copy(id = id, name = name, importedAt = importedAt))
                        } else {
                            Log.w(TAG, "Profile $id decrypted but failed parsing; surfacing as corrupted")
                            loaded.add(
                                OvpnProfile(
                                    id = id,
                                    name = name,
                                    rawContent = content,
                                    importedAt = importedAt,
                                    isCorrupted = true,
                                    decryptionError = result.errors.firstOrNull() ?: "Profile could not be parsed",
                                    errors = result.errors.ifEmpty { listOf("Parse failed") }
                                )
                            )
                        }
                    } else {
                        // Keystore key invalid or ciphertext corrupted: surface clearly in UI rather than dropping silently (M8)
                        Log.w(TAG, "Profile $id could not be decrypted with current Keystore key; surfacing as corrupted")
                        loaded.add(
                            OvpnProfile(
                                id = id,
                                name = name,
                                rawContent = "",
                                importedAt = importedAt,
                                isCorrupted = true,
                                decryptionError = "Profile cannot be decrypted with current Android Keystore key",
                                errors = listOf("Decryption failed")
                            )
                        )
                    }
                } catch (e: Exception) {
                    Log.e(TAG, "Failed to load profile: ${metaFile.name}", e)
                }
            }

            _profiles.value = loaded

            // Load active profile ID
            val activeIdFile = File(profilesDir, ACTIVE_PROFILE_FILE)
            if (activeIdFile.exists()) {
                val activeId = activeIdFile.readText().trim()
                _activeProfile.value = loaded.find { it.id == activeId } ?: loaded.firstOrNull { !it.isCorrupted }
            } else if (loaded.isNotEmpty()) {
                _activeProfile.value = loaded.firstOrNull { !it.isCorrupted }
            }
        } finally {
            if (!loadedDeferred.isCompleted) {
                loadedDeferred.complete(Unit)
            }
        }
    }

    /**
     * Import directly from in-memory content (prevents TOCTOU URI re-read gaps - M1)
     */
    suspend fun importProfileContent(
        content: String,
        fileName: String,
        forcedName: String? = null
    ): ProfileValidationResult = mutex.withLock {
        awaitLoaded()
        withContext(Dispatchers.IO) {
            val contentBytes = content.toByteArray(Charsets.UTF_8)
            if (contentBytes.size > MAX_PROFILE_BYTES) {
                return@withContext ProfileValidationResult(
                    null,
                    listOf("Profile exceeds the 1 MB safety limit. Import rejected."),
                    emptyList(),
                    emptyList()
                )
            }

            val targetName = forcedName ?: fileName
            val result = parser.parse(content, targetName)
            if (result.profile != null) {
                // Ensure unique name so we never silently overwrite an existing profile
                var uniqueName = result.profile.name
                val existingNames = _profiles.value.map { it.name }.toSet()
                var counter = 1
                while (uniqueName in existingNames) {
                    uniqueName = "${result.profile.name} ($counter)"
                    counter++
                }

                val savedProfile = result.profile.copy(name = uniqueName)
                saveProfile(savedProfile)

                val updatedProfiles = _profiles.value.toMutableList()
                updatedProfiles.add(savedProfile)
                _profiles.value = updatedProfiles

                // Only auto-activate if there is no active profile currently set
                if (_activeProfile.value == null) {
                    setActiveProfile(savedProfile.id)
                }

                return@withContext result.copy(profile = savedProfile)
            }

            result
        }
    }

    suspend fun importProfile(uri: Uri, forcedName: String? = null): ProfileValidationResult = withContext(Dispatchers.IO) {
        try {
            val contentResolver = context.contentResolver
            val inputStream = contentResolver.openInputStream(uri)
                ?: return@withContext ProfileValidationResult(
                    null, listOf("Cannot open file from URI: $uri"), emptyList(), emptyList()
                )

            // Read with strict 1 MB bound to prevent memory exhaustion
            val buffer = ByteArray(MAX_PROFILE_BYTES + 1)
            var totalRead = 0
            inputStream.use { stream ->
                while (totalRead < buffer.size) {
                    val bytesRead = stream.read(buffer, totalRead, buffer.size - totalRead)
                    if (bytesRead < 0) break
                    totalRead += bytesRead
                }
            }

            if (totalRead > MAX_PROFILE_BYTES) {
                return@withContext ProfileValidationResult(
                    null,
                    listOf("Profile exceeds the 1 MB safety limit. Import rejected."),
                    emptyList(),
                    emptyList()
                )
            }

            val content = String(buffer, 0, totalRead, Charsets.UTF_8)
            val fileName = forcedName ?: getFileName(uri)

            importProfileContent(content, fileName, forcedName)
        } catch (e: Exception) {
            Log.e(TAG, "Failed to import profile", e)
            ProfileValidationResult(
                null, listOf("Import failed: ${e.message}"), emptyList(), emptyList()
            )
        }
    }

    private fun writeFileAtomically(targetFile: File, bytes: ByteArray) {
        val stagingDir = File(profilesDir, ".staging")
        if (!stagingDir.exists()) {
            stagingDir.mkdirs()
        }
        val stagingFile = File(stagingDir, "${targetFile.name}.${System.nanoTime()}.tmp")
        try {
            FileOutputStream(stagingFile).use { output ->
                output.write(bytes)
                output.flush()
                try {
                    output.fd?.sync()
                } catch (_: Exception) {}
            }
            try {
                Files.move(
                    stagingFile.toPath(),
                    targetFile.toPath(),
                    StandardCopyOption.ATOMIC_MOVE,
                    StandardCopyOption.REPLACE_EXISTING
                )
            } catch (_: AtomicMoveNotSupportedException) {
                Files.move(
                    stagingFile.toPath(),
                    targetFile.toPath(),
                    StandardCopyOption.REPLACE_EXISTING
                )
            }
        } catch (e: Exception) {
            if (stagingFile.exists()) {
                try { stagingFile.delete() } catch (_: Exception) {}
            }
            throw e
        }
    }

    private fun saveProfile(profile: OvpnProfile) {
        // Save encrypted profile content at rest (fails closed)
        writeEncryptedProfile(profile.id, profile.rawContent)

        // Save metadata atomically (strip newlines so line-delimited .meta cannot be corrupted)
        val safeName = profile.name.replace("\r", "").replace("\n", " ").trim().ifEmpty { "Profile" }
        val metaFile = File(profilesDir, "${profile.id}.meta")
        writeFileAtomically(metaFile, "$safeName\n${profile.importedAt}".toByteArray(Charsets.UTF_8))
    }

    private fun writeEncryptedProfile(id: String, content: String) {
        val targetFile = File(profilesDir, "$id.ovpn")
        val stagingDir = File(profilesDir, ".staging")
        if (!stagingDir.exists()) {
            stagingDir.mkdirs()
        }
        val stagingFile = File(stagingDir, "$id.ovpn")
        if (stagingFile.exists()) {
            stagingFile.delete()
        }

        try {
            val plainBytes = content.toByteArray(Charsets.UTF_8)
            // Bind profile ID as AAD into AES-256-GCM ciphertext to prevent profile swapping attacks
            val aad = id.toByteArray(Charsets.UTF_8)
            val encryptedBytes = KeystoreHelper.encryptBytes(
                plainBytes = plainBytes,
                aad = aad,
                alias = KeystoreHelper.KEY_ALIAS_PROFILES
            )

            FileOutputStream(stagingFile).use { output ->
                output.write(profileMagic)
                output.write(encryptedBytes)
                output.flush()
                try {
                    output.fd?.sync()
                } catch (_: Exception) {}
            }

            // Atomic replace: if move succeeds, targetFile is updated atomically.
            // If encryption fails before this point, targetFile is NEVER touched (H8).
            Files.move(
                stagingFile.toPath(),
                targetFile.toPath(),
                StandardCopyOption.ATOMIC_MOVE,
                StandardCopyOption.REPLACE_EXISTING
            )
        } catch (e: Exception) {
            Log.e(TAG, "Encryption failed for profile $id. Preserving existing profile if present.", e)
            if (stagingFile.exists()) {
                try { stagingFile.delete() } catch (_: Exception) {}
            }
            throw IOException("Secure profile encryption failed; profile storage aborted", e)
        }
    }

    private fun readEncryptedProfile(id: String): String? {
        val file = File(profilesDir, "$id.ovpn")
        if (!file.exists()) return null

        return try {
            val fileLength = file.length()
            if (fileLength <= 0L || fileLength > MAX_PROFILE_BYTES + 4096L) {
                Log.w(TAG, "Profile $id file size out of safe bounds ($fileLength bytes)")
                return null
            }
            val fileBytes = file.readBytes()
            if (fileBytes.isEmpty()) return null

            val hasMagic = fileBytes.size >= profileMagic.size &&
                fileBytes.take(profileMagic.size).toByteArray().contentEquals(profileMagic)

            if (hasMagic) {
                val encrypted = fileBytes.copyOfRange(profileMagic.size, fileBytes.size)
                val aad = id.toByteArray(Charsets.UTF_8)
                when (val res = KeystoreHelper.decryptBytesWithResult(encrypted, aad, KeystoreHelper.KEY_ALIAS_PROFILES)) {
                    is KeystoreHelper.DecryptionBytesResult.Success -> {
                        String(res.decryptedBytes, Charsets.UTF_8)
                    }
                    is KeystoreHelper.DecryptionBytesResult.KeyInvalidated -> {
                        Log.e(TAG, "Keystore key for profiles was permanently invalidated")
                        null
                    }
                    is KeystoreHelper.DecryptionBytesResult.TagMismatch -> {
                        Log.w(TAG, "Integrity check failed (tag mismatch) for profile $id")
                        null
                    }
                    else -> {
                        Log.w(TAG, "Decryption failed for profile $id")
                        null
                    }
                }
            } else {
                // Check if file is plaintext (e.g. migration from legacy plain file or raw drop)
                val text = String(fileBytes, Charsets.UTF_8)
                if (text.startsWith("client") || text.startsWith("#") || text.startsWith("dev ") || text.startsWith("remote ")) {
                    // Transparently migrate to secure direct Keystore AES-256-GCM format
                    try {
                        writeEncryptedProfile(id, text)
                    } catch (e: Exception) {
                        Log.w(TAG, "Could not migrate plaintext profile $id to encrypted format", e)
                    }
                    text
                } else {
                    Log.w(TAG, "Unrecognized or legacy encrypted profile format for $id")
                    null
                }
            }
        } catch (e: Exception) {
            Log.e(TAG, "Failed reading profile $id", e)
            null
        }
    }

    fun getProfileContent(profileId: String): String? {
        return readEncryptedProfile(profileId)
    }

    private val activeProfileLock = Any()

    fun setActiveProfile(profileId: String) {
        synchronized(activeProfileLock) {
            val found = _profiles.value.find { it.id == profileId }
            _activeProfile.value = found
            val activeIdFile = File(profilesDir, ACTIVE_PROFILE_FILE)
            if (found != null) {
                writeFileAtomically(activeIdFile, profileId.toByteArray(Charsets.UTF_8))
            } else {
                if (activeIdFile.exists()) activeIdFile.delete()
            }
        }
    }

    suspend fun deleteProfile(profileId: String) = mutex.withLock {
        awaitLoaded()
        withContext(Dispatchers.IO) {
            try {
                val ovpnFile = File(profilesDir, "$profileId.ovpn")
                val tmpFile = File(profilesDir, "$profileId.tmp")
                val stagingFile = File(File(profilesDir, ".staging"), "$profileId.ovpn")
                val metaFile = File(profilesDir, "$profileId.meta")
                ovpnFile.delete()
                tmpFile.delete()
                stagingFile.delete()
                metaFile.delete()
                com.eliyardo.omnia.security.CredentialStore.getInstance(context).clear(profileId)
                Log.d(TAG, "Deleted profile $profileId files")
            } catch (e: Exception) {
                Log.e(TAG, "Failed deleting profile files from disk", e)
            }

            val updatedProfiles = _profiles.value.filter { it.id != profileId }
            _profiles.value = updatedProfiles

            synchronized(activeProfileLock) {
                if (_activeProfile.value?.id == profileId) {
                    val nextActive = updatedProfiles.firstOrNull { !it.isCorrupted }
                    _activeProfile.value = nextActive
                    val activeIdFile = File(profilesDir, ACTIVE_PROFILE_FILE)
                    if (nextActive != null) {
                        writeFileAtomically(activeIdFile, nextActive.id.toByteArray(Charsets.UTF_8))
                    } else {
                        if (activeIdFile.exists()) activeIdFile.delete()
                    }
                }
            }
        }
    }

    suspend fun updateProfile(
        id: String,
        newName: String,
        host: String,
        port: Int,
        proto: String,
        username: String?,
        password: String?
    ): Boolean = mutex.withLock {
        awaitLoaded()
        withContext(Dispatchers.IO) {
            val oldContent = readEncryptedProfile(id) ?: return@withContext false
            val newContent = try {
                updateRawContent(oldContent, host, port, proto, username, password)
            } catch (e: IllegalArgumentException) {
                Log.w(TAG, "Rejected invalid profile update: ${e.message}")
                return@withContext false
            }

            val parseResult = parser.parse(newContent, newName)
            val profile = parseResult.profile ?: run {
                Log.e(TAG, "Failed parsing updated profile: ${parseResult.errors}")
                return@withContext false
            }

            val existing = _profiles.value.find { it.id == id }
            val hostChanged = existing != null && !existing.remoteHost.equals(profile.remoteHost, ignoreCase = true)
            val safeName = newName.replace("\r", "").replace("\n", " ").trim().ifEmpty { existing?.name ?: "Profile" }
            val updatedProfile = profile.copy(
                id = id,
                name = safeName,
                importedAt = existing?.importedAt ?: System.currentTimeMillis()
            )
            try {
                saveProfile(updatedProfile)
            } catch (e: Exception) {
                Log.e(TAG, "Failed to save updated profile", e)
                return@withContext false
            }

            if (hostChanged) {
                // Never send credentials saved for a previous server host to a new host
                com.eliyardo.omnia.security.CredentialStore.getInstance(context).clear(id)
            }

            val updatedList = _profiles.value.map {
                if (it.id == id) updatedProfile else it
            }
            _profiles.value = updatedList

            if (_activeProfile.value?.id == id) {
                _activeProfile.value = updatedProfile
            }
            true
        }
    }

    fun updateRawContent(
        original: String,
        host: String,
        port: Int,
        proto: String,
        username: String?,
        password: String?
    ): String = Companion.updateRawContent(original, host, port, proto, username, password)

    private fun getFileName(uri: Uri): String {
        var name = "imported.ovpn"
        try {
            context.contentResolver.query(uri, null, null, null, null)?.use { cursor ->
                val nameIndex = cursor.getColumnIndex(android.provider.OpenableColumns.DISPLAY_NAME)
                if (nameIndex >= 0 && cursor.moveToFirst()) {
                    val displayName = cursor.getString(nameIndex)
                    if (!displayName.isNullOrBlank()) {
                        name = displayName
                    }
                }
            }
        } catch (_: Exception) {}
        return name
    }
}
