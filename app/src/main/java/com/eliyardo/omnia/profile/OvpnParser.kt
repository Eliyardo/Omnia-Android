package com.eliyardo.omnia.profile

import java.util.Locale

class OvpnParser {

    companion object {
        private val INLINE_TAGS = setOf(
            "ca", "cert", "key", "tls-auth", "tls-crypt", "tls-crypt-v2",
            "dh", "extra-certs", "pkcs12", "secret", "crl-verify", "http-proxy-user-pass",
            "auth-user-pass"
        )

        val UNSUPPORTED_DIRECTIVES = setOf(
            "up", "down", "ipchange", "route-up", "route-pre-down",
            "client-connect", "client-disconnect", "learn-address",
            "auth-user-pass-verify", "tls-verify", "script-security",
            "plugin", "socks-proxy", "socks-proxy-retry", "http-proxy",
            "http-proxy-user-pass", "iproute", "ifconfig-pool-persist",
            "config", "setenv", "setenv-safe", "management",
            "log", "log-append", "status", "writepid", "dns-updown",
            "tls-crypt-v2-verify"
        )

        private val IGNORED_FOR_PROXY_MODE = setOf(
            "redirect-gateway", "route", "route-ipv6",
            "ifconfig", "ifconfig-ipv6", "topology",
            "dhcp-option", "block-outside-dns"
        )
    }

    fun parse(content: String, fileName: String): ProfileValidationResult {
        val errors = mutableListOf<String>()
        val warnings = mutableListOf<String>()
        val unsupported = mutableListOf<String>()

        if (content.isBlank()) {
            return ProfileValidationResult(null, listOf("Profile is empty"), emptyList(), emptyList())
        }

        val lines = content.lines()
        val sanitizedLines = mutableListOf<String>()
        var remoteHost = ""
        var remotePort = 1194
        var protocol = "udp"
        var hasAuth = false
        var inlineUsername: String? = null
        var inlinePassword: String? = null
        val inlineAuthLines = mutableListOf<String>()

        var hasCa = false
        var hasPkcs12 = false
        var hasCert = false
        var hasKey = false
        var hasTlsAuth = false
        var hasTlsCrypt = false
        var requiresKeyPassphrase = false
        var staticChallenge: String? = null
        var staticChallengeEcho = false
        var hasRemoteCertTls = false
        var hasVerifyX509Name = false
        var inInlineBlock = false
        var inConnectionBlock = false
        var connectionBlockIndex = 0
        var hasCaContent = false
        var hasPkcs12Content = false
        var hasCrlVerify = false
        var hasCrlVerifyContent = false
        var currentInlineTag = ""
        val caContentBuilder = StringBuilder()

        for (line in lines) {
            val trimmed = line.trim()

            // Skip comments and empty lines when not in an inline block
            if (!inInlineBlock && (trimmed.isEmpty() || trimmed.startsWith("#") || trimmed.startsWith(";"))) {
                sanitizedLines.add(line)
                continue
            }

            // Handle <connection>...</connection> blocks without entering inline mode,
            // so nested remote/port/proto/etc. directives are still parsed properly.
            if (!inInlineBlock && trimmed.startsWith("<") && !trimmed.startsWith("</") && trimmed.endsWith(">")) {
                sanitizedLines.add(line)
                val tag = trimmed.removePrefix("<").removeSuffix(">").trim().lowercase(Locale.ROOT)
                if (tag == "connection") {
                    if (inConnectionBlock) {
                        warnings.add("Nested '<connection>' block is not supported by OpenVPN")
                    }
                    inConnectionBlock = true
                    connectionBlockIndex++
                    continue
                }
                if (tag in INLINE_TAGS) {
                    inInlineBlock = true
                    currentInlineTag = tag
                    when (tag) {
                        "ca" -> {
                            hasCa = true
                            caContentBuilder.clear()
                        }
                        "pkcs12" -> hasPkcs12 = true
                        "crl-verify" -> hasCrlVerify = true
                        "cert" -> hasCert = true
                        "key" -> hasKey = true
                        "tls-auth" -> hasTlsAuth = true
                        "tls-crypt", "tls-crypt-v2" -> hasTlsCrypt = true
                        "auth-user-pass" -> {
                            hasAuth = true
                            inlineAuthLines.clear()
                        }
                    }
                }
                continue
            }

            if (inInlineBlock) {
                if (trimmed.startsWith("</") && trimmed.endsWith(">")) {
                    val closeTag = trimmed.removePrefix("</").removeSuffix(">").trim().lowercase(Locale.ROOT)
                    if (closeTag == currentInlineTag) {
                        sanitizedLines.add(line)
                        if (currentInlineTag == "auth-user-pass" && inlineAuthLines.isNotEmpty()) {
                            inlineUsername = inlineAuthLines.getOrNull(0)
                            inlinePassword = inlineAuthLines.getOrNull(1) ?: ""
                        }
                        inInlineBlock = false
                        currentInlineTag = ""
                        continue
                    }
                }
                // Preserve all non-matching lines verbatim (e.g. inline passwords starting with "</")
                sanitizedLines.add(line)
                if (currentInlineTag == "auth-user-pass") {
                    if (inlineAuthLines.isEmpty()) {
                        if (trimmed.isNotEmpty()) inlineAuthLines.add(trimmed)
                    } else if (inlineAuthLines.size == 1) {
                        // Preserve password whitespace verbatim (strip only trailing CR)
                        inlineAuthLines.add(line.trimEnd('\r'))
                    }
                } else if (currentInlineTag == "ca" && trimmed.isNotEmpty()) {
                    hasCaContent = true
                    caContentBuilder.append(trimmed).append("\n")
                } else if (currentInlineTag == "pkcs12" && trimmed.isNotEmpty()) {
                    hasPkcs12Content = true
                } else if (currentInlineTag == "crl-verify" && trimmed.isNotEmpty()) {
                    hasCrlVerifyContent = true
                } else if (currentInlineTag == "key" &&
                    !trimmed.startsWith("#") &&
                    !trimmed.startsWith(";") &&
                    (trimmed.contains("-----BEGIN ENCRYPTED", ignoreCase = true) ||
                        trimmed.contains("Proc-Type: 4,ENCRYPTED", ignoreCase = true))
                ) {
                    requiresKeyPassphrase = true
                }
                continue
            }

            if (trimmed.startsWith("</") && trimmed.endsWith(">")) {
                val closeTag = trimmed.removePrefix("</").removeSuffix(">").trim().lowercase(Locale.ROOT)
                sanitizedLines.add(line)
                if (closeTag == "connection") {
                    if (!inConnectionBlock) {
                        warnings.add("Unexpected or mismatched closing tag '</connection>'")
                    } else {
                        inConnectionBlock = false
                    }
                } else {
                    warnings.add("Unexpected or mismatched closing tag '</$closeTag>'")
                }
                continue
            }

            // Parse directives (strip optional OpenVPN "--" CLI prefix)
            val parts = trimmed.split("\\s+".toRegex())
            val directive = parts[0].removePrefix("--").lowercase(Locale.ROOT)

            if (directive in UNSUPPORTED_DIRECTIVES) {
                unsupported.add(directive)
                warnings.add("Directive '$directive' is unsupported and will be ignored")
                continue
            }

            sanitizedLines.add(line)

            when (directive) {
                "remote" -> {
                    // Retain primary (first) remote; preserve subsequent remotes in rawContent for failover
                    if (remoteHost.isEmpty()) {
                        if (parts.size >= 2) remoteHost = parts[1]
                        if (parts.size >= 3) remotePort = parts[2].toIntOrNull() ?: 1194
                        if (parts.size >= 4) protocol = parts[3].lowercase(Locale.ROOT)
                    }
                }
                "proto" -> {
                    if (!inConnectionBlock || connectionBlockIndex <= 1) {
                        if (parts.size >= 2) protocol = parts[1].lowercase(Locale.ROOT).removeSuffix("-client")
                    }
                }
                "port" -> {
                    if (!inConnectionBlock || connectionBlockIndex <= 1) {
                        if (parts.size >= 2) remotePort = parts[1].toIntOrNull() ?: 1194
                    }
                }
                "auth-user-pass" -> {
                    hasAuth = true
                    if (parts.size >= 2) {
                        warnings.add("Referenced auth file '${parts[1]}' - credentials will be prompted if not inline")
                    }
                }
                "static-challenge" -> {
                    val rest = trimmed.removePrefix(parts[0]).trim()
                    if (rest.isNotEmpty()) {
                        val lastToken = rest.substringAfterLast(' ', "")
                        val echoFlag = lastToken == "1"
                        val rawPrompt = if (rest.endsWith(" 0") || rest.endsWith(" 1")) {
                            rest.dropLast(2).trim()
                        } else {
                            rest
                        }.trim('"')
                        staticChallenge = rawPrompt.ifEmpty { "Enter one-time verification code" }
                        staticChallengeEcho = echoFlag
                    }
                }
                "ca" -> {
                    if (parts.size >= 2) {
                        if (!hasCa) {
                            errors.add("Referenced external CA file '${parts[1]}' cannot be read on Android; CA certificate must be embedded inline using <ca>...</ca>")
                        }
                    }
                }
                "crl-verify" -> {
                    if (parts.size >= 2) {
                        errors.add("Referenced external CRL file '${parts[1]}' cannot be read on Android; embed the CRL inline using <crl-verify>...</crl-verify>")
                    } else {
                        errors.add("Directive 'crl-verify' requires an inline <crl-verify>...</crl-verify> block on Android")
                    }
                }
                "cert" -> {
                    if (parts.size >= 2) {
                        hasCert = true
                        warnings.add("Referenced cert file '${parts[1]}' - must be included inline")
                    }
                }
                "key" -> {
                    if (parts.size >= 2) {
                        hasKey = true
                        warnings.add("Referenced key file '${parts[1]}' - must be included inline")
                    }
                }
                "tls-auth" -> {
                    if (parts.size >= 2) {
                        hasTlsAuth = true
                    }
                }
                "tls-crypt", "tls-crypt-v2" -> {
                    hasTlsCrypt = true
                }
                "client" -> { /* expected */ }
                "dev" -> {
                    if (parts.size >= 2 && parts[1] != "tun") {
                        warnings.add("Device type '${parts[1]}' specified; only 'tun' (Layer 3) is supported")
                    }
                }
                "tls-client" -> { /* expected */ }
                "resolv-retry" -> { /* handled by engine */ }
                "nobind" -> { /* expected */ }
                "persist-key", "persist-tun" -> { /* noted */ }
                "remote-cert-tls" -> { hasRemoteCertTls = true }
                "verify-x509-name" -> { hasVerifyX509Name = true }
                "cipher", "data-ciphers", "data-ciphers-fallback", "ncp-ciphers", "auth" -> { /* passed through */ }
                "compress", "comp-lzo" -> {
                    warnings.add("Compression ($directive) is supported but may have security implications (VORACLE)")
                }
                "tls-version-min" -> { /* passed through */ }
                "reneg-sec" -> { /* passed through */ }
                "keepalive", "ping", "ping-restart" -> { /* passed through */ }
                "connect-retry", "connect-retry-max" -> { /* passed through */ }
                "mssfix", "tun-mtu", "fragment" -> { /* passed through */ }
                "key-direction" -> { /* passed through */ }
                "remote-random" -> { /* passed through */ }
                "pull" -> { /* expected for client */ }
                "verb" -> { /* passed through */ }
                "mute" -> { /* passed through */ }
                "sndbuf", "rcvbuf" -> { /* passed through */ }
                else -> {
                    if (directive in IGNORED_FOR_PROXY_MODE) {
                        // Not an error - silently ignored in proxy-only mode
                    }
                }
            }
        }

        if (inInlineBlock) {
            errors.add("Unclosed inline block '<$currentInlineTag>'")
        }
        if (inConnectionBlock) {
            errors.add("Unclosed '<connection>' block")
        }

        // Validation
        if (remoteHost.isEmpty()) {
            errors.add("No 'remote' directive found - cannot determine VPN server")
        }

        if (!hasCa && !hasPkcs12) {
            errors.add("No CA certificate found - server certificate cannot be verified")
        } else if (hasCa && !hasCaContent && !hasPkcs12Content) {
            errors.add("Embedded <ca> block is empty - server certificate cannot be verified")
        } else if (hasPkcs12 && !hasPkcs12Content && !hasCaContent) {
            errors.add("Embedded <pkcs12> block is empty")
        }
        if (hasCrlVerify && !hasCrlVerifyContent) {
            errors.add("Embedded <crl-verify> block is empty - CRL cannot be enforced")
        }

        if (remotePort !in 1..65535) {
            errors.add("Invalid remote port: $remotePort (must be 1–65535)")
        }

        if (!hasRemoteCertTls && !hasVerifyX509Name) {
            warnings.add("Profile does not specify 'remote-cert-tls server' or 'verify-x509-name'; MITM verification is weakened")
        }

        val validProtocols = setOf("udp", "tcp", "udp4", "tcp4", "udp6", "tcp6", "udp-client", "tcp-client")
        if (protocol !in validProtocols) {
            errors.add("Unsupported protocol: $protocol")
        }

        val caFingerprint = if (hasCa && caContentBuilder.isNotEmpty()) {
            computeCaFingerprint(caContentBuilder.toString())
        } else null

        val profileName = fileName
            .removeSuffix(".ovpn")
            .removeSuffix(".conf")
            .replace(Regex("[^\\p{L}\\p{N}._\\-\\s]"), "_")
            .trim()
            .ifEmpty { "Imported Profile" }

        val profile = if (errors.isEmpty()) {
            OvpnProfile(
                name = profileName,
                rawContent = sanitizedLines.joinToString("\n"),
                remoteHost = remoteHost,
                remotePort = remotePort,
                protocol = protocol,
                hasAuth = hasAuth,
                inlineUsername = inlineUsername,
                inlinePassword = inlinePassword,
                hasCa = hasCa,
                hasPkcs12 = hasPkcs12,
                hasCert = hasCert,
                hasKey = hasKey,
                hasTlsAuth = hasTlsAuth,
                hasTlsCrypt = hasTlsCrypt,
                requiresPrivateKeyPassphrase = requiresKeyPassphrase,
                staticChallenge = staticChallenge,
                staticChallengeEcho = staticChallengeEcho,
                caFingerprint = caFingerprint,
                warnings = warnings,
                errors = errors
            )
        } else null

        return ProfileValidationResult(profile, errors, warnings, unsupported)
    }

    private fun computeCaFingerprint(caPem: String): String? {
        return try {
            val beginTag = "-----BEGIN CERTIFICATE-----"
            val endTag = "-----END CERTIFICATE-----"
            // Hash all certificates in a bundle so an appended rogue CA always changes the fingerprint
            val md = java.security.MessageDigest.getInstance("SHA-256")
            var searchFrom = 0
            var certCount = 0
            while (true) {
                val start = caPem.indexOf(beginTag, searchFrom)
                if (start < 0) break
                val bodyStart = start + beginTag.length
                val end = caPem.indexOf(endTag, bodyStart)
                if (end <= bodyStart) break
                val clean = caPem.substring(bodyStart, end).replace("\\s+".toRegex(), "")
                if (clean.isNotEmpty()) {
                    val bytes = (try {
                        android.util.Base64.decode(clean, android.util.Base64.DEFAULT)
                    } catch (_: Throwable) {
                        null
                    }) ?: java.util.Base64.getDecoder().decode(clean)
                    md.update(bytes)
                    certCount++
                }
                searchFrom = end + endTag.length
            }
            if (certCount == 0) {
                val clean = caPem.replace(beginTag, "").replace(endTag, "").replace("\\s+".toRegex(), "")
                if (clean.isEmpty()) return null
                val bytes = (try {
                    android.util.Base64.decode(clean, android.util.Base64.DEFAULT)
                } catch (_: Throwable) {
                    null
                }) ?: java.util.Base64.getDecoder().decode(clean)
                md.update(bytes)
            }
            val digest = md.digest()
            digest.joinToString(":") { "%02X".format(it) }
        } catch (_: Exception) {
            null
        }
    }
}
