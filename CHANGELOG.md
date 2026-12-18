# Changelog

All notable changes to Omnia-Android are documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [1.3.1] - 2026-12-18

### DNS UX, Reliability & Security Hardening
- **Syntax-Driven Custom DNS UI**: Removed redundant protocol buttons (`UDP`/`TCP`/`DoH`/`DoT` and `Bootstrap UDP`/`TCP`). Protocol is now detected automatically from input syntax (`ip[:port]` for UDP, `tcp://ip[:port]` for TCP, `domain[:port]` / `dot://` / `tls://` for DoT, `https://host[:port][/path]` for DoH), with mixed primary/fallback protocols supported.
- **TUN DNS Shim & lwIP Lifetime Fixes**:
  - Fixed duplicated `tun0` file descriptor leak when closing/reconnecting the TUN DNS interception shim (`stopDnsShim()`).
  - Replaced detached DNS query worker threads with a bounded, joinable worker pool (4 threads, 32-job queue) guarded by `dnsQueueMutex` to eliminate use-after-free and lost-wakeup deadlock races on teardown.
  - Added `DirectInTunnelTransport.cancelAll()` to unblock in-flight DNS sockets immediately on disconnect/destroy.
  - Fixed `CallbackCtx` use-after-free in `lwip_tunnel.cpp` when closing a TCP connection during in-flight async `dns_gethostbyname` by switching to `std::shared_ptr` + heap `std::weak_ptr` callbacks.
  - Fixed `sys_now()` 32-bit `time_t` multiplication overflow after ~24.8 days uptime on `armeabi-v7a`, added `len > 65535` guard before `pbuf_alloc`, and ignored IPv4 fragments in the DNS shim.
  - Disabled unused lwIP modules (`LWIP_IPV6`, `LWIP_AUTOIP`, `LWIP_DHCP`, `LWIP_IGMP`) and removed 11 unused C sources from `CMakeLists.txt`.
  - Moved `g_lwipTunnel` from a file-static global to a `TunnelEngine` member and added null/length guards on JNI byte-array callbacks.
- **Live DNS Switching & Resolver Fixes**:
  - Combined DNS DataStore observers (including `dnsMode`) in `ProxyVpnService` and automatically re-established `tun0` when toggling between Custom DNS and Config Default in TUN Mode.
  - Stopped negative-caching transient/startup DNS transport failures; only authoritative `NXDOMAIN`/`NODATA` responses are negative-cached.
  - Verified loopback peer address in `ProxyEngineTransport.exchangeTls()` and decoupled `onDataReceived()` from blocking loopback writes via a bounded `LinkedBlockingQueue`.
  - Replaced `Socks5Server`'s unbounded `udpDnsCache` with a 256-entry LRU cache (60 s TTL, skipped when `TunnelDnsResolver` caches) and bounded async UDP lookups with `Semaphore(8)`.
  - Fixed `SettingsDnsSection` so editing one valid field never persists an invalid sibling field.
- **Logging, Service & Input Hygiene**:
  - Gated native `LOGI`/`LOGD` and `TunnelCallbacks::log` info/debug output behind `#ifndef NDEBUG`, and gated proxy/VPN informational destination and route logs behind `BuildConfig.DEBUG`.
  - Changed `ProxyVpnService.onStartCommand()` to honestly return `START_NOT_STICKY`.
  - Enforced matching closing tags and rejected unclosed inline blocks in `OvpnParser.kt`; allowlisted `VALID_PROTOCOLS` and stripped newlines from `.meta` names in `ProfileManager.kt`.
  - Made `KeystoreHelper.encryptBytes()` fail closed if `cipher.iv` is null; checked `isCorrupted` and ordering in `OmniaTileService`; capped `MainViewModel` crash log display by UTF-8 bytes and eliminated duplicate `disconnect()` calls.
  - Upgraded Gradle wrapper to `9.9.3` (Dependabot PR #12) and updated release signing to auto-select the sole keystore key entry while rethrowing `GradleException` on 0 or ambiguous multiple keys.

---

## [1.3.0] - 2026-12-18

### Custom DNS Protocols, Proxy Deduplication & Architecture Cleanup
- **Four Custom DNS Protocols (Proxy Mode & TUN Mode)**: Added pure-Kotlin `DnsEndpoint`, `DnsWireCodec` (RFC 1035 with bounded compression pointers), and `TunnelDnsResolver` supporting Plain UDP (default `:53` with TCP fallback on `TC=1`), Plain TCP (`:53`), DNS over HTTPS (`:443`), and DNS over TLS (`:853`) with TLS SNI + HTTPS hostname verification and primary-to-secondary failover.
- **Zero-Leak Bootstrap DNS**: Removed Cloudflare/Google/Quad9/AdGuard presets in favor of **Config Default (Server Pushed)** and **Custom DNS**. DoH/DoT domain bootstrapping defaults to OpenVPN server-pushed DNS strictly inside the tunnel (never Android's system resolver), with an optional plain UDP/TCP IP override.
- **Native TUN DNS Interception Shim**: Added a C++ `socketpair` shim intercepting IPv4 UDP packets to `198.18.0.53:53` in TUN Mode when custom DNS is enabled, plus `onServerDnsPushed` callback for bootstrapping.
- **Proxy Layer Deduplication**: Extracted shared lifecycle, constant-time auth, callbacks, and bidirectional relay logic into `ProxyServerBase.kt` (~260 duplicate lines removed from `Socks5Server.kt` and `HttpProxyServer.kt`).
- **Native Hardening**: Eliminated global `g_activeLwipTunnel` trampoline using per-connection `CallbackCtx` entries, propagated server-pushed MTU to lwIP (clamped `576–1500`), added `dnsMutex`, increased `DNS_TABLE_SIZE` to `32`, and removed unused `vpnModeFd`.
- **UI Decomposition & Security Hygiene**: Extracted `SettingsDnsSection.kt`, `SettingsProtocolSection.kt`, and `SettingsProxySection.kt` (shrinking `SettingsScreen.kt` significantly), surfaced Keystore decrypt errors cleanly via `decryptWithResult()`, added strict host regex and `<auth-user-pass>` tag rejection in `ProfileManager.kt`, added `data_extraction_rules.xml`, preserved Unicode profile names, and pruned 25.09 MB of unused OpenSSL `.so` / `x86` binaries (re-pinning the 6 remaining static `.a` archives).
- **Tests**: Added `DnsEndpointTest`, `DnsWireCodecTest` (A/AAAA), and `TunnelDnsResolverTest`; updated `DnsPolicyTest` and `SecurityPolicyTest` to test production code directly.

---

## [1.2.0] - 2026-11-21

### Major Architecture & Quality Milestone
- **Direct Keystore File Encryption**: Dropped deprecated `androidx.security:security-crypto:1.1.0-alpha06` and Google Tink dependencies entirely. Implemented direct Android KeyStore AES-256-GCM encryption with profile UUID bound as AAD into AEAD ciphertext, preventing ciphertext swapping and file tampering.
- **Supply-Chain & Prebuilts Verification**: Published cryptographically pinned SHA-256 digests for all 24 OpenSSL `.so`/`.a` prebuilt binaries in `app/src/main/cpp/OPENSSL_CHECKSUMS.sha256` with automated validation in CI workflows.
- **Automated Fuzzing Test Suites**: Added automated stress and fuzz testing covering 500+ randomized iterations for OpenVPN parser (`OvpnParserFuzzTest`), SOCKS5 protocol handshake/subnegotiation (`Socks5ProtocolFuzzTest`), and HTTP CONNECT proxy headers (`HttpProxyProtocolFuzzTest`).
- **Codebase Modularization**: Decomposed massive monolithic UI and service files into focused, maintainable modules (`MainComponents.kt`, `MainDialogs.kt`, `SettingsComponents.kt`, `ConnectionSessionHolder.kt`, `VpnNotificationHelper.kt`, `VpnNetworkUtils.kt`).
- **Enhanced Keystore Diagnostics**: Added typed `DecryptionResult` and `DecryptionBytesResult` sealed classes to `KeystoreHelper.kt` with granular error diagnostics (`KeyPermanentlyInvalidatedException`, `AEADBadTagException`, etc.).
- **CI Static Analysis & Dependabot**: Integrated monthly Dependabot tracking for Gradle and Actions, and added automated Android Lint verification to CI.
- **Project Documentation**: Added formal `THREAT_MODEL.md`, `CONTRIBUTING.md`, and complete `CHANGELOG.md`.

---

## [1.1.9] - 2026-10-30

### Security & Concurrency Hardening
- **Teardown Deadlock Prevention**: Replaced blocking read lock acquisitions in `TunnelEngine.kt` with non-blocking `tryLock()` across all connection and data dispatch methods (`sendData`, `sendUdpData`, `closeConnection`, `closeUdpConnection`, `openConnection`, `openUdpConnection`, `acknowledgeData`, `resolveHostname`, `setCustomDns`). This ensures lwIP and OpenVPN teardown callbacks cannot deadlock with `disconnect()` or `destroy()` while joining native threads.
- **SOCKS5 UDP Endpoint Locking**: Guarded UDP associate client endpoint in `Socks5Server.kt` with `compareAndSet(null, ...)` on the first datagram from the client, blocking local endpoint hijacking.
- **Native Compiler Hardening**: Enabled `-fstack-protector-strong`, `-D_FORTIFY_SOURCE=2`, and `-fno-strict-overflow` in CMake across both C and C++ toolchains.
- **Decoupled Keystore Decryption**: Shifted profile decryption in `ProxyVpnService.kt` to `withContext(Dispatchers.IO)` off the main thread.
- **Connection Session TTL Auto-Cleanup**: Added automatic background coroutine cleanup for unconsumed staged credentials in `ConnectionSessionHolder`.
- **Profile Parser Robustness**: Upgraded directive matching to token-based delimiter parsing to prevent false-positive matching while supporting tabs and arbitrary whitespace. Added recovery for unclosed inline auth tags.
- **Descriptor Fallback Protection**: Ensured duplicated file descriptors from `ParcelFileDescriptor.fromFd()` are safely closed while keeping caller descriptors intact.
- **Unified ProfileManager Singleton**: Implemented thread-safe `getInstance(context)` pattern across ViewModel, service, and Quick Settings tile.

---

## [1.1.8] - 2026-10-29

### Fixes & Enhancements
- **Native PCB Lifecycle**: Ensured PCB is closed prior to connection map removal in lwIP tunnel; closed remote TCP connections explicitly.
- **Disconnect Inversion Fix**: Cloned connection list prior to closing PCBs to eliminate lock inversion during disconnect.
- **JNI Handle Synchronization**: Guarded native handle lifecycle with ReadWriteLock.
- **Event Loop Optimization**: Replaced 1ms sleep loop in lwIP with 20ms `poll()` timeout to dramatically reduce CPU consumption.
- **DNS Leak Mitigation**: Enforced fallback resolver (1.1.1.1) in VPN mode when configured DNS servers fail.
- **Seamless Kill Switch**: Established replacement VPN interface before closing old interface to prevent packet leakage during reconfiguration.
- **HTTP Proxy Streaming**: Unified buffered stream for headers and body relay to prevent request body truncation.

---

## [1.1.7] - 2026-10-28

### Security Hardening
- **Credential Decoupling**: Replaced Intent extras with in-memory `ConnectionSessionHolder` to prevent dumpsys and Binder transaction logging.
- **Constant-Time Authentication**: Integrated `MessageDigest.isEqual()` across SOCKS5 and HTTP proxy servers to prevent timing-based side-channel attacks.
- **Pre-Authentication Timeouts**: Enforced 5-second timeout on pre-auth connections to prevent slot exhaustion DoS attacks.
- **Profile Size Limits**: Enforced 1MB maximum profile configuration cap to prevent memory exhaustion.
- **Script Directive Stripping**: Guaranteed `up`, `down`, and `script-security` directives are stripped from stored profiles.

---

## [1.1.6] - 2026-10-27

### Features & Improvements
- **Dual-Mode Engine**: Fully operational Userspace Proxy Mode (SOCKS5/HTTP via lwIP) alongside System TUN VPN Mode (`VpnService`).
- **LAN Sharing**: Optional LAN proxy listener binding with configurable IP address and basic authentication.
- **Kill Switch & Split Tunneling**: Per-app split tunneling selection with package filtering and drop-on-disconnect kill switch.
- **Upstream Proxy Support**: Integrated upstream HTTP proxy forwarding with Basic authentication support.

---

## [1.1.0] - 2026-10-25

### Core Architecture
- Initial production integration of OpenVPN 3 Core C++ library and lwIP TCP/IP stack.
- JNI bridge for traffic statistics, connection control, and hostname resolution.
- Jetpack Compose Material 3 UI with dark/light theme support.
- Encrypted configuration storage backed by Android Keystore.
