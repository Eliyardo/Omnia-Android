# Omnia-Android Threat Model

This document outlines the security architecture, threat model, trust boundaries, and mitigations implemented in **Omnia-Android**.

---

## 1. System Overview & Dual-Mode Architecture

Omnia-Android provides two independent networking modes:

```
┌────────────────────────────────────────────────────────┐
│                      Omnia App                         │
├───────────────────────────┬────────────────────────────┤
│   Mode 1: Userspace Proxy │   Mode 2: System TUN VPN   │
├───────────────────────────┼────────────────────────────┤
│ • Local SOCKS5 (10880)    │ • Android VpnService       │
│ • Local HTTP (10890)      │ • System TUN interface     │
│ • Userspace lwIP stack    │ • Per-app split tunneling  │
│ • OpenVPN 3 C++ Core      │ • Kill switch & DNS leak   │
│ • No VpnService permission│ • IPv6 blackholing         │
└───────────────────────────┴────────────────────────────┘
```

1. **Userspace Proxy Mode**:
   - Operates entirely within the application sandbox without requiring system `VpnService` permission.
   - SOCKS5 and HTTP CONNECT servers bind to loopback (`127.0.0.1`, or `0.0.0.0` when LAN sharing is explicitly enabled).
   - Traffic is fed into an embedded lwIP userspace network stack and forwarded through OpenVPN 3 Core via a UNIX socketpair.
   - Allows running alongside other system VPN applications.

2. **System TUN Mode**:
   - Utilizes Android's `VpnService` framework.
   - Establishes a virtual Layer 3 TUN interface capturing device traffic.
   - Supports per-app split tunneling, LAN bypass, IPv6 leak prevention, and a fail-closed kill switch.

---

## 2. Assets & Data Classification

| Asset | Confidentiality | Integrity | Availability | Storage / Transport |
|---|---|---|---|---|
| **VPN Credentials** (User/Pass) | **Critical** | **High** | Medium | AES-256-GCM via `AndroidKeyStore`; staged in-memory via `ConnectionSessionHolder` with 30s TTL. |
| **Private Keys & Certificates** | **Critical** | **Critical** | High | Encrypted in app private storage (`filesDir/profiles/`) with Keystore-backed AES-256-GCM + AAD. |
| **OpenVPN Profile Configurations** | High | **Critical** | High | AES-256-GCM encrypted; sanitized against CRLF and script directives on import. |
| **Proxy Authentication Credentials** | High | **High** | Medium | Encrypted in Android DataStore preferences via Keystore-backed AES-256-GCM. |
| **In-Flight Network Traffic** | **Critical** | **Critical** | High | Encrypted via OpenVPN TLS data channel (AES-GCM / ChaCha20-Poly1305). |
| **DNS Queries** | High | **Critical** | High | Routed strictly inside the tunnel in both modes (Plain UDP/TCP, DoT, or DoH with SNI/HTTPS verification; zero-leak bootstrapping via server-pushed DNS or plain UDP/TCP IP override). |

---

## 3. Trust Boundaries

```
[ Local Network / LAN Peers ]
               │
               ▼ (Bound to 0.0.0.0 only if allowLan enabled)
┌─────────────────────────────────────────────────────────┐
│                    Omnia Process                        │
│                                                         │
│   [ Local SOCKS5 / HTTP Proxy Listeners ]               │
│                        │                                │
│                        ▼                                │
│   [ JNI Boundary: TunnelEngine <-> tunnel_jni.cpp ]    │
│                        │                                │
│                        ▼                                │
│   [ Userspace lwIP Stack <-> OpenVPN 3 Core ]           │
│                        │                                │
└────────────────────────┼────────────────────────────────┘
                         │ (Encrypted OpenVPN UDP/TCP Tunnel)
                         ▼
             [ Untrusted Internet / Public Wi-Fi ]
                         │
                         ▼
             [ Remote OpenVPN Server ]
```

### Key Boundaries:
1. **App Sandbox Boundary**: Android OS sandboxing isolates Omnia's process and filesystem from other installed apps.
2. **Intent & Binder Boundary**: Android IPC mechanisms (Intents, Binder) communicate between activities, services, and system servers.
3. **Localhost Network Boundary**: SOCKS5 (10880) and HTTP (10890) sockets accessible to other apps on `127.0.0.1` (or local LAN if configured).
4. **JNI / Native Memory Boundary**: Kotlin memory managed by ART vs. C++ native heap managed by OpenVPN 3 Core and lwIP.
5. **Physical Network Boundary**: Wi-Fi / Cellular physical network interfaces vs. virtual TUN interface.

---

## 4. Threat Vectors & Mitigations

### 4.1. Credential Exposure via Android System Logs & Binder
- **Threat**: Passing credentials or full `.ovpn` profiles via `Intent` extras exposes them to system logging (`dumpsys`, logcat) and risks `TransactionTooLargeException`.
- **Mitigation**:
  - `ConnectionSessionHolder` stages credentials in-memory within the app process.
  - Sessions automatically expire after a 30-second TTL.
  - Zero sensitive payloads are serialized into `Intent` extras.

### 4.2. Timing-Based Side-Channel Attacks on Proxy Auth
- **Threat**: Standard string comparison (`==`) leaks credential prefixes via timing variance.
- **Mitigation**:
  - Both SOCKS5 and HTTP proxy servers employ `java.security.MessageDigest.isEqual()` for constant-time byte comparisons.

### 4.3. Malicious Profile Import & Command Injection
- **Threat**: Untrusted `.ovpn` files containing malicious script directives (`up`, `down`, `script-security`) or CRLF line injection to execute commands or overwrite configurations.
- **Mitigation**:
  - `OvpnParser.kt` strips all executable script directives (`up`, `down`, `plugin`, `script-security`, `tls-verify`), enforces matching closing tags, rejects unclosed inline blocks, empty `<ca>`/`<pkcs12>` blocks, invalid ports/protocols, and hashes all certificates in multi-cert CA bundles.
  - Strict host regex, `VALID_PROTOCOLS` allowlist, port range validation, structural inline-block preservation, and explicit rejection of CRLF, whitespace in host, and inline `<auth-user-pass>` tags in credentials prevent directive injection during profile editing without silently mutating user input.
  - Profile configurations are capped at 1 MB to prevent memory exhaustion attacks.

### 4.4. Profile Tampering & Ciphertext Swapping
- **Threat**: Tampering with stored encrypted profiles or renaming/swapping profile files on disk.
- **Mitigation**:
  - Stored profiles are encrypted with AES-256-GCM via `AndroidKeyStore`.
  - The profile ID is bound as Additional Authenticated Data (AAD) into the GCM ciphertext, preventing profile swapping attacks.

### 4.5. Proxy Slot Exhaustion & Slowloris DoS
- **Threat**: Attackers or rogue local apps opening connections and holding them open indefinitely without authenticating.
- **Mitigation**:
  - Pre-authentication timeout is strictly enforced as a single overall 5,000 ms monotonic deadline across both HTTP CONNECT (`readHttpHeaders`) and SOCKS5 (`DeadlineInputStream` covering greeting, auth, and request).
  - Concurrent connections capped at 64; SOCKS5 UDP ASSOCIATE capped at 16 and executed on the proxy's own `proxyDispatcher` (preventing starvation of `Dispatchers.IO`).
  - Plain HTTP single-request isolation: only request #1's declared body (`Content-Length` or `chunked`) is forwarded (surviving per-read socket ticks during slow uploads), subsequent client bytes are discarded without forwarding or sending an early TCP FIN (preventing delayed-response drops), the shared 15-minute idle timeout covers the response phase, and `Host` is derived from the request URI so pipelined/reused requests cannot reach the wrong origin with another host's headers.
  - Relay idle timeout enforced at 15 minutes.
  - In SOCKS5 UDP associate mode, client UDP endpoint is locked via atomic `compareAndSet` on the first datagram, preventing local port hijacking.

### 4.6. DNS Leaks and Reconnection Gaps
- **Threat**: DNS requests or DoH/DoT hostname lookups bypassing the VPN tunnel during bootstrap, network switches, or reconnections.
- **Mitigation**:
  - Custom DNS (Plain UDP/TCP, DoT, DoH) routes strictly through the tunnel in both Proxy Mode (`ProxyEngineTransport`) and TUN Mode (unprotected sockets + `198.18.0.53/32` C++ interception shim).
  - DoH/DoT domain names are never passed to Android's system resolver (`InetAddress.getByName`); bootstrapping uses OpenVPN server-pushed DNS strictly inside the tunnel or a user-specified plain UDP/TCP IP override, and TLS enforces SNI + `HTTPS` hostname verification.
  - In split-route TUN Mode (no `0.0.0.0/0` route), hostname-based DoH/DoT resolvers are **refused fail-closed** (`TunnelDnsResolver.allowHostnameEndpoints = false`) without querying bootstrap DNS, opening unprotected sockets, or triggering automatic reconnects (which would re-prompt MFA users or churn on rotating IPs). Split-route TUN setups require an IP-literal endpoint (e.g., `https://9.9.9.9/dns-query` or `tls://9.9.9.9`); full-tunnel TUN Mode and Proxy Mode support hostnames normally.
  - Enforced fallback DNS resolvers (`8.8.8.8` / `8.8.4.4`) if a profile specifies no DNS and custom DNS is off.
  - Seamless interface handover: the replacement VPN interface is established before closing the old interface, eliminating kill-switch gap windows while the service is running. *(Because `ProxyVpnService` returns `START_NOT_STICKY`, use Android Always-on VPN + lockdown mode for OS-enforced persistence across process death — `ProxyVpnService` handles `VpnService.SERVICE_INTERFACE` directly in TUN mode when a certificate-only profile or Keystore-saved credentials are available, and notifies the user if interactive auth/MFA is required. Note: Direct Boot pre-unlock startup is not supported because profiles and credentials reside in credential-encrypted storage, so Always-on activates after the first unlock following reboot.)*

### 4.7. Native Memory Corruption
- **Threat**: Buffer overflows, integer overflows, or format string bugs in native C++ code.
- **Mitigation**:
  - Built with modern compiler security flags: `-fstack-protector-strong`, `-D_FORTIFY_SOURCE=2` (non-Debug builds), `-fno-strict-overflow`.
  - Zero legacy unsafe C string functions (`strcpy`, `sprintf`, `gets`).
  - All 6 prebuilt static OpenSSL archives (`libcrypto.a`, `libssl.a` across 3 ABIs) are cryptographically pinned via SHA-256 digests and verified in CI.

---

## 5. Residual Risks & User Considerations

1. **LAN Proxy Sharing**:
   - When "Allow LAN access" is enabled, the proxy servers fail closed and only bind to `0.0.0.0` when proxy authentication is enabled with valid, decryptable credentials (otherwise they stay bound to `127.0.0.1`). Both HTTP Basic (Base64) and SOCKS5 RFC 1929 username/password authentication are transmitted unencrypted on the local Layer 2 network unless encapsulated in TLS. Users are warned when LAN sharing is active.
2. **Insecure Security Tier**:
   - The user-selectable "Insecure" security level intentionally allows legacy cryptographic algorithms for compatibility with legacy servers. The default level is "Preferred" (AEAD-only, strict certificates).
3. **Rooted Devices**:
   - On rooted devices, root users can inspect memory or bypass OS sandboxing boundaries. Android Keystore keys with hardware backing (TEE / StrongBox) mitigate key extraction even on compromised devices where hardware security modules are supported.
4. **Network Security Config Scope**:
   - `network_security_config.xml` (`cleartextTrafficPermitted="false"`) applies to Android/Java HTTP APIs. OpenVPN 3 Core uses native C++ POSIX sockets via Asio/OpenSSL, so the user-controlled `upstreamProxyAllowCleartext` option operates inside native code when explicitly enabled.
5. **Vendored Native Stack Currency**:
   - OpenSSL is pinned at `3.5.10 LTS` (supported through `2030-04-08`, built from SHA-256-verified official source; legacy provider for `BF-CBC`/`DES`/`MD4` is not bundled), and lwIP is pinned at `2.2.0` (IPv4-only in Proxy Mode). Note: vendored lwIP's `dns_table` and `dns_requests` are process-static and `dns_init()` does not clear them across reconnects in the same process, so cached split-horizon DNS entries from a prior Proxy Mode session may persist until their TTL expires or the process restarts.
