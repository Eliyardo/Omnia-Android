<p align="center">
  <img src="docs/icon.svg" width="96" height="96" alt="Omnia Logo" />
</p>

<h1 align="center">Omnia</h1>

<p align="center">
  An OpenVPN client for Android featuring userspace proxy interfaces and system-wide VPN tunneling.
</p>

---

## Overview

**Omnia** is an open-source Android client for OpenVPN networks, built with Jetpack Compose, the OpenVPN 3 Core client library (C++20), and an embedded lwIP userspace network stack.

The application operates in two distinct modes:

1. **Proxy Mode (Userspace lwIP)**: Runs an OpenVPN tunnel entirely inside the application's process without requesting Android `VpnService` permission or altering system routing tables. Network packets from the tunnel are processed via lwIP and exposed locally as standard **SOCKS5** (default port `10880`) and **HTTP CONNECT** (default port `10890`) proxy endpoints.
2. **TUN Mode (System-Wide VPN)**: Leverages Android's native `VpnService` framework to route device-level network traffic through the OpenVPN tunnel, supporting per-app split tunneling, dual-stack IPv6 leak prevention, and local LAN exclusion.

---

## Features

### Operational Modes
- **Local Proxy Mode**: Exposes local SOCKS5 (RFC 1928) and HTTP CONNECT proxy interfaces. Client applications (browsers, terminal tools, communication apps) can be pointed directly to the local proxy port, leaving other system network traffic unaffected.
- **TUN Mode (System-Wide VPN)**: Routes all system network traffic through the tunnel via Android's `VpnService`.

### Cryptographic Configuration & Protocol Controls
- **OpenVPN 3 Core & OpenSSL 3**: Backed by the official OpenVPN 3 C++ client engine and OpenSSL 3 for protocol processing.
- **3-Tier Cryptographic Security Levels**:
  - *Preferred (Default)*: Restricts ciphers to modern AEAD suites (AES-256-GCM, AES-128-GCM, CHACHA20-POLY1305), enforces strict certificate verification, and disallows weak signatures.
  - *Legacy*: Permits AES-CBC, 3DES, TLS 1.2+, and legacy SHA-1/1024-bit RSA certs for compatibility with older servers (`BF-CBC`, `DES`, and `MD4` are not bundled).
  - *Insecure*: Disables certificate profile restrictions when connecting to legacy servers with outdated algorithms.
- **Enforce TLS 1.3**: Optional toggle to require a minimum of TLS 1.3 for the control channel handshake.
- **Protocol Override**: Configurable transport selection:
  - *Adaptive (Default)*: Respects the profile's configuration while allowing fallback to alternate protocols defined by server entries.
  - *Config Default*: Strictly respects profile directives without intervention.
  - *Force UDP*: Enforces UDP transport across all configured remote endpoints.
  - *Force TCP*: Forces TCP connection attempts for environments where UDP traffic is filtered.
- **Handshake Timeout & Continuous Retry**: Configurable connection attempt timeouts (`10s`, `30s`, `1m` default, `2m`), or `Continuous Retry` to maintain persistence across volatile network conditions.
- **Confirmation Dialogs**: 4-way confirmation modes (`None`, `On Disconnect`, `On Reconnect`, `All`) to prompt before disrupting an active session.
- **Session Features & Diagnostics**: Live in-app connection log viewer (`TunnelLogBuffer` with redaction, filtering, copy, and share), per-profile encrypted saved credentials (`CredentialStore`) with private-key passphrase and static/dynamic MFA challenge prompts, Seamless Tunnel (`tunPersist`), Battery Saver screen-off pause/resume, zero-traffic captive portal detection, pinned home-screen shortcuts with optional auto-minimize, and HTTPS-only URL profile import with SSRF filtering and staged review.

### Network Routing & Integration
- **Kill Switch (Block Traffic on Drop)**: In TUN mode, preserves the virtual interface and blackhole routing (`0.0.0.0/0` and `::/0`) upon unexpected connection drops while the service is running, preventing unencrypted traffic leaks until manually restored or disconnected. *(For kill-switch enforcement across OS process death, enable Android's built-in **Always-on VPN** and **Block connections without VPN** settings.)*
- **Per-App Split Tunneling**: Available in TUN mode. Supports both allowlist (only selected applications use the tunnel) and denylist (selected applications bypass the tunnel) rules.
- **Bypass Local LAN**: Dynamically excludes the active network's local link-subnet using `excludeRoute` on Android 13+ (API 33+), ensuring local network devices (printers, gateways, home servers) remain reachable without blanket-leaking private enterprise IP ranges.
- **LAN Proxy Sharing**: In Proxy Mode, allows binding local SOCKS5 and HTTP proxy interfaces to `0.0.0.0` so other devices on the local Wi-Fi network can route through the tunnel. Fails closed: stays bound to `127.0.0.1` until proxy authentication (username and password) is enabled and decryptable. Note: HTTP Basic and SOCKS5 username/password credentials travel unencrypted over the local network — use only on trusted Wi-Fi.
- **Upstream HTTP Proxy**: Connects to OpenVPN servers via an upstream HTTP proxy using HTTP CONNECT tunneling, with optional Basic authentication (cleartext Basic auth is disabled by default). Functions across both TUN and Proxy modes.

### DNS Resolution & Leak Prevention
- **Config Default & Custom DNS Protocols (Both Modes)**: Defaults to OpenVPN server-pushed DNS (`dhcp-option DNS`). When switching to **Custom DNS**, the protocol is detected automatically from the entered syntax:
  - Plain **UDP**: `ip`, `ip:port`, or `udp://ip[:port]` (default port `53`)
  - Plain **TCP**: `tcp://ip[:port]` (default port `53`)
  - **DoT** (DNS over TLS): `domain[:port]`, `dot://host[:port]`, or `tls://host[:port]` (default port `853`)
  - **DoH** (DNS over HTTPS): `https://host[:port][/path]` (default port `443`, path `/dns-query`)
  - Primary and optional secondary endpoints can even mix protocols (e.g., DoH primary + plain UDP fallback).
- **Zero-Leak Bootstrap DNS**: When DoH or DoT uses a domain name instead of an IP literal, it is resolved using **OpenVPN server-pushed DNS strictly inside the tunnel** (never Android's system resolver), or an optional plain UDP/TCP `ip[:port]` bootstrap override.
- **Dynamic Live DNS Updating**: Changes apply live in Proxy Mode and for Custom→Custom updates in TUN Mode. Toggling between Config Default and Custom DNS while connected in TUN Mode automatically re-establishes `tun0` to attach/detach the DNS interception shim cleanly.
- **Leak Protection in Both Modes**: In Proxy Mode, DNS queries travel strictly through `TunnelEngine`/lwIP (`ProxyEngineTransport`). In TUN Mode with custom DNS enabled, queries are routed via `198.18.0.53/32` into a C++ interception shim and sent over unprotected sockets strictly inside `tun0`. In split-route TUN Mode (no `redirect-gateway` / `0.0.0.0/0`), custom DoH/DoT endpoints must be IP literals (hostname endpoints fail closed to prevent leaks without forcing reconnects).
- **Dual-Stack IPv6 Leak Protection**: In TUN mode, configures a dummy IPv6 ULA route (`fd00::1/128` and `::/0`) whenever IPv6 is unconfigured or disabled, ensuring dual-stack Android devices do not leak `AAAA` queries over physical interfaces.

### Profile & Credential Management
- **Profile Import**: Parses standard `.ovpn` configuration files (or fetches via HTTPS URL with SSRF checks), requiring inline certificate/key blocks (`<ca>` or `<pkcs12>`, plus optional `<cert>`, `<key>`, `<tls-auth>`, `<tls-crypt>`, `<crl-verify>`). External CA and CRL file references are rejected with a clear error because Android sandboxing restricts arbitrary file access. *(Profiles imported before inline `<crl-verify>` support had external `crl-verify` lines stripped on import and should be re-imported with an inline block.)*
- **Encrypted Credential Storage**: Passwords and proxy credentials are encrypted at rest using AES-256-GCM backed by the Android Keystore. Profiles are staged and stored via AES-256-GCM AEAD encryption with profile ID bound as AAD.
- **In-App Profile Editor**: Allows modifying remote addresses, ports, protocols, and authentication credentials with strict host/protocol validation and preservation of secondary remote endpoints.

---

## Architecture

### 1. Local Proxy Mode (Userspace lwIP)

```
[ Client Application (e.g., Browser) ]
                 |
     (SOCKS5: 10880 / HTTP: 10890)
                 v
[ Local Proxy Servers (Kotlin Coroutines) ]
                 |
          (JNI Native Call)
                 v
[ lwIP Userspace TCP/IP Stack (C++20) ]
                 |
   (socketpair: AF_UNIX, SOCK_DGRAM)
                 v
[ OpenVPN 3 Core Engine (C++20) ]
                 |
     (Encrypted Tunnel Payload)
                 v
[ Remote OpenVPN Server ]
```

1. Local proxy servers bind to `127.0.0.1` (or `0.0.0.0` when LAN access is enabled).
2. Incoming connections pass through the JNI bridge into **lwIP (Lightweight IP 2.2.0)**.
3. lwIP manages TCP/UDP state machines in userspace and produces raw IP frames written to a UNIX `socketpair`.
4. OpenVPN 3 Core encrypts the frames and transmits them across the physical transport socket.
5. No system `VpnService` interface is created, allowing simultaneous operation alongside other VPNs or network tools. Note: Proxy Mode's embedded lwIP virtual interface currently routes IPv4 traffic inside the tunnel.

---

### 2. TUN Mode (System-Wide VPN)

```
[ Android Applications / OS Network Stack ]
                    |
           (Android IP Routing)
                    v
 [ Android VpnService (tun0 interface) ]
                    |
          (TUN File Descriptor)
                    v
  [ OpenVPN 3 Core Engine (C++20) ]
                    |
      (Encrypted Tunnel Payload)
                    v
  [ Remote OpenVPN Server ]
```

1. Android's `VpnService` allocates a virtual network interface (`tun0`) and configures system IP routing tables.
2. The virtual interface descriptor is passed directly to OpenVPN 3 Core.
3. OpenVPN 3 encrypts outbound packets and decrypts inbound packets.
4. Per-app split tunneling rules are applied at the OS level via `VpnService.Builder`.

---

## Supported Directives

| Directive | Status | Description |
|---|---|---|
| `remote [host] [port] [proto]` | Supported | Remote server endpoint and port |
| `proto [udp\|tcp]` | Supported | Transport protocol selection |
| `dev tun` | Supported | Layer 3 IP tunnel mode |
| `auth-user-pass` | Supported | Password authentication (inline or interactive) |
| `<ca>` | Supported | Inline CA certificate validation (external file paths rejected on Android) |
| `<cert>` | Supported | Inline client certificate |
| `<key>` | Supported | Inline client private key |
| `<tls-auth>`, `<tls-crypt>` | Supported | HMAC packet authorization and metadata encryption |
| `cipher`, `data-ciphers` | Supported | Cipher suite selection (AES-GCM, ChaCha20, etc.) |
| `data-ciphers-fallback` | Supported | Fallback cipher suite for legacy servers |
| `auth [digest]` | Supported | Control channel packet authentication HMAC algorithm |
| `remote-cert-tls server` | Supported | Server certificate identity verification |
| `redirect-gateway` | Supported | System default gateway redirection (TUN mode) |
| `dhcp-option DNS [ip]` | Supported | Dynamic DNS server configuration |
| `up`, `down`, `script-security` | Ignored | External script execution is disabled for sandbox safety |

---

## Building from Source

### Prerequisites
- JDK 17
- Android SDK Platform 35
- Android NDK (`27.2.12479018`)
- CMake 3.22.1+

### Build Commands
```bash
# Clone the repository
git clone https://github.com/Eliyardo/Omnia-Android.git
cd Omnia-Android

# Run unit & fuzz tests
./gradlew test

# Run Android Lint
./gradlew lintDebug

# Build release APKs (ABI splits + universal)
./gradlew assembleRelease
```

Release APKs are output to `app/build/outputs/apk/release/`:
- `Omnia-1.4.1-arm64-v8a-release.apk`
- `Omnia-1.4.1-armeabi-v7a-release.apk`
- `Omnia-1.4.1-x86_64-release.apk`
- `Omnia-1.4.1-universal-release.apk`

---

## License

This project is licensed under the **GNU Affero General Public License v3.0 (AGPLv3)**. See [LICENSE](LICENSE) for details.
Third-party component licenses are detailed in [DEPENDENCIES_AND_LICENSES.md](DEPENDENCIES_AND_LICENSES.md).
