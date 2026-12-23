/*
 * lwip_tunnel.cpp - lwIP userspace TCP/IP stack integration
 *
 * This manages the virtual network interface that connects to the OpenVPN tunnel
 * via a socketpair. All proxy TCP connections flow through this stack.
 */

#include "lwip_tunnel.h"
#include "tunnel_engine.h"

#include <android/log.h>
#include <sys/socket.h>
#include <unistd.h>
#include <poll.h>
#include <fcntl.h>
#include <cerrno>
#include <cstring>
#include <arpa/inet.h>
#include <condition_variable>
#include <chrono>

#define LOG_TAG "LwipTunnel"
#ifndef NDEBUG
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, LOG_TAG, __VA_ARGS__)
#define LOGD(...) __android_log_print(ANDROID_LOG_DEBUG, LOG_TAG, __VA_ARGS__)
#else
#define LOGI(...) ((void)0)
#define LOGD(...) ((void)0)
#endif
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, LOG_TAG, __VA_ARGS__)
#define LOGW(...) __android_log_print(ANDROID_LOG_WARN, LOG_TAG, __VA_ARGS__)

/* ============================================================
 * LwipTunnel
 * ============================================================ */

extern "C" u32_t sys_now(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    uint64_t ms = static_cast<uint64_t>(ts.tv_sec) * 1000ULL +
                  static_cast<uint64_t>(ts.tv_nsec) / 1000000ULL;
    return static_cast<u32_t>(ms);
}

LwipTunnel::LwipTunnel(TunnelEngine* eng) : engine(eng) {
    memset(&tunNetif, 0, sizeof(tunNetif));
}

LwipTunnel::~LwipTunnel() {
    shutdown();
}

std::shared_ptr<LwipTunnel::CallbackCtx> LwipTunnel::registerCallbackCtx(int connId) {
    auto ctx = std::make_shared<CallbackCtx>(this, connId);
    cbContexts[connId] = ctx;
    return ctx;
}

void LwipTunnel::unregisterCallbackCtx(int connId) {
    auto it = cbContexts.find(connId);
    if (it != cbContexts.end()) {
        if (it->second) {
            it->second->self.store(nullptr);
        }
        cbContexts.erase(it);
    }
}

bool LwipTunnel::init(int fd) {
    if (fd < 0) {
        LOGE("LwipTunnel::init called with invalid fd=%d", fd);
        return false;
    }
    tunFd = fd;

    /* Make tun fd non-blocking for poll-based event loop */
    int flags = fcntl(tunFd, F_GETFL, 0);
    if (flags >= 0) {
        if (fcntl(tunFd, F_SETFL, flags | O_NONBLOCK) < 0) {
            LOGW("Failed to set O_NONBLOCK on tun fd: %s", strerror(errno));
        }
    } else {
        LOGW("fcntl(F_GETFL) failed on tun fd: %s", strerror(errno));
    }

    /* Initialize lwIP stack once per process */
    static std::once_flag s_lwipInitOnce;
    std::call_once(s_lwipInitOnce, []() {
        lwip_init();
        LOGI("lwIP initialized (version %s)", LWIP_VERSION_STRING);
    });
    initialized = true;
    return true;
}

void LwipTunnel::configure(const std::string& localIp, int prefixLen,
                           const std::string& gateway,
                           const std::string& dns1, const std::string& dns2,
                           int mtu) {
    std::lock_guard<std::recursive_mutex> lock(lwipMutex);
    if (!initialized) return;

    ip4_addr_t ip = {0}, mask = {0}, gw = {0};

    if (ip4addr_aton(localIp.c_str(), &ip) != 1) {
        LOGW("configure: invalid local IPv4 '%s', falling back to 10.8.0.2", localIp.c_str());
        ip4addr_aton("10.8.0.2", &ip);
    }
    if (ip4addr_aton(gateway.c_str(), &gw) != 1) {
        LOGW("configure: invalid gateway IPv4 '%s', falling back to 10.8.0.1", gateway.c_str());
        ip4addr_aton("10.8.0.1", &gw);
    }

    /* Calculate netmask from prefix length */
    uint32_t maskVal = (prefixLen <= 0 || prefixLen > 32) ? 0 : (~0U << (32 - prefixLen));
    ip4_addr_set_u32(&mask, htonl(maskVal));

    /* Clamp MTU to valid IPv4 bounds */
    u16_t effectiveMtu = static_cast<u16_t>((mtu >= 576 && mtu <= 1500) ? mtu : 1500);

    /* Add or update the virtual network interface */
    tunNetif.state = this;  /* Store LwipTunnel* for callbacks */

    if (tunNetif.flags & NETIF_FLAG_UP) {
        netif_set_addr(&tunNetif, &ip, &mask, &gw);
        tunNetif.mtu = effectiveMtu;
    } else {
        struct netif* added = netif_add(&tunNetif, &ip, &mask, &gw, this, netifInitFunc, ip_input);
        if (!added) {
            LOGE("netif_add failed for virtual lwIP interface");
            return;
        }
        tunNetif.mtu = effectiveMtu;
        netif_set_default(&tunNetif);
        netif_set_up(&tunNetif);
        netif_set_link_up(&tunNetif);
    }

    /* Compact valid IPv4 DNS servers starting at slot 0 (lwIP rejects queries if slot 0 is IP_ADDR_ANY). */
    auto applyCompactedIpv4Dns = [](const std::string& raw1, const std::string& raw2, const char* caller) {
        u8_t slot = 0;
        auto trySlot = [&](const std::string& raw, const char* label) {
            if (raw.empty() || slot >= DNS_MAX_SERVERS) return;
            ip_addr_t dnsAddr = {0};
            if (ipaddr_aton(raw.c_str(), &dnsAddr) == 1 && IP_IS_V4_VAL(dnsAddr)) {
                dns_setserver(slot++, &dnsAddr);
            } else {
                LOGW("%s: ignoring invalid/unsupported %s '%s'", caller, label, raw.c_str());
            }
        };
        trySlot(raw1, "DNS1");
        trySlot(raw2, "DNS2");
        while (slot < DNS_MAX_SERVERS) {
            dns_setserver(slot++, nullptr);
        }
    };
    applyCompactedIpv4Dns(dns1, dns2, "configure");

    LOGI("lwIP configured: IP=%s/%d GW=%s MTU=%u DNS=%s,%s",
         localIp.c_str(), prefixLen, gateway.c_str(), effectiveMtu,
         dns1.c_str(), dns2.c_str());
}

void LwipTunnel::setDnsServers(const std::string& dns1, const std::string& dns2) {
    std::lock_guard<std::recursive_mutex> lock(lwipMutex);
    if (!initialized) return;

    u8_t slot = 0;
    auto trySlot = [&](const std::string& raw) {
        if (raw.empty() || slot >= DNS_MAX_SERVERS) return;
        ip_addr_t dnsAddr = {0};
        if (ipaddr_aton(raw.c_str(), &dnsAddr) == 1 && IP_IS_V4_VAL(dnsAddr)) {
            dns_setserver(slot++, &dnsAddr);
        } else {
            LOGW("setDnsServers: invalid IP address '%s'", raw.c_str());
        }
    };
    trySlot(dns1);
    trySlot(dns2);
    while (slot < DNS_MAX_SERVERS) {
        dns_setserver(slot++, nullptr);
    }

    LOGI("lwIP DNS servers updated dynamically: DNS1=%s, DNS2=%s",
         dns1.c_str(), dns2.c_str());
}

void LwipTunnel::poll() {
    std::lock_guard<std::recursive_mutex> lock(lwipMutex);
    if (!initialized) return;
    sys_check_timeouts();
}

void LwipTunnel::processIncomingPackets() {
    std::lock_guard<std::recursive_mutex> lock(lwipMutex);
    if (!initialized || tunFd < 0) return;

    /* Read of IP packets from the tun fd (sized for max IP packet size 64KB) */
    static thread_local std::vector<uint8_t> packetBuffer(65536);
    uint8_t* buffer = packetBuffer.data();
    size_t bufSize = packetBuffer.size();

    for (int i = 0; i < 64; i++) {  /* Process up to 64 packets per call */
        ssize_t len = read(tunFd, buffer, bufSize);
        if (len > 65535) {
            LOGW("Dropping oversized incoming packet (len=%zd)", len);
            continue;
        }
        if (len <= 0) {
            if (len < 0 && errno == EINTR) continue;
            if (len < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
                LOGE("Error reading from tun fd: %s", strerror(errno));
            }
            break;
        }

        /* Allocate pbuf and feed to lwIP */
        struct pbuf* p = pbuf_alloc(PBUF_RAW, (u16_t)len, PBUF_POOL);
        if (p) {
            pbuf_take(p, buffer, (u16_t)len);
            if (tunNetif.input && tunNetif.input(p, &tunNetif) != ERR_OK) {
                pbuf_free(p);
                LOGW("lwIP rejected incoming packet (len=%zd)", len);
            } else if (!tunNetif.input) {
                pbuf_free(p);
            }
        } else {
            LOGW("pbuf_alloc failed for incoming packet (len=%zd)", len);
        }
    }
}

int LwipTunnel::connectTcp(int connId, const std::string& host, int port) {
    if (port < 1 || port > 65535) {
        LOGE("connectTcp: invalid port %d for connection %d", port, connId);
        return -1;
    }
    std::lock_guard<std::recursive_mutex> lock(lwipMutex);
    if (!initialized) return -1;

    /* Create TCP PCB */
    struct tcp_pcb* pcb = tcp_new();
    if (!pcb) {
        LOGE("tcp_new() failed for connection %d", connId);
        return -1;
    }

    /* Register per-connection callback context (eliminates global pointer trampoline) */
    auto cbCtx = registerCallbackCtx(connId);
    CallbackCtx* rawCtx = cbCtx.get();
    tcp_arg(pcb, rawCtx);
    tcp_err(pcb, tcpErrCb);
    tcp_recv(pcb, tcpRecvCb);
    tcp_sent(pcb, tcpSentCb);

    /* Store PCB in the connection object */
    auto conn = engine->getConnection(connId);
    if (conn) {
        conn->tcp_pcb = pcb;
    }

    /* Resolve the host and connect */
    ip_addr_t destAddr;

    /* Try parsing as IP address first */
    if (ipaddr_aton(host.c_str(), &destAddr)) {
        /* Direct IP address */
        err_t err = tcp_connect(pcb, &destAddr, (u16_t)port, tcpConnectedCb);
        if (err != ERR_OK) {
            LOGE("tcp_connect failed: %d", err);
            tcp_arg(pcb, nullptr);
            tcp_recv(pcb, nullptr);
            tcp_err(pcb, nullptr);
            tcp_sent(pcb, nullptr);
            tcp_abort(pcb);
            if (conn) conn->tcp_pcb = nullptr;
            unregisterCallbackCtx(connId);
            return -1;
        }
        LOGD("TCP connecting to %s:%d (connId=%d)", host.c_str(), port, connId);
    } else {
        /* Need DNS resolution through the tunnel.
         * Heap-allocate a weak_ptr<CallbackCtx> freed inside dnsFoundCb so lwIP can never
         * dereference a freed CallbackCtx even if closeTcp()/shutdown() ran while in flight. */
        auto* dnsWeakArg = new std::weak_ptr<CallbackCtx>(cbCtx);
        ip_addr_t resolved;
        err_t dns_err = dns_gethostbyname(host.c_str(), &resolved, dnsFoundCb, dnsWeakArg);
        if (dns_err == ERR_OK) {
            delete dnsWeakArg;
            /* Already cached */
            err_t err = tcp_connect(pcb, &resolved, (u16_t)port, tcpConnectedCb);
            if (err != ERR_OK) {
                LOGE("tcp_connect after DNS failed: %d", err);
                tcp_arg(pcb, nullptr);
                tcp_recv(pcb, nullptr);
                tcp_err(pcb, nullptr);
                tcp_sent(pcb, nullptr);
                tcp_abort(pcb);
                if (conn) conn->tcp_pcb = nullptr;
                unregisterCallbackCtx(connId);
                return -1;
            }
        } else if (dns_err == ERR_INPROGRESS) {
            /* DNS query sent through tunnel; dnsFoundCb owns and deletes dnsWeakArg */
            LOGD("DNS resolution in progress for %s (connId=%d)", host.c_str(), connId);
        } else {
            delete dnsWeakArg;
            LOGE("DNS lookup failed for %s: %d", host.c_str(), dns_err);
            tcp_arg(pcb, nullptr);
            tcp_recv(pcb, nullptr);
            tcp_err(pcb, nullptr);
            tcp_sent(pcb, nullptr);
            tcp_abort(pcb);
            if (conn) conn->tcp_pcb = nullptr;
            unregisterCallbackCtx(connId);
            return -1;
        }
    }

    return 0;
}

int LwipTunnel::sendTcpData(int connId, const uint8_t* data, int length) {
    if (length <= 0 || !data) return 0;
    std::lock_guard<std::recursive_mutex> lock(lwipMutex);
    auto conn = engine->getConnection(connId);
    if (!conn || !conn->tcp_pcb || conn->closing.load() ||
        conn->shutdownWritePending.load() || conn->writeShutdownDone.load()) {
        return -1;
    }

    struct tcp_pcb* pcb = static_cast<struct tcp_pcb*>(conn->tcp_pcb);

    static constexpr size_t kMaxSendBufferBytes = 1048576; // 1 MB backpressure queue

    /* Preserve stream order: if data is already buffered, append up to headroom or signal backpressure (0) */
    {
        std::lock_guard<std::mutex> slock(conn->sendMutex);
        if (!conn->sendBuffer.empty()) {
            size_t freeSpace = kMaxSendBufferBytes - std::min(conn->sendBuffer.size(), kMaxSendBufferBytes);
            if (freeSpace == 0) {
                conn->waitingForSendSpace.store(true);
                return 0; // Backpressure: caller waits for onTunnelSendReady
            }
            size_t toQueue = std::min(static_cast<size_t>(length), freeSpace);
            conn->sendBuffer.insert(conn->sendBuffer.end(), data, data + toQueue);
            if (toQueue < static_cast<size_t>(length) || freeSpace - toQueue == 0) {
                conn->waitingForSendSpace.store(true);
            }
            return static_cast<int>(toQueue);
        }
    }

    /* Check available lwIP send buffer */
    u16_t available = tcp_sndbuf(pcb);
    int toSend = (length < available) ? length : available;

    if (toSend <= 0) {
        std::lock_guard<std::mutex> slock(conn->sendMutex);
        size_t freeSpace = kMaxSendBufferBytes - std::min(conn->sendBuffer.size(), kMaxSendBufferBytes);
        if (freeSpace == 0) {
            conn->waitingForSendSpace.store(true);
            return 0;
        }
        size_t toQueue = std::min(static_cast<size_t>(length), freeSpace);
        conn->sendBuffer.insert(conn->sendBuffer.end(), data, data + toQueue);
        if (toQueue < static_cast<size_t>(length) || freeSpace - toQueue == 0) {
            conn->waitingForSendSpace.store(true);
        }
        return static_cast<int>(toQueue);
    }

    err_t err = tcp_write(pcb, data, (u16_t)toSend, TCP_WRITE_FLAG_COPY);
    if (err == ERR_MEM) {
        // Transient segment/queue pool exhaustion; buffer up to headroom or signal backpressure (0)
        std::lock_guard<std::mutex> slock(conn->sendMutex);
        size_t freeSpace = kMaxSendBufferBytes - std::min(conn->sendBuffer.size(), kMaxSendBufferBytes);
        if (freeSpace == 0) {
            conn->waitingForSendSpace.store(true);
            return 0;
        }
        size_t toQueue = std::min(static_cast<size_t>(length), freeSpace);
        conn->sendBuffer.insert(conn->sendBuffer.end(), data, data + toQueue);
        if (toQueue < static_cast<size_t>(length) || freeSpace - toQueue == 0) {
            conn->waitingForSendSpace.store(true);
        }
        return static_cast<int>(toQueue);
    }
    if (err != ERR_OK) {
        LOGE("tcp_write failed: %d (connId=%d)", err, connId);
        return -1;
    }

    tcp_output(pcb);

    /* Buffer as much of the remainder as fits and report exact accepted count */
    int accepted = toSend;
    if (toSend < length) {
        std::lock_guard<std::mutex> slock(conn->sendMutex);
        size_t freeSpace = kMaxSendBufferBytes - std::min(conn->sendBuffer.size(), kMaxSendBufferBytes);
        size_t rem = static_cast<size_t>(length - toSend);
        size_t toQueue = std::min(rem, freeSpace);
        if (toQueue > 0) {
            conn->sendBuffer.insert(conn->sendBuffer.end(), data + toSend, data + toSend + toQueue);
            accepted += static_cast<int>(toQueue);
        }
        if (toQueue < rem || freeSpace - toQueue == 0) {
            conn->waitingForSendSpace.store(true);
        }
    }

    return accepted;
}

void LwipTunnel::shutdownWriteTcp(int connId) {
    std::lock_guard<std::recursive_mutex> lock(lwipMutex);
    auto conn = engine->getConnection(connId);
    if (!conn || !conn->tcp_pcb || conn->closing.load() || conn->writeShutdownDone.load()) return;

    struct tcp_pcb* pcb = static_cast<struct tcp_pcb*>(conn->tcp_pcb);
    bool bufferEmpty = false;
    {
        std::lock_guard<std::mutex> slock(conn->sendMutex);
        if (conn->sendBuffer.empty()) {
            bufferEmpty = true;
            conn->shutdownWritePending.store(false);
            conn->writeShutdownDone.store(true);
        } else {
            conn->shutdownWritePending.store(true);
        }
    }
    if (bufferEmpty) {
        err_t err = tcp_shutdown(pcb, 0, 1);
        if (err == ERR_OK) {
            tcp_output(pcb);
        } else if (err == ERR_MEM) {
            // Retry half-close on the next tcpSentCb once lwIP frees segment/queue space
            std::lock_guard<std::mutex> slock(conn->sendMutex);
            conn->shutdownWritePending.store(true);
            conn->writeShutdownDone.store(false);
        } else {
            LOGW("tcp_shutdown failed: %d (connId=%d)", err, connId);
        }
    }
}

void LwipTunnel::acknowledgeTcpData(int connId, int length) {
    if (length <= 0 || length > 65535) return;
    std::lock_guard<std::recursive_mutex> lock(lwipMutex);
    auto conn = engine->getConnection(connId);
    if (!conn || !conn->tcp_pcb || conn->closing.load()) return;

    struct tcp_pcb* pcb = static_cast<struct tcp_pcb*>(conn->tcp_pcb);
    tcp_recved(pcb, static_cast<u16_t>(length));
}

void LwipTunnel::closeTcp(int connId) {
    std::lock_guard<std::recursive_mutex> lock(lwipMutex);
    auto conn = engine->getConnection(connId);
    if (!conn) return;

    struct tcp_pcb* pcb = static_cast<struct tcp_pcb*>(conn->tcp_pcb);
    conn->tcp_pcb = nullptr; /* Mark null FIRST to avoid race */

    if (!pcb) {
        unregisterCallbackCtx(connId);
        return; /* Already freed by lwIP error callback! */
    }

    tcp_arg(pcb, nullptr);
    tcp_recv(pcb, nullptr);
    tcp_err(pcb, nullptr);
    tcp_sent(pcb, nullptr);

    err_t err = tcp_close(pcb);
    if (err != ERR_OK) {
        conn->tcpAborted.store(true);
        tcp_abort(pcb);
    }
    unregisterCallbackCtx(connId);
}

int LwipTunnel::openUdp(int connId) {
    std::lock_guard<std::recursive_mutex> lock(lwipMutex);
    if (!initialized) return -1;

    struct udp_pcb* pcb = udp_new();
    if (!pcb) {
        LOGE("udp_new() failed for connId %d", connId);
        return -1;
    }

    err_t err = udp_bind(pcb, IP_ADDR_ANY, 0);
    if (err != ERR_OK) {
        LOGE("udp_bind failed: %d for connId %d", err, connId);
        udp_remove(pcb);
        return -1;
    }

    auto cbCtx = registerCallbackCtx(connId);
    udp_recv(pcb, udpRecvCb, cbCtx.get());

    auto conn = engine->getConnection(connId);
    if (conn) {
        conn->udp_pcb = pcb;
        conn->is_udp = true;
        conn->connected.store(true);
    }

    LOGD("UDP PCB opened and bound to local port %u (connId=%d)", pcb->local_port, connId);
    return 0;
}

int LwipTunnel::sendUdpData(int connId, const std::string& host, int port, const uint8_t* data, int length) {
    std::lock_guard<std::recursive_mutex> lock(lwipMutex);
    if (!initialized || length < 0 || length > 65507 || port <= 0 || port > 65535) return -1;

    auto conn = engine->getConnection(connId);
    if (!conn || !conn->udp_pcb || conn->closing.load()) return -1;

    struct udp_pcb* pcb = static_cast<struct udp_pcb*>(conn->udp_pcb);

    ip_addr_t destAddr;
    if (!ipaddr_aton(host.c_str(), &destAddr)) {
        LOGW("sendUdpData: invalid destination IP '%s'", host.c_str());
        return -1;
    }

    struct pbuf* p = pbuf_alloc(PBUF_TRANSPORT, (u16_t)length, PBUF_RAM);
    if (!p) {
        LOGE("sendUdpData: pbuf_alloc failed (len=%d)", length);
        return -1;
    }

    if (length > 0) {
        pbuf_take(p, data, (u16_t)length);
    }

    err_t err = udp_sendto_if(pcb, p, &destAddr, (u16_t)port, &tunNetif);
    pbuf_free(p);

    if (err != ERR_OK) {
        LOGE("udp_sendto_if failed: %d (connId=%d, port=%d)", err, connId, port);
        return -1;
    }

    return length;
}

void LwipTunnel::closeUdp(int connId) {
    std::lock_guard<std::recursive_mutex> lock(lwipMutex);
    auto conn = engine->getConnection(connId);
    if (!conn) return;

    struct udp_pcb* pcb = static_cast<struct udp_pcb*>(conn->udp_pcb);
    conn->udp_pcb = nullptr;

    if (!pcb) {
        unregisterCallbackCtx(connId);
        return;
    }

    udp_recv(pcb, nullptr, nullptr);
    udp_remove(pcb);
    unregisterCallbackCtx(connId);
    LOGD("UDP PCB closed for connId=%d", connId);
}

struct DnsWaitContext {
    std::mutex mtx;
    std::condition_variable cv;
    bool done = false;
    std::string ip;
};

std::string LwipTunnel::resolveHost(const std::string& hostname) {
    if (hostname.empty()) return "";

    ip_addr_t addr;
    auto sharedCtx = std::make_shared<DnsWaitContext>();
    auto* rawCtxPtr = new std::shared_ptr<DnsWaitContext>(sharedCtx);

    {
        std::lock_guard<std::recursive_mutex> lock(lwipMutex);
        if (!initialized) {
            delete rawCtxPtr;
            return "";
        }
        // Single dns_gethostbyname call avoids emitting a duplicate query on cache miss
        err_t err = dns_gethostbyname(hostname.c_str(), &addr, [](const char* name, const ip_addr_t* ipaddr, void* arg) {
            auto* pShared = static_cast<std::shared_ptr<DnsWaitContext>*>(arg);
            if (pShared && *pShared) {
                auto ctx = *pShared;
                {
                    std::lock_guard<std::mutex> lk(ctx->mtx);
                    if (ipaddr) {
                        char buf[64];
                        ipaddr_ntoa_r(ipaddr, buf, sizeof(buf));
                        ctx->ip = buf;
                    }
                    ctx->done = true;
                }
                ctx->cv.notify_one();
            }
            delete pShared;
        }, rawCtxPtr);

        if (err == ERR_OK) {
            delete rawCtxPtr;
            char buf[64];
            ipaddr_ntoa_r(&addr, buf, sizeof(buf));
            return std::string(buf);
        } else if (err != ERR_INPROGRESS) {
            delete rawCtxPtr;
            return "";
        }
        {
            std::lock_guard<std::mutex> plock(pendingDnsMutex);
            std::erase_if(pendingDnsWaiters, [](const std::weak_ptr<DnsWaitContext>& w) { return w.expired(); });
            pendingDnsWaiters.push_back(sharedCtx);
        }
    }

    std::unique_lock<std::mutex> lk(sharedCtx->mtx);
    sharedCtx->cv.wait_for(lk, std::chrono::milliseconds(3000), [&sharedCtx] {
        return sharedCtx->done;
    });

    return sharedCtx->ip;
}

void LwipTunnel::shutdown() {
    std::lock_guard<std::recursive_mutex> lock(lwipMutex);
    if (!initialized) return;

    netif_set_down(&tunNetif);
    netif_remove(&tunNetif);
    dns_setserver(0, nullptr);
    dns_setserver(1, nullptr);
    for (auto& [id, ctx] : cbContexts) {
        if (ctx) {
            ctx->self.store(nullptr);
        }
    }
    cbContexts.clear();

    // Wake any blocked resolveHost() callers immediately so disconnect()/destroy() never stalls 3s
    cancelPendingDns();

    initialized = false;
    LOGI("lwIP shut down");
}

void LwipTunnel::cancelPendingDns() {
    std::vector<std::weak_ptr<DnsWaitContext>> waiters;
    {
        std::lock_guard<std::mutex> plock(pendingDnsMutex);
        waiters.swap(pendingDnsWaiters);
    }
    for (auto& w : waiters) {
        if (auto ctx = w.lock()) {
            {
                std::lock_guard<std::mutex> lk(ctx->mtx);
                ctx->done = true;
            }
            ctx->cv.notify_all();
        }
    }
}

void LwipTunnel::writeToTun(struct pbuf* p) {
    if (tunFd < 0 || !p) return;

    /* Linearize the pbuf chain into a 64KB thread-local buffer to support all MTU sizes */
    static thread_local std::vector<uint8_t> buffer(65536);
    u16_t totalLen = p->tot_len;
    if (totalLen > buffer.size()) {
        LOGW("Packet too large: %u bytes", totalLen);
        return;
    }

    pbuf_copy_partial(p, buffer.data(), totalLen, 0);

    ssize_t written;
    do {
        written = send(tunFd, buffer.data(), totalLen, MSG_NOSIGNAL);
    } while (written < 0 && errno == EINTR);
    if (written < 0) {
        if (errno != EAGAIN && errno != EWOULDBLOCK) {
            LOGE("Error writing to tun fd: %s", strerror(errno));
        }
    }
}

/* ============================================================
 * lwIP static callbacks (trampolines)
 * ============================================================ */

err_t LwipTunnel::netifInitFunc(struct netif* netif) {
    netif->name[0] = 't';
    netif->name[1] = 'u';
    netif->output = netifOutputFunc;
#if LWIP_IPV6
    netif->output_ip6 = netifOutput6Func;
#endif
    netif->mtu = 1500;
    netif->flags = NETIF_FLAG_BROADCAST | NETIF_FLAG_LINK_UP | NETIF_FLAG_UP;
    return ERR_OK;
}

err_t LwipTunnel::netifOutputFunc(struct netif* netif, struct pbuf* p, const ip4_addr_t* ipaddr) {
    LwipTunnel* self = static_cast<LwipTunnel*>(netif->state);
    if (self) {
        self->writeToTun(p);
    }
    return ERR_OK;
}

#if LWIP_IPV6
err_t LwipTunnel::netifOutput6Func(struct netif* netif, struct pbuf* p, const ip6_addr_t* ipaddr) {
    LwipTunnel* self = static_cast<LwipTunnel*>(netif->state);
    if (self) {
        self->writeToTun(p);
    }
    return ERR_OK;
}
#endif

err_t LwipTunnel::tcpConnectedCb(void* arg, struct tcp_pcb* tpcb, err_t err) {
    auto* ctx = static_cast<CallbackCtx*>(arg);
    LwipTunnel* self = ctx ? ctx->self.load() : nullptr;
    if (!self) return ERR_OK;
    int connId = ctx->connId;

    if (err != ERR_OK) {
        LOGE("TCP connection failed: %d (connId=%d)", err, connId);
        return ERR_OK;
    }

    LOGD("TCP connected (connId=%d)", connId);

    if (self->engine) {
        auto conn = self->engine->getConnection(connId);
        self->engine->onLwipConnected(connId);
        if (conn && conn->tcpAborted.load()) {
            return ERR_ABRT;
        }
    }
    return ERR_OK;
}

err_t LwipTunnel::tcpRecvCb(void* arg, struct tcp_pcb* tpcb, struct pbuf* p, err_t err) {
    auto* ctx = static_cast<CallbackCtx*>(arg);
    LwipTunnel* self = ctx ? ctx->self.load() : nullptr;
    if (!self) {
        if (p) pbuf_free(p);
        return ERR_OK;
    }
    int connId = ctx->connId;

    if (!p) {
        /* Connection closed by remote */
        LOGD("TCP connection closed by remote (connId=%d)", connId);
        bool aborted = false;
        if (tpcb) {
            tcp_arg(tpcb, nullptr);
            tcp_recv(tpcb, nullptr);
            tcp_err(tpcb, nullptr);
            tcp_sent(tpcb, nullptr);
            if (tcp_close(tpcb) != ERR_OK) {
                tcp_abort(tpcb);
                aborted = true;
            }
        }
        if (self->engine) {
            auto conn = self->engine->getConnection(connId);
            if (conn) {
                conn->tcp_pcb = nullptr;
            }
            self->engine->onLwipConnectionClosed(connId, "Remote closed");
        }
        self->unregisterCallbackCtx(connId);
        return aborted ? ERR_ABRT : ERR_OK;
    }

    if (err != ERR_OK) {
        pbuf_free(p);
        return err;
    }

    /* Copy data from pbuf chain */
    u16_t totalLen = p->tot_len;
    std::vector<uint8_t> buffer(totalLen);
    pbuf_copy_partial(p, buffer.data(), totalLen, 0);

    /* Free pbuf memory immediately.
     * Note: We intentionally do NOT call tcp_recved() here.
     * Backpressure flow control: tcp_recved() is invoked via acknowledgeTcpData()
     * after the Kotlin proxy client consumes and flushes the data. */
    pbuf_free(p);

    /* Hold shared_ptr so we can check tcpAborted even if onLwipDataReceived calls closeTcp()->tcp_abort() */
    std::shared_ptr<TunnelConnection> conn = self->engine ? self->engine->getConnection(connId) : nullptr;
    if (self->engine) {
        self->engine->onLwipDataReceived(connId, buffer.data(), totalLen);
    }
    if (conn && conn->tcpAborted.load()) {
        return ERR_ABRT;
    }

    return ERR_OK;
}

void LwipTunnel::tcpErrCb(void* arg, err_t err) {
    auto* ctx = static_cast<CallbackCtx*>(arg);
    LwipTunnel* self = ctx ? ctx->self.load() : nullptr;
    if (!self) return;
    int connId = ctx->connId;

    const char* errStr;
    switch (err) {
        case ERR_ABRT: errStr = "Connection aborted"; break;
        case ERR_RST: errStr = "Connection reset"; break;
        case ERR_CLSD: errStr = "Connection closed"; break;
        case ERR_CONN: errStr = "Connection refused"; break;
        case ERR_TIMEOUT: errStr = "Connection timed out"; break;
        default: errStr = "Unknown error"; break;
    }

    LOGE("TCP error on connId=%d: %s (%d)", connId, errStr, err);

    if (self->engine) {
        /* PCB is already freed by lwIP when error callback is called */
        auto conn = self->engine->getConnection(connId);
        if (conn) {
            conn->tcp_pcb = nullptr;
        }
        self->engine->onLwipError(connId, errStr);
    }
    self->unregisterCallbackCtx(connId);
}

err_t LwipTunnel::tcpSentCb(void* arg, struct tcp_pcb* tpcb, u16_t len) {
    auto* ctx = static_cast<CallbackCtx*>(arg);
    LwipTunnel* self = ctx ? ctx->self.load() : nullptr;
    if (!self || !self->engine) return ERR_OK;
    int connId = ctx->connId;

    bool notifyReady = false;
    bool finishShutdownWrite = false;
    static constexpr size_t kMaxSendBufferBytes = 1048576;

    auto conn = self->engine->getConnection(connId);
    if (conn) {
        std::lock_guard<std::mutex> lock(conn->sendMutex);
        if (!conn->sendBuffer.empty()) {
            u16_t available = tcp_sndbuf(tpcb);
            int toSend = (conn->sendBuffer.size() < available)
                         ? (int)conn->sendBuffer.size() : available;
            if (toSend > 0) {
                err_t err = tcp_write(tpcb, conn->sendBuffer.data(),
                                      (u16_t)toSend, TCP_WRITE_FLAG_COPY);
                if (err == ERR_OK) {
                    conn->sendBuffer.erase(conn->sendBuffer.begin(),
                                           conn->sendBuffer.begin() + toSend);
                    tcp_output(tpcb);
                }
            }
        }
        if (conn->waitingForSendSpace.load() && conn->sendBuffer.size() <= (kMaxSendBufferBytes * 3) / 4) {
            conn->waitingForSendSpace.store(false);
            notifyReady = true;
        }
        if (conn->shutdownWritePending.load() && conn->sendBuffer.empty() && !conn->writeShutdownDone.load()) {
            conn->shutdownWritePending.store(false);
            conn->writeShutdownDone.store(true);
            finishShutdownWrite = true;
        }
    }

    if (finishShutdownWrite && conn && conn->tcp_pcb == tpcb && !conn->closing.load()) {
        err_t err = tcp_shutdown(tpcb, 0, 1);
        if (err == ERR_OK) {
            tcp_output(tpcb);
        } else if (err == ERR_MEM) {
            std::lock_guard<std::mutex> lock(conn->sendMutex);
            conn->shutdownWritePending.store(true);
            conn->writeShutdownDone.store(false);
        } else {
            LOGW("Deferred tcp_shutdown failed: %d (connId=%d)", err, connId);
        }
    }
    if (notifyReady) {
        self->engine->onLwipSendReady(connId);
    }
    if (conn && conn->tcpAborted.load()) {
        return ERR_ABRT;
    }

    return ERR_OK;
}

void LwipTunnel::udpRecvCb(void* arg, struct udp_pcb* pcb, struct pbuf* p,
                          const ip_addr_t* addr, u16_t port) {
    if (!p) return;
    auto* ctx = static_cast<CallbackCtx*>(arg);
    LwipTunnel* self = ctx ? ctx->self.load() : nullptr;
    if (!self) {
        pbuf_free(p);
        return;
    }
    int connId = ctx->connId;

    char ipStr[64] = {0};
    if (addr) {
        ipaddr_ntoa_r(addr, ipStr, sizeof(ipStr));
    }

    u16_t totalLen = p->tot_len;
    std::vector<uint8_t> buffer(totalLen);
    pbuf_copy_partial(p, buffer.data(), totalLen, 0);

    pbuf_free(p);

    if (self->engine) {
        self->engine->onLwipUdpReceived(connId, ipStr, (int)port, buffer.data(), (int)totalLen);
    }
}

void LwipTunnel::dnsFoundCb(const char* name, const ip_addr_t* ipaddr, void* callback_arg) {
    auto* weakPtr = static_cast<std::weak_ptr<CallbackCtx>*>(callback_arg);
    std::shared_ptr<CallbackCtx> ctx = weakPtr ? weakPtr->lock() : nullptr;
    delete weakPtr;
    if (!ctx) return;
    LwipTunnel* self = ctx->self.load();
    if (!self) return;
    int connId = ctx->connId;

    std::lock_guard<std::recursive_mutex> lock(self->lwipMutex);
    // Re-check after acquiring lock in case closeTcp()/shutdown() ran concurrently
    if (!ctx->self.load()) return;

    if (!ipaddr) {
        LOGE("DNS resolution failed for %s (connId=%d)", name ? name : "?", connId);
        if (self->engine) {
            auto conn = self->engine->getConnection(connId);
            if (conn && conn->tcp_pcb) {
                struct tcp_pcb* pcb = static_cast<struct tcp_pcb*>(conn->tcp_pcb);
                conn->tcp_pcb = nullptr;
                tcp_arg(pcb, nullptr);
                tcp_recv(pcb, nullptr);
                tcp_err(pcb, nullptr);
                tcp_sent(pcb, nullptr);
                tcp_abort(pcb);
            }
            self->engine->onLwipError(connId, "DNS resolution failed");
        }
        self->unregisterCallbackCtx(connId);
        return;
    }

    char addrBuf[64];
    ipaddr_ntoa_r(ipaddr, addrBuf, sizeof(addrBuf));
    LOGD("DNS resolved %s -> %s (connId=%d)", name ? name : "?", addrBuf, connId);

    /* Complete the TCP connection */
    if (self->engine) {
        auto conn = self->engine->getConnection(connId);
        if (conn && conn->tcp_pcb) {
            struct tcp_pcb* pcb = static_cast<struct tcp_pcb*>(conn->tcp_pcb);
            err_t err = tcp_connect(pcb, ipaddr, (u16_t)conn->port, tcpConnectedCb);
            if (err != ERR_OK) {
                LOGE("tcp_connect after DNS failed: %d (connId=%d)", err, connId);
                conn->tcp_pcb = nullptr;
                tcp_arg(pcb, nullptr);
                tcp_recv(pcb, nullptr);
                tcp_err(pcb, nullptr);
                tcp_sent(pcb, nullptr);
                tcp_abort(pcb);
                self->engine->onLwipError(connId, "Connection failed after DNS");
                self->unregisterCallbackCtx(connId);
            }
        }
    }
}
