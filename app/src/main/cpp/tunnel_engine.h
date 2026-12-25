/*
 * tunnel_engine.h - Core tunnel engine that bridges lwIP with the OpenVPN tunnel
 *
 * Architecture:
 *   Proxy (Kotlin) <-> JNI <-> TunnelEngine <-> lwIP <-> socketpair <-> OpenVPN 3 Core
 */

#ifndef TUNNEL_ENGINE_H
#define TUNNEL_ENGINE_H

#include <jni.h>
#include <string>
#include <memory>
#include <atomic>
#include <mutex>
#include <unordered_map>
#include <functional>
#include <thread>
#include <vector>
#include <deque>
#include <condition_variable>

/* Forward declarations */
struct TunnelConnection;
class OpenVpnClientImpl;
class LwipTunnel;

/*
 * Callback interface from native -> Java
 */
struct TunnelCallbacks {
    JavaVM* jvm = nullptr;
    jobject engineObj = nullptr;  /* Global ref to TunnelEngine instance */

    jmethodID onVpnStateChanged = nullptr;
    jmethodID onTunnelConnected = nullptr;
    jmethodID onTunnelDataReceived = nullptr;
    jmethodID onTunnelSendReady = nullptr;
    jmethodID onTunnelUdpDataReceived = nullptr;
    jmethodID onTunnelConnectionClosed = nullptr;
    jmethodID onStatsUpdated = nullptr;
    jmethodID onLog = nullptr;
    jmethodID onProtectSocket = nullptr;
    jmethodID onEstablishVpn = nullptr;
    jmethodID onServerDnsPushed = nullptr;
    jmethodID onTunDnsQuery = nullptr;
    jmethodID onAuthRequired = nullptr;
    jmethodID onConnectionInfo = nullptr;
    jmethodID onGetLocalSubnets = nullptr;

    JNIEnv* getEnv();
    void log(int level, const char* fmt, ...);
    void stateChanged(int state, const std::string& eventName, const std::string& message);
    void tunnelConnected(int connId, long callbackId);
    void tunnelDataReceived(int connId, long callbackId, const uint8_t* data, int length);
    void tunnelSendReady(int connId, long callbackId);
    void tunnelUdpDataReceived(int connId, long callbackId, const std::string& remoteHost, int remotePort, const uint8_t* data, int length);
    void tunnelConnectionClosed(int connId, long callbackId, const std::string& reason);
    void statsUpdated(uint64_t bytesIn, uint64_t bytesOut);
    bool protectSocket(int socket);
    int establishVpn(const std::string& ip, int prefix,
                     const std::string& ipv6, int prefixIpv6,
                     int mtu,
                     const std::vector<std::string>& dns,
                     const std::vector<std::string>& routes,
                     bool rerouteGwIpv4,
                     bool rerouteGwIpv6,
                     const std::vector<std::string>& excludedRoutes);
    std::vector<std::string> getLocalSubnets(bool ipv6);
    void serverDnsPushed(const std::vector<std::string>& dns);
    std::vector<uint8_t> tunDnsQuery(const uint8_t* query, int length);
    void authRequired(const std::string& type, const std::string& prompt, bool echo, const std::string& cookie);
    void connectionInfoUpdated(const std::string& serverHost, const std::string& serverPort,
                               const std::string& serverProto, const std::string& serverIp,
                               const std::string& vpnIp4, const std::string& vpnIp6,
                               const std::string& gw4, const std::string& gw6,
                               const std::string& clientIp, const std::string& tunName);
};

/*
 * Represents a single proxied TCP connection through the tunnel
 */
struct TunnelConnection {
    int id = -1;
    std::string host;
    int port = 0;

    /* lwIP TCP PCB pointer (stored as void* to avoid lwIP header dep here) */
    void* tcp_pcb = nullptr;
    /* lwIP UDP PCB pointer */
    void* udp_pcb = nullptr;
    bool is_udp = false;

    /* Buffered data from proxy waiting to be sent through lwIP */
    std::vector<uint8_t> sendBuffer;
    std::mutex sendMutex;

    /* State */
    std::atomic<bool> connected{false};
    std::atomic<bool> closing{false};
    std::atomic<bool> tcpAborted{false};
    std::atomic<bool> waitingForSendSpace{false};
    std::atomic<bool> shutdownWritePending{false};
    std::atomic<bool> writeShutdownDone{false};

    long callbackId = 0;
};

/*
 * Main tunnel engine
 */
class TunnelEngine {
public:
    TunnelEngine();
    ~TunnelEngine();

    bool initialize(JNIEnv* env, jobject engineObj);
    int connect(const std::string& profile, const std::string& username, const std::string& password,
                bool isTunMode = false,
                const std::string& securityLevel = "preferred",
                bool enforceTls13 = false,
                const std::string& protoOverride = "adaptive",
                int connTimeout = 60,
                bool ipv6Enabled = true,
                bool bypassLanTun = true,
                const std::string& upstreamProxyHost = "",
                int upstreamProxyPort = 0,
                const std::string& upstreamProxyUser = "",
                const std::string& upstreamProxyPass = "",
                bool upstreamProxyAllowCleartext = false,
                bool interceptDns = false,
                const std::string& privateKeyPassword = "",
                const std::string& challengeResponse = "",
                const std::string& dynamicChallengeCookie = "",
                bool seamlessTunnel = true);
    void disconnect();
    void pause(const std::string& reason);
    void resume();
    void reconnectCore();
    void destroy();
    void cancelPendingDns();
    void setCustomDns(const std::string& dns1, const std::string& dns2);

    int openConnection(const std::string& host, int port, long callbackId);
    int sendData(int connId, const uint8_t* data, int offset, int length);
    void acknowledgeData(int connId, int length);
    void shutdownWrite(int connId);
    void closeConnection(int connId);

    int openUdpConnection(long callbackId);
    int sendUdpData(int connId, const std::string& host, int port, const uint8_t* data, int offset, int length);
    void closeUdpConnection(int connId);

    std::string resolveHostname(const std::string& hostname);

    /* Called by lwIP callbacks */
    void onLwipConnected(int connId);
    void onLwipDataReceived(int connId, const uint8_t* data, int length);
    void onLwipSendReady(int connId);
    void onLwipUdpReceived(int connId, const std::string& remoteHost, int remotePort, const uint8_t* data, int length);
    void onLwipConnectionClosed(int connId, const std::string& reason);
    void onLwipError(int connId, const std::string& error);

    /* Called when OpenVPN establishes the tunnel interface */
    void onTunnelEstablished(const std::string& ip, int prefix, const std::string& gw,
                             const std::vector<std::string>& dns, int mtu = 1500);
    int wrapTunFdForDnsIntercept(int realTunFd);
    bool isDnsInterceptEnabled() const { return interceptDnsEnabled.load(); }
    bool isSeamlessTunnelEnabled() const { return seamlessTunnelEnabled.load(); }
    void requestConnectionInfoFetch() { fetchConnectionInfoPending.store(true); }

    std::shared_ptr<TunnelConnection> getConnection(int connId);

    TunnelCallbacks callbacks;

private:
    std::atomic<bool> running{false};
    std::atomic<int> nextConnId{1};

    std::recursive_mutex connectionsMutex;
    std::unordered_map<int, std::shared_ptr<TunnelConnection>> connections;

    /* Transport thread and owned lwIP instance */
    std::unique_ptr<LwipTunnel> lwipTunnel;
    std::thread lwipThread;
    std::mutex dnsMutex;
    std::string customDns1;
    std::string customDns2;
    std::vector<std::string> lastPushedDns;

    int tunFd[2] = {-1, -1};  /* socketpair: [0]=core side, [1]=lwip side */

    /* TUN Mode DNS interception shim */
    std::atomic<bool> interceptDnsEnabled{false};
    std::atomic<bool> dnsShimRunning{false};
    int dnsShimFd[2] = {-1, -1}; /* socketpair: [0]=core side, [1]=shim side */
    int dnsShimWakeFd = -1;      /* non-blocking eventfd waking dnsShimLoop for worker replies */
    std::atomic<int> tunRealFd{-1}; /* real Android tun0 dup fd owned and closed by shim */
    std::mutex shimOutMutex;
    std::deque<std::vector<uint8_t>> dnsReplyToRealQueue;
    size_t dnsReplyToRealBytes = 0;
    std::deque<std::vector<uint8_t>> shimToRealQueue;
    size_t shimToRealBytes = 0;
    std::mutex dnsShimMutex;
    std::mutex dnsShimLifecycleMutex;
    std::thread dnsShimThread;
    std::mutex dnsQueueMutex;
    std::condition_variable dnsQueueCv;
    std::deque<std::pair<int, std::vector<uint8_t>>> dnsJobQueue;
    std::vector<std::thread> dnsWorkerThreads;
    void dnsShimLoop(int realFd, int shimFd, int wakeFd);
    void dnsWorkerLoop();
    bool enqueueShimToReal(int expectedRealFd, std::vector<uint8_t> pkt, bool notifyWakeFd = true, bool highPriority = false);
    void shutdownDnsShimSockets();
    void stopDnsShim();
    void stopDnsShimLocked();
    void handleInterceptedDnsPacket(const std::vector<uint8_t>& packet, int realFd);

    /* OpenVPN 3 Core client and thread */
    std::mutex ovpnClientMutex;
    std::unique_ptr<OpenVpnClientImpl> ovpnClient;
    std::thread ovpnThread;
    std::atomic<bool> seamlessTunnelEnabled{true};
    std::atomic<bool> fetchConnectionInfoPending{false};
    void runOpenVpn(const std::string& profile, const std::string& username, const std::string& password,
                    bool isTunMode,
                    const std::string& securityLevel, bool enforceTls13,
                    const std::string& protoOverride, int connTimeout,
                    bool ipv6Enabled, bool bypassLanTun,
                    const std::string& upstreamProxyHost, int upstreamProxyPort,
                    const std::string& upstreamProxyUser, const std::string& upstreamProxyPass,
                    bool upstreamProxyAllowCleartext,
                    const std::string& privateKeyPassword,
                    const std::string& challengeResponse,
                    const std::string& dynamicChallengeCookie,
                    bool seamlessTunnel);

    /* Traffic stats */
    std::atomic<uint64_t> bytesIn{0};
    std::atomic<uint64_t> bytesOut{0};
    std::thread statsThread;
    void statsLoop();

    void lwipEventLoop();
    bool startLwip();
    void stopLwip();
};

#endif /* TUNNEL_ENGINE_H */
