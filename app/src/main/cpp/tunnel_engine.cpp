/*
 * tunnel_engine.cpp - Core tunnel engine implementation
 */

#include "tunnel_engine.h"
#include "lwip_tunnel.h"
#include "openvpn_client_impl.h"

#include <android/log.h>
#include <sys/socket.h>
#include <unistd.h>
#include <poll.h>
#include <cerrno>
#include <cstring>
#include <cstdarg>
#include <signal.h>
#include <fcntl.h>
#include <pthread.h>

#define LOG_TAG "TunnelEngine"
#ifndef NDEBUG
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, LOG_TAG, __VA_ARGS__)
#define LOGD(...) __android_log_print(ANDROID_LOG_DEBUG, LOG_TAG, __VA_ARGS__)
#else
#define LOGI(...) ((void)0)
#define LOGD(...) ((void)0)
#endif
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, LOG_TAG, __VA_ARGS__)

/* ============================================================
 * TunnelCallbacks implementation
 * ============================================================ */

namespace {
    struct JniThreadAttacher {
        JavaVM* vm = nullptr;
        bool attached = false;
        ~JniThreadAttacher() {
            if (vm && attached) {
                vm->DetachCurrentThread();
                attached = false;
            }
        }
    };
    thread_local JniThreadAttacher tl_jniAttacher;
}

JNIEnv* TunnelCallbacks::getEnv() {
    if (!jvm) return nullptr;
    JNIEnv* env = nullptr;
    int status = jvm->GetEnv(reinterpret_cast<void**>(&env), JNI_VERSION_1_6);
    if (status == JNI_EDETACHED) {
        if (jvm->AttachCurrentThread(&env, nullptr) == JNI_OK) {
            tl_jniAttacher.vm = jvm;
            tl_jniAttacher.attached = true;
        } else {
            return nullptr;
        }
    }
    return env;
}

void TunnelCallbacks::log(int level, const char* fmt, ...) {
    char buf[1024];
    va_list args;
    va_start(args, fmt);
    vsnprintf(buf, sizeof(buf), fmt, args);
    va_end(args);

    JNIEnv* env = getEnv();
    if (env && engineObj && onLog) {
        jstring msg = env->NewStringUTF(buf);
        env->CallVoidMethod(engineObj, onLog, level, msg);
        if (env->ExceptionCheck()) {
            env->ExceptionClear();
        }
        env->DeleteLocalRef(msg);
    }

    /* Also log to logcat (errors and warnings always; info/debug in debug builds only) */
#ifndef NDEBUG
    int prio = ANDROID_LOG_DEBUG;
    if (level <= 1) prio = ANDROID_LOG_ERROR;
    else if (level == 2) prio = ANDROID_LOG_WARN;
    else if (level == 3) prio = ANDROID_LOG_INFO;
    __android_log_print(prio, LOG_TAG, "%s", buf);
#else
    if (level <= 2) {
        int prio = (level <= 1) ? ANDROID_LOG_ERROR : ANDROID_LOG_WARN;
        __android_log_print(prio, LOG_TAG, "%s", buf);
    }
#endif
}

void TunnelCallbacks::stateChanged(int state, const std::string& message) {
    JNIEnv* env = getEnv();
    if (env && engineObj && onVpnStateChanged) {
        jstring msg = env->NewStringUTF(message.c_str());
        env->CallVoidMethod(engineObj, onVpnStateChanged, state, msg);
        if (env->ExceptionCheck()) {
            env->ExceptionClear();
        }
        env->DeleteLocalRef(msg);
    }
}

void TunnelCallbacks::tunnelConnected(int connId) {
    JNIEnv* env = getEnv();
    if (env && engineObj && onTunnelConnected) {
        env->CallVoidMethod(engineObj, onTunnelConnected, connId);
        if (env->ExceptionCheck()) {
            env->ExceptionClear();
        }
    }
}

void TunnelCallbacks::tunnelDataReceived(int connId, const uint8_t* data, int length) {
    if (!data || length <= 0) return;
    JNIEnv* env = getEnv();
    if (env && engineObj && onTunnelDataReceived) {
        jbyteArray jdata = env->NewByteArray(length);
        if (!jdata) {
            if (env->ExceptionCheck()) env->ExceptionClear();
            return;
        }
        env->SetByteArrayRegion(jdata, 0, length, reinterpret_cast<const jbyte*>(data));
        env->CallVoidMethod(engineObj, onTunnelDataReceived, connId, jdata, 0, length);
        if (env->ExceptionCheck()) {
            env->ExceptionClear();
        }
        env->DeleteLocalRef(jdata);
    }
}

void TunnelCallbacks::tunnelUdpDataReceived(int connId, const std::string& remoteHost, int remotePort, const uint8_t* data, int length) {
    if (!data || length < 0) return;
    JNIEnv* env = getEnv();
    if (env && engineObj && onTunnelUdpDataReceived) {
        jstring jHost = env->NewStringUTF(remoteHost.c_str());
        jbyteArray jdata = env->NewByteArray(length);
        if (!jHost || !jdata) {
            if (jHost) env->DeleteLocalRef(jHost);
            if (jdata) env->DeleteLocalRef(jdata);
            if (env->ExceptionCheck()) env->ExceptionClear();
            return;
        }
        if (length > 0) {
            env->SetByteArrayRegion(jdata, 0, length, reinterpret_cast<const jbyte*>(data));
        }
        env->CallVoidMethod(engineObj, onTunnelUdpDataReceived, connId, jHost, (jint)remotePort, jdata, 0, length);
        if (env->ExceptionCheck()) {
            env->ExceptionClear();
        }
        env->DeleteLocalRef(jHost);
        env->DeleteLocalRef(jdata);
    }
}

void TunnelCallbacks::tunnelConnectionClosed(int connId, const std::string& reason) {
    JNIEnv* env = getEnv();
    if (env && engineObj && onTunnelConnectionClosed) {
        jstring msg = env->NewStringUTF(reason.c_str());
        env->CallVoidMethod(engineObj, onTunnelConnectionClosed, connId, msg);
        if (env->ExceptionCheck()) {
            env->ExceptionClear();
        }
        env->DeleteLocalRef(msg);
    }
}

void TunnelCallbacks::statsUpdated(uint64_t bytesIn, uint64_t bytesOut) {
    JNIEnv* env = getEnv();
    if (env && engineObj && onStatsUpdated) {
        env->CallVoidMethod(engineObj, onStatsUpdated, (jlong)bytesIn, (jlong)bytesOut);
        if (env->ExceptionCheck()) {
            env->ExceptionClear();
        }
    }
}

bool TunnelCallbacks::protectSocket(int socket) {
    JNIEnv* env = getEnv();
    if (!env || !engineObj || !onProtectSocket) return false;
    jboolean res = env->CallBooleanMethod(engineObj, onProtectSocket, (jint)socket);
    if (env->ExceptionCheck()) {
        env->ExceptionClear();
        return false;
    }
    return res == JNI_TRUE;
}

int TunnelCallbacks::establishVpn(const std::string& ip, int prefix,
                                 const std::string& ipv6, int prefixIpv6,
                                 int mtu,
                                 const std::vector<std::string>& dns,
                                 const std::vector<std::string>& routes,
                                 bool rerouteGwIpv4,
                                 bool rerouteGwIpv6,
                                 const std::vector<std::string>& excludedRoutes) {
    JNIEnv* env = getEnv();
    if (!env || !engineObj || !onEstablishVpn) return -1;

    jstring jip = env->NewStringUTF(ip.c_str());
    jstring jipv6 = env->NewStringUTF(ipv6.c_str());
    jclass strCls = env->FindClass("java/lang/String");

    jobjectArray jdns = env->NewObjectArray((jsize)dns.size(), strCls, nullptr);
    for (size_t i = 0; i < dns.size(); ++i) {
        jstring s = env->NewStringUTF(dns[i].c_str());
        env->SetObjectArrayElement(jdns, (jsize)i, s);
        env->DeleteLocalRef(s);
    }

    jobjectArray jroutes = env->NewObjectArray((jsize)routes.size(), strCls, nullptr);
    for (size_t i = 0; i < routes.size(); ++i) {
        jstring s = env->NewStringUTF(routes[i].c_str());
        env->SetObjectArrayElement(jroutes, (jsize)i, s);
        env->DeleteLocalRef(s);
    }

    jobjectArray jexcluded = env->NewObjectArray((jsize)excludedRoutes.size(), strCls, nullptr);
    for (size_t i = 0; i < excludedRoutes.size(); ++i) {
        jstring s = env->NewStringUTF(excludedRoutes[i].c_str());
        env->SetObjectArrayElement(jexcluded, (jsize)i, s);
        env->DeleteLocalRef(s);
    }

    jint fd = env->CallIntMethod(engineObj, onEstablishVpn,
                                 jip, (jint)prefix, jipv6, (jint)prefixIpv6, (jint)mtu,
                                 jdns, jroutes,
                                 rerouteGwIpv4 ? JNI_TRUE : JNI_FALSE,
                                 rerouteGwIpv6 ? JNI_TRUE : JNI_FALSE,
                                 jexcluded);

    env->DeleteLocalRef(jip);
    env->DeleteLocalRef(jipv6);
    env->DeleteLocalRef(jdns);
    env->DeleteLocalRef(jroutes);
    env->DeleteLocalRef(jexcluded);
    env->DeleteLocalRef(strCls);

    if (env->ExceptionCheck()) {
        env->ExceptionClear();
        return -1;
    }
    return (int)fd;
}

void TunnelCallbacks::serverDnsPushed(const std::vector<std::string>& dns) {
    JNIEnv* env = getEnv();
    if (!env || !engineObj || !onServerDnsPushed) return;

    jclass strCls = env->FindClass("java/lang/String");
    if (!strCls) return;
    jobjectArray jdns = env->NewObjectArray((jsize)dns.size(), strCls, nullptr);
    for (size_t i = 0; i < dns.size(); ++i) {
        jstring s = env->NewStringUTF(dns[i].c_str());
        env->SetObjectArrayElement(jdns, (jsize)i, s);
        env->DeleteLocalRef(s);
    }
    env->CallVoidMethod(engineObj, onServerDnsPushed, jdns);
    if (env->ExceptionCheck()) {
        env->ExceptionClear();
    }
    env->DeleteLocalRef(jdns);
    env->DeleteLocalRef(strCls);
}

std::vector<uint8_t> TunnelCallbacks::tunDnsQuery(const uint8_t* query, int length) {
    std::vector<uint8_t> result;
    if (!query || length <= 0) return result;
    JNIEnv* env = getEnv();
    if (!env || !engineObj || !onTunDnsQuery) return result;

    jbyteArray jquery = env->NewByteArray(length);
    if (!jquery) return result;
    env->SetByteArrayRegion(jquery, 0, length, reinterpret_cast<const jbyte*>(query));

    jbyteArray jresp = static_cast<jbyteArray>(env->CallObjectMethod(engineObj, onTunDnsQuery, jquery));
    env->DeleteLocalRef(jquery);

    if (env->ExceptionCheck()) {
        env->ExceptionClear();
        return result;
    }
    if (jresp) {
        jsize rlen = env->GetArrayLength(jresp);
        if (rlen > 0 && rlen <= 65535) {
            result.resize((size_t)rlen);
            env->GetByteArrayRegion(jresp, 0, rlen, reinterpret_cast<jbyte*>(result.data()));
        }
        env->DeleteLocalRef(jresp);
    }
    return result;
}

void TunnelCallbacks::authRequired(const std::string& type, const std::string& prompt, bool echo, const std::string& cookie) {
    JNIEnv* env = getEnv();
    if (!env || !engineObj || !onAuthRequired) return;
    jstring jtype = env->NewStringUTF(type.c_str());
    jstring jprompt = env->NewStringUTF(prompt.c_str());
    jstring jcookie = env->NewStringUTF(cookie.c_str());
    env->CallVoidMethod(engineObj, onAuthRequired, jtype, jprompt, echo ? JNI_TRUE : JNI_FALSE, jcookie);
    if (env->ExceptionCheck()) {
        env->ExceptionClear();
    }
    env->DeleteLocalRef(jtype);
    env->DeleteLocalRef(jprompt);
    env->DeleteLocalRef(jcookie);
}

void TunnelCallbacks::connectionInfoUpdated(const std::string& serverHost, const std::string& serverPort,
                                            const std::string& serverProto, const std::string& serverIp,
                                            const std::string& vpnIp4, const std::string& vpnIp6,
                                            const std::string& gw4, const std::string& gw6,
                                            const std::string& clientIp, const std::string& tunName) {
    JNIEnv* env = getEnv();
    if (!env || !engineObj || !onConnectionInfo) return;
    jstring jHost = env->NewStringUTF(serverHost.c_str());
    jstring jPort = env->NewStringUTF(serverPort.c_str());
    jstring jProto = env->NewStringUTF(serverProto.c_str());
    jstring jSip = env->NewStringUTF(serverIp.c_str());
    jstring jV4 = env->NewStringUTF(vpnIp4.c_str());
    jstring jV6 = env->NewStringUTF(vpnIp6.c_str());
    jstring jGw4 = env->NewStringUTF(gw4.c_str());
    jstring jGw6 = env->NewStringUTF(gw6.c_str());
    jstring jCip = env->NewStringUTF(clientIp.c_str());
    jstring jTun = env->NewStringUTF(tunName.c_str());
    env->CallVoidMethod(engineObj, onConnectionInfo,
                        jHost, jPort, jProto, jSip, jV4, jV6, jGw4, jGw6, jCip, jTun);
    if (env->ExceptionCheck()) {
        env->ExceptionClear();
    }
    env->DeleteLocalRef(jHost);
    env->DeleteLocalRef(jPort);
    env->DeleteLocalRef(jProto);
    env->DeleteLocalRef(jSip);
    env->DeleteLocalRef(jV4);
    env->DeleteLocalRef(jV6);
    env->DeleteLocalRef(jGw4);
    env->DeleteLocalRef(jGw6);
    env->DeleteLocalRef(jCip);
    env->DeleteLocalRef(jTun);
}

/* ============================================================
 * TunnelEngine implementation
 * ============================================================ */

TunnelEngine::TunnelEngine() {
    tunFd[0] = -1;
    tunFd[1] = -1;
}

TunnelEngine::~TunnelEngine() {
    destroy();
}

bool TunnelEngine::initialize(JNIEnv* env, jobject engineObj) {
    env->GetJavaVM(&callbacks.jvm);
    callbacks.engineObj = env->NewGlobalRef(engineObj);
    if (!callbacks.engineObj) {
        LOGE("Failed to allocate global ref for TunnelEngine");
        return false;
    }

    jclass cls = env->GetObjectClass(engineObj);
    if (!cls) {
        LOGE("Failed to resolve TunnelEngine class");
        env->DeleteGlobalRef(callbacks.engineObj);
        callbacks.engineObj = nullptr;
        return false;
    }
    callbacks.onVpnStateChanged = env->GetMethodID(cls, "onVpnStateChanged", "(ILjava/lang/String;)V");
    callbacks.onTunnelConnected = env->GetMethodID(cls, "onTunnelConnected", "(I)V");
    callbacks.onTunnelDataReceived = env->GetMethodID(cls, "onTunnelDataReceived", "(I[BII)V");
    callbacks.onTunnelUdpDataReceived = env->GetMethodID(cls, "onTunnelUdpDataReceived", "(ILjava/lang/String;I[BII)V");
    callbacks.onTunnelConnectionClosed = env->GetMethodID(cls, "onTunnelConnectionClosed", "(ILjava/lang/String;)V");
    callbacks.onStatsUpdated = env->GetMethodID(cls, "onStatsUpdated", "(JJ)V");
    callbacks.onLog = env->GetMethodID(cls, "onLog", "(ILjava/lang/String;)V");
    callbacks.onProtectSocket = env->GetMethodID(cls, "onProtectSocket", "(I)Z");
    callbacks.onEstablishVpn = env->GetMethodID(cls, "onEstablishVpn", "(Ljava/lang/String;ILjava/lang/String;II[Ljava/lang/String;[Ljava/lang/String;ZZ[Ljava/lang/String;)I");
    callbacks.onServerDnsPushed = env->GetMethodID(cls, "onServerDnsPushed", "([Ljava/lang/String;)V");
    callbacks.onTunDnsQuery = env->GetMethodID(cls, "onTunDnsQuery", "([B)[B");
    callbacks.onAuthRequired = env->GetMethodID(cls, "onAuthRequired", "(Ljava/lang/String;Ljava/lang/String;ZLjava/lang/String;)V");
    callbacks.onConnectionInfo = env->GetMethodID(cls, "onConnectionInfo", "(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)V");
    env->DeleteLocalRef(cls);

    if (env->ExceptionCheck()) {
        LOGE("Exception occurred while resolving TunnelEngine methods");
        env->ExceptionClear();
        env->DeleteGlobalRef(callbacks.engineObj);
        callbacks.engineObj = nullptr;
        return false;
    }

    LOGI("TunnelEngine initialized");
    return true;
}

int TunnelEngine::connect(const std::string& profile, const std::string& username, const std::string& password,
                          bool isTunMode,
                          const std::string& securityLevel, bool enforceTls13,
                          const std::string& protoOverride, int connTimeout,
                          bool ipv6Enabled, bool bypassLanTun,
                          const std::string& upstreamProxyHost, int upstreamProxyPort,
                          const std::string& upstreamProxyUser, const std::string& upstreamProxyPass,
                          bool upstreamProxyAllowCleartext,
                          bool interceptDns,
                          const std::string& privateKeyPassword,
                          const std::string& challengeResponse,
                          const std::string& dynamicChallengeCookie,
                          bool seamlessTunnel) {
    if (running.load()) {
        disconnect();
    } else {
        // Ensure stale socketpair/lwIP/connection state from an aborted eval/challenge is cleaned up
        stopDnsShim();
        stopLwip();
        if (tunFd[0] >= 0) { close(tunFd[0]); tunFd[0] = -1; }
        if (tunFd[1] >= 0) { close(tunFd[1]); tunFd[1] = -1; }
        {
            std::lock_guard<std::recursive_mutex> lock(connectionsMutex);
            connections.clear();
        }
        bytesIn.store(0);
        bytesOut.store(0);
    }

    // Safely join any previous threads to prevent SIGABRT or deadlock
    auto currentId = std::this_thread::get_id();
    if (statsThread.joinable() && statsThread.get_id() != currentId) {
        try { statsThread.join(); } catch (...) {}
    }
    if (ovpnThread.joinable() && ovpnThread.get_id() != currentId) {
        try { ovpnThread.join(); } catch (...) {}
    }
    // Second stop guarantees no shim/worker started by ovpn-worker right around disconnect survives
    stopDnsShim();
    if (lwipThread.joinable() && lwipThread.get_id() != currentId) {
        try { lwipThread.join(); } catch (...) {}
    }

    callbacks.stateChanged(1, "Initializing tunnel...");
    callbacks.log(3, "Starting OpenVPN connection...");

    running.store(true);
    interceptDnsEnabled.store(interceptDns);
    seamlessTunnelEnabled.store(isTunMode && seamlessTunnel);
    fetchConnectionInfoPending.store(false);

    int clientFd = -1;

    if (isTunMode) {
        // TUN Mode (Android VpnService direct kernel interface)
        // clientFd is -1 so tun_builder_establish will request VpnService.establish() dynamically
        LOGI("Starting OpenVPN in TUN (System-Wide VPN) mode");
        clientFd = -1;
    } else {
        // Proxy Mode (Userspace lwIP + SOCKS5/HTTP)
        LOGI("Starting OpenVPN in Proxy-Only mode via socketpair & lwIP");
        if (tunFd[0] >= 0) { close(tunFd[0]); tunFd[0] = -1; }
        if (tunFd[1] >= 0) { close(tunFd[1]); tunFd[1] = -1; }

        if (socketpair(AF_UNIX, SOCK_DGRAM, 0, tunFd) < 0) {
            LOGE("Failed to create socketpair: %s", strerror(errno));
            callbacks.stateChanged(4, "Failed to create tunnel socketpair");
            running.store(false);
            return -1;
        }

        int bufSize = 512 * 1024;
        setsockopt(tunFd[0], SOL_SOCKET, SO_RCVBUF, &bufSize, sizeof(bufSize));
        setsockopt(tunFd[0], SOL_SOCKET, SO_SNDBUF, &bufSize, sizeof(bufSize));
        setsockopt(tunFd[1], SOL_SOCKET, SO_RCVBUF, &bufSize, sizeof(bufSize));
        setsockopt(tunFd[1], SOL_SOCKET, SO_SNDBUF, &bufSize, sizeof(bufSize));

        clientFd = tunFd[0];

        /* Start lwIP on tunFd[1] */
        startLwip();
    }

    /* Launch OpenVPN 3 Core client on clientFd */
    {
        std::lock_guard<std::mutex> lock(ovpnClientMutex);
        ovpnClient = std::make_unique<OpenVpnClientImpl>(this, clientFd);
    }
    ovpnThread = std::thread(&TunnelEngine::runOpenVpn, this, profile, username, password,
                             isTunMode,
                             securityLevel, enforceTls13, protoOverride, connTimeout,
                             ipv6Enabled, bypassLanTun,
                             upstreamProxyHost, upstreamProxyPort,
                             upstreamProxyUser, upstreamProxyPass,
                             upstreamProxyAllowCleartext,
                             privateKeyPassword, challengeResponse, dynamicChallengeCookie,
                             seamlessTunnel);
    statsThread = std::thread(&TunnelEngine::statsLoop, this);

    return 0;
}

void TunnelEngine::runOpenVpn(const std::string& profile, const std::string& username, const std::string& password,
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
                              bool seamlessTunnel) {
    pthread_setname_np(pthread_self(), "ovpn-worker");

    if (!ovpnClient) return;

    try {
        openvpn::ClientAPI::Config config;
        config.content = profile;

        // Security level & cryptographic cipher suite policy
        if (securityLevel == "legacy") {
            config.enableLegacyAlgorithms = true;
            config.enableNonPreferredDCAlgorithms = true;
            config.tlsCertProfileOverride = "legacy";
            callbacks.log(3, "Security Level: Legacy (AES-CBC, 3DES & TLS 1.2+; note OpenSSL legacy provider for BF-CBC/DES/MD4 is not bundled)");
        } else if (securityLevel == "insecure") {
            config.enableLegacyAlgorithms = true;
            config.enableNonPreferredDCAlgorithms = true;
#ifdef OPENVPN_ALLOW_INSECURE_CERTPROFILE
            config.tlsCertProfileOverride = "insecure";
#else
            config.tlsCertProfileOverride = "legacy";
#endif
            callbacks.log(2, "Security Level: Insecure (Permits weaker certs/digests; note OpenSSL legacy provider for BF-CBC/DES/MD4 is not bundled)");
        } else {
            // Default: "preferred" (fail-secure)
            config.enableLegacyAlgorithms = false;
            config.enableNonPreferredDCAlgorithms = false;
            config.tlsCertProfileOverride = "preferred";
            callbacks.log(3, "Security Level: Preferred (Modern AEAD ciphers enforced, compression disabled)");
        }

        // Enforce TLS 1.3
        if (enforceTls13) {
            config.tlsVersionMinOverride = "tls_1_3";
            callbacks.log(3, "Enforcing TLS 1.3 minimum version");
        } else {
            config.tlsVersionMinOverride = "";
        }

        // Transport protocol override
        if (protoOverride == "adaptive") {
            config.protoOverride = "adaptive";
            callbacks.log(3, "Protocol mode: Adaptive (UDP preferred with auto TCP fallback)");
        } else if (protoOverride == "udp") {
            config.protoOverride = "udp";
            callbacks.log(3, "Protocol mode: Force UDP");
        } else if (protoOverride == "tcp") {
            config.protoOverride = "tcp";
            callbacks.log(3, "Protocol mode: Force TCP");
        } else {
            config.protoOverride = "";
            callbacks.log(3, "Protocol mode: Config default");
        }

        // Connection timeout (0 = continuous retry, or seconds)
        config.connTimeout = connTimeout;
        if (connTimeout == 0) {
            callbacks.log(3, "Connection timeout: Continuous retry");
        } else {
            callbacks.log(3, "Connection timeout: %d seconds", connTimeout);
        }

        // Upstream HTTP Proxy
        if (!upstreamProxyHost.empty() && upstreamProxyPort > 0) {
            config.proxyHost = upstreamProxyHost;
            config.proxyPort = std::to_string(upstreamProxyPort);
            config.proxyUsername = upstreamProxyUser;
            config.proxyPassword = upstreamProxyPass;
            config.proxyAllowCleartextAuth = upstreamProxyAllowCleartext;
            callbacks.log(3, "Upstream HTTP Proxy active: %s:%d", upstreamProxyHost.c_str(), upstreamProxyPort);
        }

        // LAN Access / Route Emulation
        config.allowLocalLanAccess = bypassLanTun;
#ifdef OPENVPN_PLATFORM_ANDROID
        config.enableRouteEmulation = true;
#endif

        config.allowUnusedAddrFamilies = ipv6Enabled ? "yes" : "no";
        config.defaultKeyDirection = -1;
        config.tunPersist = isTunMode && seamlessTunnel;
        config.synchronousDnsLookup = false;
        config.googleDnsFallback = false;
        if (!privateKeyPassword.empty()) {
            config.privateKeyPassword = privateKeyPassword;
        }

        callbacks.log(3, "Evaluating OpenVPN configuration profile...");
        openvpn::ClientAPI::EvalConfig eval = ovpnClient->eval_config(config);
        if (eval.error) {
            LOGE("OpenVPN eval_config error: %s", eval.message.c_str());
            running.store(false);
            callbacks.stateChanged(4, "Config error: " + eval.message);
            callbacks.log(1, "Config error: %s", eval.message.c_str());
            return;
        }

        if (eval.privateKeyPasswordRequired && privateKeyPassword.empty()) {
            callbacks.log(3, "Profile requires an encrypted private key passphrase");
            running.store(false);
            callbacks.authRequired("private_key_password", "Enter private key passphrase", false, "");
            callbacks.stateChanged(0, "Passphrase required");
            return;
        }

        if (!eval.staticChallenge.empty() && challengeResponse.empty()) {
            callbacks.log(3, "Profile requires static challenge response");
            running.store(false);
            callbacks.authRequired("static_challenge", eval.staticChallenge, eval.staticChallengeEcho, "");
            callbacks.stateChanged(0, "Verification code required");
            return;
        }

        callbacks.log(3, "Profile valid: remote %s:%s (%s)",
                      eval.remoteHost.c_str(), eval.remotePort.c_str(), eval.remoteProto.c_str());

        if (!username.empty() || !password.empty() || !challengeResponse.empty() || !dynamicChallengeCookie.empty()) {
            openvpn::ClientAPI::ProvideCreds creds;
            creds.username = username;
            creds.password = password;
            creds.response = challengeResponse;
            creds.dynamicChallengeCookie = dynamicChallengeCookie;
            openvpn::ClientAPI::Status credStatus = ovpnClient->provide_creds(creds);
            if (credStatus.error) {
                LOGE("OpenVPN provide_creds error: %s (%s)", credStatus.message.c_str(), credStatus.status.c_str());
                running.store(false);
                callbacks.stateChanged(4, "FATAL: AUTH_FAILED: " + (credStatus.message.empty() ? credStatus.status : credStatus.message));
                return;
            }
            callbacks.log(3, "Applied authentication credentials [REDACTED]");
        }

        callbacks.stateChanged(1, "Connecting to " + eval.remoteHost + "...");
        openvpn::ClientAPI::Status status = ovpnClient->connect();
        if (status.error) {
            LOGE("OpenVPN connect finished with error: %s (%s)", status.message.c_str(), status.status.c_str());
            if (running.exchange(false)) {
                callbacks.stateChanged(4, status.message.empty() ? status.status : status.message);
            }
        } else {
            LOGI("OpenVPN connect session finished cleanly");
            running.store(false);
        }
    } catch (const std::exception& e) {
        LOGE("Exception in OpenVPN thread: %s", e.what());
        if (running.exchange(false)) {
            callbacks.stateChanged(4, std::string("VPN error: ") + e.what());
        }
    } catch (...) {
        LOGE("Unknown native exception in OpenVPN thread");
        if (running.exchange(false)) {
            callbacks.stateChanged(4, "Unknown native VPN error");
        }
    }
}

void TunnelEngine::setCustomDns(const std::string& dns1, const std::string& dns2) {
    std::string d1, d2;
    {
        std::lock_guard<std::mutex> lock(dnsMutex);
        customDns1 = dns1;
        customDns2 = dns2;
        d1 = !customDns1.empty() ? customDns1 : (lastPushedDns.size() > 0 ? lastPushedDns[0] : "1.1.1.1");
        d2 = !customDns2.empty() ? customDns2 : (lastPushedDns.size() > 1 ? lastPushedDns[1] : "8.8.8.8");
    }

    if (lwipTunnel) {
        lwipTunnel->setDnsServers(d1, d2);
        callbacks.log(3, "DNS configuration updated live: DNS1=%s, DNS2=%s", d1.c_str(), d2.c_str());
    }
}

void TunnelEngine::onTunnelEstablished(const std::string& ip, int prefix, const std::string& gw,
                                      const std::vector<std::string>& dns, int mtu) {
    std::string actualIp = ip.empty() ? "10.8.0.2" : ip;
    std::string actualGw = gw.empty() ? "10.8.0.1" : gw;
    int actualPrefix = (prefix <= 0 || prefix > 32) ? 24 : prefix;
    int actualMtu = (mtu >= 576 && mtu <= 1500) ? mtu : 1500;

    std::string dns1, dns2;
    {
        std::lock_guard<std::mutex> lock(dnsMutex);
        lastPushedDns = dns;
        dns1 = !customDns1.empty() ? customDns1 : (dns.size() > 0 ? dns[0] : "1.1.1.1");
        dns2 = !customDns2.empty() ? customDns2 : (dns.size() > 1 ? dns[1] : "8.8.8.8");
    }

    if (lwipTunnel) {
        lwipTunnel->configure(actualIp, actualPrefix, actualGw, dns1, dns2, actualMtu);
    }

    callbacks.serverDnsPushed(dns);

    callbacks.log(3, "Tunnel interface configured: IP=%s/%d GW=%s MTU=%d DNS=%s,%s",
                  actualIp.c_str(), actualPrefix, actualGw.c_str(), actualMtu, dns1.c_str(), dns2.c_str());
}

namespace {
    constexpr uint8_t kTunDnsInterceptIp[4] = {198, 18, 0, 53};
    constexpr uint16_t kDnsPort = 53;
    constexpr size_t kDnsWorkerCount = 4;
    constexpr size_t kMaxQueuedTunDnsQueries = 32;

    uint16_t computeIpv4Checksum(const uint8_t* hdr, size_t len) {
        uint32_t sum = 0;
        for (size_t i = 0; i + 1 < len; i += 2) {
            sum += (static_cast<uint32_t>(hdr[i]) << 8) | hdr[i + 1];
        }
        if (len & 1) {
            sum += static_cast<uint32_t>(hdr[len - 1]) << 8;
        }
        while (sum >> 16) {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }
        return static_cast<uint16_t>(~sum);
    }

    uint16_t computeIpv4UdpChecksum(const uint8_t* pkt, size_t ihl, size_t udpLen) {
        uint32_t sum = 0;
        // IPv4 pseudo-header: src IP (4), dst IP (4), zero + proto 17, UDP length (2)
        for (size_t i = 12; i < 20; i += 2) {
            sum += (static_cast<uint32_t>(pkt[i]) << 8) | pkt[i + 1];
        }
        sum += 17; // Protocol: UDP
        sum += static_cast<uint32_t>(udpLen);

        // UDP header + payload (checksum field at ihl+6..ihl+7 must be 0)
        const uint8_t* udp = pkt + ihl;
        for (size_t i = 0; i + 1 < udpLen; i += 2) {
            sum += (static_cast<uint32_t>(udp[i]) << 8) | udp[i + 1];
        }
        if (udpLen & 1) {
            sum += static_cast<uint32_t>(udp[udpLen - 1]) << 8;
        }
        while (sum >> 16) {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }
        uint16_t result = static_cast<uint16_t>(~sum);
        // RFC 768: 0x0000 means "no checksum"; transmit 0xFFFF instead
        return result == 0 ? 0xFFFF : result;
    }

    void writeTunPacket(int fd, const uint8_t* data, size_t len, const char* label) {
        ssize_t written;
        do {
            written = write(fd, data, len);
        } while (written < 0 && errno == EINTR);
        if (written < 0) {
            LOGE("TUN DNS shim write failed (%s, len=%zu): %s (errno=%d)",
                 label, len, strerror(errno), errno);
        } else if (static_cast<size_t>(written) != len) {
            __android_log_print(ANDROID_LOG_WARN, LOG_TAG,
                                "TUN DNS shim partial write (%s): %zd/%zu bytes",
                                label, written, len);
        }
    }

    bool isInterceptedDnsPacket(const uint8_t* pkt, ssize_t len, size_t& payloadOffset, size_t& payloadLen) {
        if (len < 28) return false;
        uint8_t version = pkt[0] >> 4;
        if (version != 4) return false;
        size_t ihl = (pkt[0] & 0x0F) * 4;
        if (ihl < 20 || len < static_cast<ssize_t>(ihl + 8)) return false;
        if ((pkt[6] & 0x3F) != 0 || pkt[7] != 0) return false; // Ignore IPv4 fragments (MF or offset)
        if (pkt[9] != 17) return false; // UDP
        if (memcmp(pkt + 16, kTunDnsInterceptIp, 4) != 0) return false;
        uint16_t dstPort = (static_cast<uint16_t>(pkt[ihl + 2]) << 8) | pkt[ihl + 3];
        if (dstPort != kDnsPort) return false;
        uint16_t udpLen = (static_cast<uint16_t>(pkt[ihl + 4]) << 8) | pkt[ihl + 5];
        if (udpLen < 8 || static_cast<ssize_t>(ihl + udpLen) > len) return false;
        payloadOffset = ihl + 8;
        payloadLen = udpLen - 8;
        return payloadLen >= 12;
    }

    std::vector<uint8_t> buildIpv4UdpReply(const std::vector<uint8_t>& reqPkt,
                                           const std::vector<uint8_t>& dnsResp) {
        size_t ihl = 20;
        uint16_t reqIhl = (reqPkt[0] & 0x0F) * 4;
        uint16_t srcPort = (static_cast<uint16_t>(reqPkt[reqIhl]) << 8) | reqPkt[reqIhl + 1];
        uint16_t dstPort = (static_cast<uint16_t>(reqPkt[reqIhl + 2]) << 8) | reqPkt[reqIhl + 3];
        size_t udpLen = 8 + dnsResp.size();
        size_t totalLen = ihl + udpLen;
        if (totalLen > 65535) return {};

        std::vector<uint8_t> out(totalLen, 0);
        // IPv4 header
        out[0] = 0x45; // v4, IHL=5 (20 bytes)
        out[1] = 0x00;
        out[2] = static_cast<uint8_t>((totalLen >> 8) & 0xFF);
        out[3] = static_cast<uint8_t>(totalLen & 0xFF);
        out[4] = 0; out[5] = 0; // Identification
        out[6] = 0; out[7] = 0; // Flags/Fragment
        out[8] = 64;            // TTL
        out[9] = 17;            // Protocol: UDP
        out[10] = 0; out[11] = 0; // Checksum placeholder
        memcpy(out.data() + 12, reqPkt.data() + 16, 4); // Src = original dst
        memcpy(out.data() + 16, reqPkt.data() + 12, 4); // Dst = original src
        uint16_t ipSum = computeIpv4Checksum(out.data(), ihl);
        out[10] = static_cast<uint8_t>((ipSum >> 8) & 0xFF);
        out[11] = static_cast<uint8_t>(ipSum & 0xFF);

        // UDP header with RFC 768 pseudo-header checksum (never transmit 0)
        out[20] = static_cast<uint8_t>((dstPort >> 8) & 0xFF);
        out[21] = static_cast<uint8_t>(dstPort & 0xFF);
        out[22] = static_cast<uint8_t>((srcPort >> 8) & 0xFF);
        out[23] = static_cast<uint8_t>(srcPort & 0xFF);
        out[24] = static_cast<uint8_t>((udpLen >> 8) & 0xFF);
        out[25] = static_cast<uint8_t>(udpLen & 0xFF);
        out[26] = 0; out[27] = 0;

        memcpy(out.data() + 28, dnsResp.data(), dnsResp.size());

        uint16_t udpSum = computeIpv4UdpChecksum(out.data(), ihl, udpLen);
        out[26] = static_cast<uint8_t>((udpSum >> 8) & 0xFF);
        out[27] = static_cast<uint8_t>(udpSum & 0xFF);
        return out;
    }
}

int TunnelEngine::wrapTunFdForDnsIntercept(int realTunFd) {
    if (realTunFd < 0) return -1;
    std::lock_guard<std::mutex> lifecycleLock(dnsShimLifecycleMutex);
    stopDnsShimLocked();
    if (!running.load()) {
        close(realTunFd);
        return -1;
    }

    int dupCoreFd = -1;
    int shimSideFd = -1;
    {
        std::lock_guard<std::mutex> lock(dnsShimMutex);
        if (socketpair(AF_UNIX, SOCK_DGRAM, 0, dnsShimFd) < 0) {
            LOGE("Failed to create DNS shim socketpair: %s", strerror(errno));
            return realTunFd;
        }

        int bufSize = 512 * 1024;
        setsockopt(dnsShimFd[0], SOL_SOCKET, SO_RCVBUF, &bufSize, sizeof(bufSize));
        setsockopt(dnsShimFd[0], SOL_SOCKET, SO_SNDBUF, &bufSize, sizeof(bufSize));
        setsockopt(dnsShimFd[1], SOL_SOCKET, SO_RCVBUF, &bufSize, sizeof(bufSize));
        setsockopt(dnsShimFd[1], SOL_SOCKET, SO_SNDBUF, &bufSize, sizeof(bufSize));

        dupCoreFd = dup(dnsShimFd[0]);
        if (dupCoreFd < 0) {
            LOGE("Failed to dup DNS shim core fd: %s", strerror(errno));
            close(dnsShimFd[0]); dnsShimFd[0] = -1;
            close(dnsShimFd[1]); dnsShimFd[1] = -1;
            return realTunFd;
        }

        tunRealFd.store(realTunFd);
        dnsShimRunning.store(true);
        {
            std::lock_guard<std::mutex> qlock(dnsQueueMutex);
            dnsJobQueue.clear();
        }
        dnsWorkerThreads.reserve(kDnsWorkerCount);
        for (size_t i = 0; i < kDnsWorkerCount; ++i) {
            dnsWorkerThreads.emplace_back(&TunnelEngine::dnsWorkerLoop, this);
        }
        shimSideFd = dnsShimFd[1];
        dnsShimThread = std::thread(&TunnelEngine::dnsShimLoop, this, realTunFd, shimSideFd);
    }
    LOGI("TUN DNS interception shim started (realFd=%d, coreFd=%d)", realTunFd, dupCoreFd);
    return dupCoreFd;
}

void TunnelEngine::stopDnsShim() {
    std::lock_guard<std::mutex> lifecycleLock(dnsShimLifecycleMutex);
    stopDnsShimLocked();
}

void TunnelEngine::stopDnsShimLocked() {
    {
        // Hold dnsQueueMutex while clearing dnsShimRunning to prevent lost-wakeup deadlock on dnsQueueCv
        std::lock_guard<std::mutex> qlock(dnsQueueMutex);
        dnsShimRunning.store(false);
    }
    int fd0 = -1, fd1 = -1;
    int oldRealFd = -1;
    std::thread shimToJoin;
    std::vector<std::thread> workersToJoin;
    {
        std::lock_guard<std::mutex> lock(dnsShimMutex);
        fd0 = dnsShimFd[0];
        fd1 = dnsShimFd[1];
        if (fd0 >= 0) shutdown(fd0, SHUT_RDWR);
        if (fd1 >= 0) shutdown(fd1, SHUT_RDWR);
        if (dnsShimThread.joinable() && dnsShimThread.get_id() != std::this_thread::get_id()) {
            shimToJoin = std::move(dnsShimThread);
        }
        workersToJoin = std::move(dnsWorkerThreads);
        dnsWorkerThreads.clear();
        oldRealFd = tunRealFd.exchange(-1);
    }
    dnsQueueCv.notify_all();
    if (shimToJoin.joinable()) {
        try { shimToJoin.join(); } catch (...) {}
    }
    for (auto& w : workersToJoin) {
        if (w.joinable() && w.get_id() != std::this_thread::get_id()) {
            try { w.join(); } catch (...) {}
        }
    }
    {
        std::lock_guard<std::mutex> qlock(dnsQueueMutex);
        dnsJobQueue.clear();
    }
    std::lock_guard<std::mutex> lock(dnsShimMutex);
    if (dnsShimFd[0] >= 0) { close(dnsShimFd[0]); dnsShimFd[0] = -1; }
    if (dnsShimFd[1] >= 0) { close(dnsShimFd[1]); dnsShimFd[1] = -1; }
    // Close the duplicated tun0 fd that OpenVPN 3 Core never received (ownership transferred to shim)
    if (oldRealFd >= 0) { close(oldRealFd); }
}

void TunnelEngine::dnsWorkerLoop() {
    pthread_setname_np(pthread_self(), "ovpn-dns-work");
    while (true) {
        std::pair<int, std::vector<uint8_t>> job;
        {
            std::unique_lock<std::mutex> qlock(dnsQueueMutex);
            dnsQueueCv.wait(qlock, [this] {
                return !dnsShimRunning.load() || !dnsJobQueue.empty();
            });
            if (!dnsShimRunning.load()) {
                break;
            }
            job = std::move(dnsJobQueue.front());
            dnsJobQueue.pop_front();
        }
        handleInterceptedDnsPacket(job.second, job.first);
    }
}

void TunnelEngine::handleInterceptedDnsPacket(const std::vector<uint8_t>& packet, int realFd) {
    size_t payloadOffset = 0;
    size_t payloadLen = 0;
    if (!isInterceptedDnsPacket(packet.data(), static_cast<ssize_t>(packet.size()), payloadOffset, payloadLen)) {
        return;
    }
    auto resp = callbacks.tunDnsQuery(packet.data() + payloadOffset, static_cast<int>(payloadLen));
    if (resp.empty()) {
        __android_log_print(ANDROID_LOG_WARN, LOG_TAG,
                            "TUN DNS query returned empty response (queryLen=%zu)", payloadLen);
        return;
    }
    if (!dnsShimRunning.load()) return;

    auto replyPkt = buildIpv4UdpReply(packet, resp);
    if (replyPkt.empty() || !dnsShimRunning.load()) return;

    std::lock_guard<std::mutex> wlock(tunWriteMutex);
    if (dnsShimRunning.load() && tunRealFd.load() == realFd) {
        writeTunPacket(realFd, replyPkt.data(), replyPkt.size(), "dns-reply");
    }
}

void TunnelEngine::dnsShimLoop(int realFd, int shimFd) {
    pthread_setname_np(pthread_self(), "ovpn-dns-shim");
    std::vector<uint8_t> buf(65536);
    struct pollfd pfds[2];
    pfds[0].fd = realFd;
    pfds[0].events = POLLIN;
    pfds[1].fd = shimFd;
    pfds[1].events = POLLIN;

    while (dnsShimRunning.load() && running.load()) {
        pfds[0].revents = 0;
        pfds[1].revents = 0;
        int ret = poll(pfds, 2, 50);
        if (ret < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (ret == 0) continue;

        if (pfds[0].revents & (POLLIN | POLLERR | POLLHUP)) {
            if (pfds[0].revents & (POLLERR | POLLHUP)) {
                if (dnsShimRunning.load() && running.load()) {
                    __android_log_print(ANDROID_LOG_WARN, LOG_TAG,
                                        "TUN DNS shim realFd poll event=0x%x; exiting", pfds[0].revents);
                }
                break;
            }
            ssize_t n = read(realFd, buf.data(), buf.size());
            if (n > 0) {
                size_t payloadOff = 0, payloadLen = 0;
                if (isInterceptedDnsPacket(buf.data(), n, payloadOff, payloadLen)) {
                    std::vector<uint8_t> pktCopy(buf.begin(), buf.begin() + n);
                    {
                        std::lock_guard<std::mutex> qlock(dnsQueueMutex);
                        if (dnsJobQueue.size() < kMaxQueuedTunDnsQueries) {
                            dnsJobQueue.emplace_back(realFd, std::move(pktCopy));
                        } else {
                            __android_log_print(ANDROID_LOG_WARN, LOG_TAG,
                                                "TUN DNS query queue full (%zu); dropping packet",
                                                kMaxQueuedTunDnsQueries);
                        }
                    }
                    dnsQueueCv.notify_one();
                } else {
                    writeTunPacket(shimFd, buf.data(), static_cast<size_t>(n), "real->core");
                }
            } else if (n == 0 || (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
                if (dnsShimRunning.load() && running.load()) {
                    LOGE("TUN DNS shim read(realFd) failed: %s (errno=%d)", strerror(errno), errno);
                }
                break;
            }
        }

        if (pfds[1].revents & (POLLIN | POLLERR | POLLHUP)) {
            if (pfds[1].revents & (POLLERR | POLLHUP)) {
                if (dnsShimRunning.load() && running.load()) {
                    __android_log_print(ANDROID_LOG_WARN, LOG_TAG,
                                        "TUN DNS shim shimFd poll event=0x%x; exiting", pfds[1].revents);
                }
                break;
            }
            ssize_t n = read(shimFd, buf.data(), buf.size());
            if (n > 0) {
                std::lock_guard<std::mutex> wlock(tunWriteMutex);
                if (dnsShimRunning.load() && tunRealFd.load() == realFd) {
                    writeTunPacket(realFd, buf.data(), static_cast<size_t>(n), "core->real");
                }
            } else if (n == 0 || (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
                if (dnsShimRunning.load() && running.load()) {
                    LOGE("TUN DNS shim read(shimFd) failed: %s (errno=%d)", strerror(errno), errno);
                }
                break;
            }
        }
    }
    LOGI("TUN DNS interception shim exited");
}

void TunnelEngine::disconnect() {
    running.store(false);

    auto currentId = std::this_thread::get_id();
    if (statsThread.joinable() && statsThread.get_id() != currentId) {
        try { statsThread.join(); } catch (...) {}
    }

    LOGI("Disconnecting tunnel engine...");
    callbacks.stateChanged(0, "Disconnecting...");

    /* 1. Shutdown socketpair endpoints to instantly unblock any pending socket I/O */
    if (tunFd[0] >= 0) {
        shutdown(tunFd[0], SHUT_RDWR);
    }
    if (tunFd[1] >= 0) {
        shutdown(tunFd[1], SHUT_RDWR);
    }

    /* 2. Stop TUN DNS shim (if active) and OpenVPN client session */
    stopDnsShim();
    {
        std::lock_guard<std::mutex> lock(ovpnClientMutex);
        if (ovpnClient) {
            try { ovpnClient->stop(); } catch (...) {}
        }
    }
    if (ovpnThread.joinable() && ovpnThread.get_id() != currentId) {
        try { ovpnThread.join(); } catch (...) {}
    }
    // Second stop guarantees no shim/worker started by ovpn-worker right around disconnect survives
    stopDnsShim();
    {
        std::lock_guard<std::mutex> lock(ovpnClientMutex);
        ovpnClient.reset();
    }

    /* 3. Close active proxy connections without lock inversion deadlock */
    std::vector<std::pair<int, bool>> connsToClose;
    {
        std::lock_guard<std::recursive_mutex> lock(connectionsMutex);
        for (auto& [id, conn] : connections) {
            if (conn) {
                conn->closing.store(true);
                connsToClose.emplace_back(id, conn->is_udp);
            }
        }
    }

    if (lwipTunnel) {
        for (const auto& [id, isUdp] : connsToClose) {
            if (isUdp) {
                lwipTunnel->closeUdp(id);
            } else {
                lwipTunnel->closeTcp(id);
            }
        }
    }

    {
        std::lock_guard<std::recursive_mutex> lock(connectionsMutex);
        connections.clear();
    }

    /* 4. Stop lwIP event loop */
    stopLwip();

    /* 5. Close socketpair fds */
    if (tunFd[0] >= 0) { close(tunFd[0]); tunFd[0] = -1; }
    if (tunFd[1] >= 0) { close(tunFd[1]); tunFd[1] = -1; }

    bytesIn.store(0);
    bytesOut.store(0);

    callbacks.stateChanged(0, "Disconnected");
    callbacks.log(3, "Tunnel disconnected successfully");
    LOGI("Tunnel engine disconnected successfully");
}

void TunnelEngine::pause(const std::string& reason) {
    std::lock_guard<std::mutex> lock(ovpnClientMutex);
    if (running.load() && ovpnClient) {
        try { ovpnClient->pause(reason); } catch (...) {}
    }
}

void TunnelEngine::resume() {
    std::lock_guard<std::mutex> lock(ovpnClientMutex);
    if (running.load() && ovpnClient) {
        try { ovpnClient->resume(); } catch (...) {}
    }
}

void TunnelEngine::statsLoop() {
    pthread_setname_np(pthread_self(), "ovpn-stats");
    LOGI("Stats monitoring loop started");
    while (running.load()) {
        for (int i = 0; i < 20 && running.load(); ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
        }
        if (!running.load()) break;

        long long in = 0, out = 0;
        if (fetchConnectionInfoPending.exchange(false)) {
            openvpn::ClientAPI::ConnectionInfo ci;
            bool gotInfo = false;
            {
                std::lock_guard<std::mutex> lock(ovpnClientMutex);
                if (ovpnClient) {
                    try {
                        ci = ovpnClient->connection_info();
                        gotInfo = ci.defined;
                    } catch (...) {}
                }
            }
            if (gotInfo && running.load()) {
                callbacks.connectionInfoUpdated(
                    ci.serverHost, ci.serverPort, ci.serverProto, ci.serverIp,
                    ci.vpnIp4, ci.vpnIp6, ci.gw4, ci.gw6, ci.clientIp, ci.tunName
                );
            }
        }
        {
            std::lock_guard<std::mutex> lock(ovpnClientMutex);
            if (ovpnClient) {
                try {
                    auto ts = ovpnClient->tun_stats();
                    in = ts.bytesIn;
                    out = ts.bytesOut;
                    if (in == 0 && out == 0) {
                        auto tr = ovpnClient->transport_stats();
                        in = tr.bytesIn;
                        out = tr.bytesOut;
                    }
                } catch (...) {}
            }
        }
        if (in == 0 && out == 0) {
            in = bytesIn.load();
            out = bytesOut.load();
        }

        callbacks.statsUpdated(in, out);
    }
    LOGI("Stats monitoring loop stopped");
}

void TunnelEngine::destroy() {
    disconnect();

    JNIEnv* env = callbacks.getEnv();
    if (env && callbacks.engineObj) {
        env->DeleteGlobalRef(callbacks.engineObj);
        callbacks.engineObj = nullptr;
    }
}

int TunnelEngine::openConnection(const std::string& host, int port, long callbackId) {
    if (!running.load() || !lwipTunnel) {
        LOGE("Cannot open connection: tunnel not running");
        return -1;
    }

    int connId = nextConnId.fetch_add(1);

    auto conn = std::make_shared<TunnelConnection>();
    conn->id = connId;
    conn->host = host;
    conn->port = port;
    conn->callbackId = callbackId;

    {
        std::lock_guard<std::recursive_mutex> lock(connectionsMutex);
        connections[connId] = conn;
    }

    LOGD("Opening connection %d to %s:%d", connId, host.c_str(), port);

    int result = lwipTunnel->connectTcp(connId, host, port);
    if (result < 0) {
        LOGE("Failed to initiate TCP connection %d", connId);
        std::lock_guard<std::recursive_mutex> lock(connectionsMutex);
        connections.erase(connId);
        return -1;
    }

    return connId;
}

int TunnelEngine::sendData(int connId, const uint8_t* data, int offset, int length) {
    if (!running.load() || !lwipTunnel) return -1;

    auto conn = getConnection(connId);
    if (!conn || conn->closing.load()) return -1;

    int sent = lwipTunnel->sendTcpData(connId, data + offset, length);
    if (sent > 0) {
        bytesOut.fetch_add(sent);
    }
    return sent;
}

void TunnelEngine::acknowledgeData(int connId, int length) {
    if (!running.load() || !lwipTunnel || length <= 0) return;
    lwipTunnel->acknowledgeTcpData(connId, length);
}

void TunnelEngine::closeConnection(int connId) {
    std::shared_ptr<TunnelConnection> conn;
    {
        std::lock_guard<std::recursive_mutex> lock(connectionsMutex);
        auto it = connections.find(connId);
        if (it == connections.end()) return;
        conn = it->second;
    }

    if (!conn) return;

    if (conn->closing.exchange(true)) return; /* Already closing */

    if (lwipTunnel) {
        lwipTunnel->closeTcp(connId);
    }

    {
        std::lock_guard<std::recursive_mutex> lock(connectionsMutex);
        connections.erase(connId);
    }
}

int TunnelEngine::openUdpConnection(long callbackId) {
    if (!running.load() || !lwipTunnel) {
        LOGE("Cannot open UDP connection: tunnel not running");
        return -1;
    }

    int connId = nextConnId.fetch_add(1);

    auto conn = std::make_shared<TunnelConnection>();
    conn->id = connId;
    conn->is_udp = true;
    conn->callbackId = callbackId;

    {
        std::lock_guard<std::recursive_mutex> lock(connectionsMutex);
        connections[connId] = conn;
    }

    int result = lwipTunnel->openUdp(connId);
    if (result < 0) {
        LOGE("Failed to open lwIP UDP for connId %d", connId);
        std::lock_guard<std::recursive_mutex> lock(connectionsMutex);
        connections.erase(connId);
        return -1;
    }

    return connId;
}

int TunnelEngine::sendUdpData(int connId, const std::string& host, int port, const uint8_t* data, int offset, int length) {
    if (!running.load() || !lwipTunnel) return -1;

    auto conn = getConnection(connId);
    if (!conn || conn->closing.load()) return -1;

    int sent = lwipTunnel->sendUdpData(connId, host, port, data + offset, length);
    if (sent > 0) {
        bytesOut.fetch_add(sent);
    }
    return sent;
}

void TunnelEngine::closeUdpConnection(int connId) {
    std::shared_ptr<TunnelConnection> conn;
    {
        std::lock_guard<std::recursive_mutex> lock(connectionsMutex);
        auto it = connections.find(connId);
        if (it == connections.end()) return;
        conn = it->second;
    }

    if (!conn) return;

    if (conn->closing.exchange(true)) return;

    if (lwipTunnel) {
        lwipTunnel->closeUdp(connId);
    }

    {
        std::lock_guard<std::recursive_mutex> lock(connectionsMutex);
        connections.erase(connId);
    }
}

std::string TunnelEngine::resolveHostname(const std::string& hostname) {
    if (!running.load() || !lwipTunnel) return "";
    return lwipTunnel->resolveHost(hostname);
}

std::shared_ptr<TunnelConnection> TunnelEngine::getConnection(int connId) {
    std::lock_guard<std::recursive_mutex> lock(connectionsMutex);
    auto it = connections.find(connId);
    if (it != connections.end()) return it->second;
    return nullptr;
}

void TunnelEngine::onLwipConnected(int connId) {
    auto conn = getConnection(connId);
    if (conn) {
        conn->connected.store(true);
        callbacks.tunnelConnected(connId);
    }
}

void TunnelEngine::onLwipDataReceived(int connId, const uint8_t* data, int length) {
    bytesIn.fetch_add(length);
    callbacks.tunnelDataReceived(connId, data, length);
}

void TunnelEngine::onLwipUdpReceived(int connId, const std::string& remoteHost, int remotePort, const uint8_t* data, int length) {
    bytesIn.fetch_add(length);
    callbacks.tunnelUdpDataReceived(connId, remoteHost, remotePort, data, length);
}

void TunnelEngine::onLwipConnectionClosed(int connId, const std::string& reason) {
    callbacks.tunnelConnectionClosed(connId, reason);
    {
        std::lock_guard<std::recursive_mutex> lock(connectionsMutex);
        connections.erase(connId);
    }
}

void TunnelEngine::onLwipError(int connId, const std::string& error) {
    LOGE("lwIP error on connection %d: %s", connId, error.c_str());
    callbacks.tunnelConnectionClosed(connId, error);
    {
        std::lock_guard<std::recursive_mutex> lock(connectionsMutex);
        connections.erase(connId);
    }
}

void TunnelEngine::startLwip() {
    lwipTunnel = std::make_unique<LwipTunnel>(this);
    if (!lwipTunnel->init(tunFd[1])) {
        LOGE("Failed to initialize lwIP");
        callbacks.stateChanged(4, "Failed to initialize network stack");
        return;
    }

    /* Initial default configuration */
    std::string d1, d2;
    {
        std::lock_guard<std::mutex> lock(dnsMutex);
        d1 = !customDns1.empty() ? customDns1 : "1.1.1.1";
        d2 = !customDns2.empty() ? customDns2 : "8.8.8.8";
    }
    lwipTunnel->configure("10.8.0.2", 24, "10.8.0.1", d1, d2, 1500);

    /* Start lwIP event loop thread */
    lwipThread = std::thread(&TunnelEngine::lwipEventLoop, this);
}

void TunnelEngine::stopLwip() {
    if (lwipThread.joinable()) {
        try { lwipThread.join(); } catch (...) {}
    }
    if (lwipTunnel) {
        lwipTunnel->shutdown();
        lwipTunnel.reset();
    }
}

void TunnelEngine::lwipEventLoop() {
    LOGI("lwIP event loop started");

    pthread_setname_np(pthread_self(), "lwip-loop");

    try {
        while (running.load()) {
            /* Wait up to 20ms for incoming tun packets or timer deadline to avoid CPU busy spinning */
            if (tunFd[1] >= 0) {
                struct pollfd pfd;
                pfd.fd = tunFd[1];
                pfd.events = POLLIN;
                pfd.revents = 0;
                poll(&pfd, 1, 20);
            } else {
                usleep(20000);
            }

            /* Process incoming IP packets from tun fd and TCP timers */
            if (lwipTunnel) {
                lwipTunnel->processIncomingPackets();
                lwipTunnel->poll();
            }
        }
    } catch (const std::exception& e) {
        LOGE("Exception in lwIP event loop: %s", e.what());
    } catch (...) {
        LOGE("Unknown exception in lwIP event loop");
    }

    LOGI("lwIP event loop exited");
}
