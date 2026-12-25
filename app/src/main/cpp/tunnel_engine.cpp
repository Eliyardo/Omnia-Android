/*
 * tunnel_engine.cpp - Core tunnel engine implementation
 */

#include "tunnel_engine.h"
#include "dns_shim_utils.h"
#include "lwip_tunnel.h"
#include "openvpn_client_impl.h"

#include <android/log.h>
#include <sys/socket.h>
#include <sys/eventfd.h>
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

static void truncateToUtf8Boundary(char* buf, size_t maxLen) {
        size_t len = strnlen(buf, maxLen);
        if (len == 0) return;
        // Walk back past any incomplete trailing UTF-8 sequence (continuation bytes 0b10xxxxxx)
        size_t end = len;
        while (end > 0 && (static_cast<unsigned char>(buf[end - 1]) & 0xC0) == 0x80) {
            --end;
        }
        if (end > 0) {
            unsigned char lead = static_cast<unsigned char>(buf[end - 1]);
            size_t needed = 1;
            if ((lead & 0xE0) == 0xC0) needed = 2;
            else if ((lead & 0xF0) == 0xE0) needed = 3;
            else if ((lead & 0xF8) == 0xF0) needed = 4;
            if (len - (end - 1) < needed) {
                buf[end - 1] = '\0';
                return;
            }
        }
    buf[len] = '\0';
}

// Sanitizes arbitrary C/server strings into valid Modified UTF-8 (BMP only, no embedded NULs or
// invalid continuation sequences) so JNI NewStringUTF cannot abort under CheckJNI.
static jstring newSafeJString(JNIEnv* env, const char* raw) {
    if (!raw) return env->NewStringUTF("");
    std::string clean;
    const auto* bytes = reinterpret_cast<const unsigned char*>(raw);
    size_t i = 0;
    while (bytes[i] != '\0') {
        unsigned char b0 = bytes[i];
        if (b0 >= 0x01 && b0 <= 0x7F) {
            clean.push_back(static_cast<char>(b0));
            ++i;
        } else if ((b0 & 0xE0) == 0xC0 && bytes[i + 1] != '\0' &&
                   (bytes[i + 1] & 0xC0) == 0x80 && b0 >= 0xC2) {
            clean.push_back(static_cast<char>(b0));
            clean.push_back(static_cast<char>(bytes[i + 1]));
            i += 2;
        } else if ((b0 & 0xF0) == 0xE0 && bytes[i + 1] != '\0' && bytes[i + 2] != '\0' &&
                   (bytes[i + 1] & 0xC0) == 0x80 && (bytes[i + 2] & 0xC0) == 0x80) {
            unsigned int cp = ((b0 & 0x0Fu) << 12) | ((bytes[i + 1] & 0x3Fu) << 6) | (bytes[i + 2] & 0x3Fu);
            if (cp >= 0x0800u && !(cp >= 0xD800u && cp <= 0xDFFFu)) {
                clean.push_back(static_cast<char>(b0));
                clean.push_back(static_cast<char>(bytes[i + 1]));
                clean.push_back(static_cast<char>(bytes[i + 2]));
            } else {
                clean.push_back('?');
            }
            i += 3;
        } else if ((b0 & 0xF8) == 0xF0 && bytes[i + 1] != '\0' && bytes[i + 2] != '\0' && bytes[i + 3] != '\0' &&
                   (bytes[i + 1] & 0xC0) == 0x80 && (bytes[i + 2] & 0xC0) == 0x80 && (bytes[i + 3] & 0xC0) == 0x80) {
            // Raw 4-byte UTF-8 is rejected by JNI Modified UTF-8; replace cleanly with '?'
            clean.push_back('?');
            i += 4;
        } else {
            clean.push_back('?');
            ++i;
        }
    }
    jstring res = env->NewStringUTF(clean.c_str());
    if (!res && env->ExceptionCheck()) env->ExceptionClear();
    return res;
}

void TunnelCallbacks::log(int level, const char* fmt, ...) {
    char buf[1024];
    va_list args;
    va_start(args, fmt);
    vsnprintf(buf, sizeof(buf), fmt, args);
    va_end(args);
    truncateToUtf8Boundary(buf, sizeof(buf) - 1);

    JNIEnv* env = getEnv();
    if (env && engineObj && onLog) {
        jstring msg = newSafeJString(env, buf);
        if (msg) {
            env->CallVoidMethod(engineObj, onLog, level, msg);
            if (env->ExceptionCheck()) env->ExceptionClear();
            env->DeleteLocalRef(msg);
        }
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

void TunnelCallbacks::stateChanged(int state, const std::string& eventName, const std::string& message) {
    JNIEnv* env = getEnv();
    if (env && engineObj && onVpnStateChanged) {
        jstring ev = newSafeJString(env, eventName.c_str());
        jstring msg = ev ? newSafeJString(env, message.c_str()) : nullptr;
        if (ev && msg) {
            env->CallVoidMethod(engineObj, onVpnStateChanged, state, ev, msg);
            if (env->ExceptionCheck()) env->ExceptionClear();
        }
        if (ev) env->DeleteLocalRef(ev);
        if (msg) env->DeleteLocalRef(msg);
    }
}

void TunnelCallbacks::tunnelSendReady(int connId, long callbackId) {
    JNIEnv* env = getEnv();
    if (env && engineObj && onTunnelSendReady) {
        env->CallVoidMethod(engineObj, onTunnelSendReady, connId, static_cast<jlong>(callbackId));
        if (env->ExceptionCheck()) env->ExceptionClear();
    }
}

void TunnelCallbacks::tunnelConnected(int connId, long callbackId) {
    JNIEnv* env = getEnv();
    if (env && engineObj && onTunnelConnected) {
        env->CallVoidMethod(engineObj, onTunnelConnected, connId, static_cast<jlong>(callbackId));
        if (env->ExceptionCheck()) env->ExceptionClear();
    }
}

void TunnelCallbacks::tunnelDataReceived(int connId, long callbackId, const uint8_t* data, int length) {
    if (!data || length <= 0) return;
    JNIEnv* env = getEnv();
    if (env && engineObj && onTunnelDataReceived) {
        jbyteArray jdata = env->NewByteArray(length);
        if (!jdata) {
            if (env->ExceptionCheck()) env->ExceptionClear();
            return;
        }
        env->SetByteArrayRegion(jdata, 0, length, reinterpret_cast<const jbyte*>(data));
        env->CallVoidMethod(engineObj, onTunnelDataReceived, connId, static_cast<jlong>(callbackId), jdata, 0, length);
        if (env->ExceptionCheck()) env->ExceptionClear();
        env->DeleteLocalRef(jdata);
    }
}

void TunnelCallbacks::tunnelUdpDataReceived(int connId, long callbackId, const std::string& remoteHost, int remotePort, const uint8_t* data, int length) {
    if (!data || length < 0) return;
    JNIEnv* env = getEnv();
    if (env && engineObj && onTunnelUdpDataReceived) {
        jstring jHost = newSafeJString(env, remoteHost.c_str());
        if (!jHost) return;
        jbyteArray jdata = env->NewByteArray(length);
        if (!jdata) {
            if (env->ExceptionCheck()) env->ExceptionClear();
            env->DeleteLocalRef(jHost);
            return;
        }
        if (length > 0) {
            env->SetByteArrayRegion(jdata, 0, length, reinterpret_cast<const jbyte*>(data));
        }
        env->CallVoidMethod(engineObj, onTunnelUdpDataReceived, connId, static_cast<jlong>(callbackId), jHost, (jint)remotePort, jdata, 0, length);
        if (env->ExceptionCheck()) env->ExceptionClear();
        env->DeleteLocalRef(jHost);
        env->DeleteLocalRef(jdata);
    }
}

void TunnelCallbacks::tunnelConnectionClosed(int connId, long callbackId, const std::string& reason) {
    JNIEnv* env = getEnv();
    if (env && engineObj && onTunnelConnectionClosed) {
        jstring msg = newSafeJString(env, reason.c_str());
        if (!msg) return;
        env->CallVoidMethod(engineObj, onTunnelConnectionClosed, connId, static_cast<jlong>(callbackId), msg);
        if (env->ExceptionCheck()) env->ExceptionClear();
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

    auto buildStringArray = [env](jclass strCls, const std::vector<std::string>& items) -> jobjectArray {
        jobjectArray arr = env->NewObjectArray(static_cast<jsize>(items.size()), strCls, nullptr);
        if (!arr) {
            if (env->ExceptionCheck()) env->ExceptionClear();
            return nullptr;
        }
        for (size_t i = 0; i < items.size(); ++i) {
            jstring s = newSafeJString(env, items[i].c_str());
            if (!s) {
                env->DeleteLocalRef(arr);
                return nullptr;
            }
            env->SetObjectArrayElement(arr, static_cast<jsize>(i), s);
            env->DeleteLocalRef(s);
            if (env->ExceptionCheck()) {
                env->ExceptionClear();
                env->DeleteLocalRef(arr);
                return nullptr;
            }
        }
        return arr;
    };

    jstring jip = newSafeJString(env, ip.c_str());
    if (!jip) return -1;
    jstring jipv6 = newSafeJString(env, ipv6.c_str());
    if (!jipv6) { env->DeleteLocalRef(jip); return -1; }
    jclass strCls = env->FindClass("java/lang/String");
    if (!strCls) {
        if (env->ExceptionCheck()) env->ExceptionClear();
        env->DeleteLocalRef(jip);
        env->DeleteLocalRef(jipv6);
        return -1;
    }

    jobjectArray jdns = buildStringArray(strCls, dns);
    jobjectArray jroutes = jdns ? buildStringArray(strCls, routes) : nullptr;
    jobjectArray jexcluded = jroutes ? buildStringArray(strCls, excludedRoutes) : nullptr;
    jint fd = -1;
    if (jdns && jroutes && jexcluded) {
        fd = env->CallIntMethod(engineObj, onEstablishVpn,
                                jip, (jint)prefix, jipv6, (jint)prefixIpv6, (jint)mtu,
                                jdns, jroutes,
                                rerouteGwIpv4 ? JNI_TRUE : JNI_FALSE,
                                rerouteGwIpv6 ? JNI_TRUE : JNI_FALSE,
                                jexcluded);
        if (env->ExceptionCheck()) {
            env->ExceptionClear();
            fd = -1;
        }
    }

    env->DeleteLocalRef(jip);
    env->DeleteLocalRef(jipv6);
    if (jdns) env->DeleteLocalRef(jdns);
    if (jroutes) env->DeleteLocalRef(jroutes);
    if (jexcluded) env->DeleteLocalRef(jexcluded);
    env->DeleteLocalRef(strCls);
    return (int)fd;
}

std::vector<std::string> TunnelCallbacks::getLocalSubnets(bool ipv6) {
    std::vector<std::string> out;
    JNIEnv* env = getEnv();
    if (!env || !engineObj || !onGetLocalSubnets) return out;
    jobjectArray jarr = static_cast<jobjectArray>(
        env->CallObjectMethod(engineObj, onGetLocalSubnets, ipv6 ? JNI_TRUE : JNI_FALSE));
    if (env->ExceptionCheck()) {
        env->ExceptionClear();
        return out;
    }
    if (!jarr) return out;
    jsize len = env->GetArrayLength(jarr);
    for (jsize i = 0; i < len; ++i) {
        jstring s = static_cast<jstring>(env->GetObjectArrayElement(jarr, i));
        if (env->ExceptionCheck()) {
            env->ExceptionClear();
            break;
        }
        if (s) {
            const char* utf = env->GetStringUTFChars(s, nullptr);
            if (utf) {
                out.emplace_back(utf);
                env->ReleaseStringUTFChars(s, utf);
            } else if (env->ExceptionCheck()) {
                env->ExceptionClear();
            }
            env->DeleteLocalRef(s);
        }
    }
    env->DeleteLocalRef(jarr);
    return out;
}

void TunnelCallbacks::serverDnsPushed(const std::vector<std::string>& dns) {
    JNIEnv* env = getEnv();
    if (!env || !engineObj || !onServerDnsPushed) return;

    jclass strCls = env->FindClass("java/lang/String");
    if (!strCls) {
        if (env->ExceptionCheck()) env->ExceptionClear();
        return;
    }
    jobjectArray jdns = env->NewObjectArray((jsize)dns.size(), strCls, nullptr);
    if (!jdns) {
        if (env->ExceptionCheck()) env->ExceptionClear();
        env->DeleteLocalRef(strCls);
        return;
    }
    for (size_t i = 0; i < dns.size(); ++i) {
        jstring s = newSafeJString(env, dns[i].c_str());
        if (!s) {
            env->DeleteLocalRef(jdns);
            env->DeleteLocalRef(strCls);
            return;
        }
        env->SetObjectArrayElement(jdns, (jsize)i, s);
        env->DeleteLocalRef(s);
        if (env->ExceptionCheck()) {
            env->ExceptionClear();
            env->DeleteLocalRef(jdns);
            env->DeleteLocalRef(strCls);
            return;
        }
    }
    env->CallVoidMethod(engineObj, onServerDnsPushed, jdns);
    if (env->ExceptionCheck()) env->ExceptionClear();
    env->DeleteLocalRef(jdns);
    env->DeleteLocalRef(strCls);
}

std::vector<uint8_t> TunnelCallbacks::tunDnsQuery(const uint8_t* query, int length) {
    std::vector<uint8_t> result;
    if (!query || length <= 0) return result;
    JNIEnv* env = getEnv();
    if (!env || !engineObj || !onTunDnsQuery) return result;

    jbyteArray jquery = env->NewByteArray(length);
    if (!jquery) {
        if (env->ExceptionCheck()) env->ExceptionClear();
        return result;
    }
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
    jstring jtype = newSafeJString(env, type.c_str());
    jstring jprompt = jtype ? newSafeJString(env, prompt.c_str()) : nullptr;
    jstring jcookie = jprompt ? newSafeJString(env, cookie.c_str()) : nullptr;
    if (jtype && jprompt && jcookie) {
        env->CallVoidMethod(engineObj, onAuthRequired, jtype, jprompt, echo ? JNI_TRUE : JNI_FALSE, jcookie);
    }
    if (env->ExceptionCheck()) env->ExceptionClear();
    if (jtype) env->DeleteLocalRef(jtype);
    if (jprompt) env->DeleteLocalRef(jprompt);
    if (jcookie) env->DeleteLocalRef(jcookie);
}

void TunnelCallbacks::connectionInfoUpdated(const std::string& serverHost, const std::string& serverPort,
                                            const std::string& serverProto, const std::string& serverIp,
                                            const std::string& vpnIp4, const std::string& vpnIp6,
                                            const std::string& gw4, const std::string& gw6,
                                            const std::string& clientIp, const std::string& tunName) {
    JNIEnv* env = getEnv();
    if (!env || !engineObj || !onConnectionInfo) return;
    const char* raw[10] = {
        serverHost.c_str(), serverPort.c_str(), serverProto.c_str(), serverIp.c_str(),
        vpnIp4.c_str(), vpnIp6.c_str(), gw4.c_str(), gw6.c_str(), clientIp.c_str(), tunName.c_str()
    };
    jstring js[10] = {};
    bool ok = true;
    for (int i = 0; i < 10; ++i) {
        js[i] = newSafeJString(env, raw[i]);
        if (!js[i]) {
            ok = false;
            break;
        }
    }
    if (ok) {
        env->CallVoidMethod(engineObj, onConnectionInfo,
                            js[0], js[1], js[2], js[3], js[4], js[5], js[6], js[7], js[8], js[9]);
        if (env->ExceptionCheck()) env->ExceptionClear();
    }
    for (int i = 0; i < 10; ++i) {
        if (js[i]) env->DeleteLocalRef(js[i]);
    }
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
    auto resolveMethod = [env, cls](const char* name, const char* sig) -> jmethodID {
        jmethodID mid = env->GetMethodID(cls, name, sig);
        if (!mid || env->ExceptionCheck()) {
            LOGE("Failed to resolve TunnelEngine.%s%s", name, sig);
            if (env->ExceptionCheck()) env->ExceptionClear();
            return nullptr;
        }
        return mid;
    };

    callbacks.onVpnStateChanged = resolveMethod("onVpnStateChanged", "(ILjava/lang/String;Ljava/lang/String;)V");
    callbacks.onTunnelConnected = callbacks.onVpnStateChanged ? resolveMethod("onTunnelConnected", "(IJ)V") : nullptr;
    callbacks.onTunnelDataReceived = callbacks.onTunnelConnected ? resolveMethod("onTunnelDataReceived", "(IJ[BII)V") : nullptr;
    callbacks.onTunnelSendReady = callbacks.onTunnelDataReceived ? resolveMethod("onTunnelSendReady", "(IJ)V") : nullptr;
    callbacks.onTunnelUdpDataReceived = callbacks.onTunnelSendReady ? resolveMethod("onTunnelUdpDataReceived", "(IJLjava/lang/String;I[BII)V") : nullptr;
    callbacks.onTunnelConnectionClosed = callbacks.onTunnelUdpDataReceived ? resolveMethod("onTunnelConnectionClosed", "(IJLjava/lang/String;)V") : nullptr;
    callbacks.onStatsUpdated = callbacks.onTunnelConnectionClosed ? resolveMethod("onStatsUpdated", "(JJ)V") : nullptr;
    callbacks.onLog = callbacks.onStatsUpdated ? resolveMethod("onLog", "(ILjava/lang/String;)V") : nullptr;
    callbacks.onProtectSocket = callbacks.onLog ? resolveMethod("onProtectSocket", "(I)Z") : nullptr;
    callbacks.onEstablishVpn = callbacks.onProtectSocket ? resolveMethod("onEstablishVpn", "(Ljava/lang/String;ILjava/lang/String;II[Ljava/lang/String;[Ljava/lang/String;ZZ[Ljava/lang/String;)I") : nullptr;
    callbacks.onServerDnsPushed = callbacks.onEstablishVpn ? resolveMethod("onServerDnsPushed", "([Ljava/lang/String;)V") : nullptr;
    callbacks.onTunDnsQuery = callbacks.onServerDnsPushed ? resolveMethod("onTunDnsQuery", "([B)[B") : nullptr;
    callbacks.onAuthRequired = callbacks.onTunDnsQuery ? resolveMethod("onAuthRequired", "(Ljava/lang/String;Ljava/lang/String;ZLjava/lang/String;)V") : nullptr;
    callbacks.onConnectionInfo = callbacks.onAuthRequired ? resolveMethod("onConnectionInfo", "(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)V") : nullptr;
    callbacks.onGetLocalSubnets = callbacks.onConnectionInfo ? resolveMethod("onGetLocalSubnets", "(Z)[Ljava/lang/String;") : nullptr;
    env->DeleteLocalRef(cls);

    if (!callbacks.onGetLocalSubnets) {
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
    }

    // Always join previous threads BEFORE tearing down socketpairs, lwIP, or connection maps
    auto currentId = std::this_thread::get_id();
    if (statsThread.joinable() && statsThread.get_id() != currentId) {
        try { statsThread.join(); } catch (...) {}
    }
    if (ovpnThread.joinable() && ovpnThread.get_id() != currentId) {
        try { ovpnThread.join(); } catch (...) {}
    }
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

    callbacks.stateChanged(1, "INITIALIZING", "Initializing tunnel...");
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
            callbacks.stateChanged(4, "TUN_SETUP_FAILED", "Failed to create tunnel socketpair");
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
        if (!startLwip()) {
            if (tunFd[0] >= 0) { close(tunFd[0]); tunFd[0] = -1; }
            if (tunFd[1] >= 0) { close(tunFd[1]); tunFd[1] = -1; }
            running.store(false);
            return -1;
        }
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
            callbacks.log(3, "Security Level: Legacy (AES-CBC, 3DES, TLS 1.2+, SHA-1/1024-bit RSA certs allowed; OpenSSL legacy provider for BF-CBC/DES/MD4 is not bundled)");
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

        // Connection timeout (0 = continuous retry, or clamped positive seconds)
        config.connTimeout = connTimeout < 0 ? 0 : connTimeout;
        if (config.connTimeout == 0) {
            callbacks.log(3, "Connection timeout: Continuous retry");
        } else {
            callbacks.log(3, "Connection timeout: %d seconds", config.connTimeout);
        }

        // Upstream HTTP Proxy
        if (!upstreamProxyHost.empty() && upstreamProxyPort >= 1 && upstreamProxyPort <= 65535) {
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
            callbacks.stateChanged(4, "CLIENT_SETUP", "Config error: " + eval.message);
            callbacks.log(1, "Config error: %s", eval.message.c_str());
            return;
        }

        if (eval.privateKeyPasswordRequired && privateKeyPassword.empty()) {
            callbacks.log(3, "Profile requires an encrypted private key passphrase");
            running.store(false);
            callbacks.authRequired("private_key_password", "Enter private key passphrase", false, "");
            callbacks.stateChanged(0, "NEED_CREDS", "Passphrase required");
            return;
        }

        if (!eval.staticChallenge.empty() && challengeResponse.empty()) {
            callbacks.log(3, "Profile requires static challenge response");
            running.store(false);
            callbacks.authRequired("static_challenge", eval.staticChallenge, eval.staticChallengeEcho, "");
            callbacks.stateChanged(0, "DYNAMIC_CHALLENGE", "Verification code required");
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
                callbacks.stateChanged(4, "AUTH_FAILED", credStatus.message.empty() ? credStatus.status : credStatus.message);
                return;
            }
            callbacks.log(3, "Applied authentication credentials [REDACTED]");
        }

        callbacks.stateChanged(1, "CONNECTING", "Connecting to " + eval.remoteHost + "...");
        openvpn::ClientAPI::Status status = ovpnClient->connect();
        if (status.error) {
            LOGE("OpenVPN connect finished with error: %s (%s)", status.message.c_str(), status.status.c_str());
            if (running.exchange(false)) {
                callbacks.stateChanged(4, status.status.empty() ? "CONNECT_ERROR" : status.status, status.message.empty() ? status.status : status.message);
            }
        } else {
            LOGI("OpenVPN connect session finished cleanly");
            running.store(false);
        }
    } catch (const std::exception& e) {
        LOGE("Exception in OpenVPN thread: %s", e.what());
        if (running.exchange(false)) {
            callbacks.stateChanged(4, "CLIENT_ERROR", std::string("VPN error: ") + e.what());
        }
    } catch (...) {
        LOGE("Unknown native exception in OpenVPN thread");
        if (running.exchange(false)) {
            callbacks.stateChanged(4, "CLIENT_ERROR", "Unknown native VPN error");
        }
    }
}

void TunnelEngine::setCustomDns(const std::string& dns1, const std::string& dns2) {
    std::string d1, d2;
    {
        std::lock_guard<std::mutex> lock(dnsMutex);
        customDns1 = dns1;
        customDns2 = dns2;
        if (!customDns1.empty()) {
            d1 = customDns1;
            d2 = customDns2; // Do not silently mix user's custom DNS1 with server-pushed or public DNS2
        } else {
            d1 = lastPushedDns.size() > 0 ? lastPushedDns[0] : "8.8.8.8";
            d2 = lastPushedDns.size() > 1 ? lastPushedDns[1] : (lastPushedDns.empty() ? "8.8.4.4" : "");
        }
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
    bool usedFallback = false;
    {
        std::lock_guard<std::mutex> lock(dnsMutex);
        lastPushedDns = dns;
        if (!customDns1.empty()) {
            dns1 = customDns1;
            dns2 = customDns2; // Keep user's explicit DNS selection pure
        } else {
            dns1 = dns.size() > 0 ? dns[0] : "8.8.8.8";
            dns2 = dns.size() > 1 ? dns[1] : (dns.empty() ? "8.8.4.4" : "");
        }
        usedFallback = customDns1.empty() && dns.empty();
    }

    if (lwipTunnel) {
        lwipTunnel->configure(actualIp, actualPrefix, actualGw, dns1, dns2, actualMtu);
    }

    callbacks.serverDnsPushed(dns);

    if (usedFallback) {
        callbacks.log(2, "Server pushed no DNS and custom DNS is off; using fallback 8.8.8.8 / 8.8.4.4");
    }
    callbacks.log(3, "Tunnel interface configured: IP=%s/%d GW=%s MTU=%d DNS=%s,%s",
                  actualIp.c_str(), actualPrefix, actualGw.c_str(), actualMtu, dns1.c_str(), dns2.c_str());
}

namespace {
    using omnia::dns_shim::isInterceptedDnsPacket;
    using omnia::dns_shim::isInterceptedTcpDnsPacket;
    using omnia::dns_shim::isPacketToInterceptIp;
    using omnia::dns_shim::buildIpv4UdpReply;
    using omnia::dns_shim::buildIpv4TcpRstReply;
    using omnia::dns_shim::buildDnsErrorReply;
    using omnia::dns_shim::kMaxIpv4UdpDnsPayload;

    constexpr size_t kDnsWorkerCount = 8;
    constexpr size_t kMaxQueuedTunDnsQueries = 64;
    constexpr size_t kMaxShimQueuePackets = 256;
    constexpr size_t kMaxShimQueueBytes = 1024 * 1024;
    constexpr size_t kMaxDnsReplyQueuePackets = 128;
    constexpr size_t kMaxDnsReplyQueueBytes = 512 * 1024;

    void setNonBlocking(int fd) {
        int flags = fcntl(fd, F_GETFL, 0);
        if (flags >= 0 && (flags & O_NONBLOCK) == 0) {
            fcntl(fd, F_SETFL, flags | O_NONBLOCK);
        }
    }

    // Returns: 1 = written, 0 = would block (EAGAIN/EWOULDBLOCK), 2 = drop offending packet, -1 = fatal fd error
    int tryWritePacket(int fd, const uint8_t* data, size_t len, bool isSocket, const char* label) {
        ssize_t written;
        do {
            written = isSocket
                ? send(fd, data, len, MSG_NOSIGNAL)
                : write(fd, data, len);
        } while (written < 0 && errno == EINTR);
        if (written < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) return 0;
            if (errno == EMSGSIZE || errno == EINVAL || errno == ENOBUFS || errno == ENOMEM) {
                __android_log_print(ANDROID_LOG_WARN, LOG_TAG,
                                    "TUN DNS shim dropping packet (%s, len=%zu): %s (errno=%d)",
                                    label, len, strerror(errno), errno);
                return 2;
            }
            LOGE("TUN DNS shim fatal write error (%s, len=%zu): %s (errno=%d)",
                 label, len, strerror(errno), errno);
            return -1;
        }
        if (static_cast<size_t>(written) != len) {
            __android_log_print(ANDROID_LOG_WARN, LOG_TAG,
                                "TUN DNS shim partial write (%s): %zd/%zu bytes",
                                label, written, len);
            return 2;
        }
        return 1;
    }
}

bool TunnelEngine::enqueueShimToReal(int expectedRealFd, std::vector<uint8_t> pkt, bool notifyWakeFd, bool highPriority) {
    if (pkt.empty()) return false;
    int wakeFd = -1;
    {
        std::lock_guard<std::mutex> lock(shimOutMutex);
        if (!dnsShimRunning.load() || tunRealFd.load() != expectedRealFd) {
            return false;
        }
        if (highPriority) {
            if (dnsReplyToRealQueue.size() >= kMaxDnsReplyQueuePackets ||
                pkt.size() > kMaxDnsReplyQueueBytes - std::min(dnsReplyToRealBytes, kMaxDnsReplyQueueBytes)) {
                __android_log_print(ANDROID_LOG_WARN, LOG_TAG,
                                    "TUN DNS shim priority reply queue full; dropping packet (len=%zu)", pkt.size());
                return false;
            }
            dnsReplyToRealBytes += pkt.size();
            dnsReplyToRealQueue.push_back(std::move(pkt));
        } else {
            if (shimToRealQueue.size() >= kMaxShimQueuePackets ||
                pkt.size() > kMaxShimQueueBytes - std::min(shimToRealBytes, kMaxShimQueueBytes)) {
                __android_log_print(ANDROID_LOG_WARN, LOG_TAG,
                                    "TUN DNS shim reply queue full; dropping packet (len=%zu)", pkt.size());
                return false;
            }
            shimToRealBytes += pkt.size();
            shimToRealQueue.push_back(std::move(pkt));
        }
        if (notifyWakeFd) {
            wakeFd = dnsShimWakeFd;
        }
    }
    if (wakeFd >= 0) {
        uint64_t one = 1;
        ssize_t ignored = write(wakeFd, &one, sizeof(one));
        (void)ignored;
    }
    return true;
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
    int wakeFd = -1;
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

        // Non-blocking on shim side and real tun fd prevents mutual deadlock with ovpn-worker
        setNonBlocking(dnsShimFd[1]);
        setNonBlocking(realTunFd);

        wakeFd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
        if (wakeFd < 0) {
            LOGE("Failed to create DNS shim eventfd: %s", strerror(errno));
            close(dnsShimFd[0]); dnsShimFd[0] = -1;
            close(dnsShimFd[1]); dnsShimFd[1] = -1;
            return realTunFd;
        }

        dupCoreFd = dup(dnsShimFd[0]);
        if (dupCoreFd < 0) {
            LOGE("Failed to dup DNS shim core fd: %s", strerror(errno));
            close(wakeFd);
            close(dnsShimFd[0]); dnsShimFd[0] = -1;
            close(dnsShimFd[1]); dnsShimFd[1] = -1;
            return realTunFd;
        }

        dnsShimWakeFd = wakeFd;
        tunRealFd.store(realTunFd);
        dnsShimRunning.store(true);
        {
            std::lock_guard<std::mutex> qlock(dnsQueueMutex);
            dnsJobQueue.clear();
        }
        {
            std::lock_guard<std::mutex> slock(shimOutMutex);
            dnsReplyToRealQueue.clear();
            dnsReplyToRealBytes = 0;
            shimToRealQueue.clear();
            shimToRealBytes = 0;
        }
        dnsWorkerThreads.reserve(kDnsWorkerCount);
        for (size_t i = 0; i < kDnsWorkerCount; ++i) {
            dnsWorkerThreads.emplace_back(&TunnelEngine::dnsWorkerLoop, this);
        }
        shimSideFd = dnsShimFd[1];
        dnsShimThread = std::thread(&TunnelEngine::dnsShimLoop, this, realTunFd, shimSideFd, wakeFd);
    }
    LOGI("TUN DNS interception shim started (realFd=%d, coreFd=%d)", realTunFd, dupCoreFd);
    return dupCoreFd;
}

void TunnelEngine::shutdownDnsShimSockets() {
    {
        std::lock_guard<std::mutex> qlock(dnsQueueMutex);
        dnsShimRunning.store(false);
    }
    int wakeFd = -1;
    {
        std::lock_guard<std::mutex> lock(dnsShimMutex);
        if (dnsShimFd[0] >= 0) shutdown(dnsShimFd[0], SHUT_RDWR);
        if (dnsShimFd[1] >= 0) shutdown(dnsShimFd[1], SHUT_RDWR);
        wakeFd = dnsShimWakeFd;
    }
    dnsQueueCv.notify_all();
    if (wakeFd >= 0) {
        uint64_t one = 1;
        ssize_t ignored = write(wakeFd, &one, sizeof(one));
        (void)ignored;
    }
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
    int oldRealFd = -1;
    int wakeFd = -1;
    std::thread shimToJoin;
    std::vector<std::thread> workersToJoin;
    {
        std::lock_guard<std::mutex> lock(dnsShimMutex);
        if (dnsShimFd[0] >= 0) shutdown(dnsShimFd[0], SHUT_RDWR);
        if (dnsShimFd[1] >= 0) shutdown(dnsShimFd[1], SHUT_RDWR);
        wakeFd = dnsShimWakeFd;
        if (dnsShimThread.joinable() && dnsShimThread.get_id() != std::this_thread::get_id()) {
            shimToJoin = std::move(dnsShimThread);
        }
        workersToJoin = std::move(dnsWorkerThreads);
        dnsWorkerThreads.clear();
        oldRealFd = tunRealFd.exchange(-1);
    }
    dnsQueueCv.notify_all();
    if (wakeFd >= 0) {
        uint64_t one = 1;
        ssize_t ignored = write(wakeFd, &one, sizeof(one));
        (void)ignored;
    }
    if (shimToJoin.joinable()) {
        try { shimToJoin.join(); } catch (...) {}
    }
    for (auto& w : workersToJoin) {
        if (!w.joinable()) continue;
        if (w.get_id() != std::this_thread::get_id()) {
            try { w.join(); } catch (...) {}
        } else {
            // Avoid std::terminate() if teardown is ever triggered re-entrantly from a DNS worker callback
            w.detach();
        }
    }
    {
        std::lock_guard<std::mutex> qlock(dnsQueueMutex);
        dnsJobQueue.clear();
    }
    {
        std::lock_guard<std::mutex> slock(shimOutMutex);
        dnsReplyToRealQueue.clear();
        dnsReplyToRealBytes = 0;
        shimToRealQueue.clear();
        shimToRealBytes = 0;
    }
    std::lock_guard<std::mutex> lock(dnsShimMutex);
    if (dnsShimFd[0] >= 0) { close(dnsShimFd[0]); dnsShimFd[0] = -1; }
    if (dnsShimFd[1] >= 0) { close(dnsShimFd[1]); dnsShimFd[1] = -1; }
    if (dnsShimWakeFd >= 0) { close(dnsShimWakeFd); dnsShimWakeFd = -1; }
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
    const uint8_t* queryPtr = packet.data() + payloadOffset;
    auto resp = callbacks.tunDnsQuery(queryPtr, static_cast<int>(payloadLen));
    if (!dnsShimRunning.load()) return;

    if (resp.empty()) {
        __android_log_print(ANDROID_LOG_WARN, LOG_TAG,
                            "TUN DNS query returned empty response (queryLen=%zu); replying SERVFAIL", payloadLen);
        resp = buildDnsErrorReply(queryPtr, payloadLen, 2, false);
    } else if (resp.size() > kMaxIpv4UdpDnsPayload) {
        __android_log_print(ANDROID_LOG_WARN, LOG_TAG,
                            "TUN DNS reply exceeds IPv4 UDP limit (%zu > %zu); replying TC=1",
                            resp.size(), kMaxIpv4UdpDnsPayload);
        resp = buildDnsErrorReply(queryPtr, payloadLen, 0, true);
    }
    if (resp.empty()) return;

    auto replyPkt = buildIpv4UdpReply(packet, resp);
    if (replyPkt.empty()) return;
    enqueueShimToReal(realFd, std::move(replyPkt), true, true);
}

void TunnelEngine::dnsShimLoop(int realFd, int shimFd, int wakeFd) {
    pthread_setname_np(pthread_self(), "ovpn-dns-shim");
    std::vector<uint8_t> buf(65536);
    std::deque<std::vector<uint8_t>> realToShimQueue;
    size_t realToShimBytes = 0;

    auto flushRealToShim = [&]() -> bool {
        while (!realToShimQueue.empty()) {
            const auto& front = realToShimQueue.front();
            int res = tryWritePacket(shimFd, front.data(), front.size(), true, "real->core");
            if (res == 0) return true; // Backpressure; wait for POLLOUT
            if (res < 0) return false;
            realToShimBytes -= front.size();
            realToShimQueue.pop_front();
        }
        return true;
    };

    auto flushShimToReal = [&]() -> bool {
        while (true) {
            bool fromPriority = false;
            std::vector<uint8_t> pkt;
            {
                std::lock_guard<std::mutex> lock(shimOutMutex);
                if (!dnsReplyToRealQueue.empty()) {
                    fromPriority = true;
                    pkt = std::move(dnsReplyToRealQueue.front());
                    dnsReplyToRealBytes -= pkt.size();
                    dnsReplyToRealQueue.pop_front();
                } else if (!shimToRealQueue.empty()) {
                    pkt = std::move(shimToRealQueue.front());
                    shimToRealBytes -= pkt.size();
                    shimToRealQueue.pop_front();
                } else {
                    return true;
                }
            }
            int res = tryWritePacket(realFd, pkt.data(), pkt.size(), false,
                                     fromPriority ? "dns->real" : "core->real");
            if (res == 0) {
                std::lock_guard<std::mutex> lock(shimOutMutex);
                if (fromPriority) {
                    dnsReplyToRealBytes += pkt.size();
                    dnsReplyToRealQueue.push_front(std::move(pkt));
                } else {
                    shimToRealBytes += pkt.size();
                    shimToRealQueue.push_front(std::move(pkt));
                }
                return true; // Backpressure; wait for POLLOUT
            }
            if (res < 0) return false;
            // res == 1 (sent) or res == 2 (offending packet dropped cleanly)
        }
    };

    struct pollfd pfds[3];
    while (dnsShimRunning.load() && running.load()) {
        bool wantRealOut = false;
        {
            std::lock_guard<std::mutex> lock(shimOutMutex);
            wantRealOut = !dnsReplyToRealQueue.empty() || !shimToRealQueue.empty();
        }
        bool wantShimOut = !realToShimQueue.empty();

        pfds[0].fd = realFd;
        pfds[0].events = static_cast<short>(POLLIN | (wantRealOut ? POLLOUT : 0));
        pfds[0].revents = 0;
        pfds[1].fd = shimFd;
        pfds[1].events = static_cast<short>(POLLIN | (wantShimOut ? POLLOUT : 0));
        pfds[1].revents = 0;
        pfds[2].fd = wakeFd;
        pfds[2].events = POLLIN;
        pfds[2].revents = 0;

        int ret = poll(pfds, 3, 50);
        if (ret < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (ret == 0) continue;

        if (pfds[2].revents & POLLIN) {
            uint64_t val = 0;
            while (read(wakeFd, &val, sizeof(val)) > 0) {}
        }

        bool realClosed = false;
        if (pfds[0].revents & POLLIN) {
            for (int i = 0; i < 32; ++i) {
                ssize_t n = read(realFd, buf.data(), buf.size());
                if (n > 0) {
                    size_t payloadOff = 0, payloadLen = 0;
                    if (isInterceptedDnsPacket(buf.data(), n, payloadOff, payloadLen)) {
                        std::vector<uint8_t> pktCopy(buf.begin(), buf.begin() + n);
                        bool enqueued = false;
                        {
                            std::lock_guard<std::mutex> qlock(dnsQueueMutex);
                            if (dnsJobQueue.size() < kMaxQueuedTunDnsQueries) {
                                dnsJobQueue.emplace_back(realFd, std::move(pktCopy));
                                enqueued = true;
                            }
                        }
                        if (enqueued) {
                            dnsQueueCv.notify_one();
                        } else {
                            __android_log_print(ANDROID_LOG_WARN, LOG_TAG,
                                                "TUN DNS query queue full (%zu); replying SERVFAIL",
                                                kMaxQueuedTunDnsQueries);
                            auto sf = buildDnsErrorReply(buf.data() + payloadOff, payloadLen, 2, false);
                            auto sfPkt = buildIpv4UdpReply(std::vector<uint8_t>(buf.begin(), buf.begin() + n), sf);
                            enqueueShimToReal(realFd, std::move(sfPkt), false, true);
                        }
                    } else if (isInterceptedTcpDnsPacket(buf.data(), n)) {
                        // TCP/53 to 198.18.0.53 cannot be routed into the VPN tunnel; fail fast with TCP RST
                        auto rst = buildIpv4TcpRstReply(std::vector<uint8_t>(buf.begin(), buf.begin() + n));
                        if (!rst.empty()) {
                            enqueueShimToReal(realFd, std::move(rst), false, true);
                        }
                    } else if (isPacketToInterceptIp(buf.data(), n)) {
                        // Drop fragmented or non-DNS packets targeting RFC 2544 intercept IP so nothing leaks
                        LOGD("Dropping non-intercepted packet targeting 198.18.0.53 (len=%zd)", n);
                    } else if (realToShimQueue.size() < kMaxShimQueuePackets &&
                               static_cast<size_t>(n) <= kMaxShimQueueBytes - std::min(realToShimBytes, kMaxShimQueueBytes)) {
                        realToShimBytes += static_cast<size_t>(n);
                        realToShimQueue.emplace_back(buf.begin(), buf.begin() + n);
                    }
                } else if (n == 0) {
                    realClosed = true;
                    break;
                } else {
                    if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                    if (errno == EINTR) continue;
                    if (dnsShimRunning.load() && running.load()) {
                        LOGE("TUN DNS shim read(realFd) failed: %s (errno=%d)", strerror(errno), errno);
                    }
                    realClosed = true;
                    break;
                }
            }
        }

        bool shimClosed = false;
        if (pfds[1].revents & POLLIN) {
            for (int i = 0; i < 32; ++i) {
                ssize_t n = read(shimFd, buf.data(), buf.size());
                if (n > 0) {
                    enqueueShimToReal(realFd, std::vector<uint8_t>(buf.begin(), buf.begin() + n), false);
                } else if (n == 0) {
                    shimClosed = true;
                    break;
                } else {
                    if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                    if (errno == EINTR) continue;
                    if (dnsShimRunning.load() && running.load()) {
                        LOGE("TUN DNS shim read(shimFd) failed: %s (errno=%d)", strerror(errno), errno);
                    }
                    shimClosed = true;
                    break;
                }
            }
        }

        // Attempt immediate non-blocking flush of both directions after draining POLLIN
        if (!flushRealToShim() || !flushShimToReal()) {
            break;
        }

        // Check POLLERR | POLLHUP only AFTER draining any final buffered POLLIN packets
        if (realClosed || shimClosed ||
            (pfds[0].revents & (POLLERR | POLLHUP)) ||
            (pfds[1].revents & (POLLERR | POLLHUP))) {
            if (dnsShimRunning.load() && running.load()) {
                __android_log_print(ANDROID_LOG_WARN, LOG_TAG,
                                    "TUN DNS shim exiting (realRev=0x%x, shimRev=0x%x)",
                                    pfds[0].revents, pfds[1].revents);
            }
            break;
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
    callbacks.stateChanged(0, "DISCONNECTING", "Disconnecting...");

    /* 1. Shutdown socketpair endpoints to instantly unblock any pending socket I/O */
    if (tunFd[0] >= 0) {
        shutdown(tunFd[0], SHUT_RDWR);
    }
    if (tunFd[1] >= 0) {
        shutdown(tunFd[1], SHUT_RDWR);
    }

    /* 2. Signal OpenVPN client & shim sockets to stop, join OpenVPN before closing tun fds */
    {
        std::lock_guard<std::mutex> lock(ovpnClientMutex);
        if (ovpnClient) {
            try { ovpnClient->stop(); } catch (...) {}
        }
    }
    shutdownDnsShimSockets();
    if (ovpnThread.joinable() && ovpnThread.get_id() != currentId) {
        try { ovpnThread.join(); } catch (...) {}
    }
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

    callbacks.stateChanged(0, "DISCONNECTED", "Disconnected");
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

void TunnelEngine::reconnectCore() {
    std::lock_guard<std::mutex> lock(ovpnClientMutex);
    if (running.load() && ovpnClient) {
        try { ovpnClient->reconnect(0); } catch (...) {}
    }
}

void TunnelEngine::statsLoop() {
    pthread_setname_np(pthread_self(), "ovpn-stats");
    LOGI("Stats monitoring loop started");
    while (running.load()) {
        // 2-second interval balances live throughput visibility with lower wake/IPC overhead
        for (int i = 0; i < 40 && running.load(); ++i) {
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

void TunnelEngine::shutdownWrite(int connId) {
    if (!running.load() || !lwipTunnel) return;
    lwipTunnel->shutdownWriteTcp(connId);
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

void TunnelEngine::cancelPendingDns() {
    if (lwipTunnel) {
        lwipTunnel->cancelPendingDns();
    }
}

void TunnelEngine::onLwipConnected(int connId) {
    auto conn = getConnection(connId);
    if (conn) {
        conn->connected.store(true);
        callbacks.tunnelConnected(connId, conn->callbackId);
    }
}

void TunnelEngine::onLwipDataReceived(int connId, const uint8_t* data, int length) {
    bytesIn.fetch_add(length);
    auto conn = getConnection(connId);
    if (conn) {
        callbacks.tunnelDataReceived(connId, conn->callbackId, data, length);
    }
}

void TunnelEngine::onLwipSendReady(int connId) {
    auto conn = getConnection(connId);
    if (conn) {
        callbacks.tunnelSendReady(connId, conn->callbackId);
    }
}

void TunnelEngine::onLwipUdpReceived(int connId, const std::string& remoteHost, int remotePort, const uint8_t* data, int length) {
    bytesIn.fetch_add(length);
    auto conn = getConnection(connId);
    if (conn) {
        callbacks.tunnelUdpDataReceived(connId, conn->callbackId, remoteHost, remotePort, data, length);
    }
}

void TunnelEngine::onLwipConnectionClosed(int connId, const std::string& reason) {
    long cbId = 0;
    {
        std::lock_guard<std::recursive_mutex> lock(connectionsMutex);
        auto it = connections.find(connId);
        if (it != connections.end() && it->second) {
            cbId = it->second->callbackId;
        }
        connections.erase(connId);
    }
    if (cbId != 0) {
        callbacks.tunnelConnectionClosed(connId, cbId, reason);
    }
}

void TunnelEngine::onLwipError(int connId, const std::string& error) {
    LOGE("lwIP error on connection %d: %s", connId, error.c_str());
    long cbId = 0;
    {
        std::lock_guard<std::recursive_mutex> lock(connectionsMutex);
        auto it = connections.find(connId);
        if (it != connections.end() && it->second) {
            cbId = it->second->callbackId;
        }
        connections.erase(connId);
    }
    if (cbId != 0) {
        callbacks.tunnelConnectionClosed(connId, cbId, error);
    }
}

bool TunnelEngine::startLwip() {
    lwipTunnel = std::make_unique<LwipTunnel>(this);
    if (!lwipTunnel->init(tunFd[1])) {
        LOGE("Failed to initialize lwIP");
        lwipTunnel->shutdown();
        lwipTunnel.reset();
        callbacks.stateChanged(4, "TUN_SETUP_FAILED", "Failed to initialize network stack");
        return false;
    }

    /* Initial default configuration */
    std::string d1, d2;
    {
        std::lock_guard<std::mutex> lock(dnsMutex);
        d1 = !customDns1.empty() ? customDns1 : "8.8.8.8";
        d2 = !customDns2.empty() ? customDns2 : (customDns1.empty() ? "8.8.4.4" : "");
    }
    lwipTunnel->configure("10.8.0.2", 24, "10.8.0.1", d1, d2, 1500);

    /* Start lwIP event loop thread */
    lwipThread = std::thread(&TunnelEngine::lwipEventLoop, this);
    return true;
}

void TunnelEngine::stopLwip() {
    auto currentId = std::this_thread::get_id();
    if (lwipThread.joinable() && lwipThread.get_id() != currentId) {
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
            // Adaptive poll timeout cuts idle wakeups (>90% fewer when no active proxy connections)
            // while waking immediately on any incoming packet (POLLIN).
            bool hasConns = false;
            {
                std::lock_guard<std::recursive_mutex> lock(connectionsMutex);
                hasConns = !connections.empty();
            }
            const int pollTimeoutMs = hasConns ? 50 : 250;
            if (tunFd[1] >= 0) {
                struct pollfd pfd;
                pfd.fd = tunFd[1];
                pfd.events = POLLIN;
                pfd.revents = 0;
                poll(&pfd, 1, pollTimeoutMs);
            } else {
                usleep(static_cast<useconds_t>(pollTimeoutMs) * 1000U);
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
