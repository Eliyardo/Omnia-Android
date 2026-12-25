/*
 * tunnel_jni.cpp - JNI Bridge for TunnelEngine
 */

#include "tunnel_engine.h"
#include <jni.h>
#include <string>

static void wipeString(std::string& s) {
    volatile char* p = s.data();
    for (size_t i = 0; i < s.size(); ++i) {
        p[i] = 0;
    }
    s.clear();
}

static std::string jbyteArrayToUtf8String(JNIEnv* env, jbyteArray arr) {
    if (!arr) return "";
    jsize len = env->GetArrayLength(arr);
    if (len <= 0) return "";
    std::string out(static_cast<size_t>(len), '\0');
    env->GetByteArrayRegion(arr, 0, len, reinterpret_cast<jbyte*>(out.data()));
    if (env->ExceptionCheck()) {
        env->ExceptionClear();
        wipeString(out);
        return "";
    }
    return out;
}

static std::string jstringToString(JNIEnv* env, jstring jstr) {
    if (!jstr) return "";
    const char* utf = env->GetStringUTFChars(jstr, nullptr);
    if (!utf) {
        if (env->ExceptionCheck()) env->ExceptionClear();
        return "";
    }
    std::string str(utf);
    env->ReleaseStringUTFChars(jstr, utf);
    return str;
}

extern "C" {

JNIEXPORT jlong JNICALL
Java_com_eliyardo_omnia_tunnel_TunnelEngine_nativeInit(JNIEnv* env, jobject thiz) {
    auto* engine = new TunnelEngine();
    if (!engine->initialize(env, thiz)) {
        delete engine;
        return 0;
    }
    return reinterpret_cast<jlong>(engine);
}

JNIEXPORT jint JNICALL
Java_com_eliyardo_omnia_tunnel_TunnelEngine_nativeConnect(
        JNIEnv* env, jobject /*thiz*/,
        jlong handle, jbyteArray profileUtf8, jbyteArray usernameUtf8, jbyteArray passwordUtf8,
        jboolean isTunMode,
        jstring securityLevel, jboolean enforceTls13,
        jstring protoOverride, jint connTimeout,
        jboolean ipv6Enabled, jboolean bypassLanTun,
        jstring upstreamProxyHost, jint upstreamProxyPort,
        jbyteArray upstreamProxyUserUtf8, jbyteArray upstreamProxyPassUtf8,
        jboolean upstreamProxyAllowCleartext,
        jboolean interceptDns,
        jbyteArray privateKeyPasswordUtf8,
        jbyteArray challengeResponseUtf8,
        jbyteArray dynamicChallengeCookieUtf8,
        jboolean seamlessTunnel) {
    auto* engine = reinterpret_cast<TunnelEngine*>(handle);
    if (!engine) return -1;

    // Decode standard UTF-8 byte arrays rather than Modified UTF-8 jstrings so 4-byte emoji/supplementary chars stay intact
    std::string prof = jbyteArrayToUtf8String(env, profileUtf8);
    std::string user = jbyteArrayToUtf8String(env, usernameUtf8);
    std::string pass = jbyteArrayToUtf8String(env, passwordUtf8);
    std::string secLevel = jstringToString(env, securityLevel);
    std::string proto = jstringToString(env, protoOverride);
    std::string upHost = jstringToString(env, upstreamProxyHost);
    std::string upUser = jbyteArrayToUtf8String(env, upstreamProxyUserUtf8);
    std::string upPass = jbyteArrayToUtf8String(env, upstreamProxyPassUtf8);
    std::string keyPass = jbyteArrayToUtf8String(env, privateKeyPasswordUtf8);
    std::string chalResp = jbyteArrayToUtf8String(env, challengeResponseUtf8);
    std::string dynCookie = jbyteArrayToUtf8String(env, dynamicChallengeCookieUtf8);

    int res = engine->connect(prof, user, pass,
                              isTunMode == JNI_TRUE,
                              secLevel,
                              enforceTls13 == JNI_TRUE,
                              proto,
                              (int)connTimeout,
                              ipv6Enabled == JNI_TRUE,
                              bypassLanTun == JNI_TRUE,
                              upHost,
                              (int)upstreamProxyPort,
                              upUser,
                              upPass,
                              upstreamProxyAllowCleartext == JNI_TRUE,
                              interceptDns == JNI_TRUE,
                              keyPass,
                              chalResp,
                              dynCookie,
                              seamlessTunnel == JNI_TRUE);
    wipeString(prof);
    wipeString(user);
    wipeString(pass);
    wipeString(upUser);
    wipeString(upPass);
    wipeString(keyPass);
    wipeString(chalResp);
    wipeString(dynCookie);
    return res;
}

JNIEXPORT void JNICALL
Java_com_eliyardo_omnia_tunnel_TunnelEngine_nativePause(
        JNIEnv* env, jobject /*thiz*/, jlong handle, jstring reason) {
    auto* engine = reinterpret_cast<TunnelEngine*>(handle);
    if (engine) {
        engine->pause(jstringToString(env, reason));
    }
}

JNIEXPORT void JNICALL
Java_com_eliyardo_omnia_tunnel_TunnelEngine_nativeResume(
        JNIEnv* /*env*/, jobject /*thiz*/, jlong handle) {
    auto* engine = reinterpret_cast<TunnelEngine*>(handle);
    if (engine) {
        engine->resume();
    }
}

JNIEXPORT void JNICALL
Java_com_eliyardo_omnia_tunnel_TunnelEngine_nativeReconnect(
        JNIEnv* /*env*/, jobject /*thiz*/, jlong handle) {
    auto* engine = reinterpret_cast<TunnelEngine*>(handle);
    if (engine) {
        engine->reconnectCore();
    }
}

JNIEXPORT void JNICALL
Java_com_eliyardo_omnia_tunnel_TunnelEngine_nativeDisconnect(
        JNIEnv* /*env*/, jobject /*thiz*/, jlong handle) {
    auto* engine = reinterpret_cast<TunnelEngine*>(handle);
    if (engine) {
        engine->disconnect();
    }
}

JNIEXPORT void JNICALL
Java_com_eliyardo_omnia_tunnel_TunnelEngine_nativeDestroy(
        JNIEnv* /*env*/, jobject /*thiz*/, jlong handle) {
    auto* engine = reinterpret_cast<TunnelEngine*>(handle);
    if (engine) {
        engine->destroy();
        delete engine;
    }
}

JNIEXPORT jint JNICALL
Java_com_eliyardo_omnia_tunnel_TunnelEngine_nativeOpenConnection(
        JNIEnv* env, jobject /*thiz*/,
        jlong handle, jstring host, jint port, jlong callback_id) {
    auto* engine = reinterpret_cast<TunnelEngine*>(handle);
    if (!engine) return -1;

    std::string h = jstringToString(env, host);
    return engine->openConnection(h, port, callback_id);
}

JNIEXPORT jint JNICALL
Java_com_eliyardo_omnia_tunnel_TunnelEngine_nativeSendData(
        JNIEnv* env, jobject /*thiz*/,
        jlong handle, jint conn_id, jbyteArray data, jint offset, jint length) {
    auto* engine = reinterpret_cast<TunnelEngine*>(handle);
    if (!engine || !data || length <= 0) return -1;

    jsize arrayLen = env->GetArrayLength(data);
    if (offset < 0 || length <= 0 || offset > arrayLen || length > arrayLen - offset) return -1;

    jbyte* bytes = env->GetByteArrayElements(data, nullptr);
    if (!bytes) return -1;

    int res = engine->sendData(conn_id, reinterpret_cast<const uint8_t*>(bytes), offset, length);
    env->ReleaseByteArrayElements(data, bytes, JNI_ABORT);
    return res;
}

JNIEXPORT void JNICALL
Java_com_eliyardo_omnia_tunnel_TunnelEngine_nativeAcknowledgeData(
        JNIEnv* /*env*/, jobject /*thiz*/, jlong handle, jint conn_id, jint length) {
    auto* engine = reinterpret_cast<TunnelEngine*>(handle);
    if (engine) {
        engine->acknowledgeData(conn_id, length);
    }
}

JNIEXPORT void JNICALL
Java_com_eliyardo_omnia_tunnel_TunnelEngine_nativeShutdownWrite(
        JNIEnv* /*env*/, jobject /*thiz*/, jlong handle, jint conn_id) {
    auto* engine = reinterpret_cast<TunnelEngine*>(handle);
    if (engine) {
        engine->shutdownWrite(conn_id);
    }
}

JNIEXPORT void JNICALL
Java_com_eliyardo_omnia_tunnel_TunnelEngine_nativeCloseConnection(
        JNIEnv* /*env*/, jobject /*thiz*/, jlong handle, jint conn_id) {
    auto* engine = reinterpret_cast<TunnelEngine*>(handle);
    if (engine) {
        engine->closeConnection(conn_id);
    }
}

JNIEXPORT jint JNICALL
Java_com_eliyardo_omnia_tunnel_TunnelEngine_nativeOpenUdpConnection(
        JNIEnv* /*env*/, jobject /*thiz*/,
        jlong handle, jlong callback_id) {
    auto* engine = reinterpret_cast<TunnelEngine*>(handle);
    if (!engine) return -1;
    return engine->openUdpConnection(callback_id);
}

JNIEXPORT jint JNICALL
Java_com_eliyardo_omnia_tunnel_TunnelEngine_nativeSendUdpData(
        JNIEnv* env, jobject /*thiz*/,
        jlong handle, jint conn_id, jstring host, jint port, jbyteArray data, jint offset, jint length) {
    auto* engine = reinterpret_cast<TunnelEngine*>(handle);
    if (!engine || !data || length < 0) return -1;

    jsize arrayLen = env->GetArrayLength(data);
    if (offset < 0 || length < 0 || offset > arrayLen || length > arrayLen - offset) return -1;

    std::string h = jstringToString(env, host);
    jbyte* bytes = env->GetByteArrayElements(data, nullptr);
    if (!bytes) return -1;

    int res = engine->sendUdpData(conn_id, h, port, reinterpret_cast<const uint8_t*>(bytes), offset, length);
    env->ReleaseByteArrayElements(data, bytes, JNI_ABORT);
    return res;
}

JNIEXPORT void JNICALL
Java_com_eliyardo_omnia_tunnel_TunnelEngine_nativeCloseUdpConnection(
        JNIEnv* /*env*/, jobject /*thiz*/, jlong handle, jint conn_id) {
    auto* engine = reinterpret_cast<TunnelEngine*>(handle);
    if (engine) {
        engine->closeUdpConnection(conn_id);
    }
}

JNIEXPORT jstring JNICALL
Java_com_eliyardo_omnia_tunnel_TunnelEngine_nativeResolveHostname(
        JNIEnv* env, jobject /*thiz*/, jlong handle, jstring hostname) {
    auto* engine = reinterpret_cast<TunnelEngine*>(handle);
    if (!engine) return nullptr;

    std::string host = jstringToString(env, hostname);
    std::string ip = engine->resolveHostname(host);
    if (ip.empty()) return nullptr;

    return env->NewStringUTF(ip.c_str());
}

JNIEXPORT void JNICALL
Java_com_eliyardo_omnia_tunnel_TunnelEngine_nativeCancelPendingDns(
        JNIEnv* /*env*/, jobject /*thiz*/, jlong handle) {
    auto* engine = reinterpret_cast<TunnelEngine*>(handle);
    if (engine) {
        engine->cancelPendingDns();
    }
}

JNIEXPORT void JNICALL
Java_com_eliyardo_omnia_tunnel_TunnelEngine_nativeSetCustomDns(
        JNIEnv* env, jobject /*thiz*/, jlong handle, jstring dns1, jstring dns2) {
    auto* engine = reinterpret_cast<TunnelEngine*>(handle);
    if (engine) {
        std::string d1 = jstringToString(env, dns1);
        std::string d2 = jstringToString(env, dns2);
        engine->setCustomDns(d1, d2);
    }
}

} // extern "C"
