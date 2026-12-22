#include <jni.h>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <strings.h>
#include <string>
#include <vector>
#include <fstream>
#include <unistd.h>
#include <pthread.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#define ZX_STR_IMPL(x) #x
#define ZX_STR(x) ZX_STR_IMPL(x)

#ifdef ZX_CERT_HASH
static const char* EXPECTED_CERT_HASH = ZX_STR(ZX_CERT_HASH);
#else
static const char* EXPECTED_CERT_HASH = "";
#endif

namespace {

static const unsigned char ENC_TG[] = { 0x54, 0x37, 0x3E, 0x21, 0x2B, 0x65, 0x49, 0x42, 0x00, 0x55, 0xEF, 0xEC, 0xBF, 0xFD, 0xF7, 0xCD, 0xCD, 0xD7, 0xE5, 0xB9, 0x97, 0xA3, 0xB3, 0xBC, 0x8F, 0x8E, 0x80 };
static const unsigned char ENC_ADM[] = { 0x52, 0x5A, 0x42, 0x49, 0x4C, 0xB5, 0xBC, 0xAD, 0xAA, 0x97, 0x90, 0xE3, 0xFE, 0xF3, 0x8A, 0x82, 0x80, 0x8B, 0xB4, 0xA1, 0xAD, 0xB4, 0xCF, 0x32 };
static const unsigned char ENC_HKEY[] = { 0x7F, 0x31, 0x3E, 0x56, 0x5D, 0x48, 0x46, 0x47, 0xE0, 0xB5, 0xF1, 0xAE, 0x94, 0x91, 0x97, 0x8E, 0x89, 0xF1, 0xFA, 0xE6, 0xE8, 0xD0, 0xD1, 0xD9, 0x97, 0xCE, 0x3B, 0x3B, 0x27, 0x2A, 0x2E, 0x1E, 0x1A, 0x00, 0x5F, 0x72, 0x2D, 0x65, 0x33, 0x69, 0x04, 0x0A, 0x4A, 0x1E, 0xB9, 0xEE, 0xB8, 0xF3, 0xAD, 0x94, 0xC8, 0x83, 0xDC, 0xF5, 0xF3, 0xF9, 0xE4, 0xE9, 0x81, 0xDD, 0x95, 0xC9, 0x9A, 0x35 };
static const unsigned char ENC_AES_K[] = { 0x67, 0x74, 0x03, 0x56, 0x15, 0x7C, 0x01, 0x14, 0x33, 0x01, 0x00, 0x46, 0x2B, 0xD7, 0xF8, 0xA4, 0xCF, 0xE3, 0xF6, 0xDB, 0xFB, 0xFD, 0xFE, 0xF7 };
static const unsigned char ENC_AES_V[] = { 0x35, 0x10, 0x15, 0x57, 0x20, 0x27, 0x0B, 0xEE, 0xDD, 0xF9, 0xD1, 0xAE, 0xF6, 0xF9, 0xFE, 0xCF, 0x98, 0xA6, 0xFE, 0xA7, 0xBB, 0x83, 0xD6, 0xCF };

static std::string decode_xor(const unsigned char* data, size_t len, unsigned char key) {
    std::string out;
    out.resize(len);
    for (size_t i = 0; i < len; ++i) {
        out[i] = static_cast<char>(data[i] ^ static_cast<unsigned char>((key + i * 7) & 0xFF));
    }
    return out;
}

static bool constant_time_eq(const std::string& a, const std::string& b) {
    if (a.size() != b.size()) return false;
    unsigned char diff = 0;
    for (size_t i = 0; i < a.size(); ++i) {
        diff |= static_cast<unsigned char>(a[i] ^ b[i]);
    }
    return diff == 0;
}

static bool check_tracer_pid() {
    std::ifstream status("/proc/self/status");
    if (!status.is_open()) return false;
    std::string line;
    while (std::getline(status, line)) {
        if (line.rfind("TracerPid:", 0) == 0) {
            std::string val = line.substr(10);
            int pid = std::atoi(val.c_str());
            if (pid > 0) return true;
            break;
        }
    }
    return false;
}

static bool check_maps_injection() {
    std::ifstream maps("/proc/self/maps");
    if (!maps.is_open()) return false;
    std::string line;
    while (std::getline(maps, line)) {
        if (line.find("frida") != std::string::npos ||
            line.find("gadget") != std::string::npos ||
            line.find("xposed") != std::string::npos ||
            line.find("lsposed") != std::string::npos ||
            line.find("substrate") != std::string::npos ||
            line.find("edxposed") != std::string::npos) {
            return true;
        }
    }
    return false;
}

static bool check_port_open(uint16_t port) {
    int sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0) return false;
    struct timeval tv;
    tv.tv_sec = 0;
    tv.tv_usec = 80000;
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);

    bool detected = (connect(sock, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) == 0);
    close(sock);
    return detected;
}

static std::string clean_expected_hash() {
    std::string expected(EXPECTED_CERT_HASH ? EXPECTED_CERT_HASH : "");
    while (!expected.empty() && (expected.front() == '"' || expected.front() == ' ')) {
        expected.erase(expected.begin());
    }
    while (!expected.empty() && (expected.back() == '"' || expected.back() == ' ')) {
        expected.pop_back();
    }
    return expected;
}

static bool verify_signature(JNIEnv* env, jobject context) {
    std::string expected = clean_expected_hash();
    if (expected.size() < 32) {
        return true;
    }
    jclass ctxCls = env->GetObjectClass(context);
    if (!ctxCls) return false;

    jmethodID getPkgName = env->GetMethodID(ctxCls, "getPackageName", "()Ljava/lang/String;");
    jmethodID getPm = env->GetMethodID(ctxCls, "getPackageManager", "()Landroid/content/pm/PackageManager;");
    if (!getPkgName || !getPm) return false;

    jstring pkgName = static_cast<jstring>(env->CallObjectMethod(context, getPkgName));
    jobject pm = env->CallObjectMethod(context, getPm);
    if (!pkgName || !pm) return false;

    const char* pkgChars = env->GetStringUTFChars(pkgName, nullptr);
    bool pkgOk = (pkgChars != nullptr && strcmp(pkgChars, "com.zx.visit") == 0);
    if (pkgChars) env->ReleaseStringUTFChars(pkgName, pkgChars);
    if (!pkgOk) return false;

    jclass pmCls = env->GetObjectClass(pm);
    jmethodID getPkgInfo = env->GetMethodID(
        pmCls,
        "getPackageInfo",
        "(Ljava/lang/String;I)Landroid/content/pm/PackageInfo;"
    );
    if (!getPkgInfo) return false;

    jobject pkgInfo = env->CallObjectMethod(pm, getPkgInfo, pkgName, 64);
    if (env->ExceptionCheck()) {
        env->ExceptionClear();
        return false;
    }
    if (!pkgInfo) return false;

    jclass pkgInfoCls = env->GetObjectClass(pkgInfo);
    jfieldID sigsField = env->GetFieldID(pkgInfoCls, "signatures", "[Landroid/content/pm/Signature;");
    if (!sigsField) return false;

    jobjectArray sigs = static_cast<jobjectArray>(env->GetObjectField(pkgInfo, sigsField));
    if (!sigs || env->GetArrayLength(sigs) < 1) return false;

    jobject sigObj = env->GetObjectArrayElement(sigs, 0);
    if (!sigObj) return false;

    jclass sigCls = env->GetObjectClass(sigObj);
    jmethodID toByteArray = env->GetMethodID(sigCls, "toByteArray", "()[B");
    jbyteArray certBytes = static_cast<jbyteArray>(env->CallObjectMethod(sigObj, toByteArray));
    if (!certBytes) return false;

    jclass mdCls = env->FindClass("java/security/MessageDigest");
    jmethodID getInst = env->GetStaticMethodID(mdCls, "getInstance", "(Ljava/lang/String;)Ljava/security/MessageDigest;");
    jmethodID digestMid = env->GetMethodID(mdCls, "digest", "([B)[B");
    jstring shaStr = env->NewStringUTF("SHA-256");
    jobject mdObj = env->CallStaticObjectMethod(mdCls, getInst, shaStr);
    jbyteArray digestArr = static_cast<jbyteArray>(env->CallObjectMethod(mdObj, digestMid, certBytes));
    if (!digestArr) return false;

    jsize dLen = env->GetArrayLength(digestArr);
    std::vector<unsigned char> buf(dLen);
    env->GetByteArrayRegion(digestArr, 0, dLen, reinterpret_cast<jbyte*>(buf.data()));

    static const char HEX[] = "0123456789ABCDEF";
    std::string actual;
    actual.reserve(dLen * 2);
    for (int i = 0; i < dLen; ++i) {
        actual.push_back(HEX[(buf[i] >> 4) & 0xF]);
        actual.push_back(HEX[buf[i] & 0xF]);
    }

    return strcasecmp(actual.c_str(), expected.c_str()) == 0;
}

static void* watchdog_thread(void*) {
    while (true) {
        sleep(5);
        if (check_tracer_pid() || check_maps_injection()) {
            _exit(1);
        }
    }
    return nullptr;
}

static volatile bool g_watchdog_started = false;

static void start_watchdog() {
    if (!g_watchdog_started) {
        g_watchdog_started = true;
        pthread_t tid;
        pthread_create(&tid, nullptr, watchdog_thread, nullptr);
        pthread_detach(tid);
    }
}

}

extern "C" JNIEXPORT jboolean JNICALL
Java_com_zx_visit_core_NativeShield_verifyEnvironment(JNIEnv* env, jclass, jobject context) {
    if (check_tracer_pid() || check_maps_injection() || check_port_open(27042)) {
        _exit(1);
    }
    if (!verify_signature(env, context)) {
        _exit(1);
    }
    start_watchdog();
    return JNI_TRUE;
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_zx_visit_core_NativeShield_resolveChannel(JNIEnv* env, jclass) {
    std::string url = decode_xor(ENC_TG, sizeof(ENC_TG), 0x3C);
    return env->NewStringUTF(url.c_str());
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_zx_visit_core_NativeShield_resolveHkey(JNIEnv* env, jclass) {
    std::string v = decode_xor(ENC_HKEY, sizeof(ENC_HKEY), 0x4D);
    return env->NewStringUTF(v.c_str());
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_zx_visit_core_NativeShield_resolveAesKeyB64(JNIEnv* env, jclass) {
    std::string v = decode_xor(ENC_AES_K, sizeof(ENC_AES_K), 0x29);
    return env->NewStringUTF(v.c_str());
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_zx_visit_core_NativeShield_resolveAesIvB64(JNIEnv* env, jclass) {
    std::string v = decode_xor(ENC_AES_V, sizeof(ENC_AES_V), 0x51);
    return env->NewStringUTF(v.c_str());
}

extern "C" JNIEXPORT jboolean JNICALL
Java_com_zx_visit_core_NativeShield_verifyAdminPassword(JNIEnv* env, jclass, jstring jInput) {
    if (check_tracer_pid() || check_maps_injection()) {
        _exit(1);
    }
    if (!jInput) return JNI_FALSE;
    const char* raw = env->GetStringUTFChars(jInput, nullptr);
    std::string supplied = raw ? raw : "";
    if (raw) env->ReleaseStringUTFChars(jInput, raw);
    std::string expected = decode_xor(ENC_ADM, sizeof(ENC_ADM), 0x63);
    return constant_time_eq(supplied, expected) ? JNI_TRUE : JNI_FALSE;
}
