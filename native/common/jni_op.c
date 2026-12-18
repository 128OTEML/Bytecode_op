#include <jni.h>
#include "hw_bp.h"
#include <stdio.h>
#include <string.h>

#define JNI_FN(name) Java_com_hwbp_jni_HwbpNative_##name

static void jni_log_bridge(int level, const char* msg) {
    (void)level;
    fputs(msg, stderr);
    fputc('\n', stderr);
}

/* 平台标识（与 Java Platform 枚举对应）：
 * 1 = WINDOWS_FULL, 2 = LINUX_FULL, 3 = MACOS_FULL, 4 = ANDROID_FULL, 0 = STUB_UNSUPPORTED */
JNIEXPORT jint JNICALL
JNI_FN(nPlatform)(JNIEnv* env, jclass c) {
    (void)env; (void)c;
#if defined(_WIN32)
    return 1;   /* WINDOWS_FULL */
#elif defined(__APPLE__)
    return 3;   /* MACOS_FULL */
#elif defined(__ANDROID__)
    return 4;   /* ANDROID_FULL */
#elif defined(__linux__)
    return 2;   /* LINUX_FULL */
#else
    return 0;   /* STUB_UNSUPPORTED */
#endif
}

JNIEXPORT jlong JNICALL
JNI_FN(nCreate)(JNIEnv* env, jclass c) {
    (void)env; (void)c;
    hwbp_set_logger(jni_log_bridge);
    return (jlong)(intptr_t)hwbp_create();
}

JNIEXPORT void JNICALL
JNI_FN(nDestroy)(JNIEnv* env, jclass c, jlong h) {
    (void)env; (void)c;
    hwbp_destroy((void*)(intptr_t)h);
}

JNIEXPORT jlong JNICALL
JNI_FN(nInstallVeh)(JNIEnv* env, jclass c, jlong h) {
    (void)env; (void)c;
    return (jlong)(intptr_t)hwbp_install_veh((void*)(intptr_t)h);
}

JNIEXPORT void JNICALL
JNI_FN(nRemoveVeh)(JNIEnv* env, jclass c, jlong h, jlong veh) {
    (void)env; (void)c;
    hwbp_remove_veh((void*)(intptr_t)h, (PVOID)(intptr_t)veh);
}

JNIEXPORT jboolean JNICALL
JNI_FN(nArmCurrentThread)(JNIEnv* env, jclass c, jlong h, jlong addr, jlong len) {
    (void)env; (void)c;
    return hwbp_arm_current_thread((void*)(intptr_t)h,
            (void*)(intptr_t)addr, (uint64_t)len) ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jboolean JNICALL
JNI_FN(nDisarmCurrentThread)(JNIEnv* env, jclass c, jlong h) {
    (void)env; (void)c;
    return hwbp_disarm_current_thread((void*)(intptr_t)h) ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT void JNICALL
JNI_FN(nSetExpected)(JNIEnv* env, jclass c, jlong h, jbyte expected, jboolean lock) {
    (void)env; (void)c;
    hwbp_set_expected((void*)(intptr_t)h, (uint8_t)expected, lock ? 1 : 0);
}

JNIEXPORT jlong JNICALL
JNI_FN(nAlloc)(JNIEnv* env, jclass c, jlong len) {
    (void)env; (void)c;
    return (jlong)(intptr_t)hwbp_alloc((uint64_t)len);
}

JNIEXPORT void JNICALL
JNI_FN(nFree)(JNIEnv* env, jclass c, jlong p) {
    (void)env; (void)c;
    hwbp_free((void*)(intptr_t)p);
}

JNIEXPORT void JNICALL
JNI_FN(nWriteByte)(JNIEnv* env, jclass c, jlong p, jbyte v) {
    (void)env; (void)c;
    hwbp_write_byte((void*)(intptr_t)p, (uint8_t)v);
}

JNIEXPORT jbyte JNICALL
JNI_FN(nReadByte)(JNIEnv* env, jclass c, jlong p) {
    (void)env; (void)c;
    return (jbyte)hwbp_read_byte((void*)(intptr_t)p);
}

JNIEXPORT jint JNICALL
JNI_FN(nGetWriteHits)(JNIEnv* env, jclass c, jlong h) {
    (void)env; (void)c;
    HWBP_State s; hwbp_get_state((void*)(intptr_t)h, &s);
    return (jint)s.write_hits;
}
JNIEXPORT jint JNICALL
JNI_FN(nGetRevertHits)(JNIEnv* env, jclass c, jlong h) {
    (void)env; (void)c;
    HWBP_State s; hwbp_get_state((void*)(intptr_t)h, &s);
    return (jint)s.revert_hits;
}
JNIEXPORT jlong JNICALL
JNI_FN(nGetWriterRip)(JNIEnv* env, jclass c, jlong h) {
    (void)env; (void)c;
    HWBP_State s; hwbp_get_state((void*)(intptr_t)h, &s);
    return (jlong)s.last_writer_rip;
}
JNIEXPORT jlong JNICALL
JNI_FN(nGetNextRip)(JNIEnv* env, jclass c, jlong h) {
    (void)env; (void)c;
    HWBP_State s; hwbp_get_state((void*)(intptr_t)h, &s);
    return (jlong)s.last_next_rip;
}
JNIEXPORT jlong JNICALL
JNI_FN(nGetWriterRsp)(JNIEnv* env, jclass c, jlong h) {
    (void)env; (void)c;
    HWBP_State s; hwbp_get_state((void*)(intptr_t)h, &s);
    return (jlong)s.last_writer_rsp;
}
JNIEXPORT jint JNICALL
JNI_FN(nGetWriterTid)(JNIEnv* env, jclass c, jlong h) {
    (void)env; (void)c;
    HWBP_State s; hwbp_get_state((void*)(intptr_t)h, &s);
    return (jint)s.last_writer_tid;
}
JNIEXPORT jint JNICALL
JNI_FN(nGetLastValueSeen)(JNIEnv* env, jclass c, jlong h) {
    (void)env; (void)c;
    HWBP_State s; hwbp_get_state((void*)(intptr_t)h, &s);
    return (jint)s.last_value_seen;
}
JNIEXPORT jboolean JNICALL
JNI_FN(nCheckDr7Intact)(JNIEnv* env, jclass c, jlong h) {
    (void)env; (void)c;
    return hwbp_check_dr7_intact((void*)(intptr_t)h) ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT void JNICALL
JNI_FN(nDumpState)(JNIEnv* env, jclass c, jlong h) {
    (void)env; (void)c;
    HWBP_State s; hwbp_get_state((void*)(intptr_t)h, &s);
    fprintf(stderr,
        "==== HWBP State ====\n"
        "  armed           = %d\n  write_hits      = %ld\n"
        "  revert_hits     = %ld\n  last_writer_rip = 0x%llx\n"
        "  last_next_rip   = 0x%llx\n  last_writer_rsp = 0x%llx\n"
        "  last_writer_tid = %lu\n  last_dr6        = 0x%llx\n"
        "  last_value_seen = 0x%02x\n  expected_value  = 0x%02x\n"
        "  lock_value      = %d\n====================\n",
        s.armed, (long)s.write_hits, (long)s.revert_hits,
        (unsigned long long)s.last_writer_rip,
        (unsigned long long)s.last_next_rip,
        (unsigned long long)s.last_writer_rsp,
        (unsigned long)s.last_writer_tid,
        (unsigned long long)s.last_dr6,
        s.last_value_seen, s.expected_value, s.lock_value);
}
