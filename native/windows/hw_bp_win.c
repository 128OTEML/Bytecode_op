#include "hw_bp.h"
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <stdio.h>

#if defined(_WIN32)

/* ---------------- 每实例状态 ---------------- */
typedef struct {
    volatile LONG   write_hits;
    volatile LONG   revert_hits;
    volatile ULONG64 last_writer_rip;
    volatile ULONG64 last_next_rip;
    volatile ULONG64 last_writer_rsp;
    volatile DWORD   last_writer_tid;
    volatile ULONG64 last_dr6;
    volatile BYTE    last_value_seen;

    volatile BYTE   expected;
    volatile BYTE   lock_enable;
    volatile BYTE   armed;

    void*           target;
    PVOID           veh;
} HWBP_Ctx;

/* VEH 是进程级注册、线程级触发；把当前实例挂到 TLS 供回调取用 */
static __thread HWBP_Ctx* t_ctx = NULL;
static __thread int       t_in_veh = 0;

static HWBP_LogFn g_log = NULL;
void hwbp_set_logger(HWBP_LogFn fn) { g_log = fn; }

static void logf_(int level, const char* fmt, ...) {
    if (!g_log) return;
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    g_log(level, buf);
}

#define DR7_EXPECTED   ((1ULL << 0) | (1ULL << 16))
#define DR7_KEY_MASK   ((1ULL << 0) | (3ULL << 16))
#define DR7_KEY_VALUE  ((1ULL << 0) | (1ULL << 16))

/* ---------------- VEH ---------------- */
LONG CALLBACK veh_handler(PEXCEPTION_POINTERS ep) {
    if (ep->ExceptionRecord->ExceptionCode != EXCEPTION_SINGLE_STEP)
        return EXCEPTION_CONTINUE_SEARCH;

    HWBP_Ctx* c = t_ctx;
    if (!c) return EXCEPTION_CONTINUE_SEARCH;

    PCONTEXT ctx = ep->ContextRecord;

    if (t_in_veh) {
        ctx->Dr6 = 0;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    t_in_veh = 1;

    c->last_writer_rip = (ULONG64)(ULONG_PTR)ep->ExceptionRecord->ExceptionAddress;
    c->last_next_rip   = (ULONG64)ctx->Rip;
    c->last_writer_rsp = (ULONG64)ctx->Rsp;
    c->last_writer_tid = GetCurrentThreadId();
    c->last_dr6        = (ULONG64)ctx->Dr6;
    InterlockedIncrement(&c->write_hits);

    /* 首次命中校验 asm stub */
    {
        static LONG checked = 0;
        if (InterlockedCompareExchange(&checked, 1, 0) == 0) {
            uint64_t regs[4] = {0,0,0,0};
            hwbp_get_regs_from_ctx(ctx, regs);
            if (regs[0] != (uint64_t)ctx->Rip)
                logf_(2, "asm/c mismatch: asm=0x%llx c=0x%llx",
                      (unsigned long long)regs[0], (unsigned long long)ctx->Rip);
            else
                logf_(0, "asm stub verified: Rip=0x%llx",
                      (unsigned long long)regs[0]);
        }
    }

    if (c->target) {
        BYTE now = *(volatile BYTE*)c->target;
        c->last_value_seen = now;
        if (c->lock_enable && now != c->expected) {
            InterlockedIncrement(&c->revert_hits);
            logf_(1, "value mismatch: now=0x%02x expected=0x%02x rip=0x%llx tid=%lu",
                  now, c->expected,
                  (unsigned long long)c->last_writer_rip,
                  (unsigned long)c->last_writer_tid);
            *(volatile BYTE*)c->target = c->expected;
        }
    }

    ctx->Dr6 = 0;
    t_in_veh = 0;
    return EXCEPTION_CONTINUE_EXECUTION;
}

/* ---------------- 生命周期 ---------------- */
void* hwbp_create(void) {
    return calloc(1, sizeof(HWBP_Ctx));
}
void hwbp_destroy(void* h) {
    if (!h) return;
    HWBP_Ctx* c = (HWBP_Ctx*)h;
    if (c->veh) { RemoveVectoredExceptionHandler(c->veh); c->veh = NULL; }
    free(c);
}

PVOID hwbp_install_veh(void* h) {
    HWBP_Ctx* c = (HWBP_Ctx*)h;
    if (!c) return NULL;
    c->veh = AddVectoredExceptionHandler(1, (PVECTORED_EXCEPTION_HANDLER)veh_handler);
    return c->veh;
}
BOOL hwbp_remove_veh(void* h, PVOID veh) {
    HWBP_Ctx* c = (HWBP_Ctx*)h;
    if (c && c->veh == veh) c->veh = NULL;
    if (veh) return RemoveVectoredExceptionHandler(veh) ? TRUE : FALSE;
    return FALSE;
}

BOOL hwbp_arm_current_thread(void* h, void* addr, uint64_t len) {
    (void)len;
    HWBP_Ctx* c = (HWBP_Ctx*)h;
    if (!c || !addr) return FALSE;

    c->target = addr;
    t_ctx = c;

    CONTEXT ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    if (!GetThreadContext(GetCurrentThread(), &ctx)) {
        logf_(2, "GetThreadContext fail: %lu", GetLastError());
        return FALSE;
    }
    ctx.Dr0 = (DWORD64)(ULONG_PTR)addr;
    ctx.Dr1 = ctx.Dr2 = ctx.Dr3 = 0;
    ctx.Dr7 = DR7_EXPECTED;
    ctx.Dr6 = 0;
    if (!SetThreadContext(GetCurrentThread(), &ctx)) {
        logf_(2, "SetThreadContext fail: %lu", GetLastError());
        return FALSE;
    }
    c->armed = 1;
    logf_(0, "armed on tid=%lu addr=%p dr7=0x%llx",
          (unsigned long)GetCurrentThreadId(), addr,
          (unsigned long long)ctx.Dr7);
    return TRUE;
}

BOOL hwbp_disarm_current_thread(void* h) {
    HWBP_Ctx* c = (HWBP_Ctx*)h;
    if (!c) return FALSE;
    CONTEXT ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    if (!GetThreadContext(GetCurrentThread(), &ctx)) return FALSE;
    ctx.Dr0 = ctx.Dr1 = ctx.Dr2 = ctx.Dr3 = 0;
    ctx.Dr7 = 0;
    ctx.Dr6 = 0;
    BOOL ok = SetThreadContext(GetCurrentThread(), &ctx);
    c->armed = 0;
    if (t_ctx == c) t_ctx = NULL;
    return ok;
}

void hwbp_set_expected(void* h, uint8_t expected, int enable_lock) {
    HWBP_Ctx* c = (HWBP_Ctx*)h;
    if (!c) return;
    c->expected    = expected;
    c->lock_enable = enable_lock ? 1 : 0;
}

void hwbp_get_state(void* h, HWBP_State* out) {
    if (!h || !out) return;
    HWBP_Ctx* c = (HWBP_Ctx*)h;
    out->write_hits       = c->write_hits;
    out->revert_hits      = c->revert_hits;
    out->last_writer_rip  = c->last_writer_rip;
    out->last_next_rip    = c->last_next_rip;
    out->last_writer_rsp  = c->last_writer_rsp;
    out->last_writer_tid  = c->last_writer_tid;
    out->last_dr6         = c->last_dr6;
    out->last_value_seen  = c->last_value_seen;
    out->expected_value   = c->expected;
    out->lock_value       = c->lock_enable;
    out->armed            = c->armed;
}

BOOL hwbp_check_dr7_intact(void* h) {
    HWBP_Ctx* c = (HWBP_Ctx*)h;
    if (!c) return FALSE;
    CONTEXT ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    if (!GetThreadContext(GetCurrentThread(), &ctx)) return FALSE;
    if (!c->armed) return TRUE;
    if ((ctx.Dr7 & DR7_KEY_MASK) != DR7_KEY_VALUE) return FALSE;
    if (ctx.Dr0 != (DWORD64)(ULONG_PTR)c->target) return FALSE;
    return TRUE;
}

/* ---------------- 内存分配与读写（供 Java 使用，规避 Unsafe） ---------------- */
void* hwbp_alloc(uint64_t len) {
    if (len == 0) return NULL;
    return VirtualAlloc(NULL, (SIZE_T)len, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
}
void hwbp_free(void* p) {
    if (p) VirtualFree(p, 0, MEM_RELEASE);
}

void hwbp_write_byte(void* p, uint8_t v) {
    if (p) *(volatile uint8_t*)p = v;
}
uint8_t hwbp_read_byte(void* p) {
    return p ? *(volatile uint8_t*)p : 0;
}

#endif /* _WIN32 */
