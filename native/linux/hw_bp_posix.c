#include "hw_bp.h"
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/ucontext.h>
#include <unistd.h>
#include <stdint.h>
#include <pthread.h>
#include <sys/syscall.h>
#include <stdarg.h>
#include <stdio.h>

/* ---------------- Linux 原生实现 ----------------
 *
 * x86 的 DR7 调试寄存器只能在特权级 0 访问，用户态不能直接读写。
 * Windows 靠 SetThreadContext / VEH 由内核代管；Linux 用户态没有
 * 等价的硬件断点 API。此处采用 mprotect 页保护 + SIGSEGV/SIGBUS
 * 信号处理器实现等价语义（参考 frida-gum GumMemoryAccessMonitor）。
 */

/* glibc 在未开启 _GNU_SOURCE 时可能不暴露 REG_RIP/REG_RSP，这里做 fallback */
#ifndef REG_RIP
#  if defined(__x86_64__)
#    define REG_RIP 16
#    define REG_RSP 15
#  elif defined(__aarch64__)
#    define REG_RIP 0   /* aarch64 不走 gregs 路径，此处仅防编译报错 */
#    define REG_RSP 0
#  endif
#endif

typedef struct {
    volatile long           write_hits;
    volatile long           revert_hits;
    volatile unsigned long long last_writer_rip;
    volatile unsigned long long last_next_rip;
    volatile unsigned long long last_writer_rsp;
    volatile unsigned long  last_writer_tid;
    volatile unsigned char  last_value_seen;
    volatile unsigned char  expected;
    volatile unsigned char  lock_enable;
    volatile unsigned char  armed;

    void*           target;
    size_t          target_len;
    void*           page_base;
    size_t          page_size;
} HWBP_Ctx;

static __thread HWBP_Ctx* t_ctx = NULL;
static __thread int       t_in_handler = 0;

/* 保存 JVM 原有的信号处理器，非本库地址的段错误须链式交给旧处理器，
   避免 sigaction 覆盖 JVM 自身的 SIGSEGV/SIGBUS 处理器导致崩溃。 */
static struct sigaction old_sa_segv;
static struct sigaction old_sa_bus;
static struct sigaction our_sa;
static int              handlers_installed = 0;

static unsigned long self_tid(void) {
    return (unsigned long)syscall(__NR_gettid);
}

static unsigned long long uc_rip(const void* uc) {
    const ucontext_t* ctx = (const ucontext_t*)uc;
#if defined(__x86_64__)
    return ctx->uc_mcontext.gregs[REG_RIP];
#elif defined(__aarch64__)
    return (unsigned long long)ctx->uc_mcontext.pc;
#else
    return 0;
#endif
}
static unsigned long long uc_rsp(const void* uc) {
    const ucontext_t* ctx = (const ucontext_t*)uc;
#if defined(__x86_64__)
    return ctx->uc_mcontext.gregs[REG_RSP];
#elif defined(__aarch64__)
    return (unsigned long long)ctx->uc_mcontext.sp;
#else
    return 0;
#endif
}

/* 把非本库的信号链式转给 JVM（或之前）的旧处理器。
 * 直接调用旧处理器函数指针，避免 sigaction+raise 的阻塞问题：
 * raise() 在信号处理器内部会被屏蔽，导致旧处理器永远得不到执行。 */
static void chain_to_old_handler(int sig, siginfo_t* si, void* uc) {
    if (!handlers_installed) return;
    if (sig == SIGSEGV) {
        if (old_sa_segv.sa_flags & SA_SIGINFO && old_sa_segv.sa_sigaction)
            old_sa_segv.sa_sigaction(sig, si, uc);
        else if (old_sa_segv.sa_handler &&
                 old_sa_segv.sa_handler != (void (*)(int))SIG_DFL &&
                 old_sa_segv.sa_handler != (void (*)(int))SIG_IGN)
            old_sa_segv.sa_handler(sig);
    } else if (sig == SIGBUS) {
        if (old_sa_bus.sa_flags & SA_SIGINFO && old_sa_bus.sa_sigaction)
            old_sa_bus.sa_sigaction(sig, si, uc);
        else if (old_sa_bus.sa_handler &&
                 old_sa_bus.sa_handler != (void (*)(int))SIG_DFL &&
                 old_sa_bus.sa_handler != (void (*)(int))SIG_IGN)
            old_sa_bus.sa_handler(sig);
    }
}

static void sig_fault_handler(int sig, siginfo_t* si, void* uc) {
    (void)sig;
    if (t_in_handler) {
        chain_to_old_handler(sig, si, uc);
        return;
    }
    HWBP_Ctx* c = t_ctx;
    if (!c || !c->target) {
        chain_to_old_handler(sig, si, uc);
        return;
    }

    uintptr_t fault = (uintptr_t)si->si_addr;
    uintptr_t start = (uintptr_t)c->target;
    uintptr_t end   = start + c->target_len;
    if (fault < start || fault >= end) {
        chain_to_old_handler(sig, si, uc);
        return;
    }

    t_in_handler = 1;

    c->last_writer_rip   = uc_rip(uc);
    c->last_writer_rsp   = uc_rsp(uc);
    c->last_writer_tid   = self_tid();
    c->last_next_rip     = c->last_writer_rip;
    c->last_value_seen   = c->target ? *(volatile unsigned char*)c->target : 0;
    __sync_add_and_fetch(&c->write_hits, 1);

    hwbp_logf(0, "linux fault on target page: addr=0x%llx rip=0x%llx tid=%lu",
              (unsigned long long)fault,
              (unsigned long long)c->last_writer_rip,
              c->last_writer_tid);

    if (c->lock_enable && c->last_value_seen != c->expected) {
        __sync_add_and_fetch(&c->revert_hits, 1);
        if (c->page_base && c->page_size)
            mprotect(c->page_base, c->page_size, PROT_READ | PROT_WRITE);
        *(volatile unsigned char*)c->target = c->expected;
        if (c->page_base && c->page_size)
            mprotect(c->page_base, c->page_size, PROT_READ);
        hwbp_logf(1, "value reverted to expected=0x%02x", c->expected);
    }

    if (c->page_base && c->page_size)
        mprotect(c->page_base, c->page_size, PROT_READ | PROT_WRITE);

    t_in_handler = 0;
}

static void install_fault_handler(void) {
    memset(&our_sa, 0, sizeof(our_sa));
    our_sa.sa_sigaction = sig_fault_handler;
    our_sa.sa_flags = SA_SIGINFO | SA_RESTART;
    sigemptyset(&our_sa.sa_mask);
    sigaction(SIGSEGV, &our_sa, &old_sa_segv);
    sigaction(SIGBUS,  &our_sa, &old_sa_bus);
    handlers_installed = 1;
}

static void remove_fault_handler(void) {
    if (!handlers_installed) return;
    sigaction(SIGSEGV, &old_sa_segv, NULL);
    sigaction(SIGBUS,  &old_sa_bus,  NULL);
    handlers_installed = 0;
}

/* ---------------- 生命周期 ---------------- */
void* hwbp_create(void) {
    return calloc(1, sizeof(HWBP_Ctx));
}
void hwbp_destroy(void* h) {
    if (!h) return;
    HWBP_Ctx* c = (HWBP_Ctx*)h;
    free(c);
}

PVOID hwbp_install_veh(void* h) { (void)h; return NULL; }
BOOL  hwbp_remove_veh(void* h, PVOID v) { (void)h;(void)v; return FALSE; }

BOOL hwbp_arm_current_thread(void* h, void* addr, uint64_t len) {
    HWBP_Ctx* c = (HWBP_Ctx*)h;
    if (!c || !addr || len == 0) return FALSE;

    c->target = addr;
    c->target_len = (size_t)len;
    c->page_size = (size_t)sysconf(_SC_PAGESIZE);
    c->page_base = (void*)((uintptr_t)addr & ~(uintptr_t)(c->page_size - 1));

    if (c->page_base && c->page_size)
        mprotect(c->page_base, c->page_size, PROT_READ);

    install_fault_handler();
    t_ctx = c;
    c->armed = 1;

    hwbp_logf(0, "armed on tid=%lu addr=%p len=%zu page=%p",
              self_tid(), addr, len, c->page_base);
    return TRUE;
}

BOOL hwbp_disarm_current_thread(void* h) {
    HWBP_Ctx* c = (HWBP_Ctx*)h;
    if (!c) return FALSE;
    if (c->page_base && c->page_size)
        mprotect(c->page_base, c->page_size, PROT_READ | PROT_WRITE);
    remove_fault_handler();
    if (t_ctx == c) t_ctx = NULL;
    c->armed = 0;
    return TRUE;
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
    out->last_dr6         = 0;
    out->last_value_seen  = c->last_value_seen;
    out->expected_value   = c->expected;
    out->lock_value       = c->lock_enable;
    out->armed            = c->armed;
}

BOOL hwbp_check_dr7_intact(void* h) {
    (void)h;
    return TRUE;
}

/* ---------------- 内存分配与读写 ---------------- */
void* hwbp_alloc(uint64_t len) {
    if (len == 0) return NULL;
    return malloc((size_t)len);
}
void hwbp_free(void* p) {
    if (!p) return;
    free(p);
}

void hwbp_write_byte(void* p, uint8_t v) {
    if (p) *(volatile uint8_t*)p = v;
}
uint8_t hwbp_read_byte(void* p) {
    return p ? *(volatile uint8_t*)p : 0;
}
