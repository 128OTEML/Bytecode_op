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
#include <errno.h>

/* ---------------- Android 原生实现 ----------------
 *
 * 同 Linux，采用 mprotect 页保护 + SIGSEGV/SIGBUS 信号处理器。
 * 线程 ID 用 gettid()，ucontext 寄存器在 x86_64 上用 gregs[REG_RIP]，
 * arm64 上用 pc。适用于 Android NDK 构建。
 *
 * 修复要点与 Linux 版一致：
 *   1. hwbp_alloc 改页对齐独立 mmap，杜绝 malloc 共享页误伤。
 *   2. chain_to_old_handler 遇到 SIG_DFL/SIG_IGN 时 raise 而非空返回。
 *   3. remove_fault_handler 仅还原仍属于自己的处理器。
 *   4. x86_64 用 TF 单步恢复逐次命中；aarch64 无用户态 TF，
 *      退化为"命中一次后放开"，功能上如实反映。
 */

/* Bionic 在未定义 __USE_GNU 时可能不暴露 REG_RIP/REG_RSP/REG_EFL，做 fallback */
#ifndef REG_RIP
#  if defined(__x86_64__)
#    define REG_RIP 16
#    define REG_RSP 15
#  elif defined(__aarch64__)
#    define REG_RIP 0
#    define REG_RSP 0
#  endif
#endif

#ifndef REG_EFL
#  if defined(__x86_64__)
#    define REG_EFL 17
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

#define HWBP_META_MAGIC 0x48574250u
typedef struct {
    uint32_t magic;
    uint32_t pad;
    uint64_t total_len;
} HWBP_AllocMeta;

static __thread HWBP_Ctx* t_ctx = NULL;
static __thread int       t_in_handler = 0;

static struct sigaction old_sa_segv;
static struct sigaction old_sa_bus;
static struct sigaction old_sa_trap;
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

static void chain_to_old_handler(int sig, siginfo_t* si, void* uc) {
    struct sigaction* old = NULL;
    if (sig == SIGSEGV)      old = &old_sa_segv;
    else if (sig == SIGBUS)  old = &old_sa_bus;
    else if (sig == SIGTRAP) old = &old_sa_trap;

    if (handlers_installed && old) {
        if ((old->sa_flags & SA_SIGINFO) && old->sa_sigaction) {
            old->sa_sigaction(sig, si, uc);
            return;
        }
        if (old->sa_handler
            && old->sa_handler != (void (*)(int))SIG_DFL
            && old->sa_handler != (void (*)(int))SIG_IGN) {
            old->sa_handler(sig);
            return;
        }
    }
    signal(sig, SIG_DFL);
    raise(sig);
    _exit(128 + sig);
}

static void sig_fault_handler(int sig, siginfo_t* si, void* uc) {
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

    hwbp_logf(0, "android fault on target page: addr=0x%llx rip=0x%llx tid=%lu",
              (unsigned long long)fault,
              (unsigned long long)c->last_writer_rip,
              c->last_writer_tid);

    if (c->page_base && c->page_size)
        mprotect(c->page_base, c->page_size, PROT_READ | PROT_WRITE);

    if (c->lock_enable && c->last_value_seen != c->expected) {
        __sync_add_and_fetch(&c->revert_hits, 1);
        *(volatile unsigned char*)c->target = c->expected;
        hwbp_logf(1, "value reverted to expected=0x%02x", c->expected);
    }

#if defined(__x86_64__)
    {
        ucontext_t* ctx = (ucontext_t*)uc;
        ctx->uc_mcontext.gregs[REG_EFL] |= 0x100ULL;
    }
#endif

    t_in_handler = 0;
}

#if defined(__x86_64__)
static void sig_trap_handler(int sig, siginfo_t* si, void* uc) {
    if (t_in_handler) {
        chain_to_old_handler(sig, si, uc);
        return;
    }
    HWBP_Ctx* c = t_ctx;
    if (!c || !c->armed) {
        chain_to_old_handler(sig, si, uc);
        return;
    }
    ucontext_t* ctx = (ucontext_t*)uc;
    ctx->uc_mcontext.gregs[REG_EFL] &= ~0x100ULL;
    if (c->page_base && c->page_size)
        mprotect(c->page_base, c->page_size, PROT_READ);
}
#endif

static void install_fault_handler(void) {
    if (handlers_installed) return;
    memset(&our_sa, 0, sizeof(our_sa));
    our_sa.sa_sigaction = sig_fault_handler;
    our_sa.sa_flags = SA_SIGINFO | SA_RESTART;
    sigemptyset(&our_sa.sa_mask);
    sigaction(SIGSEGV, &our_sa, &old_sa_segv);
    sigaction(SIGBUS,  &our_sa, &old_sa_bus);
#if defined(__x86_64__)
    struct sigaction trap_sa;
    memset(&trap_sa, 0, sizeof(trap_sa));
    trap_sa.sa_sigaction = sig_trap_handler;
    trap_sa.sa_flags = SA_SIGINFO | SA_RESTART;
    sigemptyset(&trap_sa.sa_mask);
    sigaction(SIGTRAP, &trap_sa, &old_sa_trap);
#endif
    handlers_installed = 1;
}

static void remove_fault_handler(void) {
    if (!handlers_installed) return;
    struct sigaction cur;
    if (sigaction(SIGSEGV, NULL, &cur) == 0 && cur.sa_sigaction == sig_fault_handler)
        sigaction(SIGSEGV, &old_sa_segv, NULL);
    if (sigaction(SIGBUS, NULL, &cur) == 0 && cur.sa_sigaction == sig_fault_handler)
        sigaction(SIGBUS, &old_sa_bus, NULL);
#if defined(__x86_64__)
    if (sigaction(SIGTRAP, NULL, &cur) == 0 && cur.sa_sigaction == sig_trap_handler)
        sigaction(SIGTRAP, &old_sa_trap, NULL);
#endif
    handlers_installed = 0;
}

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

    c->target     = addr;
    c->target_len = (size_t)len;
    c->page_size  = (size_t)sysconf(_SC_PAGESIZE);
    c->page_base  = (void*)((uintptr_t)addr & ~(uintptr_t)(c->page_size - 1));

    if (c->page_base && c->page_size) {
        if (mprotect(c->page_base, c->page_size, PROT_READ) != 0) {
            hwbp_logf(2, "mprotect(PROT_READ) failed: errno=%d", errno);
            return FALSE;
        }
    }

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

BOOL hwbp_check_dr7_intact(void* h) { (void)h; return TRUE; }

void* hwbp_alloc(uint64_t len) {
    if (len == 0) return NULL;
    size_t ps  = (size_t)sysconf(_SC_PAGESIZE);
    size_t sz  = (size_t)len;
    size_t dat = ((sz + ps - 1) / ps) * ps;
    size_t tot = ps + dat;
    void*  base = mmap(NULL, tot, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (base == MAP_FAILED) return NULL;
    HWBP_AllocMeta* m = (HWBP_AllocMeta*)base;
    m->magic     = HWBP_META_MAGIC;
    m->pad       = 0;
    m->total_len = (uint64_t)tot;
    return (uint8_t*)base + ps;
}

void hwbp_free(void* p) {
    if (!p) return;
    size_t ps = (size_t)sysconf(_SC_PAGESIZE);
    void*  base = (uint8_t*)p - ps;
    HWBP_AllocMeta* m = (HWBP_AllocMeta*)base;
    if (m->magic == HWBP_META_MAGIC && m->total_len > ps)
        munmap(base, (size_t)m->total_len);
}

void hwbp_write_byte(void* p, uint8_t v) {
    if (p) *(volatile uint8_t*)p = v;
}
uint8_t hwbp_read_byte(void* p) {
    return p ? *(volatile uint8_t*)p : 0;
}