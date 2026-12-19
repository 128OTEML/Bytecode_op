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

/* ---------------- Linux 原生实现 ----------------
 *
 * x86 的 DR7 调试寄存器只能在特权级 0 访问，用户态不能直接读写。
 * Windows 靠 SetThreadContext / VEH 由内核代管；Linux 用户态没有
 * 等价的硬件断点 API。此处采用 mprotect 页保护 + SIGSEGV/SIGBUS
 * 信号处理器实现等价语义（参考 frida-gum GumMemoryAccessMonitor）。
 *
 * 修复要点：
 *   1. hwbp_alloc 改为页对齐独立 mmap（元数据页 + 数据页），避免
 *      malloc 小块与线程栈 / glibc heap / 信号帧共享 4KB 页——整页
 *      mprotect(PROT_READ) 会误伤同页其它写操作导致崩溃。
 *   2. chain_to_old_handler 遇到 SIG_DFL/SIG_IGN 时不再"空返回"，
 *      而是 signal(SIG_DFL)+raise(sig) 让内核按默认动作处理，杜绝
 *      写指令反复触发 SIGSEGV 的死循环。
 *   3. sig_fault_handler 严格成对使用 t_in_handler，命中后放开整页
 *      让写指令落地，再（可选）用 TF 单步重新上锁，保留逐次命中能力。
 *   4. remove_fault_handler 仅还原"当前处理器仍是自己"时的旧处理器，
 *      避免覆盖 JVM 之后安装的处理器。
 */

/* glibc 在未开启 _GNU_SOURCE 时可能不暴露 REG_RIP/REG_RSP/REG_EFL，这里做 fallback */
#ifndef REG_RIP
#  if defined(__x86_64__)
#    define REG_RIP 16
#    define REG_RSP 15
#  elif defined(__aarch64__)
#    define REG_RIP 0   /* aarch64 不走 gregs 路径，此处仅防编译报错 */
#    define REG_RSP 0
#  endif
#endif

#ifndef REG_EFL
#  if defined(__x86_64__)
#    define REG_EFL 17  /* glibc x86_64: REG_EFL 在 enum 中排第 17 位 */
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

/* 分配元数据：位于 mmap 映射的首个整页，用户指针指向其后一页 */
#define HWBP_META_MAGIC 0x48574250u
typedef struct {
    uint32_t magic;
    uint32_t pad;
    uint64_t total_len;
} HWBP_AllocMeta;

static __thread HWBP_Ctx* t_ctx = NULL;
static __thread int       t_in_handler = 0;

/* 保存 JVM 原有的信号处理器，非本库地址的段错误须链式交给旧处理器，
   避免 sigaction 覆盖 JVM 自身的 SIGSEGV/SIGBUS 处理器导致崩溃。 */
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

/* 把非本库的信号链式转给 JVM（或之前）的旧处理器。
 * 关键修复：若旧处理器是 SIG_DFL/SIG_IGN，不能"空返回"——否则写指令
 * 会再次触发同一信号，形成 SIGSEGV -> handler -> return -> SIGSEGV 死循环。
 * 必须恢复默认动作并重新 raise，让内核终止/转储，或 _exit 兜底。 */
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

    /* 无可链的旧处理器，或旧处理器是 SIG_DFL/SIG_IGN：
     * 恢复默认动作并重新投递，避免死循环。 */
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

    hwbp_logf(0, "linux fault on target page: addr=0x%llx rip=0x%llx tid=%lu",
              (unsigned long long)fault,
              (unsigned long long)c->last_writer_rip,
              c->last_writer_tid);

    /* 先放开整页，让当前写指令能落地 */
    if (c->page_base && c->page_size)
        mprotect(c->page_base, c->page_size, PROT_READ | PROT_WRITE);

    /* 锁定回写：在页可写状态下把值改回 expected */
    if (c->lock_enable && c->last_value_seen != c->expected) {
        __sync_add_and_fetch(&c->revert_hits, 1);
        *(volatile unsigned char*)c->target = c->expected;
        hwbp_logf(1, "value reverted to expected=0x%02x", c->expected);
    }

#if defined(__x86_64__)
    /* 逐次命中增强：设置 TF 让 CPU 单步执行本次写指令，
     * 随后在 SIGTRAP 处理器里重新 mprotect(PROT_READ)。
     * aarch64 无用户态 TF，退化为"命中一次后放开"。 */
    {
        ucontext_t* ctx = (ucontext_t*)uc;
        ctx->uc_mcontext.gregs[REG_EFL] |= 0x100ULL;
    }
#else
    /* aarch64 / 其它架构：无 TF，页保持可写，仅命中一次。
     * 若需逐次命中，须改用 perf_event_open 或 ptrace 单步。 */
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
    ctx->uc_mcontext.gregs[REG_EFL] &= ~0x100ULL;  /* 清 TF */

    /* 单步结束，重新上锁以捕获下一次写 */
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
    /* 仅当当前处理器仍是自己时才还原，避免覆盖 JVM/其它库之后安装的 */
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

BOOL hwbp_check_dr7_intact(void* h) {
    (void)h;
    return TRUE;
}

/* ---------------- 内存分配与读写 ----------------
 * 页对齐独立 mmap：首个整页存元数据，用户指针指向其后一页。
 * 保证目标页与栈/heap/信号帧绝无共享，mprotect 整页只读不会误伤。 */
void* hwbp_alloc(uint64_t len) {
    if (len == 0) return NULL;
    size_t ps  = (size_t)sysconf(_SC_PAGESIZE);
    size_t sz  = (size_t)len;
    size_t dat = ((sz + ps - 1) / ps) * ps;   /* 数据区整页数 */
    size_t tot = ps + dat;                    /* 元数据页 + 数据页 */
    void*  base = mmap(NULL, tot, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (base == MAP_FAILED) return NULL;
    HWBP_AllocMeta* m = (HWBP_AllocMeta*)base;
    m->magic     = HWBP_META_MAGIC;
    m->pad       = 0;
    m->total_len = (uint64_t)tot;
    return (uint8_t*)base + ps;               /* 用户指针指向数据页起点 */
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