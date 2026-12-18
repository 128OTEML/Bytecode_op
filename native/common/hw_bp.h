#ifndef HW_BP_H
#define HW_BP_H

#include <stdint.h>

#if defined(_WIN32)
  #include <windows.h>
#else
  typedef uint32_t DWORD;
  typedef uint64_t ULONG64;
  typedef int32_t  LONG;
  typedef uint8_t  BYTE;
  typedef void*    PVOID;
  typedef int      BOOL;
#ifndef TRUE
#define TRUE 1
#define FALSE 0
#endif
#endif

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    LONG   write_hits;
    LONG   revert_hits;
    ULONG64 last_writer_rip;
    ULONG64 last_next_rip;
    ULONG64 last_writer_rsp;
    DWORD   last_writer_tid;
    ULONG64 last_dr6;
    BYTE    last_value_seen;
    BYTE    expected_value;
    BYTE    lock_value;
    BYTE    armed;
} HWBP_State;

/* 日志回调：level 0=info 1=warn 2=error；msg 为 UTF-8 */
typedef void (*HWBP_LogFn)(int level, const char* msg);
void hwbp_set_logger(HWBP_LogFn fn);

/* 可变参数日志，供各平台后端调用 */
void hwbp_logf(int level, const char* fmt, ...);

/* ---- 句柄式 API ---- */
void* hwbp_create(void);
void  hwbp_destroy(void* h);

PVOID hwbp_install_veh(void* h);
BOOL  hwbp_remove_veh(void* h, PVOID veh);
BOOL  hwbp_arm_current_thread(void* h, void* addr, uint64_t len);
BOOL  hwbp_disarm_current_thread(void* h);
void  hwbp_set_expected(void* h, uint8_t expected, int enable_lock);
void  hwbp_get_state(void* h, HWBP_State* out);
BOOL  hwbp_check_dr7_intact(void* h);

/* 由 native 侧分配/释放目标内存，Java 不碰 Unsafe */
void* hwbp_alloc(uint64_t len);
void  hwbp_free(void* p);

/* 由 native 侧读写目标内存（触发/观察硬件断点），Java 不碰 Unsafe */
void     hwbp_write_byte(void* p, uint8_t v);
uint8_t  hwbp_read_byte(void* p);

#if defined(_WIN32)
LONG CALLBACK veh_handler(PEXCEPTION_POINTERS ep);
void hwbp_get_regs_from_ctx(void* ctx, uint64_t out[4]);
#endif

#ifdef __cplusplus
}
#endif
#endif /* HW_BP_H */
