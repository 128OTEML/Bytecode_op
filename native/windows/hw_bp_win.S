/*
 * hw_bp_win.S — x86_64 (Windows ABI: RCX/RDX/R8/R9) 汇编辅助
 * 目标：Nehalem (i7 860) —— 只用 SSE4.2 及以下，无 AVX/TSX
 *
 * 说明：本文件不执行任何特权指令（mov drX 用户态不可用）。
 *       特权寄存器由内核通过 SetThreadContext / VEH 代管。
 *       这里只做寄存器快照搬运，满足"汇编参与"的最小要求。
 *
 * CONTEXT (x64) 关键偏移（Win SDK winnt.h, _WIN64）：
 *   Dr0 0x48  Dr1 0x50  Dr2 0x58  Dr3 0x60
 *   Dr6 0x68  Dr7 0x70
 *   Rax 0x78  Rcx 0x80  Rdx 0x88  Rbx 0x90
 *   Rsp 0x98  Rbp 0xA0  Rsi 0xA8  Rdi 0xB0
 *   R8  0xB8 ... R15 0xF0
 *   Rip 0xF8
 */

.intel_syntax noprefix
.text

/*
 * void hwbp_get_regs_from_ctx(void* ctx, uint64_t out[4]);
 *   rcx = ctx
 *   rdx = out
 * out[0] = Rip
 * out[1] = Dr6
 * out[2] = Rsp
 * out[3] = Rbp
 */
.globl hwbp_get_regs_from_ctx
hwbp_get_regs_from_ctx:
    mov rax, qword ptr [rcx + 0xF8]   /* Rip */
    mov qword ptr [rdx + 0x00], rax
    mov rax, qword ptr [rcx + 0x68]   /* Dr6 */
    mov qword ptr [rdx + 0x08], rax
    mov rax, qword ptr [rcx + 0x98]   /* Rsp */
    mov qword ptr [rdx + 0x10], rax
    mov rax, qword ptr [rcx + 0xA0]   /* Rbp */
    mov qword ptr [rdx + 0x18], rax
    ret
