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
