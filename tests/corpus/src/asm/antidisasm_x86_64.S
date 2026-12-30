/* Benign stand-in: anti-disassembly tricks on x86-64. Nothing here is harmful; the
 * point is code a linear sweep gets wrong and flow-following disassembly must handle. */
    .intel_syntax noprefix
    .text

/* Jump into the middle of an instruction: the bytes after "jmp" decode as one long
 * instruction to a linear sweep, but control lands inside it. */
    .globl overlap_jump
overlap_jump:
    xor eax, eax
    .byte 0xeb, 0x01          /* jmp +1, skipping the next byte */
    .byte 0xe8                /* would be the start of a 5-byte call */
    inc eax
    ret

/* Opaque predicate: the branch is always taken, but that is only visible by evaluating it. */
    .globl opaque_predicate
opaque_predicate:
    mov eax, edi
    imul eax, eax
    and eax, 1                /* x*x and 1 == x and 1 */
    mov ecx, edi
    and ecx, 1
    cmp eax, ecx
    je 1f
    .byte 0x0f, 0x0b          /* ud2 on the never-taken path */
1:  lea eax, [rdi + 42]
    ret

/* Overlapping instructions sharing bytes: "mov ax, 0x05eb" contains "jmp +5" at offset 2. */
    .globl shared_bytes
shared_bytes:
    .byte 0x66, 0xb8, 0xeb, 0x05   /* mov ax, 0x05eb */
    xor eax, eax
    .byte 0x74, 0xfa               /* jz back into the mov's immediate */
    ret
    mov eax, 7
    ret

/* Code that is rewritten before it runs (never executed here: in .data, not called). */
    .data
    .globl smc_stub
smc_stub:
    .byte 0x90, 0x90, 0xc3

    .text
    .globl corpus_main
corpus_main:
    push rbx
    mov ebx, edi
    call overlap_jump
    mov edi, ebx
    call opaque_predicate
    add eax, ebx
    pop rbx
    ret

    .section .note.GNU-stack,"",@progbits
