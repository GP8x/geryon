// The native view's load config: 0x140 bytes, empty but for its size; lld-link fills in the
// dynamic value relocation table's offset and section.
        .section .rdata,"dr"
        .globl _load_config_used
        .p2align 3, 0
_load_config_used:
        .word 0x140
        .fill 0x13c,1,0
