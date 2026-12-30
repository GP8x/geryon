/* A DLL's data referred to with 8, 16, 32 and (on x86-64) 64-bit values, in data and in code, with
 * and without an addend: each a runtime pseudo-relocation of that size (see psr_sizes.c). */

#define CAT(a, b) a##b
#define XCAT(a, b) CAT(a, b)
#define SYM(x) XCAT(__USER_LABEL_PREFIX__, x)

	.data
	.globl	SYM(psr_b8)
SYM(psr_b8):
	.byte	SYM(psr_counter)
	.globl	SYM(psr_w16)
SYM(psr_w16):
	.word	SYM(psr_counter)
SYM(psr_l32):
	.long	SYM(psr_counter)
SYM(psr_l32_off):
	.long	SYM(psr_table)+12
SYM(psr_l32_neg):
	.long	SYM(psr_table)-4
#ifdef __x86_64__
SYM(psr_q64):
	.quad	SYM(psr_counter)
SYM(psr_q64_off):
	.quad	SYM(psr_table)+16
SYM(psr_q64_neg):
	.quad	SYM(psr_table)-8
#endif

	.text
SYM(psr_in_text):
#ifdef __x86_64__
	.quad	SYM(psr_table)+24
#else
	.long	SYM(psr_table)+24
#endif
