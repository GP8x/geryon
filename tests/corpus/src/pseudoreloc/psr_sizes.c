/* With psr_sizes.S: references to a DLL's data of each size ld gives a runtime pseudo-relocation.
 * The 8 and 16-bit ones can't hold the import table's address: ld truncates them and
 * links on (--noinhibit-exec), without a base relocation section, which has no 8-bit entries. */

extern int psr_counter;
extern int psr_table[8];
extern unsigned char psr_b8;
extern unsigned short psr_w16;

int main(void) { return psr_counter + psr_table[1] + psr_b8 + psr_w16; }
