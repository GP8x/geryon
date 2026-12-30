/* The DLL whose data the pseudoreloc programs use through auto-import: built beside each
 * program and linked against, never a corpus file itself. */

struct psr_pair {
  int first, second;
};

__declspec(dllexport) int psr_counter = 7;
__declspec(dllexport) int psr_table[8] = {1, 2, 3, 4, 5, 6, 7, 8};
__declspec(dllexport) char psr_name[16] = "pseudo-reloc";
__declspec(dllexport) long long psr_wide = 0x1122334455667788LL;
__declspec(dllexport) struct psr_pair psr_pair = {11, 22};

__declspec(dllexport) int psr_get(void) { return psr_counter * 2; }
