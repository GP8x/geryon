/* Uses a DLL's data declared without dllimport, so that ld's auto-import goes through the import
 * table and adds a runtime pseudo-relocation wherever code or data holds the address itself: code
 * reading and writing the variables, an array element and a structure member at an offset (an
 * addend), and initialized pointers, some at offsets and one before its object (the MinGW
 * pseudo-relocations family, for MinGW Relocations). */

struct psr_pair {
  int first, second;
};

extern int psr_counter;
extern int psr_table[8];
extern char psr_name[16];
extern long long psr_wide;
extern struct psr_pair psr_pair;
int psr_get(void);

int *psr_counter_ptr = &psr_counter;
int *psr_third = &psr_table[2];
int *psr_before = &psr_table[0] - 1;
int *psr_second = &psr_pair.second;
const int *const psr_fixed = &psr_table[5];
char *psr_letters[2] = {psr_name, &psr_name[3]};

__attribute__((noinline)) static int sum(const int *values, int count) {
  int total = 0;
  for (int i = 0; i < count; ++i) total += values[i];
  return total;
}

int main(void) {
  int total = psr_counter + psr_table[3] + psr_name[1] + (int)psr_wide + psr_pair.first + psr_get();
  total += *psr_counter_ptr + *psr_third + psr_before[1] + *psr_second + *psr_fixed + psr_letters[1][0];
  total += sum(psr_table, 8);
  psr_counter = total;
  psr_table[7] = total >> 1;
  return total & 0x7f;
}
