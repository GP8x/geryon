/* A DLL whose exports DEF files name by ordinal (the Add To Program family). */
int lib_counter = 3;
int lib_add(int a, int b) { return a + b + lib_counter; }
const char* lib_name(void) { return "addto"; }
int lib_hidden(int x) { return x * 2; }
