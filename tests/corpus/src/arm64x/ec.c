/* The ARM64EC half of an ARM64X DLL. */
__declspec(dllexport) int ec_mul(int a, int b) { return a * b; }
__declspec(dllexport) int shared_value(void) { return 2; }
