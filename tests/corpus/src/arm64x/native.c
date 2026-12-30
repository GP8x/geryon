/* The native ARM64 half of an ARM64X DLL (lld-link's CHPE metadata and DVRT). */
__declspec(dllexport) int native_add(int a, int b) { return a + b; }
__declspec(dllexport) int shared_value(void) { return 1; }
