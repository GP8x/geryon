// The C++ DLL whose namespaced data psr_cpp.cpp uses through auto-import: its exports are
// mangled names, which Ghidra's demangler renames on the program's externals, so that a later run
// of MinGW Relocations labels each pseudo-relocated slot with the original name and demangles it
// there (DemanglerCmd). Built beside the program and linked against, never a corpus file itself.

namespace psr {
__declspec(dllexport) int counter = 3;
__declspec(dllexport) double scale = 2.5;
__declspec(dllexport) int table[4] = {1, 2, 3, 4};
}  // namespace psr

__declspec(dllexport) int psr_plain = 9;
