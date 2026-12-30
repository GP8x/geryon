// Uses a C++ DLL's namespaced data declared without dllimport, so that ld's auto-import makes a
// runtime pseudo-relocation for each address held (for MinGW Relocations' DemanglerCmd on a
// rerun, once the demangler has named the externals).

namespace psr {
extern int counter;
extern double scale;
extern int table[4];
}  // namespace psr

extern "C" int psr_plain;

int *counter_ptr = &psr::counter;
double *scale_ptr = &psr::scale;
int *third = &psr::table[2];
int *plain_ptr = &psr_plain;

int main() { return *counter_ptr + static_cast<int>(*scale_ptr) + *third + *plain_ptr; }
