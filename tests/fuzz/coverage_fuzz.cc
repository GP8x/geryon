// libFuzzer harness for what the coverage overlays read from outside, built four times:
// drcov_fuzz (a drcov log), modoff_fuzz (module+offset text), addresses_fuzz (an address list)
// and coverage_expr_fuzz (an expression over coverage sets, which a script or a saved state may
// give). coverage_fuzz.hh has what each does; overlays_test replays the regressions through it.

#include <cstddef>
#include <cstdint>

#include "coverage_fuzz.hh"

#ifndef GERYON_FUZZ_COVERAGE
#error "GERYON_FUZZ_COVERAGE names what the input is: Drcov, ModuleOffsets, Addresses or Expression"
#endif

namespace {
std::size_t seen = 0;
}

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  seen += geryon::test::coverage_fuzz_one(geryon::test::CoverageFuzz::GERYON_FUZZ_COVERAGE, data, size);
  return seen == static_cast<std::size_t>(-1) ? 1 : 0;
}
