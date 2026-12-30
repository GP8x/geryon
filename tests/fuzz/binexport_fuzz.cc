// libFuzzer harness for the BinExport reader: a file of any bytes read as a
// BinExport2 message, protobuf's parse and then the format's rules (indices in range, the order of
// vertices and blocks, an operand's expressions one tree …), which must say what's wrong with a bad
// file rather than read past what it holds. Seeded with a file Geryon wrote
// (tests/fuzz/regressions/binexport_fuzz).

#include <cstddef>
#include <cstdint>
#include <string>

#include "geryon/bindiff/binexport.hh"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  const std::string bytes(reinterpret_cast<const char*>(data), size);
  auto file = geryon::bindiff::read_binexport(bytes);
  if (file) {
    std::size_t n = file->problems.size() + file->functions.size();
    (void)n;
  }
  return 0;
}
