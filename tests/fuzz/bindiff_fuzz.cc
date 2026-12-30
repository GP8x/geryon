// libFuzzer harness for the .BinDiff reader: a file of any bytes, written to
// disk and read as BinDiff's SQLite result through Qt's SQLite driver, the schema's rules checked
// (the tables and their columns, one metadata row, unique ids, references that are there …). A file
// SQLite won't open is an error; one it opens must come back with what's wrong said, not a crash.
// Seeded with a file Geryon wrote (tests/fuzz/regressions/bindiff_fuzz).

#include <unistd.h>

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <string>

#include "geryon/bindiff/bindiff_file.hh"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  static const std::filesystem::path file = std::filesystem::temp_directory_path() / ("geryon-bindiff-fuzz-" + std::to_string(getpid()) + ".BinDiff");
  {
    std::ofstream out(file, std::ios::binary | std::ios::trunc);
    out.write(reinterpret_cast<const char*>(data), static_cast<std::streamsize>(size));
  }
  auto read = geryon::bindiff::read_bindiff(file);
  if (read) {
    std::size_t n = read->problems.size() + read->functions.size();
    (void)n;
  }
  return 0;
}
