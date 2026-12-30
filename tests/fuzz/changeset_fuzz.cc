// libFuzzer harness for ChangeSet reading: a worker's output is as hostile as its input.
//
// The input is read as the binary encoding, or as JSON when the first byte says so. What reads
// is checked against the op table, then written and read again, which has to give the same.

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <span>
#include <string_view>

#include "geryon/changeset/changeset.hh"
#include "geryon/changeset/describe.hh"

using namespace geryon::changeset;

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  if (size == 0) return 0;
  const std::span<const std::uint8_t> rest(data + 1, size - 1);
  auto read = (data[0] & 1) != 0 ? from_json(std::string_view(reinterpret_cast<const char*>(rest.data()), rest.size())) : decode(rest);
  if (!read) return 0;
  (void)validate(*read, nullptr, true);
  (void)describe(*read);
  auto again = decode(encode(*read));
  if (!again || !(*again == *read)) std::abort();
  return 0;
}
