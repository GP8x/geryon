// libFuzzer harness for the AppleSingle and AppleDouble reader (libs/formats, the header
// annotation analyzers'): every entry, resource fork, type, reference and code fragment it reads.
// What Java throws (MacException, IOException, its index errors) is an answer, not a failure.

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <vector>

#include "geryon/formats/apple/apple_single_double.hh"
#include "geryon/formats/bytes.hh"

using namespace geryon::formats;

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  std::vector<std::byte> bytes(size);
  if (size != 0) std::memcpy(bytes.data(), data, size);
  const ByteProvider provider = ByteProvider::from_bytes(std::move(bytes), "fuzz.as");
  try {
    const apple::AppleSingleDouble a = apple::read_apple_single_double(provider);
    std::size_t seen = 0;
    for (const apple::EntryDescriptor& e : a.entries) {
      seen += apple::entry_name(e.id).size();
      if (!e.resource) continue;
      for (const apple::ResourceType& t : e.resource->map.types) {
        seen += t.type_string().size() + t.references.size();
        if (t.cfrag) seen += t.cfrag->members.size();
      }
    }
    if (seen == static_cast<std::size_t>(-1)) return 1;
  } catch (const apple::MacError&) {
  } catch (const apple::IndexError&) {
  } catch (const IoError&) {
  }
  return 0;
}
