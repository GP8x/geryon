// libFuzzer harness for the PE data directory readers (libs/formats, the PE header annotation
// analyzer's): the headers, then every directory processDataDirectories reads and what each
// parse found (the resource tree, the load config's CHPE metadata and dynamic value relocation
// table among them), and each version information resource. Nothing is to throw out of the
// directories' reader: Java's IOExceptions lose the directory.

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <vector>

#include "geryon/formats/bytes.hh"
#include "geryon/formats/pe/pe_directories.hh"
#include "geryon/formats/pe/pe_header.hh"
#include "geryon/formats/pe/pe_resources.hh"

using namespace geryon::formats;

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  std::vector<std::byte> bytes(size);
  if (size != 0) std::memcpy(bytes.data(), data, size);
  const ByteProvider provider = ByteProvider::from_bytes(std::move(bytes), "fuzz.exe");
  const pe::PortableExecutable executable(provider);
  if (!executable.nt()) return 0;
  const pe::DataDirectories d = pe::read_data_directories(executable);
  std::size_t seen = d.imports.size() + d.relocations.size() + d.certificates.size() + d.bound_imports.size() + d.iat.size() + d.delay_imports.size();
  for (const auto& dir : d.directories) {
    if (dir && dir->parsed) seen += pe::directory_name(dir->kind).size();
  }
  if (d.exports) {
    for (const pe::ExportInfo& e : d.exports->exports) seen += e.comment.size();
  }
  for (const pe::ImportDescriptor& id : d.imports) seen += id.name_thunks.size() + id.address_thunks.size();
  if (d.debug) seen += d.debug->directories.size();
  if (d.load_config) {
    if (d.load_config->chpe) seen += d.load_config->chpe->code_map.size() + d.load_config->chpe->entry_points.size();
    if (d.load_config->dvrt) seen += d.load_config->dvrt->size();
  }
  if (d.resources) {
    // The resources' list, and each version information as the markup reads it.
    const BinaryReader r(provider, true);
    for (const pe::ResourceInfo& info : pe::resources_of(*d.resources)) {
      seen += info.name.size();
      if (info.type != 16) continue;
      const std::int32_t ptr = pe::rva_to_pointer32(*executable.nt(), info.address);
      if (ptr < 0) continue;
      try {
        seen += pe::read_version_info(r, ptr).values.size();
      } catch (const IoError&) {
      }
    }
  }
  if (seen == static_cast<std::size_t>(-1)) return 1;
  return 0;
}
