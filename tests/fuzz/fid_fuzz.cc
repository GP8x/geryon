// libFuzzer harness for Function ID's database reader (libs/formats/fid): the input is a raw
// database file as Ghidra installs them (.fidbf), opened in place as FidDB opens one (its tables'
// layouts and the Libraries Table's version checked), then read as the Function ID analyzer
// reads it: every library and the filter made of them, every function record, and for each of the
// first ones its library, its name and domain path strings, the functions sharing its full hash
// (through the hash's index) and its relations to them both ways. db_fuzz has the database layer
// itself; tools/fuzz/seed-debug.py makes small FID databases of the installed ones' records.

#include <sys/mman.h>
#include <unistd.h>

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "geryon/formats/fid/fid.hh"

using namespace geryon::formats;

namespace {

constexpr std::size_t kFunctions = 64;  // the records looked up from, as the analyzer looks up each of its matches'

std::size_t seen = 0;

template <class T>
void note(const geryon::Result<T>& r) {
  if (r) ++seen;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  const int fd = ::memfd_create("geryon-fid-fuzz", MFD_CLOEXEC);
  if (fd < 0) return 0;
  for (std::size_t off = 0; off < size;) {
    const ssize_t n = ::write(fd, data + off, size - off);
    if (n <= 0) {
      ::close(fd);
      return 0;
    }
    off += static_cast<std::size_t>(n);
  }
  {
    auto db = fid::Database::open("/proc/self/fd/" + std::to_string(fd), true);
    if (db) {
      const fid::Database& d = **db;
      if (auto libraries = d.libraries()) {
        const fid::Filter filter(*libraries);
        for (const fid::LibraryRecord& l : *libraries) {
          seen += l.str().size() + l.compiler_specs().value_or("").size() + l.source_languages().value_or("").size();
          note(d.library(l.id));
          fid::ProgramId id{l.language_id, l.compiler_specs(), std::nullopt};
          seen += filter.test(id) ? 1 : 0;
        }
        seen += filter.test(fid::ProgramId{"x86:LE:64:default", "windows", std::set<std::string>{"c", "c++"}}) ? 1 : 0;
      }
      if (auto functions = d.functions()) {
        for (std::size_t i = 0; i < functions->size() && i < kFunctions; ++i) {
          const fid::FunctionRecord& f = (*functions)[i];
          seen += f.hash.str().size();
          note(d.function(f.id));
          note(d.library(f.library_id));
          note(d.string(f.name_id));
          note(d.string(f.domain_path_id));
          if (auto same = d.functions_by_full_hash(f.hash.full_hash)) seen += same->size();
          const fid::FunctionRecord& other = (*functions)[(i + 1) % functions->size()];
          note(d.superior_relation(f, other.hash.full_hash));
          note(d.inferior_relation(other.hash.full_hash, f));
        }
      }
    }
  }
  ::close(fd);
  return seen == static_cast<std::size_t>(-1) ? 1 : 0;
}
