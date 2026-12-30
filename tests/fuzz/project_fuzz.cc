// libFuzzer harness for the project reader (hostile project files and archives).
//
// The first input byte picks what the rest becomes, inside a scratch directory on tmpfs:
//   0  idata/~index.dat        1  idata/~journal.dat behind a valid index
//   2  an item's .prp file     3  a .gar archive (inspected, then restored)
//   4  Java properties text (lock files, Ghidra's preferences)
// Whatever opens is then listed in full.

#include <unistd.h>

#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <string>

#include "geryon/project/archive.hh"
#include "geryon/project/filesystem.hh"
#include "geryon/project/project.hh"
#include "geryon/project/properties.hh"

namespace fs = std::filesystem;
using namespace geryon::project;

namespace {

const fs::path& scratch() {
  static const fs::path dir = [] {
    fs::path d = fs::path("/dev/shm") / ("geryon-project-fuzz-" + std::to_string(::getpid()));
    fs::create_directories(d);
    // libFuzzer exits through exit(), so this removes the directory of every worker.
    std::atexit([] {
      std::error_code ec;
      fs::remove_all(fs::path("/dev/shm") / ("geryon-project-fuzz-" + std::to_string(::getpid())), ec);
    });
    return d;
  }();
  return dir;
}

void put(const fs::path& p, std::string_view data) {
  fs::create_directories(p.parent_path());
  std::ofstream(p, std::ios::binary | std::ios::trunc).write(data.data(), static_cast<std::streamsize>(data.size()));
}

constexpr std::string_view kIndex =
    "VERSION=1\n/\n  00000000:a:id0\n/f\n  00000001:b:id1\nNEXT-ID:2\nMD5:d41d8cd98f00b204e9800998ecf8427e\n";
constexpr std::string_view kPrp =
    "<?xml version=\"1.0\"?><FILE_INFO><BASIC_INFO><STATE NAME=\"FILE_TYPE\" TYPE=\"int\" VALUE=\"0\"/>"
    "<STATE NAME=\"CONTENT_TYPE\" TYPE=\"string\" VALUE=\"Program\"/></BASIC_INFO></FILE_INFO>";

void list(const fs::path& rep_parent, const std::string& name) {
  auto p = Project::open(Locator{rep_parent, name});
  if (!p) return;
  (void)(*p)->walk([](std::string_view, const std::vector<FileEntry>&) {});
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  if (size < 1) return 0;
  const int mode = data[0] % 5;
  const std::string_view body(reinterpret_cast<const char*>(data + 1), size - 1);
  std::error_code ec;
  fs::remove_all(scratch(), ec);
  const fs::path rep = scratch() / "p.rep";
  put(scratch() / "p.gpr", "");
  switch (mode) {
    case 0:
      put(rep / "idata/~index.dat", body);
      break;
    case 1:
      put(rep / "idata/~index.dat", kIndex);
      put(rep / "idata/~journal.dat", body);
      break;
    case 2:
      put(rep / "idata/~index.dat", kIndex);
      put(rep / "idata/00/00000000.prp", body);
      put(rep / "idata/00/00000001.prp", kPrp);
      put(rep / "idata/00/~00000000.db/db.1.gbf", "x");
      break;
    case 3: {
      put(scratch() / "a.gar", body);
      if (inspect_archive(scratch() / "a.gar")) {
        if (auto loc = restore_archive(scratch() / "a.gar", {.dir = scratch() / "out", .name = "", .owner = "f",
                                                             .max_size = 4u << 20})) {
          list(loc->dir, loc->name);
        }
      }
      return 0;
    }
    case 4:
      (void)parse_java_properties(body);
      (void)PropertyFile::parse(body);
      return 0;
  }
  list(scratch(), "p");
  return 0;
}
