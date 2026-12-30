#include "geryon/importer/importer_settings.hh"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <fstream>
#include <span>

#include "geryon/analysis/beside.hh"
#include "geryon/analysis/pdb_load.hh"
#include "geryon/base/hash.hh"
#include "geryon/base/paths.hh"
#include "geryon/loaders/container.hh"
#include "geryon/project/recent.hh"

namespace geryon::importer {

void apply_settings(ImportRequest& request, const settings::Store& store, const settings::Context& context, const std::filesystem::path& ghidra_root,
                    const std::string& version, const std::string& release) {
  request.default_search_paths = store.get(keys::library_search_paths, context);
  request.library_jobs = static_cast<int>(store.get(keys::library_jobs, context));
  request.symbols.shipped = ghidra_root / "Ghidra" / "Features" / "Base" / "data" / "symbols";
  request.symbols.ghidra_user = project::ghidra_settings_dir("ghidra", version, release.empty() ? "PUBLIC" : release) / "symbols";
  request.symbols.own = paths::user_data_dir() / "symbols";
  request.symbols.write_ghidra = store.get(keys::exports_files, context) == "ghidra";
  request.loader_settings[std::string(keys::dbg_parent.name)] = store.get(keys::dbg_parent, context);
  request.loader_settings[std::string(keys::dbg_comments.name)] = store.get(keys::dbg_comments, context) ? "true" : "false";
}

std::vector<std::string> ghidra_default_search_paths() {
  // Platform.getAdditionalLibraryPaths for Linux, then the JDK's java.library.path (Debian's,
  // named for the host's triplet: a host with another's cross libraries has its directories
  // too), without repeats as the LinkedHashSet keeps them.
#if defined(__aarch64__)
  const std::string triplet = "aarch64-linux-gnu";
#else
  const std::string triplet = "x86_64-linux-gnu";
#endif
  const std::vector<std::string> all = {".",
                                        "/bin",
                                        "/lib",
                                        "/lib64",
                                        "/lib/x86_64-linux-gnu",
                                        "/lib/aarch64-linux-gnu",
                                        "/usr/bin",
                                        "/usr/lib",
                                        "/usr/X11R6/bin",
                                        "/usr/X11R6/lib",
                                        "/usr/java/packages/lib",
                                        "/usr/lib/" + triplet + "/jni",
                                        "/lib/" + triplet,
                                        "/usr/lib/" + triplet,
                                        "/usr/lib/jni",
                                        "/lib",
                                        "/usr/lib"};
  std::vector<std::string> out;
  for (const std::string& p : all) {
    if (std::ranges::find(out, p) == out.end()) out.push_back(p);
  }
  return out;
}

Result<void> register_settings(settings::Registry& registry) {
  {
    settings::Spec s;
    s.key = std::string(keys::library_search_paths.name);
    s.type = settings::Type::List;
    // Empty: Ghidra's defaults, which name the host's triplet, so the default is the same on any.
    s.default_value = settings::StringList();
    s.category = "Import";
    s.doc = "Where libraries are searched for on disk, for a project that keeps no list of its own: "
            "\".\" is the imported file's directory; a path, or a file:// FSRL into an archive. A project's "
            "own list, as Ghidra keeps it, comes first. Empty for Ghidra's defaults for this host: \".\", the "
            "Linux directories Ghidra adds, and the JDK's library path for the host's triplet.";
    s.scopes = settings::kSystemAndUser;
    if (auto r = registry.add(std::move(s)); !r) return r;
  }
  {
    settings::Spec s;
    s.key = std::string(keys::dbg_parent.name);
    s.type = settings::Type::Enum;
    s.enum_values = {"disk", "disk_then_program"};
    s.default_value = std::string("disk");
    s.category = "Import";
    s.doc = "Where Add to Program reads a .dbg's parent PE from: the program's Executable Location on disk, "
            "as Ghidra does, or that and then the file bytes the program's import kept, when the file is gone or the "
            "program came from an archive.";
    s.scopes = settings::kSystemAndUser;
    if (auto r = registry.add(std::move(s)); !r) return r;
  }
  {
    settings::Spec s;
    s.key = std::string(keys::dbg_comments.name);
    s.type = settings::Type::Bool;
    s.default_value = false;
    s.category = "Import";
    s.doc = "Add to Program writes a .dbg's comments when it loads one: its source files' start and end, line "
            "numbers, auxiliary records and demangled names, which Ghidra's DbgLoader works out and drops. Off as in Ghidra.";
    s.scopes = settings::kSystemAndUser;
    if (auto r = registry.add(std::move(s)); !r) return r;
  }
  {
    settings::Spec s;
    s.key = std::string(keys::exports_files.name);
    s.type = settings::Type::Enum;
    s.enum_values = {"geryon", "ghidra"};
    s.default_value = std::string("geryon");
    s.category = "Import";
    s.doc = "Where PE ordinal lookup writes the .exports files it makes when it loads a DLL: Geryon's "
            "data directory, or Ghidra's user symbols directory as Ghidra does. Both are read either way, with "
            "Ghidra's shipped files.";
    s.scopes = settings::kSystemAndUser;
    if (auto r = registry.add(std::move(s)); !r) return r;
  }
  {
    settings::Spec s;
    s.key = std::string(keys::library_jobs.name);
    s.type = settings::Type::Int;
    s.default_value = std::int64_t{0};
    s.min = 0;
    s.max = 64;
    s.category = "Import";
    s.doc = "How many libraries load from disk at once, a depth level at a time, saved and linked in Ghidra's order "
            "all the same; 0 for the host's threads, at most four. Each holds a program in memory.";
    s.scopes = settings::kSystemAndUser;
    s.level = settings::Level::Advanced;
    if (auto r = registry.add(std::move(s)); !r) return r;
  }
  {
    settings::Spec s;
    s.key = std::string(keys::on_conflict.name);
    s.type = settings::Type::Enum;
    s.enum_values = {"ask", "skip", "replace", "keep_both"};
    s.default_value = std::string("ask");
    s.category = "Import";
    s.doc = "What the import dialog does with a file whose name the project has already: ask once before "
            "importing, skip it, replace the file there, or keep both (saving it as name.0, name.1 ... beside it, as "
            "Ghidra's batch import does). A library that only the load finds taken is kept beside it, or replaced "
            "when replacing. geryon-cli and gy refuse a taken name unless told otherwise.";
    s.scopes = settings::kSystemAndUser;
    if (auto r = registry.add(std::move(s)); !r) return r;
  }
  {
    settings::Spec s;
    s.key = std::string(keys::engine.name);
    s.type = settings::Type::Enum;
    s.enum_values = {"native_first", "native", "ghidra"};
    s.default_value = std::string("native_first");
    s.category = "Import";
    s.doc = "Which importer the import dialog uses: native first, where the Apple formats Geryon "
            "leaves to Ghidra (a dyld shared cache, a dylib extracted from one, a kernelcache) go to Ghidra's headless "
            "import and any other file goes there only when its row is set to; native only; or Ghidra's headless import "
            "for everything.";
    s.scopes = settings::kSystemAndUser;
    if (auto r = registry.add(std::move(s)); !r) return r;
  }
  {
    settings::Spec s;
    s.key = std::string(keys::analyze.name);
    s.type = settings::Type::Enum;
    s.enum_values = {"ask", "always", "never"};
    s.default_value = std::string("ask");
    s.category = "Import";
    s.doc = "After a native import: ask whether to analyze, as a program's \"Should Ask To Analyze\" says; "
            "always analyze; or never.";
    s.scopes = settings::kSystemAndUser;
    if (auto r = registry.add(std::move(s)); !r) return r;
  }
  {
    settings::Spec s;
    s.key = std::string(keys::add_to_program_analyze.name);
    s.type = settings::Type::Bool;
    s.default_value = false;
    s.category = "Import";
    s.doc = "Whether Add to Program's Analyze box starts checked. Each Add to Program keeps its choice here, as "
            "Ghidra's preferences keep the last one.";
    s.scopes = settings::kSystemAndUser;
    s.remembered = true;
    if (auto r = registry.add(std::move(s)); !r) return r;
  }
  {
    settings::Spec s;
    s.key = std::string(keys::container_depth.name);
    s.type = settings::Type::Int;
    s.default_value = std::int64_t{2};
    s.min = 1;
    s.max = 16;
    s.category = "Import";
    s.doc = "How many containers deep the import dialog imports a container's files to start with: 1 the "
            "files in it; 2 also those in a container among them (a rootfs.tar.gz in a firmware zip); and so on. "
            "The dialog's Containers deep box starts here.";
    s.scopes = settings::kSystemAndUser;
    if (auto r = registry.add(std::move(s)); !r) return r;
  }
  {
    settings::Spec s;
    s.key = std::string(keys::container_cache_size.name);
    s.type = settings::Type::Int;
    s.default_value = std::int64_t{4096};
    s.min = 0;
    s.max = std::int64_t{1} << 20;
    s.category = "Container";
    s.doc = "The most, in MiB, that the unpack cache in the user cache folder keeps: a compressed tar or cpio "
            "archive, or a compressed file, is unpacked there once (past 64 MiB; less stays in memory) so that its "
            "files are read without decompressing it again, the least recently used going first. One that unpacks "
            "to more is read from its compressed bytes each time. 0: no cache, and only what unpacks to at most "
            "256 MiB is unpacked, in memory. Read at start.";
    s.scopes = settings::kSystemAndUser;
    s.apply = settings::Apply::Restart;
    if (auto r = registry.add(std::move(s)); !r) return r;
  }
  {
    settings::Spec s;
    s.key = std::string(keys::container_cache_days.name);
    s.type = settings::Type::Int;
    s.default_value = std::int64_t{7};
    s.min = 1;
    s.max = 3650;
    s.category = "Container";
    s.doc = "How many days a file in the unpack cache stays unused before it's removed. Read at start.";
    s.scopes = settings::kSystemAndUser;
    s.apply = settings::Apply::Restart;
    if (auto r = registry.add(std::move(s)); !r) return r;
  }
  return {};
}

namespace {

/// beside_in_container's work: the named files in the folder of the file `fsrl` names, written
/// to <cache>/beside/<the folder's FSRL's MD5>/ once (by its MD5s, what's there can't change).
std::optional<std::filesystem::path> beside(const std::filesystem::path& cache, const std::string& fsrl, const std::vector<std::string>& names) {
  namespace fs = std::filesystem;
  std::string f = fsrl;
  const std::size_t bar = f.rfind('|');
  if (bar == std::string::npos) return std::nullopt;
  if (const std::size_t md5 = f.rfind("?MD5="); md5 != std::string::npos && md5 > bar) f.erase(md5);
  const std::size_t slash = f.rfind('/');
  if (slash == std::string::npos || slash < bar) return std::nullopt;
  std::string folder = f.substr(0, slash);
  if (folder.ends_with("://")) folder += "/";  // the container's root
  auto located = loaders::locate_fsrl(folder);
  if (!located || located->entry == nullptr || !located->entry->directory || located->containers.empty()) return std::nullopt;
  const loaders::Container& c = *located->containers.back();
  const fs::path dir = cache / "beside" / md5_hex(std::as_bytes(std::span(folder.data(), folder.size())));
  std::error_code ec;
  fs::create_directories(dir, ec);
  if (ec) return std::nullopt;
  const auto same = [](std::string_view a, std::string_view b) {
    return std::ranges::equal(a, b, [](char x, char y) { return std::tolower(static_cast<unsigned char>(x)) == std::tolower(static_cast<unsigned char>(y)); });
  };
  static std::atomic<std::uint64_t> count{0};
  for (const std::size_t i : located->entry->listing) {
    const loaders::Container::Entry& e = c.entry(i);
    if (e.directory || e.special) continue;
    // Under the name the search asks for (a PDB's name may differ from the file's in case).
    for (const std::string& name : names) {
      if (!same(name, e.name) || name.find_first_of("/\\") != std::string::npos || name == "." || name == "..") continue;
      const fs::path to = dir / name;
      if (fs::exists(fs::symlink_status(to, ec))) continue;
      try {
        const loaders::ByteProvider bytes = c.open(e);
        const fs::path part = dir / (name + "." + std::to_string(++count) + ".part");
        {
          std::ofstream out(part, std::ios::binary | std::ios::trunc);
          out.write(reinterpret_cast<const char*>(bytes.bytes().data()), static_cast<std::streamsize>(bytes.length()));
          if (!out) {
            fs::remove(part, ec);
            continue;
          }
        }
        fs::rename(part, to, ec);
        if (ec) fs::remove(part, ec);
      } catch (const loaders::IoError&) {
      }
    }
  }
  fs::last_write_time(dir, fs::file_time_type::clock::now(), ec);  // used now: the last to go
  return dir;
}

/// container_files' work: the files of the innermost container holding `fsrl`'s file, in its
/// listing order, those `want` picks read one at a time (none past 256 MiB).
bool in_container(const std::string& fsrl, const analysis::WantFile& want, const analysis::VisitFile& visit) {
  constexpr std::uint64_t kMaxFile = 256ULL << 20;
  auto located = loaders::locate_fsrl(fsrl);
  if (!located || located->containers.empty()) return false;
  const loaders::Container& c = *located->containers.back();
  std::vector<std::size_t> stack;
  const auto push = [&](const loaders::Container::Entry& e) {
    for (auto it = e.listing.rbegin(); it != e.listing.rend(); ++it) stack.push_back(*it);
  };
  push(c.root());
  while (!stack.empty()) {
    const loaders::Container::Entry& e = c.entry(stack.back());
    stack.pop_back();
    if (e.directory) {
      push(e);
      continue;
    }
    if (e.special || e.encrypted || (e.size_known && e.length > kMaxFile) || !want(e.path)) continue;
    try {
      const loaders::ByteProvider bytes = c.open(e);
      if (bytes.length() <= kMaxFile) visit(e.path, bytes.bytes());
    } catch (const loaders::IoError&) {
    } catch (const loaders::ContainerFailure&) {
    }
    // Members named under another member's name.
    push(e);
  }
  return true;
}

}  // namespace

void setup_containers(const settings::Store& store) {
  loaders::UnpackCache cache;
  cache.dir = paths::user_cache_dir() / "containers";
  const std::int64_t mib = store.get(keys::container_cache_size);
  cache.max_bytes = static_cast<std::uint64_t>(std::max<std::int64_t>(mib, 0)) << 20;
  cache.max_age = std::chrono::hours(24 * std::max<std::int64_t>(store.get(keys::container_cache_days), 1));
  if (mib <= 0) {
    // No cache: what one holds goes, and compressed archives unpack in memory.
    loaders::set_unpack_cache(std::nullopt);
    loaders::prune_unpack_cache(cache);
  } else {
    loaders::set_unpack_cache(cache);
  }
  analysis::set_beside_in_container(
      [dir = cache.dir](const std::string& fsrl, const std::vector<std::string>& names) { return beside(dir, fsrl, names); });
  analysis::set_container_files(in_container);
  // A symbol store's compressed files, unpacked into the same cache.
  analysis::set_cab_unpacker([](const std::filesystem::path& cab) { return loaders::unpack_singleton_cab(cab); });
}

}  // namespace geryon::importer
