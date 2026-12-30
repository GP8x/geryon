#include "geryon/project/archive.hh"

#include <pwd.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <ctime>
#include <fstream>
#include <random>

#include "geryon/base/file.hh"
#include "geryon/project/lock.hh"
#include "geryon/project/naming.hh"
#include "zip.hh"
#include "zip_writer.hh"

namespace geryon::project {

namespace fs = std::filesystem;

namespace {

constexpr std::string_view kJarFormat = "JAR_FORMAT";
/// Where a Geryon archive keeps the sidecar's parts: under the root folder RestoreTask skips.
constexpr std::string_view kSaveRoot = "save/geryon/";

constexpr SidecarPart kParts[] = {
    {"provenance", "provenance", "what Geryon knows of each program's names and types, kept here when project.program_data is sidecar", true},
    {"overwritten", "overwritten", "the values analysis replaced in each program", true},
    {"decompiler", "programs", "each program's decompiler options", true},
    {"windows", "ui/programs", "each program's window state: the tree shown, its scope, the highlight, where it was left", true},
    {"coverage", "ui/coverage.json", "coverage sets", true},
    {"function_graphs", "ui/function_graphs.json", "Function Graph arrangements", true},
    {"call_graphs", "ui/call_graphs.json", "call graph arrangements", true},
    {"matches", "matches", "Program Comparison's matches", true},
    {"project_state", "projectState", "the copy of Ghidra's project state Geryon keeps", true},
    {"settings", "*.toml", "the project's settings", false},
    {"data_types", "ui/data_types.json", "the archives the Data Types panel opens", false},
    {"layout", "ui/layout.bin", "the window layout", false},
    {"prompts", "prompts", "the project's AI prompts", false},
    {"scripts", "scripts", "the project's scripts (code: run only once the project is trusted)", false},
    {"extensions", "extensions", "the project's extensions (code, as scripts)", false},
    {"ai", "ai", "AI transcripts, review, batches and the audit log", false},
    {"extracted", "extracted", "files extracted from programs", false},
    {"backups", "backups", "the versions Save replaced; large", false},
};

/// The part a sidecar path ('/'-separated, relative) belongs to: the longest matching path.
const SidecarPart* part_of(std::string_view rel) {
  const SidecarPart* best = nullptr;
  for (const SidecarPart& p : kParts) {
    bool match = false;
    if (p.path == "*.toml") {
      match = rel.find('/') == std::string_view::npos && rel.ends_with(".toml");
    } else {
      match = rel == p.path || (rel.starts_with(p.path) && rel.size() > p.path.size() && rel[p.path.size()] == '/');
    }
    if (match && (best == nullptr || p.path.size() > best->path.size())) best = &p;
  }
  return best;
}

std::int64_t mtime_ms(const fs::path& file) {
  struct stat st{};
  if (::stat(file.c_str(), &st) != 0) return 0;
  return static_cast<std::int64_t>(st.st_mtim.tv_sec) * 1000 + st.st_mtim.tv_nsec / 1000000;
}

std::int64_t now_ms() {
  timespec ts{};
  ::clock_gettime(CLOCK_REALTIME, &ts);
  return static_cast<std::int64_t>(ts.tv_sec) * 1000 + ts.tv_nsec / 1000000;
}

/// Regular files under `dir`, by name at each level (Java lists them unordered; sorted, the
/// archive is the same each time), as '/'-joined paths after `prefix`. Links aren't followed.
void list_files(const fs::path& dir, const std::string& prefix, std::vector<std::pair<std::string, fs::path>>& out) {
  std::error_code ec;
  std::vector<fs::directory_entry> entries;
  for (const auto& e : fs::directory_iterator(dir, ec)) entries.push_back(e);
  std::ranges::sort(entries, {}, [](const fs::directory_entry& e) { return e.path().filename().string(); });
  for (const auto& e : entries) {
    const fs::file_status st = e.symlink_status(ec);
    const std::string name = e.path().filename().string();
    if (fs::is_directory(st)) {
      list_files(e.path(), prefix + name + "/", out);
    } else if (fs::is_regular_file(st)) {
      out.emplace_back(prefix + name, e.path());
    }
  }
}

bool inside(const fs::path& path, const fs::path& dir) {
  std::error_code ec;
  const fs::path a = fs::weakly_canonical(path, ec);
  const fs::path b = fs::weakly_canonical(dir, ec);
  auto [ia, ib] = std::mismatch(a.begin(), a.end(), b.begin(), b.end());
  return ib == b.end();
}

std::string lower(std::string_view s) {
  std::string out(s);
  for (char& c : out) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  return out;
}

/// FSUtilities.getSafeFilename(name).equals(name), the check RestoreTask applies.
bool safe_element(std::string_view n) {
  if (n.empty() || n == "." || n == "..") return false;
  if (n.front() == ' ' || n.back() == ' ') return false;
  return std::ranges::all_of(n, [](char c) {
    const auto u = static_cast<unsigned char>(c);
    return u >= 32 && u <= 126 && c != '/' && c != '\\' && c != ':' && c != '|' && c != '%' && c != '?';
  });
}

/// An entry's path, as FSUtilities.splitPath reads it: a backslash is a slash, so an archive
/// made on Windows (JarWriter names entries with File.separator) restores.
std::vector<std::string> elements(std::string_view name) {
  std::vector<std::string> out;
  std::size_t start = 0;
  while (start <= name.size()) {
    std::size_t end = name.find_first_of("/\\", start);
    if (end == std::string_view::npos) end = name.size();
    if (end > start) out.emplace_back(name.substr(start, end - start));
    start = end + 1;
  }
  return out;
}

/// RestoreTask.shouldSkip: fixed root entries, any ".properties", any ".gpr".
bool skipped(const std::vector<std::string>& el) {
  if (el.empty()) return true;
  static const std::string kRootSkips[] = {"jar_format", "project.prp", "projectstate", "save", "groups"};
  if (std::ranges::find(kRootSkips, lower(el.front())) != std::end(kRootSkips)) return true;
  return std::ranges::any_of(el, [](const std::string& e) {
    const std::string l = lower(e);
    return l == ".properties" || l.ends_with(".gpr");
  });
}

std::string xml_escape(std::string_view s) {
  std::string out;
  for (char c : s) {
    switch (c) {
      case '&': out += "&amp;"; break;
      case '<': out += "&lt;"; break;
      case '>': out += "&gt;"; break;
      case '"': out += "&quot;"; break;
      case '\'': out += "&apos;"; break;
      default: out.push_back(c);
    }
  }
  return out;
}

Result<std::unique_ptr<detail::ZipReader>> open_archive(const fs::path& gar) {
  auto zip = detail::ZipReader::open(gar);
  if (!zip) return std::unexpected(zip.error());
  const auto& es = (*zip)->entries();
  if (std::ranges::none_of(es, [](const auto& e) { return e.name == kJarFormat; })) {
    return fail(Errc::Parse, gar.string() + ": missing Ghidra Project Archive (.gar) marker file");
  }
  return zip;
}

Result<void> extract_rep(const detail::ZipReader& zip, const fs::path& rep, std::uint64_t max_size) {
  std::uint64_t budget = max_size;
  std::error_code ec;
  fs::create_directories(rep, ec);
  if (ec) return fail(Errc::Io, rep.string() + ": " + ec.message());
  for (const auto& e : zip.entries()) {
    const auto el = elements(e.name);
    if (skipped(el)) continue;
    for (const auto& x : el) {
      if (!safe_element(x)) return fail(Errc::Parse, "bad filename in archive: \"" + e.name + "\"");
    }
    if (e.symlink) return fail(Errc::Parse, "archive entry is a link: \"" + e.name + "\"");
    fs::path target = rep;
    for (const auto& x : el) target /= x;
    if (e.directory) {
      fs::create_directories(target, ec);
      if (ec) return fail(Errc::Io, target.string() + ": " + ec.message());
      continue;
    }
    fs::create_directories(target.parent_path(), ec);
    if (ec) return fail(Errc::Io, target.parent_path().string() + ": " + ec.message());
    if (auto r = zip.extract(e, target, budget); !r) return r;
  }
  return {};
}

Result<void> write_owner(const fs::path& rep, const std::string& owner) {
  const std::string xml =
      "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<FILE_INFO>\n    <BASIC_INFO>\n"
      "        <STATE NAME=\"OWNER\" TYPE=\"string\" VALUE=\"" +
      xml_escape(owner) + "\" />\n    </BASIC_INFO>\n</FILE_INFO>\n";
  return write_file_atomic(rep / "project.prp", xml);
}

/// What a Geryon archive carries under save/geryon/ put back into `sidecar`, for the parts asked
/// for: names must be safe as the .rep's are; an entry no wanted part claims is skipped.
Result<void> extract_sidecar(const detail::ZipReader& zip, const fs::path& sidecar, const std::vector<std::string>& parts, std::uint64_t max_size) {
  std::uint64_t budget = max_size;
  std::error_code ec;
  for (const auto& e : zip.entries()) {
    if (!e.name.starts_with(kSaveRoot) || e.directory || e.symlink) continue;
    const std::string rel = e.name.substr(kSaveRoot.size());
    const SidecarPart* part = part_of(rel);
    if (part == nullptr || std::ranges::find(parts, part->name) == parts.end()) continue;
    const auto el = elements(rel);
    if (el.empty() || !std::ranges::all_of(el, safe_element)) continue;
    fs::path target = sidecar;
    for (const auto& x : el) target /= x;
    fs::create_directories(target.parent_path(), ec);
    if (ec) return fail(Errc::Io, target.parent_path().string() + ": " + ec.message());
    if (fs::exists(target, ec)) continue;
    if (auto r = zip.extract(e, target, budget); !r) return r;
  }
  return {};
}

bool carries_sidecar(const detail::ZipReader& zip) {
  return std::ranges::any_of(zip.entries(), [](const auto& e) { return e.name.starts_with(kSaveRoot); });
}

}  // namespace

std::span<const SidecarPart> sidecar_parts() { return kParts; }

std::vector<std::string> default_sidecar_parts() {
  std::vector<std::string> out;
  for (const SidecarPart& p : kParts) {
    if (p.by_default) out.emplace_back(p.name);
  }
  return out;
}

std::string default_archive_name(const Locator& project) {
  const std::time_t now = std::time(nullptr);
  std::tm t{};
  localtime_r(&now, &t);
  char date[16];
  std::strftime(date, sizeof date, "%Y_%m_%d", &t);
  return project.name + "_" + date + ".gar";
}

Result<ArchiveSummary> archive_project(const Locator& project, const fs::path& gar, const ArchiveOptions& options) {
  std::error_code ec;
  for (const std::string& name : options.sidecar_parts) {
    if (std::ranges::none_of(kParts, [&](const SidecarPart& p) { return p.name == name; })) return fail(Errc::InvalidArgument, "no sidecar part is named \"" + name + "\"");
  }
  if (!fs::is_directory(project.rep(), ec)) return fail(Errc::NotFound, "no project at " + project.rep().string());
  if (gar.filename().empty()) return fail(Errc::InvalidArgument, "the archive needs a file name");
  if (inside(gar, project.rep()) || inside(gar, project.sidecar())) return fail(Errc::InvalidArgument, "the archive can't be written inside the project it holds");
  if (fs::exists(gar, ec) && !options.overwrite) return fail(Errc::InvalidArgument, gar.string() + " is already there");
  if (fs::is_directory(gar, ec)) return fail(Errc::InvalidArgument, gar.string() + " is a folder");
  // Ghidra's archive needs the project closed in every tool; Geryon's, that nothing else has it
  // open for writing while its files are read.
  std::unique_ptr<ProjectLock> lock;
  if (!options.lock_held) {
    auto taken = ProjectLock::acquire(project);
    if (!taken) {
      if (taken.error().code == Errc::Locked) return fail(Errc::Locked, project.name + " is open for writing elsewhere (" + taken.error().message + "); close it there, then archive it");
      return std::unexpected(taken.error());
    }
    lock = std::move(*taken);
  }
  // What goes in, in order: the .gpr, JAR_FORMAT, the .rep's folders, then save/geryon/.
  std::vector<std::pair<std::string, fs::path>> rep_files;
  {
    std::vector<fs::directory_entry> top;
    for (const auto& e : fs::directory_iterator(project.rep(), ec)) top.push_back(e);
    std::ranges::sort(top, {}, [](const fs::directory_entry& e) { return e.path().filename().string(); });
    for (const auto& e : top) {
      if (fs::is_directory(e.symlink_status(ec))) list_files(e.path(), e.path().filename().string() + "/", rep_files);
    }
    std::erase_if(rep_files, [](const auto& f) { return f.first.ends_with(".ulock"); });
  }
  std::vector<std::pair<std::string, fs::path>> side_files;
  if (!options.sidecar_parts.empty() && fs::is_directory(project.sidecar(), ec)) {
    std::vector<std::pair<std::string, fs::path>> all;
    list_files(project.sidecar(), "", all);
    for (auto& [rel, file] : all) {
      const SidecarPart* part = part_of(rel);
      if (part == nullptr || std::ranges::find(options.sidecar_parts, part->name) == options.sidecar_parts.end()) continue;
      // Only what a restore takes back: names Ghidra would accept.
      if (!std::ranges::all_of(elements(rel), safe_element)) continue;
      side_files.emplace_back(std::string(kSaveRoot) + rel, std::move(file));
    }
  }
  std::uint64_t total = 0;
  for (const auto* list : {&rep_files, &side_files}) {
    for (const auto& f : *list) total += fs::file_size(f.second, ec);
  }
  // Written beside the target, renamed in once read back.
  const fs::path dir = gar.parent_path().empty() ? fs::path(".") : gar.parent_path();
  fs::path part;
  {
    std::random_device rd;
    part = dir / ("." + gar.filename().string() + ".part-" + std::to_string(rd()));
  }
  ArchiveSummary summary;
  const auto write = [&]() -> Result<void> {
    auto w = detail::ZipWriter::create(part);
    if (!w) return std::unexpected(w.error());
    std::uint64_t done = 0;
    const auto add = [&](const std::string& name, const fs::path& file) -> Result<void> {
      if (auto r = (*w)->add_file(name, file, mtime_ms(file)); !r) return r;
      done += fs::file_size(file, ec);
      if (options.progress && !options.progress(done, total)) return fail(Errc::Canceled, "archiving was stopped");
      return {};
    };
    if (auto r = add(project.name + ".gpr", project.marker()); !r) return r;
    if (auto r = (*w)->add(std::string(kJarFormat), {}, now_ms()); !r) return r;
    for (const auto& [name, file] : rep_files) {
      if (auto r = add(name, file); !r) return r;
    }
    for (const auto& [name, file] : side_files) {
      if (auto r = add(name, file); !r) return r;
    }
    summary.entries = (*w)->entries();
    summary.bytes = (*w)->bytes();
    summary.sidecar_entries = side_files.size();
    if (auto r = (*w)->finish("Ghidra archive file for " + project.name + " project."); !r) return r;
    // Read back: every entry there, as written, before it replaces anything.
    auto back = detail::ZipReader::open(part);
    if (!back) return fail(Errc::Io, "the archive written doesn't read back: " + back.error().message);
    const auto& es = (*back)->entries();
    if (es.size() != summary.entries || es[0].name != project.name + ".gpr" || es[1].name != kJarFormat) return fail(Errc::Internal, "the archive written doesn't read back as written");
    for (std::size_t i = 0; i < rep_files.size(); ++i) {
      if (es[i + 2].name != rep_files[i].first) return fail(Errc::Internal, "the archive written doesn't read back as written: " + rep_files[i].first);
    }
    return {};
  };
  if (auto r = write(); !r) {
    fs::remove(part, ec);
    return std::unexpected(r.error());
  }
  fs::rename(part, gar, ec);
  if (ec) {
    const std::string why = ec.message();
    fs::remove(part, ec);
    return fail(Errc::Io, "can't put the archive at " + gar.string() + ": " + why);
  }
  summary.archive_size = fs::file_size(gar, ec);
  if (const auto info = inspect_archive(gar)) summary.programs = info->programs;
  return summary;
}

std::string current_user_name() {
  if (const passwd* pw = ::getpwuid(::geteuid()); pw != nullptr && pw->pw_name != nullptr) return pw->pw_name;
  if (const char* u = std::getenv("USER")) return u;
  return "unknown";
}

bool is_archive(const fs::path& path) {
  auto zip = detail::ZipReader::open(path);
  return zip && std::ranges::any_of((*zip)->entries(), [](const auto& e) { return e.name == kJarFormat; });
}

Result<ArchiveInfo> inspect_archive(const fs::path& gar) {
  auto zip = open_archive(gar);
  if (!zip) return std::unexpected(zip.error());
  ArchiveInfo info;
  for (const auto& e : (*zip)->entries()) {
    ++info.entries;
    info.size += e.size;
    // A project's file has its properties beside its data; those of a program say it is one.
    if (e.name.ends_with(".prp") && !e.name.starts_with(kSaveRoot)) {
      const auto properties = (*zip)->read(e, 1 << 20);
      if (properties && properties->find("NAME=\"CONTENT_TYPE\" TYPE=\"string\" VALUE=\"Program\"") != std::string::npos) ++info.programs;
    }
    const auto el = elements(e.name);
    if (el.size() == 1 && lower(el[0]).ends_with(".gpr")) info.project_name = el[0].substr(0, el[0].size() - 4);
    if (e.name.starts_with(kSaveRoot) && !e.directory) {
      const SidecarPart* part = part_of(std::string_view(e.name).substr(kSaveRoot.size()));
      const std::string name = part != nullptr ? std::string(part->name) : std::string("other");
      if (std::ranges::find(info.sidecar_parts, name) == info.sidecar_parts.end()) info.sidecar_parts.push_back(name);
    }
  }
  if (info.project_name.empty()) return fail(Errc::Parse, gar.string() + ": no project marker (.gpr) in the archive");
  return info;
}

Result<Locator> restore_archive(const fs::path& gar, const RestoreOptions& options) {
  auto info = inspect_archive(gar);
  if (!info) return std::unexpected(info.error());
  std::error_code ec;
  const fs::path dir = fs::absolute(options.dir, ec).lexically_normal();
  if (ec) return fail(Errc::InvalidArgument, options.dir.string() + ": " + ec.message());
  const std::string name = options.name.empty() ? info->project_name : options.name;
  if (auto r = check_name(name, "Project name"); !r) return std::unexpected(r.error());
  if (auto r = check_project_location(dir); !r) return std::unexpected(r.error());
  const Locator loc{dir, name};
  if (fs::exists(loc.marker(), ec) || fs::exists(loc.rep(), ec)) {
    return fail(Errc::InvalidArgument, "project already exists at " + loc.rep().string());
  }
  auto zip = open_archive(gar);
  if (!zip) return std::unexpected(zip.error());
  // A sidecar left from a project once there isn't mixed with the archive's.
  const bool sidecar = !options.sidecar_parts.empty() && carries_sidecar(**zip) && !fs::exists(loc.sidecar(), ec);
  fs::create_directories(dir, ec);
  auto r = extract_rep(**zip, loc.rep(), options.max_size);
  if (r) r = write_owner(loc.rep(), options.owner.empty() ? current_user_name() : options.owner);
  if (r && sidecar) r = extract_sidecar(**zip, loc.sidecar(), options.sidecar_parts, options.max_size);
  if (r) r = write_file_atomic(loc.marker(), "");
  if (!r) {
    fs::remove_all(loc.rep(), ec);
    if (sidecar) fs::remove_all(loc.sidecar(), ec);
    fs::remove(loc.marker(), ec);
    return std::unexpected(r.error());
  }
  return loc;
}

ArchiveView::~ArchiveView() {
  project_.reset();
  std::error_code ec;
  if (!dir_.empty()) fs::remove_all(dir_, ec);
}

Result<std::unique_ptr<ArchiveView>> ArchiveView::open(const fs::path& gar, const fs::path& scratch_root,
                                                       std::uint64_t max_size) {
  auto info = inspect_archive(gar);
  if (!info) return std::unexpected(info.error());
  std::unique_ptr<ArchiveView> v(new ArchiveView);
  std::random_device rd;
  std::error_code ec;
  fs::create_directories(scratch_root, ec);
  for (int attempt = 0; attempt < 16 && v->dir_.empty(); ++attempt) {
    const fs::path candidate = scratch_root / ("gar-" + std::to_string(rd()) + std::to_string(rd()));
    if (fs::create_directory(candidate, ec)) v->dir_ = candidate;
  }
  if (v->dir_.empty()) return fail(Errc::Io, "cannot create a directory under " + scratch_root.string());
  fs::permissions(v->dir_, fs::perms::owner_all, ec);
  // The browsed copy keeps the archive's name but needs no valid location: it is never
  // handed to Ghidra.
  const Locator loc{v->dir_, info->project_name};
  auto zip = open_archive(gar);
  if (!zip) return std::unexpected(zip.error());
  if (auto r = extract_rep(**zip, loc.rep(), max_size); !r) return std::unexpected(r.error());
  // What Geryon knows of the programs, for the browsed copy; never its code or AI records.
  if (auto r = extract_sidecar(**zip, loc.sidecar(), default_sidecar_parts(), max_size); !r) return std::unexpected(r.error());
  if (auto r = write_owner(loc.rep(), current_user_name()); !r) return std::unexpected(r.error());
  if (auto r = write_file_atomic(loc.marker(), ""); !r) return std::unexpected(r.error());
  auto p = Project::open(loc, OpenOptions{.read_only_reason = "an archive opened in place"});
  if (!p) return std::unexpected(p.error());
  v->project_ = std::move(*p);
  return v;
}

}  // namespace geryon::project
