// gy.load: a quick look at a file. It is imported natively, as `geryon-cli import` imports it, into
// a project made for it alone, which goes with its directory when the program closes.

#include <unistd.h>

#include <atomic>
#include <cerrno>
#include <charconv>
#include <csignal>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <memory>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

#include <nanobind/nanobind.h>

#include "geryon/base/paths.hh"
#include "geryon/db/db_settings.hh"
#include "geryon/importer/importer.hh"
#include "geryon/importer/importer_settings.hh"
#include "geryon/project/project.hh"
#include "geryon/ui_core/ui_settings.hh"
#include "host.hh"
#include "view.hh"

namespace nb = nanobind;

namespace geryon::script::detail {

namespace {

constexpr std::string_view kPrefix = "load-";

/// Where gy.load's projects go: the setting, or the user's cache directory.
[[nodiscard]] std::filesystem::path load_root(const settings::Store& store) {
  const std::string set = store.get(ui::keys::load_directory);
  return set.empty() ? paths::user_cache_dir() / "loads" : std::filesystem::path(set);
}

/// Directories gy.load made in processes that have since gone without closing them (a crash, a
/// kill): each is marked with the process that made it.
void remove_left_behind(const std::filesystem::path& root) {
  std::error_code ec;
  for (const std::filesystem::directory_entry& entry : std::filesystem::directory_iterator(root, ec)) {
    if (!entry.is_directory(ec) || !entry.path().filename().string().starts_with(kPrefix)) continue;
    std::ifstream marker(entry.path() / kLoadMarker);
    long pid = 0;
    if (!marker || !(marker >> pid) || pid <= 0) continue;  // not one of gy.load's: left alone
    if (pid == static_cast<long>(::getpid())) continue;
    if (::kill(static_cast<pid_t>(pid), 0) == 0 || errno != ESRCH) continue;  // its process is there
    std::filesystem::remove_all(entry.path(), ec);
  }
}

/// A new directory of this process's, marked as gy.load's.
[[nodiscard]] Result<std::filesystem::path> make_directory(const std::filesystem::path& root) {
  static std::atomic<unsigned> made{0};
  std::error_code ec;
  std::filesystem::create_directories(root, ec);
  if (ec) return fail(Errc::Io, "can't make " + root.string() + ": " + ec.message());
  remove_left_behind(root);
  for (int tries = 0; tries < 1000; ++tries) {
    const std::filesystem::path dir = root / (std::string(kPrefix) + std::to_string(::getpid()) + "-" + std::to_string(++made));
    if (!std::filesystem::create_directory(dir, ec)) {
      if (ec) return fail(Errc::Io, "can't make " + dir.string() + ": " + ec.message());
      continue;  // there already
    }
    std::ofstream marker(dir / kLoadMarker);
    marker << ::getpid() << '\n';
    if (!marker.flush()) return fail(Errc::Io, "can't write in " + dir.string());
    return dir;
  }
  return fail(Errc::Io, "can't make a directory in " + root.string());
}

[[nodiscard]] std::string hex(std::uint64_t value) {
  char text[20];
  const auto [end, error] = std::to_chars(text, text + sizeof text, value, 16);
  (void)error;
  return "0x" + std::string(text, end);
}

}  // namespace

Result<std::shared_ptr<ProgramView>> load_file(const LoadRequest& asked) {
  auto store = Host::get().store();
  if (!store) return std::unexpected(store.error());
  auto ghidra = Host::get().ghidra();
  if (!ghidra) return std::unexpected(ghidra.error());
  auto opinions = Host::get().opinions();
  if (!opinions) return std::unexpected(opinions.error());
  std::error_code ec;
  const std::filesystem::path file = std::filesystem::absolute(asked.file, ec);
  if (ec || !std::filesystem::is_regular_file(file, ec)) return fail(Errc::NotFound, "no file " + asked.file.string());
  if (!asked.language.empty() && (*ghidra)->languages.find(asked.language) == nullptr) return fail(Errc::InvalidArgument, "no language " + asked.language);
  if (!asked.compiler.empty() && asked.language.empty()) return fail(Errc::InvalidArgument, "a compiler spec goes with a language: give language= too");

  const importer::Importer importer((*ghidra)->languages, **opinions, *(*ghidra)->profile, db::store_options(**store), (*ghidra)->install.root);
  if (!asked.loader.empty() && !importer.knows_loader(asked.loader)) return fail(Errc::InvalidArgument, "no loader is called \"" + asked.loader + "\"");
  importer::ImportRequest request;
  request.file = file;
  request.name = asked.name;
  request.loader = asked.loader;
  request.language = asked.language;
  request.compiler_spec = asked.compiler;
  const auto release = (*ghidra)->install.properties.find("application.release.name");
  importer::apply_settings(request, **store, {}, (*ghidra)->install.root, (*ghidra)->install.version,
                           release != (*ghidra)->install.properties.end() ? release->second : std::string());
  if (asked.base) {
    // Where it's loaded is the loader's option: "Base Address" for bytes with no addresses of
    // their own, "Image Base" for a format that has one.
    std::string loader = asked.loader;
    if (loader.empty()) {
      const importer::FilePlan plan = importer.plan(file);
      if (!plan.supported.empty()) loader = std::string(plan.supported.front().loader->name());
    }
    const bool bytes = loader == "Raw Binary" || loader == "Intel Hex" || loader == "Motorola Hex";
    request.named_options.emplace_back(bytes ? "Base Address" : "Image Base", hex(*asked.base));
  }
  for (const auto& option : asked.options) request.named_options.push_back(option);

  auto directory = make_directory(load_root(**store));
  if (!directory) return std::unexpected(directory.error());
  auto handle = std::make_shared<ProjectHandle>();
  handle->temporary = *directory;
  handle->name = "load";
  // Whatever fails from here, the handle's close takes the directory away.
  const auto failed = [&](Error error) -> Result<std::shared_ptr<ProgramView>> {
    handle->close();
    if (handle->project == nullptr) {
      std::error_code gone;
      if (std::filesystem::exists(handle->temporary / kLoadMarker, gone)) std::filesystem::remove_all(handle->temporary, gone);
    }
    return std::unexpected(std::move(error));
  };
  // Geryon's own, and gone with the program: Ghidra is never pointed at it, so it may be where
  // Ghidra wouldn't put one (the cache directory starts with a dot).
  auto project = project::Project::create({*directory, handle->name}, project::Project::Place::Anywhere);
  if (!project) return failed(project.error());
  handle->project = std::move(*project);
  handle->marker = *directory / (handle->name + ".gpr");
  Host::get().track(handle);  // closed with the interpreter, if a script leaves it open

  Result<importer::ImportResult> imported = fail(Errc::Internal, "not imported");
  {
    const nb::gil_scoped_release unlocked;  // an import takes a while, and other threads have Python to run
    imported = importer.import(*handle->project, request);
  }
  if (!imported) {
    Error error = imported.error();
    if (asked.language.empty() && error.code != Errc::Io) error.message += " (bytes with no format of their own need language=, and usually base=)";
    return failed(std::move(error));
  }
  if (imported->programs.empty()) return failed(Error{Errc::Unsupported, "nothing was imported from " + file.string()});
  auto view = open_program(handle, imported->programs.front().path);
  if (!view) return failed(view.error());
  return view;
}

Result<importer::ImportResult> ProgramView::load_libraries(const std::vector<std::pair<std::string, std::string>>& named, const std::string& on_conflict) {
  ProgramView& view = *this;
  if (view.inbox != nullptr) return fail(Errc::Unsupported, "the application's program loads its libraries in its window (Load Libraries…)");
  if (view.project == nullptr || view.project->closed()) return fail(Errc::Unsupported, "the program's project is closed");
  auto store = Host::get().store();
  if (!store) return std::unexpected(store.error());
  auto ghidra = Host::get().ghidra();
  if (!ghidra) return std::unexpected(ghidra.error());
  auto opinions = Host::get().opinions();
  if (!opinions) return std::unexpected(opinions.error());
  edit::Editor& writing = view.writer();
  const importer::Importer importer((*ghidra)->languages, **opinions, *(*ghidra)->profile, db::store_options(**store), (*ghidra)->install.root);
  importer::ImportRequest request;
  const auto release = (*ghidra)->install.properties.find("application.release.name");
  importer::apply_settings(request, **store, {}, (*ghidra)->install.root, (*ghidra)->install.version,
                           release != (*ghidra)->install.properties.end() ? release->second : std::string());
  for (const auto& option : named) request.named_options.push_back(option);
  if (on_conflict == "replace") {
    request.overwrite = true;
  } else if (on_conflict == "keep_both") {
    request.on_conflict = importer::ImportRequest::OnConflict::KeepBoth;
  } else if (on_conflict != "refuse") {
    return fail(Errc::InvalidArgument, "on_conflict is \"refuse\", \"replace\" or \"keep_both\", not \"" + on_conflict + "\"");
  }
  view.before_change();
  const nb::gil_scoped_release unlocked;  // libraries take a while to load
  return importer.load_libraries(*view.project->project, writing, *view.program, *view.model, view.path, request);
}

}  // namespace geryon::script::detail
