// What the import dialogs ask of the importer before and after an import: a file's
// plan, a loader's options with what the project remembers, and the import summary.

#include <algorithm>
#include <chrono>
#include <ctime>
#include <filesystem>
#include <system_error>

#include "geryon/db/database.hh"
#include "geryon/edit/editor.hh"
#include "geryon/importer/importer.hh"
#include "geryon/loaders/container.hh"
#include "geryon/program/program.hh"
#include "geryon/project/project_state.hh"

namespace geryon::importer {

namespace {

/// java.util.Date.toString, in local time.
std::string java_date(std::filesystem::file_time_type when) {
  const auto seconds = std::chrono::time_point_cast<std::chrono::seconds>(std::chrono::clock_cast<std::chrono::system_clock>(when));
  const std::time_t t = std::chrono::system_clock::to_time_t(seconds);
  std::tm local{};
  localtime_r(&t, &local);
  char buf[64];
  const std::size_t n = std::strftime(buf, sizeof buf, "%a %b %d %H:%M:%S %Z %Y", &local);
  return std::string(buf, n);
}

/// The SaveState type an option's value is kept as.
std::string state_type(const loaders::Option& o) {
  switch (o.kind) {
    case loaders::Option::Kind::Boolean: return "boolean";
    case loaders::Option::Kind::Integer: return "int";
    case loaders::Option::Kind::HexLong: return "long";
    default: return "string";
  }
}

}  // namespace

FilePlan Importer::plan(const std::filesystem::path& file) const {
  FilePlan plan;
  plan.file = file;
  auto provider = open_source(file);
  if (!provider) {
    plan.reason = provider.error().message;
    return plan;
  }
  if (loaders::probe_container(*provider)) {
    // Its files import as a batch does, each a program in a folder named for it.
    plan.container = true;
    plan.native = true;
    return plan;
  }
  plan.supported = loaders::supported_load_specs(*provider, environment());
  plan.chosen = loaders::choose_load_spec(plan.supported, languages_);
  if ((plan.ghidra = loaders::left_to_ghidra(*provider))) {
    plan.reason = "Apple's formats are left to Ghidra's import: this is " + *plan.ghidra;
    return plan;
  }
  // Native unless only Raw Binary takes it: Ghidra's other loaders may know it.
  const bool beyond_raw = std::ranges::any_of(plan.supported, [](const loaders::SupportedSpecs& s) { return s.loader->tier() != loaders::Tier::Untargeted; });
  plan.native = beyond_raw;
  if (!beyond_raw) plan.reason = "only Raw Binary takes it natively; Ghidra's loaders may know it: choose Ghidra's headless import as its format";
  // The import fails as in Ghidra, and the row says what does work.
  if (const loaders::Loader* l = plan.chosen ? loaders::find_loader(plan.chosen->loader) : nullptr; l != nullptr && l->adds_only()) {
    plan.reason = std::string(l->name()) + " only adds to a program: open a PE program and use Add to Program to load it there";
  }
  return plan;
}

loaders::ExistingProgram existing_program(const program::Program& program) {
  loaders::ExistingProgram out;
  for (const program::MemoryBlock& b : program.blocks()) out.blocks.push_back({b.start.space->name, b.start.offset, b.end().offset, b.name});
  for (const auto& space : program.addresses().spaces()) out.spaces.push_back(space->name);
  out.name = program.name();
  out.executable_format = program.option("Program Information", "Executable Format").value_or("");
  out.executable_location = program.option("Program Information", "Executable Location").value_or("");
  out.image_base = program.image_base().offset;
  out.language = program.language_id();
  out.compiler_spec = program.compiler_spec_id();
  return out;
}

FilePlan Importer::plan_into(const std::filesystem::path& file, const program::Program& program) const {
  auto provider = loaders::ByteProvider::open(file);
  if (!provider) {
    FilePlan plan;
    plan.file = file;
    plan.reason = provider.error().message;
    return plan;
  }
  FilePlan plan = plan_into(*provider, program);
  plan.file = file;
  return plan;
}

FilePlan Importer::plan_into(const loaders::ByteProvider& provider, const program::Program& program) const {
  FilePlan plan;
  for (loaders::SupportedSpecs& s : loaders::supported_load_specs(provider, environment())) {
    if (!s.loader->supports_load_into()) continue;
    // ImporterDialog.getSelectedLoadSpec: the first spec's image base, the program's language.
    loaders::LoadSpec spec;
    spec.loader = std::string(s.loader->name());
    spec.image_base = s.specs.empty() ? 0 : s.specs.front().image_base;
    spec.language = program.language_id();
    spec.compiler_spec = program.compiler_spec_id();
    plan.supported.push_back({s.loader, {spec}});
  }
  if (plan.supported.empty()) {
    plan.reason = "no loader can add it to a program";
    return plan;
  }
  plan.chosen = plan.supported.front().specs.front();
  plan.native = true;
  return plan;
}

Result<std::vector<loaders::Option>> Importer::options_for(const project::Project& project, const loaders::LoadSpec& spec, const loaders::ByteProvider& provider,
                                                           const loaders::ExistingProgram* into) const {
  const loaders::Loader* loader = loaders::find_loader(spec.loader);
  if (loader == nullptr) return fail(Errc::NotFound, "no loader " + spec.loader);
  std::unique_ptr<loaders::Language> language;
  if (spec.complete() && !spec.language.empty()) {
    const lang::LanguageDescription* description = languages_.find(spec.language);
    if (description == nullptr) return fail(Errc::NotFound, "no language " + spec.language);
    auto opened = loaders::Language::open(*description, spec.compiler_spec);
    if (!opened) return std::unexpected(opened.error());
    language = std::move(*opened);
  }
  std::vector<loaders::Option> options = loader->default_options(provider, spec, language.get(), into);
  // The editors' initial values: what the project's saved state holds by name.
  auto saved = project::saved_state(project.locator(), project::kLoaderOptionsState);
  if (!saved) return std::unexpected(saved.error());
  for (loaders::Option& o : options) {
    if (o.state_key != project::kLoaderOptionsState) continue;
    const auto it = saved->find(o.name);
    if (it == saved->end() || !it->second.value) continue;
    (void)o.parse(*it->second.value, language.get());
  }
  return options;
}

Result<void> Importer::remember(const project::Project& project, const std::vector<loaders::Option>& options) const {
  std::map<std::string, project::SavedValue> entries;
  for (const loaders::Option& o : options) {
    if (o.state_key != project::kLoaderOptionsState) continue;
    entries[o.name] = {state_type(o), o.shown(), std::nullopt};
  }
  if (entries.empty()) return {};
  return project::save_state(project.locator(), project::kLoaderOptionsState, entries);
}

namespace {

/// AboutDomainObjectUtils' first rows: the project file's name, when it changed and whether it's
/// read-only.
Result<std::pair<project::FileEntry, std::vector<std::pair<std::string, std::string>>>> file_rows(const project::Project& project, const std::string& path) {
  const std::size_t slash = path.rfind('/');
  auto files = project.files(slash == 0 ? "/" : path.substr(0, slash));
  if (!files) return std::unexpected(files.error());
  const auto file = std::ranges::find_if(*files, [&](const project::FileEntry& f) { return f.path == path; });
  if (file == files->end()) return fail(Errc::NotFound, "no file " + path);
  std::vector<std::pair<std::string, std::string>> out;
  out.emplace_back("Project File Name", file->name);
  std::error_code ec;
  const auto changed = std::filesystem::last_write_time(file->item.property_file, ec);
  out.emplace_back("Last Modified", ec ? std::string() : java_date(changed));
  out.emplace_back("Readonly", file->item.read_only ? "true" : "false");
  return std::pair{*file, std::move(out)};
}

}  // namespace

Result<std::vector<std::pair<std::string, std::string>>> Importer::summary(const project::Project& project, const std::string& path, const edit::Editor& editor) const {
  auto rows = file_rows(project, path);
  if (!rows) return std::unexpected(rows.error());
  std::vector<std::pair<std::string, std::string>> out = std::move(rows->second);
  for (auto& [key, value] : editor.metadata()) out.emplace_back(std::move(key), value.value_or(std::string()));
  return out;
}

Result<std::vector<std::pair<std::string, std::string>>> Importer::summary(const project::Project& project, const std::string& path) const {
  auto rows = file_rows(project, path);
  if (!rows) return std::unexpected(rows.error());
  const project::FileEntry* file = &rows->first;
  std::vector<std::pair<std::string, std::string>> out = std::move(rows->second);
  auto db = db::Database::open(file->item.data_dir, {});
  if (!db) return std::unexpected(db.error());
  // The Metadata table: a key and a value a record, in order.
  const db::TableInfo* table = (*db)->find_table("Metadata");
  if (table == nullptr) return out;
  if (auto r = (*db)->scan(*table, [&](const db::Record& rec) {
        if (rec.values.size() >= 2) out.emplace_back(rec.values[0].null ? std::string() : rec.values[0].bytes, rec.values[1].null ? std::string() : rec.values[1].bytes);
        return true;
      });
      !r) {
    return std::unexpected(r.error());
  }
  return out;
}

}  // namespace geryon::importer
