#include "geryon/ui/program_settings.hh"

#include <cstdio>
#include <system_error>

#include "geryon/base/log.hh"
#include "geryon/changeset/changeset.hh"
#include "geryon/decomp/cache.hh"
#include "geryon/project/project.hh"
#include "geryon/project/project_settings.hh"
#include "geryon/settings/files.hh"
#include "geryon/ui/project_session.hh"

namespace geryon::ui {

ProgramSettings::ProgramSettings(settings::Store& store, const ProjectSession& session, const std::string& path)
    : store_(store),
      scopes_(decomp::program_scopes(session.project() != nullptr ? session.project()->locator().sidecar() : std::filesystem::path(), session.context().project, path)) {}

ProgramSettings::~ProgramSettings() { scopes_.unload(store_, functions_); }

void ProgramSettings::load() {
  from_sidecar_ = scopes_.load(store_);
  functions_ = from_sidecar_;
  functions_.insert(from_program_.begin(), from_program_.end());
}

bool ProgramSettings::keeps_in_program() const {
  return program_ != nullptr && writer_ && store_.get(project::keys::program_data, scopes_.context) == "program";
}

void ProgramSettings::set_program(const program::Program* program, ProgramWriter writer) {
  program_ = program;
  writer_ = std::move(writer);
  reload_program();
}

void ProgramSettings::reload_program() {
  const std::set<std::string> before = from_program_;
  from_program_ = program_ != nullptr ? decomp::load_program_function_options(store_, scopes_, *program_) : std::set<std::string>{};
  // What the program no longer has goes from the store, unless the sidecar has it.
  for (const std::string& key : before) {
    if (!from_program_.contains(key) && !from_sidecar_.contains(key)) store_.replace_layers(settings::Scope::Function, context_of(key).function, {});
  }
  functions_ = from_sidecar_;
  functions_.insert(from_program_.begin(), from_program_.end());
}

Result<void> ProgramSettings::save() const {
  if (scopes_.dir.empty()) return fail(Errc::InvalidArgument, "no project to keep it in");
  return settings::save_scope(store_, settings::Scope::Program, scopes_.dir, scopes_.context.program);
}

Result<void> ProgramSettings::save(program::Address function) {
  const std::string key = address_key(function);
  if (keeps_in_program()) {
    // In the program: an edit of it, which the next Save keeps.
    if (auto r = writer_(function, decomp::function_options_text(store_, scopes_, function)); !r) return r;
    functions_.insert(key);
    from_program_.insert(key);
    if (from_sidecar_.erase(key) != 0) {
      std::error_code ec;
      std::filesystem::remove_all(scopes_.function_dir(key), ec);
    }
    return {};
  }
  if (scopes_.dir.empty()) return fail(Errc::InvalidArgument, "no project to keep it in");
  functions_.insert(key);
  from_sidecar_.insert(key);
  std::error_code ec;
  std::filesystem::create_directories(scopes_.function_dir(key), ec);
  return settings::save_scope(store_, settings::Scope::Function, scopes_.function_dir(key), context_of(key).function);
}

Result<void> ProgramSettings::reset(program::Address function) {
  const std::string key = address_key(function);
  store_.replace_layers(settings::Scope::Function, context_of(key).function, {});
  functions_.erase(key);
  from_sidecar_.erase(key);
  if (from_program_.erase(key) != 0 && writer_) {
    if (auto r = writer_(function, {}); !r) return r;
  }
  std::error_code ec;
  std::filesystem::remove_all(scopes_.function_dir(key), ec);
  if (ec) return fail(Errc::Io, "can't forget the function's settings: " + ec.message());
  return {};
}

Result<void> ProgramSettings::move_into_program() {
  if (!keeps_in_program() || from_sidecar_.empty()) return {};
  for (const std::string& key : std::set<std::string>(from_sidecar_)) {
    // "ram-0000000000101190": the space, and the offset in hex.
    const std::size_t dash = key.rfind('-');
    if (dash == std::string::npos) continue;
    auto at = changeset::parse_address(*program_, key.substr(0, dash) + ":" + key.substr(dash + 1));
    if (!at) continue;
    if (auto r = writer_(*at, decomp::function_options_text(store_, scopes_, *at)); !r) return r;
    from_sidecar_.erase(key);
    from_program_.insert(key);
    std::error_code ec;
    std::filesystem::remove_all(scopes_.function_dir(key), ec);
  }
  return {};
}

}  // namespace geryon::ui
