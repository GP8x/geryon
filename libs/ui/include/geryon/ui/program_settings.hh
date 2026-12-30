#pragma once

#include <filesystem>
#include <functional>
#include <set>
#include <string>

#include "geryon/base/error.hh"
#include "geryon/decomp/decomp_settings.hh"
#include "geryon/program/address.hh"
#include "geryon/settings/store.hh"

namespace geryon::program {
class Program;
}

namespace geryon::ui {

class ProjectSession;

/// What's kept with one program and with its functions: the Program and Function scopes,
/// so one awkward function can have its own decompiler options. A program's are in the project's
/// sidecar; a function's are in the program while it's open and project.program_data
/// says so, else in the sidecar. Its layers are in the store from load() until this goes.
/// Where they are kept and what the store knows them by is decomp::ProgramScopes's to say, which
/// scripts read them by too.
class ProgramSettings {
 public:
  /// `path` is the program's, in the project.
  ProgramSettings(settings::Store& store, const ProjectSession& session, const std::string& path);
  ~ProgramSettings();
  ProgramSettings(const ProgramSettings&) = delete;
  ProgramSettings& operator=(const ProgramSettings&) = delete;

  void load();
  /// Where the program's settings resolve, and those of one of its functions.
  [[nodiscard]] settings::Context context() const { return scopes_.context; }
  [[nodiscard]] settings::Context context(program::Address function) const { return scopes_.of(function); }
  /// Names a function, in the sidecar and everywhere else that keeps something by function.
  [[nodiscard]] static std::string address_key(program::Address a) { return decomp::ProgramScopes::address_key(a); }
  /// The functions that have settings of their own, by address_key.
  [[nodiscard]] const std::set<std::string>& functions() const { return functions_; }
  [[nodiscard]] settings::Context context_of(const std::string& key) const { return scopes_.of(key); }
  [[nodiscard]] Result<void> save() const;
  [[nodiscard]] Result<void> save(program::Address function);
  /// Forgets a function's settings.
  [[nodiscard]] Result<void> reset(program::Address function);

  /// The program, once it's open, and how a function's options are written into it (an edit of
  /// it, its TOML, or none to take them away). None: closed again.
  using ProgramWriter = std::function<Result<void>(program::Address function, const std::string& toml)>;
  void set_program(const program::Program* program, ProgramWriter writer);
  /// Reads the program's again: an edit, an undo or a redo changed them.
  void reload_program();
  /// Moves what the sidecar holds for functions into the program (before it's saved).
  [[nodiscard]] Result<void> move_into_program();

 private:
  [[nodiscard]] bool keeps_in_program() const;

  settings::Store& store_;
  decomp::ProgramScopes scopes_;
  std::set<std::string> functions_;
  std::set<std::string> from_sidecar_, from_program_;
  const program::Program* program_ = nullptr;
  ProgramWriter writer_;
};

}  // namespace geryon::ui
