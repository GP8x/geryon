// The `_geryon` module on its own: imported by a Python the application didn't start, from the
// wheel. Nothing has set it up, so it sets itself up as the command line does: the
// user's settings read from their files, and the projects a script leaves open closed when
// Python stops.

#include <string>

#include <nanobind/nanobind.h>

#include "bindings.hh"
#include "errors.hh"
#include "geryon/importer/importer_settings.hh"
#include "geryon/app/ghidra_preferences.hh"
#include "geryon/app/settings_registry.hh"
#include "geryon/settings/files.hh"
#include "geryon/settings/registry.hh"
#include "geryon/settings/store.hh"
#include "host.hh"

namespace geryon::script::detail {

void standalone_setup() {
  // For as long as the process lives: an extension module is never unloaded, and what scripts
  // hold of a program reads these settings to its end.
  static settings::Registry* const registry = new settings::Registry;
  static settings::Store* store = nullptr;
  if (store != nullptr) return;
  if (auto registered = app::register_all_settings(*registry); !registered) raise(registered.error());
  store = new settings::Store(*registry);
  // What's wrong with a settings file is said once, and the rest of the file is used.
  for (const settings::Diagnostic& problem : settings::load_standard(*store, settings::standard_dirs())) {
    warn("geryon: " + problem.source + (problem.key.empty() ? std::string() : ": " + problem.key) + ": " + problem.message);
  }
  app::use_ghidra_preferences(*store);
  importer::setup_containers(*store);
  Host& host = Host::get();
  host.set_store(store);
  host.set_running(true);
  nb::module_::import_("atexit").attr("register")(nb::cpp_function([] {
    Host& closing = Host::get();
    closing.set_running(false);  // nothing asks Python for anything from here on
    closing.close_projects();    // what scripts left open, and their locks
  }));
}

}  // namespace geryon::script::detail
