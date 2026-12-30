// The GUI tests' main: a QApplication, and the MCP server's socket in a directory of the run's own.

#define DOCTEST_CONFIG_IMPLEMENT
#include <doctest/doctest.h>

#include <QApplication>

#include <cstdlib>

#include "geryon/ui/plurals.hh"
#include "test_support.hh"
#ifdef GERYON_SCRIPTING
#include "geryon/ui/script_host.hh"
#endif

int main(int argc, char** argv) {
  const geryon::test::TempDir runtime_dir;
  ::setenv("XDG_RUNTIME_DIR", runtime_dir.path().c_str(), 1);
  QApplication app(argc, argv);
  geryon::ui::install_plurals(app);
#ifdef GERYON_SCRIPTING
  qAddPostRoutine([] { geryon::ui::ScriptHost::shutdown(); });
#endif
  doctest::Context context(argc, argv);
  return context.run();
}
