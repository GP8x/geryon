// The `geryon` package's native half: the module `_geryon`, which `geryon/__init__.py` builds on.

#include <string>
#include <string_view>

#include <nanobind/nanobind.h>
#include <nanobind/stl/optional.h>
#include <nanobind/stl/string.h>
#include <nanobind/stl/string_view.h>

#include "bindings.hh"
#include "embedded_sources.hh"
#include "host.hh"
#include "geryon/base/version.hh"
#include "geryon/script/runtime.hh"

namespace nb = nanobind;

NB_MODULE(_geryon, m) {
  m.doc() = "Geryon's native bindings. Use the `geryon` package, not this module.";
  m.attr("__version__") = std::string(geryon::geryon_version());
  m.attr("api_version") = std::string(geryon::script::api_version());

  m.def(
      "_write",
      [](std::string_view text, bool error) {
        // Where it goes may block (a pipe, the application's queue): not under Python's lock.
        nb::gil_scoped_release release;
        geryon::script::detail::write_output(text.data(), text.size(), error);
      },
      nb::arg("text"), nb::arg("error"), "Sends text to where the application shows a script's output.");
  m.def("_has_output", [] { return geryon::script::detail::has_output(); }, "Whether the application takes scripts' output itself.");
  m.def("_has_ui", [] { return geryon::script::detail::has_ui(); }, "Whether what gy.ui shows here goes to the application.");
  m.def(
      "_ui",
      [](std::string_view kind, std::string_view payload) -> std::optional<std::string> {
        // The application may wait for the user (an ask): not under Python's lock.
        nb::gil_scoped_release release;
        return geryon::script::detail::show_ui(kind, payload);
      },
      nb::arg("kind"), nb::arg("payload"), "Hands what gy.ui shows to the application, as JSON, and gives back its answer.");
  m.def(
      "_console_accepted",
      [] {
        nb::gil_scoped_release release;
        geryon::script::detail::Host::get().console_accepted();
      },
      "Tells the application the console has taken an input, and is about to run it.");

  // What a class's signatures mention is bound before it.
  geryon::script::detail::bind_address(m);
  geryon::script::detail::bind_writes(m);
  geryon::script::detail::bind_types(m);
  geryon::script::detail::bind_notes(m);
  geryon::script::detail::bind_references(m);
  geryon::script::detail::bind_code(m);
  geryon::script::detail::bind_decompile(m);
  geryon::script::detail::bind_functions(m);
  geryon::script::detail::bind_symbols(m);
  geryon::script::detail::bind_externals(m);
  geryon::script::detail::bind_marks(m);
  geryon::script::detail::bind_layout(m);
  geryon::script::detail::bind_search(m);
  geryon::script::detail::bind_patches(m);
  geryon::script::detail::bind_jni(m);
  geryon::script::detail::bind_program(m);
  geryon::script::detail::bind_project(m);
  geryon::script::detail::bind_ambient(m);
  geryon::script::detail::bind_catalog(m);
  geryon::script::detail::bind_settings(m);
  geryon::script::detail::bind_ai(m);
  geryon::script::detail::bind_graph(m);
  geryon::script::detail::bind_compare(m);
  geryon::script::detail::bind_fid(m);
  geryon::script::detail::bind_sarif(m);

#ifdef GERYON_PYTHON_STANDALONE
  // The wheel's module: no application started Python, so there is none to set this up.
  geryon::script::detail::standalone_setup();
#endif
}
