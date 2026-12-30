// gy.open_project, gy.Project and its programs.

#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <optional>
#include <string>
#include <utility>

#include <nanobind/stl/filesystem.h>
#include <nanobind/stl/optional.h>
#include <nanobind/stl/string.h>
#include <nanobind/stl/vector.h>

#include "bindings.hh"
#include "errors.hh"

namespace geryon::script::detail {

namespace {

/// "~/re/Firmware.gpr" as a shell would read it.
[[nodiscard]] std::filesystem::path expanded(const std::filesystem::path& path) {
  const std::string& text = path.native();
  if (text == "~" || text.starts_with("~/")) {
    if (const char* home = std::getenv("HOME"); home != nullptr && *home != '\0') return std::filesystem::path(home) / text.substr(text.size() > 1 ? 2 : 1);
  }
  return path;
}

}  // namespace

void bind_project(nb::module_& m) {
  nb::class_<PyProject>(m, "Project",
                        "A Ghidra project, opened in place by :func:`open_project`.\n\n"
                        "    >>> with gy.open_project(\"~/re/Firmware.gpr\") as proj:\n"
                        "    ...     for path in proj.programs:\n"
                        "    ...         print(path, len(proj.programs[path].functions))")
      .def_prop_ro("name", [](const PyProject& p) { return p.handle->name; }, "The project's name.")
      .def_prop_ro("path", [](const PyProject& p) { return p.handle->marker; }, "Its ``.gpr`` file.")
      .def_prop_ro("read_only", [](const PyProject& p) { return !p.handle->read_only_reason.empty(); }, "Whether its programs can only be read.")
      .def_prop_ro(
          "read_only_reason",
          [](const PyProject& p) -> std::optional<std::string> { return p.handle->read_only_reason.empty() ? std::nullopt : std::optional(p.handle->read_only_reason); },
          "Why it can only be read (Ghidra has it open, say), or None.")
      .def_prop_ro("programs", [](const PyProject& p) { return PyProgramSet{p.handle}; }, "Its programs, by project path: ``proj.programs[\"/folder/name\"]``.")
      .def_prop_ro("closed", [](const PyProject& p) { return p.handle->closed(); }, "Whether it has been closed.")
      .def("close", [](PyProject& p) { p.handle->close(); }, "Closes the project and the programs opened from it, and gives up its lock.")
      .def("__enter__", [](nb::handle self) { return nb::borrow(self); })
      .def("__exit__",
           [](PyProject& p, nb::handle, nb::handle, nb::handle) {
             p.handle->close();
             return false;
           },
           nb::arg("type").none(), nb::arg("value").none(), nb::arg("traceback").none())
      .def("__repr__", [](const PyProject& p) { return "<Project " + p.handle->name + (p.handle->closed() ? " (closed)>" : ">"); });

  nb::class_<PyProgramSet>(m, "ProgramSet",
                           "A project's programs, by their paths in the project.\n\n"
                           "    >>> list(proj.programs)\n"
                           "    ['/router/httpd', '/router/libc.so.6']\n"
                           "    >>> p = proj.programs[\"/router/httpd\"]")
      .def("__len__", [](const PyProgramSet& s) { return unwrap(program_paths(*s.handle)).size(); })
      .def("__iter__", [](const PyProgramSet& s) { return nb::iter(nb::cast(unwrap(program_paths(*s.handle)))); })
      .def("keys", [](const PyProgramSet& s) { return unwrap(program_paths(*s.handle)); }, "The programs' paths, sorted.")
      .def("__contains__",
           [](const PyProgramSet& s, const std::string& path) {
             const std::string wanted = path.starts_with('/') ? path : "/" + path;
             for (const std::string& p : unwrap(program_paths(*s.handle))) {
               if (p == wanted) return true;
             }
             return false;
           })
      .def(
          "__getitem__", [](const PyProgramSet& s, const std::string& path) { return PyProgram{unwrap(open_program(s.handle, path))}; }, nb::arg("path"),
          "Opens the program at a project path, or gives the one already open.");

  m.def(
      "load",
      [](const std::filesystem::path& path, const std::optional<std::string>& language, const std::optional<std::string>& compiler,
         const std::optional<std::string>& loader, const std::optional<std::uint64_t>& base, const std::optional<std::string>& name, nb::handle options) {
        LoadRequest request;
        request.file = expanded(path);
        request.language = language.value_or("");
        request.compiler = compiler.value_or("");
        request.loader = loader.value_or("");
        request.name = name.value_or("");
        request.base = base;
        if (!options.is_none()) {
          // A loader's options by their names, each as its text: True and False as Ghidra writes them.
          for (auto [key, value] : nb::cast<nb::dict>(options)) {
            std::string text;
            if (nb::isinstance<nb::bool_>(value)) {
              text = nb::cast<bool>(value) ? "true" : "false";
            } else {
              text = nb::cast<std::string>(nb::str(value));
            }
            request.options.emplace_back(nb::cast<std::string>(nb::str(key)), std::move(text));
          }
        }
        return PyProgram{unwrap(load_file(request))};
      },
      nb::arg("path"), nb::kw_only(), nb::arg("language") = nb::none(), nb::arg("compiler") = nb::none(), nb::arg("loader") = nb::none(),
      nb::arg("base") = nb::none(), nb::arg("name") = nb::none(), nb::arg("options") = nb::none(),
      "A quick look at a file: imports it into a temporary project and gives the program,\n"
      "which a script can read, change and analyze as any other. When the program is closed\n"
      "(the end of its ``with``), the project goes, and what was changed in it with it.\n\n"
      "The file is imported as ``geryon-cli import`` imports it: by the first loader that\n"
      "takes it, in the language that loader finds. ``loader`` names another\n"
      "(``\"Raw Binary\"``); ``language`` and ``compiler`` say what the bytes are where the\n"
      "file doesn't (``\"ARM:LE:32:v7\"``, ``\"default\"``); ``base`` is where it's loaded;\n"
      "``options`` are the loader's own, by the names its import dialog shows; ``name`` is\n"
      "the program's in the project, the file's if not given.\n\n"
      "The projects are kept under the ``scripting.load.directory`` setting.\n\n"
      "    >>> with gy.load(\"./sample.bin\", language=\"ARM:LE:32:v7\", base=0x0800_0000) as p:\n"
      "    ...     p.analyze()\n"
      "    ...     print(len(p.functions))");

  m.def(
      "open_project",
      [](const std::filesystem::path& path, bool read_only) { return PyProject{unwrap(open_project(expanded(path), read_only))}; }, nb::arg("path"),
      nb::kw_only(), nb::arg("read_only") = false,
      "Opens a Ghidra project in place: its ``.gpr`` file, its ``.rep`` directory, or the\n"
      "path without either ending.\n\n"
      "The project is opened for writing, under Ghidra's own lock, where it can be. If\n"
      "Ghidra has it open it is opened to read instead, and ``read_only_reason`` says why.\n"
      "``read_only=True`` asks for that and takes no lock.\n\n"
      "    >>> with gy.open_project(\"~/re/Firmware.gpr\") as proj:\n"
      "    ...     p = proj.programs[\"/router/httpd\"]\n"
      "    ...     print(p.name, p.language, len(p.functions))");
}

}  // namespace geryon::script::detail
