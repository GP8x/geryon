// What a program takes from other programs: the libraries it names, and the locations in them
// its references go to (gy.Library, gy.ExternalLocation, p.externals).

#include <algorithm>
#include <optional>
#include <string>
#include <vector>

#include <nanobind/stl/optional.h>
#include <nanobind/stl/string.h>
#include <nanobind/stl/vector.h>

#include "bindings.hh"
#include "errors.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/symbols.hh"

namespace geryon::script::detail {

namespace {

[[nodiscard]] const program::Symbol& library_of(const PyLibrary& l) {
  const program::SymbolTable& symbols = l.view->live().symbols();
  const program::Symbol* symbol = symbols.find(l.id);
  if (symbol == nullptr || symbol->type != symbols.library_type) raise_error("NotFound", "the library is gone");
  return *symbol;
}

[[nodiscard]] bool is_location(const program::Symbol& s) { return s.address.valid() && s.address.space->type == program::SpaceType::External; }

[[nodiscard]] const program::Symbol& location_of(const PyExternal& e) {
  const program::Symbol* symbol = e.view->live().symbols().find(e.id);
  if (symbol == nullptr || !is_location(*symbol)) raise_error("NotFound", "the external location is gone");
  return *symbol;
}

/// The library a location is in, through whatever namespaces it has there.
[[nodiscard]] std::optional<std::int64_t> library_id(const program::SymbolTable& symbols, const program::Symbol& location) {
  const program::Symbol* at = &location;
  for (int depth = 0; at != nullptr && depth < 64; ++depth) {
    if (at->type == symbols.library_type) return at->id;
    at = symbols.find(symbols.parent_namespace(*at));
  }
  return std::nullopt;
}

/// The locations, in the order of their EXTERNAL addresses: the order they were made in.
[[nodiscard]] std::vector<std::int64_t> location_ids(const ViewPtr& view, std::optional<std::int64_t> library = std::nullopt) {
  const program::SymbolTable& symbols = view->live().symbols();
  std::vector<const program::Symbol*> found;
  for (const program::Symbol& s : symbols.all()) {
    if (is_location(s) && (!library || library_id(symbols, s) == library)) found.push_back(&s);
  }
  std::ranges::stable_sort(found, [](const program::Symbol* a, const program::Symbol* b) { return a->address < b->address; });
  std::vector<std::int64_t> ids;
  for (const program::Symbol* s : found) ids.push_back(s->id);
  return ids;
}

/// The location an op made or found, by the EXTERNAL address it gave.
[[nodiscard]] PyExternal location_at(const ViewPtr& view, const changeset::Value& made, const char* what) {
  if (made.as_text() != nullptr) {
    for (const program::Symbol& s : view->live().symbols().all()) {
      if (is_location(s) && s.address.str() == *made.as_text()) return {view, s.id};
    }
  }
  raise_error("Error", std::string(what) + " was made, and its location can't be told");
}

[[nodiscard]] std::optional<std::int64_t> library_named(const ViewPtr& view, const std::string& name) {
  const program::SymbolTable& symbols = view->live().symbols();
  for (const program::Symbol& s : symbols.all()) {
    if (s.type == symbols.library_type && symbols.name(s) == name) return s.id;
  }
  return std::nullopt;
}

}  // namespace

void bind_externals(nb::module_& m) {
  bind_id_iterator<PyExternal>(m, "_ExternalIterator");

  nb::class_<PyLibrary>(m, "Library",
                        "A library the program names: another program its external locations are in.\n\n"
                        "    >>> for lib in p.externals.libraries:\n"
                        "    ...     print(lib.name, lib.path, len(lib.locations))")
      .def_prop_ro("name", [](const PyLibrary& l) { return l.view->live().symbols().name(library_of(l)); }, "Its name: ``'libc.so.6'``, ``'KERNEL32.DLL'``.")
      .def_prop_rw(
          "path", [](const PyLibrary& l) -> std::optional<std::string> { return library_of(l).library_path; },
          [](PyLibrary& l, const std::optional<std::string>& path) {
            changeset::Value::Object fields{{"name", text_field(l.view->live().symbols().name(library_of(l)))}};
            if (path) fields.emplace_back("path", text_field(*path));
            (void)write(l.view, "external_library", std::move(fields));
          },
          nb::for_setter(nb::arg("path").none()),
          "The project path of the program that is this library (``'/libs/libc.so.6'``), or None\n"
          "while it isn't linked to one. Setting it links it, or with None unlinks it.")
      .def_prop_ro(
          "locations",
          [](const PyLibrary& l) {
            (void)library_of(l);
            std::vector<PyExternal> out;
            for (std::int64_t id : location_ids(l.view, l.id)) out.push_back({l.view, id});
            return out;
          },
          "The external locations in it.")
      .def_prop_ro("symbol", [](const PyLibrary& l) { return PySymbol{l.view, library_of(l).id}; }, "Its symbol, which is a namespace of the program.")
      .def("__eq__",
           [](const PyLibrary& l, nb::handle other) -> nb::object {
             if (!nb::isinstance<PyLibrary>(other)) return nb::borrow(Py_NotImplemented);
             const PyLibrary& o = nb::cast<const PyLibrary&>(other);
             return nb::bool_(l.view == o.view && l.id == o.id);
           },
           nb::arg("other").none())
      .def("__hash__", [](const PyLibrary& l) -> Py_hash_t { return PyObject_Hash(nb::make_tuple(reinterpret_cast<std::uintptr_t>(l.view.get()), l.id).ptr()); })
      .def("__repr__", [](const PyLibrary& l) {
        const program::SymbolTable* symbols = l.view->closed() ? nullptr : &l.view->model->symbols();
        const program::Symbol* symbol = symbols != nullptr ? symbols->find(l.id) : nullptr;
        return symbol != nullptr ? "<Library " + symbols->name(*symbol) + ">" : std::string("<Library (gone)>");
      });

  nb::class_<PyExternal>(m, "ExternalLocation",
                         "Somewhere in a library that the program refers to: a function or a label there.\n"
                         "It is address-like, as its address in the program's EXTERNAL space.\n\n"
                         "    >>> for loc in p.externals:\n"
                         "    ...     print(loc.library.name, loc.label, len(loc.refs))")
      .def_prop_ro("label", [](const PyExternal& e) { return e.view->live().symbols().name(location_of(e)); }, "Its name.")
      .def_prop_ro("full_name", [](const PyExternal& e) { return e.view->live().symbols().path(location_of(e)); }, "Its name with its library: ``'libc.so.6::puts'``.")
      .def_prop_ro(
          "library",
          [](const PyExternal& e) -> std::optional<PyLibrary> {
            const auto id = library_id(e.view->live().symbols(), location_of(e));
            return id ? std::optional(PyLibrary{e.view, *id}) : std::nullopt;
          },
          "The library it is in.")
      .def_prop_ro("address", [](const PyExternal& e) { return PyAddress{e.view, location_of(e).address}; }, "Its address in the program's EXTERNAL space, which references to it go to.")
      .def_prop_ro(
          "linkage",
          [](const PyExternal& e) {
            nb::list out;
            for (const listing::ListingModel::Linkage& l : e.view->live().external_linkage(location_of(e).address)) {
              out.append(nb::make_tuple(PyAddress{e.view, l.address}, nb::str(l.kind.c_str())));
            }
            return out;
          },
          "Its linkage in this program, as following it goes: each ``(address, kind)``, kind\n"
          "``\"pointer\"`` (data pointing to it) or ``\"thunk\"`` (a thunk of its function).")
      .def(
          "resolve",
          [](const PyExternal& e) -> nb::object {
            const auto target = e.view->live().external_target(location_of(e).address);
            if (!target || !target->program) return nb::none();
            return nb::make_tuple(nb::str(target->program->c_str()), target->address ? nb::object(nb::str(target->address->c_str())) : nb::none(), nb::str(target->name.c_str()));
          },
          "Where it is in its library's program: ``(program path, address there or None, name)``; None\n"
          "where its library isn't linked to a program of the project (Load Libraries links it).")
      .def_prop_ro("library_address", [](const PyExternal& e) -> std::optional<std::string> { return location_of(e).ext_program_address; },
                   "Where it is in the library, as that program writes the address, or None if that isn't known.")
      .def_prop_ro("original_name", [](const PyExternal& e) -> std::optional<std::string> { return location_of(e).ext_original_name; },
                   "The name it was imported by, where it has been renamed since (a mangled name, say), or None.")
      .def_prop_ro("symbol", [](const PyExternal& e) { return PySymbol{e.view, location_of(e).id}; }, "Its symbol.")
      .def_prop_ro("is_function", [](const PyExternal& e) { return e.view->live().functions().find(location_of(e).id) != nullptr; }, "Whether it is a function.")
      .def_prop_ro(
          "function",
          [](const PyExternal& e) -> std::optional<PyFunction> {
            const std::int64_t id = location_of(e).id;
            return e.view->live().functions().find(id) != nullptr ? std::optional(PyFunction{e.view, id}) : std::nullopt;
          },
          "The external function it is, or None for a label.")
      .def(
          "create_function",
          [](PyExternal& e) {
            // The function may be a symbol of its own, at the same EXTERNAL address.
            const program::Address at = location_of(e).address;
            if (e.view->live().functions().find(e.id) == nullptr) (void)write(e.view, "external_location_function", {{"address", address_field(at)}});
            for (const program::Symbol& s : e.view->live().symbols().all()) {
              if (is_location(s) && s.address == at && e.view->live().functions().find(s.id) != nullptr) {
                e.id = s.id;
                return PyFunction{e.view, s.id};
              }
            }
            raise_error("Error", "the function was made, and can't be found");
          },
          "Makes it a function, which can then be given a signature, and gives the function.")
      .def_prop_ro("refs", [](const PyExternal& e) { return references_to(e.view, location_of(e).address); }, "The references to it.")
      .def("__eq__",
           [](const PyExternal& e, nb::handle other) -> nb::object {
             if (!nb::isinstance<PyExternal>(other)) return nb::borrow(Py_NotImplemented);
             const PyExternal& o = nb::cast<const PyExternal&>(other);
             return nb::bool_(e.view == o.view && e.id == o.id);
           },
           nb::arg("other").none())
      .def("__hash__", [](const PyExternal& e) -> Py_hash_t { return PyObject_Hash(nb::make_tuple(reinterpret_cast<std::uintptr_t>(e.view.get()), e.id).ptr()); })
      .def("__repr__", [](const PyExternal& e) {
        const program::SymbolTable* symbols = e.view->closed() ? nullptr : &e.view->model->symbols();
        const program::Symbol* symbol = symbols != nullptr ? symbols->find(e.id) : nullptr;
        return symbol != nullptr ? "<ExternalLocation " + symbols->path(*symbol) + ">" : std::string("<ExternalLocation (gone)>");
      });

  nb::class_<PyExternalSet>(m, "ExternalSet",
                            "What the program takes from other programs: its external locations, and the\n"
                            "libraries they are in.\n\n"
                            "    >>> p.externals.libraries\n"
                            "    >>> puts = p.externals[\"libc.so.6::puts\"]\n"
                            "    >>> [ref.from_ for ref in puts.refs]")
      .def("__len__", [](const PyExternalSet& s) { return location_ids(s.view).size(); })
      .def("__iter__", [](const PyExternalSet& s) { return IdIterator<PyExternal>{s.view, location_ids(s.view), 0}; })
      .def(
          "__getitem__",
          [](const PyExternalSet& s, const std::string& name) {
            const program::SymbolTable& symbols = s.view->live().symbols();
            std::optional<std::int64_t> found;
            int count = 0;
            for (std::int64_t id : location_ids(s.view)) {
              const program::Symbol& symbol = *symbols.find(id);
              if (symbols.path(symbol) == name || symbols.name(symbol) == name) {
                // A function's location and its label are one thing under two symbols at most.
                if (found && symbols.find(*found)->address == symbol.address) continue;
                found = id;
                ++count;
              }
            }
            if (!found) raise_error("NotFound", "no external location is named " + name);
            if (count > 1) raise_error("Conflict", std::to_string(count) + " external locations are named " + name + ": give it with its library, as \"library::name\"");
            return PyExternal{s.view, *found};
          },
          nb::arg("name"), "The location of a name, or of a name with its library (``\"libc.so.6::puts\"``).")
      .def("__contains__",
           [](const PyExternalSet& s, nb::handle value) {
             if (nb::isinstance<PyExternal>(value)) {
               const PyExternal& e = nb::cast<const PyExternal&>(value);
               const program::Symbol* symbol = e.view == s.view ? s.view->live().symbols().find(e.id) : nullptr;
               return symbol != nullptr && is_location(*symbol);
             }
             if (!PyUnicode_Check(value.ptr())) return false;
             const std::string name = nb::cast<std::string>(value);
             const program::SymbolTable& symbols = s.view->live().symbols();
             return std::ranges::any_of(location_ids(s.view), [&](std::int64_t id) {
               const program::Symbol& symbol = *symbols.find(id);
               return symbols.path(symbol) == name || symbols.name(symbol) == name;
             });
           },
           nb::arg("other").none())
      .def_prop_ro(
          "libraries",
          [](const PyExternalSet& s) {
            const program::SymbolTable& symbols = s.view->live().symbols();
            std::vector<PyLibrary> out;
            for (const program::Symbol& symbol : symbols.all()) {
              if (symbol.type == symbols.library_type) out.push_back({s.view, symbol.id});
            }
            return out;
          },
          "The libraries the program names.")
      .def(
          "add_library",
          [](const PyExternalSet& s, const std::string& name, const std::optional<std::string>& path) {
            changeset::Value::Object fields{{"name", text_field(name)}};
            if (path) fields.emplace_back("path", text_field(*path));
            const changeset::Value made = write(s.view, "external_library", std::move(fields));
            const auto id = made.as_int() ? made.as_int() : library_named(s.view, name);
            if (!id) raise_error("Error", "the library was made, and can't be found");
            return PyLibrary{s.view, *id};
          },
          nb::arg("name"), nb::kw_only(), nb::arg("path") = nb::none(),
          "Names a library the program needs, or gives the one of that name; ``path`` links it to\n"
          "a program of the project.")
      .def(
          "add",
          [](const PyExternalSet& s, const std::string& library, const std::string& label, nb::handle address) {
            changeset::Value::Object fields{{"library", text_field(library)}, {"label", text_field(label)}};
            if (!address.is_none()) fields.emplace_back("address", address_field(to_address(s.view, address)));
            return location_at(s.view, write(s.view, "external_location", std::move(fields)), "the location");
          },
          nb::arg("library"), nb::arg("label"), nb::kw_only(), nb::arg("address") = nb::none(),
          "Finds or adds a library's location of a name, the library made if it isn't there:\n"
          "``p.externals.add(\"libc.so.6\", \"puts\")``. ``address`` is where it is in the library,\n"
          "if known.")
      .def(
          "add_function",
          [](const PyExternalSet& s, const std::string& name) { return location_at(s.view, write(s.view, "external_function", {{"name", text_field(name)}}), "the function"); },
          nb::arg("name"), "Adds an external function whose library isn't known (it goes in ``<EXTERNAL>``), and gives its location.");
}

}  // namespace geryon::script::detail
