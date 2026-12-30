// gy.Symbol and a program's symbols.

#include <algorithm>
#include <optional>
#include <string>

#include <nanobind/stl/optional.h>
#include <nanobind/stl/string.h>
#include <nanobind/stl/vector.h>

#include "bindings.hh"
#include "errors.hh"
#include "geryon/program/symbols.hh"

namespace geryon::script::detail {

namespace {

[[nodiscard]] const program::Symbol& symbol_of(const PySymbol& s) {
  const program::Symbol* symbol = s.view->live().symbols().find(s.id);
  if (symbol == nullptr) raise_error("NotFound", "the symbol is gone");
  return *symbol;
}

/// The symbols of a name or full name (a full name's first), by address then id.
[[nodiscard]] std::vector<std::int64_t> ids_named(const ViewPtr& view, const std::string& name) {
  const program::SymbolTable& symbols = view->live().symbols();
  const ProgramView::Names& names = view->names();
  std::vector<std::int64_t> ids;
  for (const auto* index : {&names.symbol_paths, &names.symbols}) {
    const auto [first, last] = index->equal_range(name);
    for (auto it = first; it != last; ++it) {
      if (symbols.find(it->second) != nullptr) ids.push_back(it->second);
    }
    if (!ids.empty()) break;
  }
  std::ranges::sort(ids, [&](std::int64_t a, std::int64_t b) {
    const program::Symbol& sa = *symbols.find(a);
    const program::Symbol& sb = *symbols.find(b);
    if (sa.address.valid() != sb.address.valid()) return sa.address.valid();
    if (sa.address.valid() && !(sa.address == sb.address)) return sa.address < sb.address;
    return a < b;
  });
  ids.erase(std::unique(ids.begin(), ids.end()), ids.end());
  return ids;
}

/// Whether a symbol is a namespace of its own kind: a namespace, a class or a library.
[[nodiscard]] bool is_namespace(const program::SymbolTable& symbols, const program::Symbol& s) {
  return s.type == symbols.namespace_type || s.type == symbols.class_type || s.type == symbols.library_type;
}

/// The namespaces and classes, by their full names.
[[nodiscard]] std::optional<std::int64_t> namespace_named(const ViewPtr& view, const std::string& path) {
  const program::SymbolTable& symbols = view->live().symbols();
  for (const program::Symbol& s : symbols.all()) {
    if ((s.type == symbols.namespace_type || s.type == symbols.class_type) && symbols.path(s) == path) return s.id;
  }
  return std::nullopt;
}

/// The fields a symbol op finds a symbol at an address by.
[[nodiscard]] changeset::Value::Object found_by(const PySymbol& s, const program::Symbol& symbol) {
  return {{"address", address_field(symbol.address)}, {"name", text_field(s.view->live().symbols().name(symbol))}};
}

[[nodiscard]] std::optional<std::int64_t> id_named(const ViewPtr& view, const std::string& name) {
  const std::vector<std::int64_t> ids = ids_named(view, name);
  if (ids.empty()) return std::nullopt;
  if (ids.size() == 1) return ids.front();
  raise_error("Conflict", std::to_string(ids.size()) + " symbols are named " + name + ": give its full name, or take them all with symbols.named()");
}

}  // namespace

std::string namespace_path(const ViewPtr& view, nb::handle value) {
  if (value.is_none()) return {};
  if (nb::isinstance<PySymbol>(value)) {
    const PySymbol& ns = nb::cast<const PySymbol&>(value);
    if (ns.view != view) throw nb::value_error("the namespace is another program's");
    return view->live().symbols().path(symbol_of(ns));
  }
  if (PyUnicode_Check(value.ptr())) return nb::cast<std::string>(value);
  throw nb::type_error("a namespace is given by its full name, as a Symbol, or as None for the global one");
}

void bind_symbols(nb::module_& m) {
  bind_id_iterator<PySymbol>(m, "_SymbolIterator");

  nb::class_<PySymbol>(m, "Symbol",
                       "A stored symbol: a label, a function's name, a namespace, a class, a library, a\n"
                       "parameter or a local variable.\n\n"
                       "    >>> s = p.symbols[\"main\"]\n"
                       "    >>> s.name, s.address, s.type, s.source\n"
                       "    ('main', Address('00401000'), 'Function', 'USER_DEFINED')")
      .def_prop_rw(
          "name", [](const PySymbol& s) { return s.view->live().symbols().name(symbol_of(s)); },
          [](PySymbol& s, const std::string& name) {
            const program::Symbol& symbol = symbol_of(s);
            if (!symbol.address.valid()) {
              (void)write(s.view, "namespace_rename", {{"path", text_field(s.view->live().symbols().path(symbol))}, {"new_name", text_field(name)}});
              return;
            }
            changeset::Value::Object fields = found_by(s, symbol);
            fields.emplace_back("new_name", text_field(name));
            (void)write(s.view, "rename", std::move(fields));
          },
          "Its name, without its namespace. Setting it renames the symbol.")
      .def_prop_ro("full_name", [](const PySymbol& s) { return s.view->live().symbols().path(symbol_of(s)); }, "Its name with its namespaces.")
      .def_prop_rw(
          "namespace",
          [](const PySymbol& s) {
            const program::SymbolTable& symbols = s.view->live().symbols();
            const program::Symbol* parent = symbols.find(symbols.parent_namespace(symbol_of(s)));
            return parent != nullptr ? symbols.path(*parent) : std::string();
          },
          [](PySymbol& s, nb::handle to) {
            const program::Symbol& symbol = symbol_of(s);
            const std::string path = namespace_path(s.view, to);
            if (!symbol.address.valid()) {
              (void)write(s.view, "namespace_move", {{"path", text_field(s.view->live().symbols().path(symbol))}, {"to", text_field(path)}});
              return;
            }
            changeset::Value::Object fields = found_by(s, symbol);
            fields.emplace_back("namespace", text_field(path));
            (void)write(s.view, "move", std::move(fields));
          },
          nb::for_setter(nb::arg("namespace").none()),
          "The full name of the namespace it is in; empty for the global one. Setting it moves the\n"
          "symbol there: to a namespace by its full name or its Symbol, or to the global one with\n"
          "None. ``p.namespaces.create`` makes one.")
      .def_prop_ro(
          "address",
          [](const PySymbol& s) -> std::optional<PyAddress> {
            const program::Symbol& symbol = symbol_of(s);
            return symbol.address.valid() ? std::optional(PyAddress{s.view, symbol.address}) : std::nullopt;
          },
          "Where it is, or None for a namespace, a class or a library.")
      .def_prop_ro("type", [](const PySymbol& s) { return s.view->live().symbols().type_name(symbol_of(s)); }, "What it is: ``'Label'``, ``'Function'``, ``'Namespace'``, ``'Class'``, ``'Library'``, ``'Parameter'`` …")
      .def_prop_rw(
          "source", [](const PySymbol& s) { return s.view->live().symbols().source_name(symbol_of(s).source); },
          [](PySymbol& s, const std::string& source) {
            const program::Symbol& symbol = symbol_of(s);
            if (!symbol.address.valid()) throw nb::value_error("a namespace's source is what it was made with");
            changeset::Value::Object fields = found_by(s, symbol);
            fields.emplace_back("namespace_id", changeset::Value::integer(symbol.parent));
            fields.emplace_back("source", source_field(source));
            (void)write(s.view, "symbol_source", std::move(fields));
          },
          "Where its name came from: ``'USER_DEFINED'``, ``'IMPORTED'``, ``'ANALYSIS'``, ``'DEFAULT'`` …\n"
          "Setting it takes those, or ``\"user\"``, ``\"imported\"``, ``\"analysis\"``, ``\"ai\"``, ``\"default\"``.")
      .def_prop_ro("is_primary", [](const PySymbol& s) { return s.view->live().symbols().primary(symbol_of(s)); }, "Whether it is the name its address goes by.")
      .def(
          "make_primary",
          [](PySymbol& s) {
            const program::Symbol& symbol = symbol_of(s);
            if (!symbol.address.valid()) throw nb::value_error("a namespace has no address to be the name of");
            const program::Address at = symbol.address;
            (void)write(s.view, "set_primary_label", found_by(s, symbol));
            // Over a function the function takes the name, and the label is no more: this is
            // the function's symbol from here on.
            if (s.view->live().symbols().find(s.id) == nullptr) {
              if (const program::Symbol* primary = s.view->live().primary_symbol(at)) s.id = primary->id;
            }
          },
          "Makes it the name its address goes by, as Set Primary Label does. Over a function the\n"
          "function takes the name and its namespace, and this is the function's symbol afterwards.")
      .def_prop_ro("is_pinned", [](const PySymbol& s) { return symbol_of(s).pinned; }, "Whether it stays at its address when the image base or its block moves.")
      .def_prop_ro(
          "children",
          [](const PySymbol& s) {
            const program::SymbolTable& symbols = s.view->live().symbols();
            std::vector<PySymbol> out;
            for (const program::Symbol& child : symbols.all()) {
              if (symbols.parent_namespace(child) == s.id) out.push_back({s.view, child.id});
            }
            return out;
          },
          "The symbols directly in it, for a namespace, a class, a library or a function.")
      .def(
          "delete",
          [](PySymbol& s) {
            const program::Symbol& symbol = symbol_of(s);
            if (!symbol.address.valid()) {
              (void)write(s.view, "namespace_delete", {{"path", text_field(s.view->live().symbols().path(symbol))}});
              return;
            }
            (void)write(s.view, "delete", found_by(s, symbol));
          },
          "Removes the symbol. A function's goes back to its default name; a namespace goes with\n"
          "what is in it.")
      .def_prop_ro("is_external", [](const PySymbol& s) { return s.view->live().symbols().external(symbol_of(s)); }, "Whether it names something in another program.")
      .def("__eq__",
           [](const PySymbol& s, nb::handle other) -> nb::object {
             if (!nb::isinstance<PySymbol>(other)) return nb::borrow(Py_NotImplemented);
             const PySymbol& o = nb::cast<const PySymbol&>(other);
             return nb::bool_(s.view == o.view && s.id == o.id);
           }, nb::arg("other").none())
      .def("__hash__", [](const PySymbol& s) -> Py_hash_t { return PyObject_Hash(nb::make_tuple(reinterpret_cast<std::uintptr_t>(s.view.get()), s.id).ptr()); })
      .def("__repr__", [](const PySymbol& s) {
        const program::Symbol* symbol = s.view->closed() ? nullptr : s.view->model->symbols().find(s.id);
        if (symbol == nullptr) return std::string("<Symbol (gone)>");
        const program::SymbolTable& symbols = s.view->model->symbols();
        return "<Symbol " + symbols.path(*symbol) + (symbol->address.valid() ? " @ " + address_text(symbol->address) : std::string()) + " (" + symbols.type_name(*symbol) + ")>";
      });

  nb::class_<PySymbolSet>(m, "SymbolSet",
                          "A program's stored symbols. Names Ghidra makes up as it shows an address\n"
                          "(``LAB_00401010``, ``DAT_00404000``) aren't stored, and aren't here.\n\n"
                          "    >>> p.symbols[\"main\"]\n"
                          "    >>> p.symbols.at(0x401000)        # every symbol there, the primary one first\n"
                          "    >>> [s.name for s in p.symbols if s.type == \"Label\"]")
      .def("__len__", [](const PySymbolSet& s) { return s.view->live().symbols().all().size(); })
      .def("__iter__",
           [](const PySymbolSet& s) {
             IdIterator<PySymbol> it{s.view, {}, 0};
             const auto& all = s.view->live().symbols().all();
             it.ids.reserve(all.size());
             for (const program::Symbol& symbol : all) it.ids.push_back(symbol.id);
             return it;
           })
      .def(
          "__getitem__",
          [](const PySymbolSet& s, const std::string& name) {
            const auto id = id_named(s.view, name);
            if (!id) raise_error("NotFound", "no symbol is named " + name);
            return PySymbol{s.view, *id};
          },
          nb::arg("name"), "The symbol of a name or full name. Raises :class:`NotFound` for none, and :class:`Conflict` for several.")
      .def(
          "get",
          [](const PySymbolSet& s, const std::string& name, nb::object otherwise) -> nb::object {
            const auto id = id_named(s.view, name);
            return id ? nb::cast(PySymbol{s.view, *id}) : otherwise;
          },
          nb::arg("name"), nb::arg("default") = nb::none(), "As ``symbols[name]``, with ``default`` where there is no such symbol.")
      .def(
          "named",
          [](const PySymbolSet& s, const std::string& name) {
            std::vector<PySymbol> out;
            for (std::int64_t id : ids_named(s.view, name)) out.push_back({s.view, id});
            return out;
          },
          nb::arg("name"), "Every symbol of a name or full name, by address.")
      .def(
          "where",
          [](const PySymbolSet& s, nb::handle name, const std::optional<std::string>& type, nb::handle ns, const std::optional<std::string>& source,
             const std::optional<bool>& primary, nb::handle within) {
            const program::SymbolTable& symbols = s.view->live().symbols();
            const TextFilter named(name, "name");
            const TextFilter in_namespace = nb::isinstance<PySymbol>(ns) ? TextFilter::exactly(namespace_path(s.view, ns)) : TextFilter(ns, "namespace");
            const auto lower = [](std::string text) {
              for (char& c : text) c = static_cast<char>(c >= 'A' && c <= 'Z' ? c - 'A' + 'a' : c);
              return text;
            };
            const std::optional<std::string> of_type = type ? std::optional(lower(*type)) : std::nullopt;
            const std::optional<std::string> from = source ? std::optional(source_name_of(*source)) : std::nullopt;
            const std::optional<program::AddressSet> inside = addresses_within(s.view, within);
            IdIterator<PySymbol> it{s.view, {}, 0};
            for (const program::Symbol& symbol : symbols.all()) {
              if (inside && (!symbol.address.valid() || !inside->contains(symbol.address))) continue;
              if (of_type && lower(symbols.type_name(symbol)) != *of_type) continue;
              if (from && symbols.source_name(symbol.source) != *from) continue;
              if (primary && symbols.primary(symbol) != *primary) continue;
              if (!named.all() && !named(symbols.name(symbol))) continue;
              if (!in_namespace.all()) {
                const program::Symbol* parent = symbols.find(symbols.parent_namespace(symbol));
                if (!in_namespace(parent != nullptr ? symbols.path(*parent) : std::string())) continue;
              }
              it.ids.push_back(symbol.id);
            }
            return it;
          },
          nb::kw_only(), nb::arg("name") = nb::none(), nb::arg("type") = nb::none(), nb::arg("namespace") = nb::none(), nb::arg("source") = nb::none(),
          nb::arg("primary") = nb::none(), nb::arg("within") = nb::none(),
          "The symbols that are all of what is asked, in the set's own order:\n"
          "``p.symbols.where(type=\"Label\", source=\"user\")``. What isn't given isn't asked.\n\n"
          "- ``name``: a glob over the name (``*`` any run of characters, ``?`` any one), or a\n"
          "  compiled ``re`` pattern, which is searched for in it.\n"
          "- ``type``: what it is, as ``Symbol.type`` says it, in any case: ``\"Label\"``,\n"
          "  ``\"Function\"``, ``\"Namespace\"`` …\n"
          "- ``namespace``: a glob or a pattern over the full name of the namespace it is in\n"
          "  (``\"\"`` is the global one), or a namespace's Symbol for that namespace alone.\n"
          "- ``source``: where its name came from: ``\"user\"``, ``\"imported\"``, ``\"analysis\"``,\n"
          "  ``\"ai\"``, ``\"default\"``, or as ``Symbol.source`` says it.\n"
          "- ``primary``: whether it is the name its address goes by.\n"
          "- ``within``: it is at an address in an ``AddressSet``, an ``AddressRange``, a\n"
          "  ``MemoryBlock``, a ``Function``'s body, or between a pair of addresses,\n"
          "  ``(first, last)``.")
      .def("__contains__",
           [](const PySymbolSet& s, nb::handle value) {
             if (nb::isinstance<PySymbol>(value)) {
               const PySymbol& symbol = nb::cast<const PySymbol&>(value);
               return symbol.view == s.view && s.view->live().symbols().find(symbol.id) != nullptr;
             }
             if (PyUnicode_Check(value.ptr())) return !ids_named(s.view, nb::cast<std::string>(value)).empty();
             return false;
           }, nb::arg("other").none())
      .def(
          "create",
          [](const PySymbolSet& s, nb::handle address, const std::string& name, nb::handle ns, bool pinned, const std::optional<std::string>& source) {
            changeset::Value::Object fields{{"address", address_field(to_address(s.view, address))}, {"name", text_field(name)}};
            if (const std::string path = namespace_path(s.view, ns); !path.empty()) fields.emplace_back("namespace", text_field(path));
            if (pinned) fields.emplace_back("pinned", changeset::Value::boolean(true));
            if (source) fields.emplace_back("source", source_field(*source));
            const changeset::Value made = write(s.view, "create_label", std::move(fields));
            const auto id = made.as_int();
            if (!id) raise_error("Error", "the label was made, and its symbol can't be told");
            return PySymbol{s.view, *id};
          },
          nb::arg("address").none(), nb::arg("name"), nb::arg("namespace") = nb::none(), nb::kw_only(), nb::arg("pinned") = false, nb::arg("source") = nb::none(),
          "Adds a label at an address, in a namespace (its full name or its Symbol) if one is\n"
          "given: ``p.symbols.create(0x404000, \"config\")``. ``pinned`` keeps it at its address\n"
          "when the image base or its block moves; ``source`` says who it is from, a user if not\n"
          "given.")
      .def(
          "at",
          [](const PySymbolSet& s, nb::handle address) {
            const listing::ListingModel& model = s.view->live();
            std::vector<PySymbol> out;
            const auto& by_address = model.symbols_by_address();
            if (const auto it = by_address.find(to_address(s.view, address)); it != by_address.end()) {
              for (const program::Symbol* symbol : it->second) out.push_back({s.view, symbol->id});
              std::ranges::stable_partition(out, [&](const PySymbol& symbol) { return model.symbols().primary(*model.symbols().find(symbol.id)); });
            }
            return out;
          },
          nb::arg("address").none(), "The symbols stored at an address, the primary one first.");

  nb::class_<PyNamespaceSet>(m, "NamespaceSet",
                             "A program's namespaces and classes, each a :class:`Symbol`, by their full names.\n\n"
                             "    >>> ns = p.namespaces.create(\"net::http\")\n"
                             "    >>> p.symbols[\"parse_header\"].namespace = ns\n"
                             "    >>> [s.full_name for s in p.namespaces]")
      .def("__len__",
           [](const PyNamespaceSet& n) {
             const program::SymbolTable& symbols = n.view->live().symbols();
             return std::ranges::count_if(symbols.all(), [&](const program::Symbol& s) { return s.type == symbols.namespace_type || s.type == symbols.class_type; });
           })
      .def("__iter__",
           [](const PyNamespaceSet& n) {
             const program::SymbolTable& symbols = n.view->live().symbols();
             IdIterator<PySymbol> it{n.view, {}, 0};
             for (const program::Symbol& s : symbols.all()) {
               if (s.type == symbols.namespace_type || s.type == symbols.class_type) it.ids.push_back(s.id);
             }
             return it;
           })
      .def(
          "__getitem__",
          [](const PyNamespaceSet& n, const std::string& path) {
            const auto id = namespace_named(n.view, path);
            if (!id) raise_error("NotFound", "no namespace is named " + path);
            return PySymbol{n.view, *id};
          },
          nb::arg("name"), "The namespace or class of a full name. Raises :class:`NotFound` for none.")
      .def(
          "get",
          [](const PyNamespaceSet& n, const std::string& path, nb::object otherwise) -> nb::object {
            const auto id = namespace_named(n.view, path);
            return id ? nb::cast(PySymbol{n.view, *id}) : otherwise;
          },
          nb::arg("name"), nb::arg("default") = nb::none(), "As ``namespaces[name]``, with ``default`` where there is none.")
      .def("__contains__",
           [](const PyNamespaceSet& n, nb::handle value) {
             if (nb::isinstance<PySymbol>(value)) {
               const PySymbol& symbol = nb::cast<const PySymbol&>(value);
               const program::SymbolTable& symbols = n.view->live().symbols();
               const program::Symbol* found = symbol.view == n.view ? symbols.find(symbol.id) : nullptr;
               return found != nullptr && is_namespace(symbols, *found);
             }
             return PyUnicode_Check(value.ptr()) && namespace_named(n.view, nb::cast<std::string>(value)).has_value();
           }, nb::arg("other").none())
      .def(
          "create",
          [](const PyNamespaceSet& n, const std::string& path, const std::optional<std::string>& source) {
            if (path.empty()) throw nb::value_error("a namespace needs a name");
            // Each part of the path that isn't there yet is made, outermost first.
            std::optional<std::int64_t> made;
            for (std::size_t from = 0; from < path.size();) {
              const std::size_t next = path.find("::", from);
              const std::string so_far = path.substr(0, next), name = path.substr(from, next == std::string::npos ? next : next - from);
              from = next == std::string::npos ? path.size() : next + 2;
              made = namespace_named(n.view, so_far);
              if (made) continue;
              changeset::Value::Object fields{{"name", text_field(name)}};
              if (so_far.size() > name.size()) fields.emplace_back("parent", text_field(so_far.substr(0, so_far.size() - name.size() - 2)));
              if (source) fields.emplace_back("source", source_field(*source));
              made = write(n.view, "create_namespace", std::move(fields)).as_int();
              if (!made) raise_error("Error", "the namespace was made, and its symbol can't be told");
            }
            return PySymbol{n.view, *made};
          },
          nb::arg("name"), nb::kw_only(), nb::arg("source") = nb::none(),
          "Makes a namespace by its full name, and those it is in that aren't there yet:\n"
          "``p.namespaces.create(\"net::http\")``. One that is there already is given as it is.");
}

}  // namespace geryon::script::detail
