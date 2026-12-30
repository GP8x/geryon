// How a program is laid out and what is kept beside it: its program trees (p.trees), its stored
// options (p.options) and its source files with the lines its addresses came from
// (p.source_files).

#include <algorithm>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iterator>
#include <optional>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include <nanobind/stl/optional.h>
#include <nanobind/stl/pair.h>
#include <nanobind/stl/string.h>
#include <nanobind/stl/variant.h>
#include <nanobind/stl/vector.h>

#include "bindings.hh"
#include "errors.hh"
#include "geryon/changeset/organize.hh"
#include "geryon/compat/compat.hh"
#include "geryon/listing/model.hh"

namespace geryon::script::detail {

namespace {

// --- program trees

struct PyTree {
  ViewPtr view;
  std::string name;
};
/// A fragment of a tree, found again by its tree and its path.
struct PyFragment {
  ViewPtr view;
  std::string tree, path;
};
/// A module (folder) of a tree, found again by its tree and its path ("/" for the root).
struct PyModule {
  ViewPtr view;
  std::string tree, path;
};

[[nodiscard]] const program::ProgramTree* tree_of(const ViewPtr& view, const std::string& name) {
  (void)view->live();
  for (const program::ProgramTree& t : view->trees()) {
    if (t.name == name) return &t;
  }
  return nullptr;
}

[[nodiscard]] const program::ProgramTree& need_tree(const ViewPtr& view, const std::string& name) {
  const program::ProgramTree* t = tree_of(view, name);
  if (t == nullptr) raise_error("NotFound", "the program has no tree called " + name);
  return *t;
}

[[nodiscard]] std::string group_name(const program::ProgramTree& t, std::int64_t group) {
  const auto& names = group < 0 ? t.fragments : t.modules;
  const auto it = names.find(group < 0 ? -group : group);
  return it != names.end() ? it->second : std::string();
}

[[nodiscard]] std::vector<std::int64_t> children_of(const program::ProgramTree& t, std::int64_t module) {
  const auto it = t.children.find(module);
  return it != t.children.end() ? it->second : std::vector<std::int64_t>{};
}

/// The group at a path ("/" is the root, 0), and the module it's under there; none if the path
/// leads nowhere.
struct Located {
  std::int64_t group = 0, parent = -1;
};
[[nodiscard]] std::optional<Located> locate(const program::ProgramTree& t, const std::string& path) {
  Located at;
  std::size_t from = 0;
  while (from < path.size()) {
    if (path[from] == '/') {
      ++from;
      continue;
    }
    const std::size_t to = path.find('/', from);
    const std::string part = path.substr(from, to == std::string::npos ? std::string::npos : to - from);
    if (at.group < 0) return std::nullopt;  // through a fragment
    const std::vector<std::int64_t> kids = children_of(t, at.group);
    const auto it = std::ranges::find_if(kids, [&](std::int64_t c) { return group_name(t, c) == part; });
    if (it == kids.end()) return std::nullopt;
    at.parent = at.group;
    at.group = *it;
    if (to == std::string::npos) break;
    from = to + 1;
  }
  return at;
}

[[nodiscard]] std::string child_path(const std::string& path, const std::string& name) { return (path == "/" ? path : path + "/") + name; }

/// Every fragment of a tree with its path, from the top down (as Program::tree_fragments).
[[nodiscard]] std::vector<program::TreeFragment> fragments_of(const ViewPtr& view, const std::string& tree) {
  std::vector<program::TreeFragment> out;
  const program::ProgramTree* t = tree_of(view, tree);
  if (t == nullptr) return out;
  std::function<void(std::int64_t, const std::string&, int)> walk = [&](std::int64_t module, const std::string& path, int depth) {
    if (depth > 256) return;
    for (const std::int64_t child : children_of(*t, module)) {
      if (child < 0) {
        const auto r = t->ranges.find(-child);
        out.push_back({t->name, child_path(path, group_name(*t, child)), r != t->ranges.end() ? r->second : std::vector<std::pair<program::Address, program::Address>>{}});
      } else {
        walk(child, child_path(path, group_name(*t, child)), depth + 1);
      }
    }
  };
  walk(0, "/", 0);
  return out;
}

[[nodiscard]] std::vector<std::string> tree_names(const ViewPtr& view) {
  (void)view->live();
  std::vector<std::string> names;
  for (const program::ProgramTree& t : view->trees()) names.push_back(t.name);
  std::ranges::sort(names);
  return names;
}

[[nodiscard]] program::TreeFragment fragment_of(const PyFragment& f) {
  const program::ProgramTree& t = need_tree(f.view, f.tree);
  const std::optional<Located> at = locate(t, f.path);
  if (!at || at->group >= 0) raise_error("NotFound", "the fragment " + f.path + " is gone from the tree " + f.tree);
  const auto r = t.ranges.find(-at->group);
  return {t.name, f.path, r != t.ranges.end() ? r->second : std::vector<std::pair<program::Address, program::Address>>{}};
}

[[nodiscard]] std::int64_t module_of(const PyModule& m) {
  const program::ProgramTree& t = need_tree(m.view, m.tree);
  const std::optional<Located> at = locate(t, m.path);
  if (!at || at->group < 0) raise_error("NotFound", "the module " + m.path + " is gone from the tree " + m.tree);
  return at->group;
}

[[nodiscard]] std::string last_part(const std::string& path) { return path.substr(path.rfind('/') + 1); }

[[nodiscard]] bool has_tree(const ViewPtr& view, const std::string& name) { return tree_of(view, name) != nullptr; }

void check_tree(const PyTree& t) {
  if (!has_tree(t.view, t.name)) raise_error("NotFound", "the program has no tree called " + t.name);
}

/// The fields of a tree op that names a group, a parent of it and its tree.
[[nodiscard]] changeset::Value::Object group_fields(const PyTree& t, const std::string& name, const char* parent_key, const std::optional<std::string>& parent) {
  changeset::Value::Object fields{{"name", text_field(name)}};
  if (parent) fields.emplace_back(parent_key, text_field(*parent));
  fields.emplace_back("tree", text_field(t.name));
  return fields;
}

/// A group's comment, or None.
[[nodiscard]] std::optional<std::string> comment_of(const ViewPtr& view, const std::string& tree, std::int64_t group) {
  const program::ProgramTree& t = need_tree(view, tree);
  const auto it = t.comments.find(group);
  return it != t.comments.end() ? std::optional(it->second) : std::nullopt;
}

void set_comment(const ViewPtr& view, const std::string& tree, const std::string& name, const std::optional<std::string>& comment) {
  changeset::Value::Object fields{{"name", text_field(name)}, {"tree", text_field(tree)}};
  if (comment) fields.emplace_back("comment", text_field(*comment));
  (void)write(view, "group_comment", std::move(fields));
}

/// A tree's child as the object it is: a Module or a Fragment.
[[nodiscard]] nb::object group_object(const ViewPtr& view, const std::string& tree, const std::string& path, std::int64_t group) {
  if (group < 0) return nb::cast(PyFragment{view, tree, path});
  return nb::cast(PyModule{view, tree, path});
}

/// The modules a group is under, each by a path to it (the first way down that finds it).
[[nodiscard]] std::vector<PyModule> parents_of(const ViewPtr& view, const std::string& tree, std::int64_t group) {
  const program::ProgramTree& t = need_tree(view, tree);
  std::vector<PyModule> out;
  std::set<std::int64_t> found;
  std::function<void(std::int64_t, const std::string&, int)> walk = [&](std::int64_t module, const std::string& path, int depth) {
    if (depth > 256) return;
    for (const std::int64_t child : children_of(t, module)) {
      if (child == group && found.insert(module).second) out.push_back({view, tree, path});
      if (child > 0) walk(child, child_path(path, group_name(t, child)), depth + 1);
    }
  };
  walk(0, "/", 0);
  return out;
}

[[nodiscard]] PyAddressSet module_addresses(const PyModule& m) {
  std::vector<std::pair<program::Address, program::Address>> ranges;
  const std::string prefix = m.path == "/" ? "/" : m.path + "/";
  for (const program::TreeFragment& f : fragments_of(m.view, m.tree)) {
    if (f.path.starts_with(prefix)) ranges.insert(ranges.end(), f.ranges.begin(), f.ranges.end());
  }
  return make_set(m.view, ranges);
}

// --- options

struct PyOptionList {
  ViewPtr view;
  std::string list;
};

[[nodiscard]] std::string option_type_name(const ViewPtr& view, int type) {
  for (const compat::IdEntry& entry : view->program->profile().option_types) {
    if (entry.id == type) {
      std::string name(entry.name.substr(0, entry.name.rfind("_TYPE")));
      for (char& c : name) c = static_cast<char>(c >= 'A' && c <= 'Z' ? c - 'A' + 'a' : c);
      return name;
    }
  }
  return "custom";
}

/// A stored option's value as Python has that type; text for what has no plainer form.
[[nodiscard]] nb::object option_value(const ViewPtr& view, const program::StoredOption& option) {
  const std::string type = option_type_name(view, option.type);
  try {
    if (type == "boolean") return nb::bool_(option.value == "true");
    if (type == "int" || type == "long") return nb::int_(std::stoll(option.value));
    if (type == "double" || type == "float") return nb::float_(std::stod(option.value));
  } catch (const std::exception&) {
    // what's stored isn't a number after all: as it is
  }
  return nb::str(option.value.c_str(), option.value.size());
}

[[nodiscard]] const program::StoredOption* option_of(const PyOptionList& l, const std::string& name) {
  (void)l.view->live();
  for (const program::StoredOption& option : l.view->program->options()) {
    if (option.list == l.list && option.name == name) return &option;
  }
  return nullptr;
}

void set_option(const PyOptionList& l, const std::string& name, nb::handle value, const std::optional<std::string>& as) {
  // The type given, else the one the option has already, else the value's own.
  std::string type;
  if (as) {
    type = *as;
  } else if (const program::StoredOption* there = option_of(l, name)) {
    type = option_type_name(l.view, there->type);
  } else if (PyBool_Check(value.ptr())) {
    type = "boolean";
  } else if (PyLong_Check(value.ptr())) {
    const std::int64_t number = nb::cast<std::int64_t>(value);
    type = number >= INT32_MIN && number <= INT32_MAX ? "int" : "long";
  } else if (PyFloat_Check(value.ptr())) {
    type = "double";
  } else {
    type = "string";
  }
  constexpr const char* kTypes[] = {"int", "long", "string", "double", "boolean", "date", "enum", "float", "byte_array", "file", "color", "font", "custom"};
  if (std::ranges::none_of(kTypes, [&](const char* known) { return type == known; })) {
    throw nb::value_error("an option's type is int, long, string, double, boolean, date, enum, float, byte_array, file, color, font or custom");
  }
  std::string text;
  if (PyBool_Check(value.ptr())) {
    text = nb::cast<bool>(value) ? "true" : "false";
  } else {
    text = nb::cast<std::string>(nb::str(value));
  }
  (void)write(l.view, "option_set", {{"list", text_field(l.list)}, {"name", text_field(name)}, {"type", text_field(type)}, {"value", text_field(text)}});
}

// --- source files

/// A source file, found again by what makes it the same one: its path and its identifier.
struct PySourceFile {
  ViewPtr view;
  std::string path;
  int id_type = 0;
  std::string identifier;  ///< its bytes
};

constexpr const char* kIdTypes[] = {"none", "unknown", "timestamp_64", "md5", "sha1", "sha256", "sha512"};

[[nodiscard]] program::SourceFile file_of(const PySourceFile& f) {
  (void)f.view->live();
  for (program::SourceFile& each : unwrap(f.view->program->source_files())) {
    if (each.path == f.path && each.id_type == f.id_type && each.identifier == f.identifier) return std::move(each);
  }
  raise_error("NotFound", "the program no longer has the source file " + f.path);
}

/// The fields a source file op finds a file by, each under a prefix ("" or "to_").
void file_fields(changeset::Value::Object& fields, const PySourceFile& f, const std::string& prefix) {
  fields.emplace_back(prefix + "path", text_field(f.path));
  fields.emplace_back(prefix + "id_type", text_field(kIdTypes[std::clamp(f.id_type, 0, 6)]));
  if (!f.identifier.empty()) {
    const auto* bytes = reinterpret_cast<const std::uint8_t*>(f.identifier.data());
    fields.emplace_back(prefix + "identifier", changeset::Value::bytes(changeset::Value::Bytes(bytes, bytes + f.identifier.size())));
  }
}

}  // namespace

void bind_layout(nb::module_& m) {
  nb::class_<PyFragment>(m, "Fragment",
                         "A fragment of a program tree: a named part of the program's addresses.\n\n"
                         "    >>> frag = p.trees[\"Program Tree\"].fragment_at(\"main\")\n"
                         "    >>> frag.name, frag.path, frag.ranges")
      .def_prop_ro("name", [](const PyFragment& f) { return last_part(fragment_of(f).path); }, "Its name.")
      .def_prop_ro("path", [](const PyFragment& f) { return fragment_of(f).path; }, "Its path in its tree, through its modules: ``'/code/.text'``.")
      .def_prop_ro("tree", [](const PyFragment& f) { return PyTree{f.view, fragment_of(f).tree}; }, "The tree it is in.")
      .def_prop_ro("ranges", [](const PyFragment& f) { return make_set(f.view, fragment_of(f).ranges); }, "The addresses it holds.")
      .def_prop_rw(
          "comment",
          [](const PyFragment& f) {
            (void)fragment_of(f);
            return comment_of(f.view, f.tree, locate(need_tree(f.view, f.tree), f.path)->group);
          },
          [](PyFragment& f, const std::optional<std::string>& comment) { set_comment(f.view, f.tree, last_part(fragment_of(f).path), comment); },
          nb::arg("comment").none(), "Its comment, or None; set to None to clear it.")
      .def_prop_ro(
          "parents",
          [](const PyFragment& f) {
            (void)fragment_of(f);
            return parents_of(f.view, f.tree, locate(need_tree(f.view, f.tree), f.path)->group);
          },
          "The modules it is in: a fragment may be in several.")
      .def(
          "auto_rename",
          [](PyFragment& f, bool prefer_function) {
            const program::TreeFragment fragment = fragment_of(f);
            auto cs = changeset::auto_rename_changeset(f.view->live(), f.tree, {last_part(fragment.path)}, prefer_function);
            if (!cs) raise_error("Conflict", cs.error().message);
            for (changeset::Item& item : cs->items) {
              for (const auto& [key, value] : item.fields) {
                if (key == "new_name" && value.as_text() != nullptr) f.path = f.path.substr(0, f.path.rfind('/') + 1) + *value.as_text();
              }
              (void)f.view->write(std::move(item));
            }
          },
          nb::arg("prefer_function") = true,
          "Names it after the label at its lowest address (Ghidra's Auto Rename); with\n"
          "``prefer_function`` a default label in a function gives way to the function's name.")
      .def("__contains__",
           [](const PyFragment& f, nb::handle address) {
             const program::Address at = to_address(f.view, address);
             return std::ranges::any_of(fragment_of(f).ranges, [&](const auto& range) { return at.space == range.first.space && at >= range.first && at <= range.second; });
           },
           nb::arg("address").none())
      .def(
          "move",
          [](PyFragment& f, nb::handle first, nb::handle last) {
            const program::TreeFragment fragment = fragment_of(f);
            const program::Address a = to_address(f.view, first);
            (void)write(f.view, "fragment_move_into",
                        {{"name", text_field(last_part(fragment.path))}, {"address", address_field(a)}, {"end", address_field(last.is_none() ? a : to_address(f.view, last))}, {"tree", text_field(f.tree)}});
          },
          nb::arg("first").none(), nb::arg("last") = nb::none(), "Moves the addresses from ``first`` to ``last`` into this fragment, out of whichever of its tree held them.")
      .def("__eq__",
           [](const PyFragment& f, nb::handle other) -> nb::object {
             if (!nb::isinstance<PyFragment>(other)) return nb::borrow(Py_NotImplemented);
             const PyFragment& o = nb::cast<const PyFragment&>(other);
             return nb::bool_(f.view == o.view && f.tree == o.tree && f.path == o.path);
           },
           nb::arg("other").none())
      .def("__hash__", [](const PyFragment& f) -> Py_hash_t { return PyObject_Hash(nb::make_tuple(reinterpret_cast<std::uintptr_t>(f.view.get()), f.tree, f.path).ptr()); })
      .def("__repr__", [](const PyFragment& f) { return "<Fragment " + f.tree + ":" + f.path + ">"; });

  nb::class_<PyModule>(m, "Module",
                       "A module (folder) of a program tree: modules and fragments, in order.\n\n"
                       "    >>> root = p.trees[\"Program Tree\"].root\n"
                       "    >>> [c.name for c in root.children]\n"
                       "    >>> root.children[0].comment = \"the headers\"")
      .def_prop_ro("name", [](const PyModule& mo) { return group_name(need_tree(mo.view, mo.tree), module_of(mo)); }, "Its name; the root's is the program's.")
      .def_prop_ro("path", [](const PyModule& mo) { return (void)module_of(mo), mo.path; }, "Its path in its tree: ``'/'`` for the root, ``'/code/startup'`` below it.")
      .def_prop_ro("tree", [](const PyModule& mo) { return PyTree{mo.view, mo.tree}; }, "The tree it is in.")
      .def_prop_rw(
          "comment", [](const PyModule& mo) { return comment_of(mo.view, mo.tree, module_of(mo)); },
          [](PyModule& mo, const std::optional<std::string>& comment) { set_comment(mo.view, mo.tree, group_name(need_tree(mo.view, mo.tree), module_of(mo)), comment); },
          nb::arg("comment").none(), "Its comment, or None; set to None to clear it.")
      .def_prop_ro(
          "children",
          [](const PyModule& mo) {
            const std::int64_t id = module_of(mo);
            const program::ProgramTree& t = need_tree(mo.view, mo.tree);
            std::vector<nb::object> out;
            for (const std::int64_t c : children_of(t, id)) out.push_back(group_object(mo.view, mo.tree, child_path(mo.path, group_name(t, c)), c));
            return out;
          },
          "Its modules and fragments, in their order.")
      .def_prop_ro("parents", [](const PyModule& mo) { return parents_of(mo.view, mo.tree, module_of(mo)); }, "The modules it is in (none for the root).")
      .def_prop_ro("addresses", [](const PyModule& mo) { return (void)module_of(mo), module_addresses(mo); }, "The addresses of every fragment under it.")
      .def(
          "move_child",
          [](PyModule& mo, const std::string& name, int index) {
            const std::int64_t id = module_of(mo);
            changeset::Value::Object fields{{"name", text_field(name)}, {"index", changeset::Value::integer(index)}};
            if (id != 0) fields.emplace_back("parent", text_field(group_name(need_tree(mo.view, mo.tree), id)));
            fields.emplace_back("tree", text_field(mo.tree));
            (void)write(mo.view, "group_move", std::move(fields));
          },
          nb::arg("name"), nb::arg("index"), "Puts its child of that name at ``index`` in its order.")
      .def(
          "sort",
          [](PyModule& mo, const std::string& by) {
            (void)module_of(mo);
            const std::optional<changeset::SortBy> order = changeset::sort_by_named(by);
            if (!order) raise_error("NotFound", "no order called " + by + ": address, name or natural");
            auto cs = changeset::sort_changeset(mo.view->live(), mo.tree, mo.path, *order);
            if (!cs) raise_error("Error", cs.error().message);
            for (changeset::Item& item : cs->items) (void)mo.view->write(std::move(item));
          },
          nb::arg("by") = "address",
          "Puts its children, and theirs, in order: by ``address`` (the lowest under each), ``name``, or\n"
          "``natural`` (names with their numbers as numbers).")
      .def(
          "merge_into_parent",
          [](PyModule& mo) {
            const std::int64_t id = module_of(mo);
            if (id == 0) raise_error("Error", "the root of a tree has no parent to merge into");
            const std::optional<Located> at = locate(need_tree(mo.view, mo.tree), mo.path);
            changeset::Value::Object fields{{"name", text_field(group_name(need_tree(mo.view, mo.tree), id))}};
            if (at->parent > 0) fields.emplace_back("parent", text_field(group_name(need_tree(mo.view, mo.tree), at->parent)));
            fields.emplace_back("tree", text_field(mo.tree));
            (void)write(mo.view, "group_merge", std::move(fields));
          },
          "Moves its children up into the module above it on its path (those already there stay once), then\n"
          "takes it out of every module it is in: Ghidra's Merge with Parent.")
      .def(
          "delete",
          [](PyModule& mo) {
            const std::int64_t id = module_of(mo);
            if (id == 0) raise_error("Error", "the root of a tree can't be deleted; tree.delete() removes the tree");
            const std::optional<Located> at = locate(need_tree(mo.view, mo.tree), mo.path);
            changeset::Value::Object fields{{"name", text_field(group_name(need_tree(mo.view, mo.tree), id))}};
            if (at->parent > 0) fields.emplace_back("parent", text_field(group_name(need_tree(mo.view, mo.tree), at->parent)));
            fields.emplace_back("tree", text_field(mo.tree));
            (void)write(mo.view, "group_remove", std::move(fields));
          },
          "Takes it out of the module above it on its path. Out of its last one it is gone, which it must\n"
          "be empty for.")
      .def("__eq__",
           [](const PyModule& a, nb::handle other) -> nb::object {
             if (!nb::isinstance<PyModule>(other)) return nb::borrow(Py_NotImplemented);
             const PyModule& o = nb::cast<const PyModule&>(other);
             return nb::bool_(a.view == o.view && a.tree == o.tree && a.path == o.path);
           },
           nb::arg("other").none())
      .def("__hash__", [](const PyModule& mo) -> Py_hash_t { return PyObject_Hash(nb::make_tuple(reinterpret_cast<std::uintptr_t>(mo.view.get()), mo.tree, mo.path).ptr()); })
      .def("__repr__", [](const PyModule& mo) { return "<Module " + mo.tree + ":" + mo.path + ">"; });

  nb::class_<PyTree>(m, "ProgramTree",
                     "One of a program's trees: its addresses divided into fragments, grouped in modules.\n\n"
                     "    >>> tree = p.trees[\"Program Tree\"]\n"
                     "    >>> [(f.path, f.ranges) for f in tree.fragments]\n"
                     "    >>> tree.create_module(\"code\")\n"
                     "    >>> tree.create_fragment(\"startup\", module=\"code\").move(0x401000, 0x40100a)")
      .def_prop_rw(
          "name", [](const PyTree& t) { return t.name; },
          [](PyTree& t, const std::string& name) {
            check_tree(t);
            (void)write(t.view, "tree_rename", {{"name", text_field(t.name)}, {"new_name", text_field(name)}});
            t.name = name;
          },
          "Its name; set it to rename the tree.")
      .def_prop_ro("root", [](const PyTree& t) { return check_tree(t), PyModule{t.view, t.name, "/"}; }, "Its root module, named for the program.")
      .def_prop_ro(
          "fragments",
          [](const PyTree& t) {
            std::vector<PyFragment> out;
            for (const program::TreeFragment& f : fragments_of(t.view, t.name)) out.push_back({t.view, f.tree, f.path});
            return out;
          },
          "Its fragments, as the tree shows them from the top down.")
      .def_prop_ro(
          "modules",
          [](const PyTree& t) {
            const program::ProgramTree& tr = need_tree(t.view, t.name);
            std::vector<PyModule> out;
            std::function<void(std::int64_t, const std::string&, int)> walk = [&](std::int64_t module, const std::string& path, int depth) {
              if (depth > 256) return;
              for (const std::int64_t c : children_of(tr, module)) {
                if (c <= 0) continue;
                const std::string here = child_path(path, group_name(tr, c));
                out.push_back({t.view, t.name, here});
                walk(c, here, depth + 1);
              }
            };
            walk(0, "/", 0);
            return out;
          },
          "Its modules below the root, from the top down, empty ones too.")
      .def(
          "fragment_at",
          [](const PyTree& t, nb::handle address) -> std::optional<PyFragment> {
            const program::Address at = to_address(t.view, address);
            for (const program::TreeFragment& f : fragments_of(t.view, t.name)) {
              if (std::ranges::any_of(f.ranges, [&](const auto& range) { return at.space == range.first.space && at >= range.first && at <= range.second; })) return PyFragment{t.view, f.tree, f.path};
            }
            return std::nullopt;
          },
          nb::arg("address").none(), "The fragment that holds an address, or None.")
      .def(
          "fragment",
          [](const PyTree& t, const std::string& name) {
            for (const program::TreeFragment& f : fragments_of(t.view, t.name)) {
              if (f.path == name || last_part(f.path) == name) return PyFragment{t.view, f.tree, f.path};
            }
            raise_error("NotFound", "the tree " + t.name + " has no fragment " + name);
          },
          nb::arg("name"), "The fragment of a name, or of a path through its modules. Raises :class:`NotFound` for none.")
      .def(
          "create_module",
          [](const PyTree& t, const std::string& name, const std::optional<std::string>& parent) { (void)write(t.view, "module_create", group_fields(t, name, "parent", parent)); },
          nb::arg("name"), nb::kw_only(), nb::arg("parent") = nb::none(), "Makes a module in a module of the tree by its name, the root's if none is given.")
      .def(
          "create_fragment",
          [](const PyTree& t, const std::string& name, const std::optional<std::string>& module) {
            (void)write(t.view, "fragment_create", group_fields(t, name, "module", module));
            for (const program::TreeFragment& f : fragments_of(t.view, t.name)) {
              if (last_part(f.path) == name) return PyFragment{t.view, f.tree, f.path};
            }
            raise_error("Error", "the fragment " + name + " was made, and can't be found");
          },
          nb::arg("name"), nb::kw_only(), nb::arg("module") = nb::none(),
          "Makes an empty fragment in a module of the tree by its name (the root, if none is given),\n"
          "and gives it: ``fragment.move(first, last)`` puts addresses in it.")
      .def(
          "link",
          [](const PyTree& t, const std::string& name, const std::optional<std::string>& parent) { (void)write(t.view, "group_link", group_fields(t, name, "parent", parent)); },
          nb::arg("name"), nb::kw_only(), nb::arg("parent") = nb::none(),
          "Puts a module or a fragment, by its name, under another module of the tree as well as where it is (the root, if none is given).")
      .def(
          "remove",
          [](const PyTree& t, const std::string& name, const std::optional<std::string>& parent) { (void)write(t.view, "group_remove", group_fields(t, name, "parent", parent)); },
          nb::arg("name"), nb::kw_only(), nb::arg("parent") = nb::none(),
          "Takes a module or a fragment, by its name, out of a module (the root, if none is given).\n"
          "Out of its last one it is gone, which it has to be empty for: a fragment of addresses, a\n"
          "module of children.")
      .def(
          "rename",
          [](const PyTree& t, const std::string& name, const std::string& new_name) {
            check_tree(t);
            (void)write(t.view, "group_rename", {{"name", text_field(name)}, {"new_name", text_field(new_name)}, {"tree", text_field(t.name)}});
          },
          nb::arg("name"), nb::arg("new_name"),
          "Renames a module or a fragment of the tree. The root's name is the program's: renaming it\n"
          "renames the program, and every tree's root. ``tree.name = …`` renames the tree itself.")
      .def(
          "reparent",
          [](const PyTree& t, const std::string& name, const std::optional<std::string>& from, const std::optional<std::string>& to) {
            check_tree(t);
            changeset::Value::Object fields{{"name", text_field(name)}};
            if (from) fields.emplace_back("from", text_field(*from));
            if (to) fields.emplace_back("to", text_field(*to));
            fields.emplace_back("tree", text_field(t.name));
            (void)write(t.view, "group_reparent", std::move(fields));
          },
          nb::arg("name"), nb::kw_only(), nb::arg("from_") = nb::none(), nb::arg("to") = nb::none(),
          "Moves a module or a fragment of the tree from one module to another, each by its name (the\n"
          "root, where none is given).")
      .def(
          "place",
          [](const PyTree& t, nb::handle first, nb::handle last, const std::string& fragment) {
            check_tree(t);
            const program::Address a = to_address(t.view, first);
            // A fragment of the root by that name, made if it isn't there, as the loaders place sections.
            if (std::ranges::none_of(fragments_of(t.view, t.name), [&](const program::TreeFragment& f) { return last_part(f.path) == fragment; })) {
              (void)write(t.view, "fragment_create", group_fields(t, fragment, "module", std::nullopt));
            }
            (void)write(t.view, "fragment_move_into",
                        {{"name", text_field(fragment)}, {"address", address_field(a)}, {"end", address_field(last.is_none() ? a : to_address(t.view, last))}, {"tree", text_field(t.name)}});
          },
          nb::arg("first").none(), nb::arg("last").none(), nb::arg("fragment"),
          "Puts the addresses from ``first`` to ``last`` in the fragment of a name, made in the root if\n"
          "the tree hasn't one.")
      .def(
          "organize",
          [](const PyTree& t, const std::string& by, const std::optional<std::string>& model, const std::optional<std::string>& into, bool in_place,
             bool counts_in_names, nb::handle within) {
            check_tree(t);
            const std::optional<changeset::OrganizeKind> kind = changeset::organize_kind_named(by);
            if (!kind) raise_error("NotFound", "no way to organize called " + by + ": subroutine, dominance, complexity_depth, source_file, namespace, library or tag");
            changeset::OrganizeOptions o;
            o.kind = *kind;
            o.model = model.value_or("");
            o.in_place = in_place || into.has_value();
            o.into = into;
            o.counts_in_names = counts_in_names;
            if (o.in_place) o.tree = t.name;
            o.within = addresses_within(t.view, within);
            listing::ListingModel& lm = t.view->live();
            auto nodes = changeset::organize(lm, o);
            if (!nodes) raise_error("Error", nodes.error().message);
            auto cs = changeset::organize_changeset(lm, o, *nodes);
            if (!cs) raise_error("Error", cs.error().message);
            std::string made = t.name;
            if (!o.in_place && !cs->items.empty()) {
              for (const auto& [key, value] : cs->items.front().fields) {
                if (key == "name" && value.as_text() != nullptr) made = *value.as_text();
              }
            }
            for (changeset::Item& item : cs->items) (void)t.view->write(std::move(item));  // the run's step
            return PyTree{t.view, made};
          },
          nb::arg("by"), nb::kw_only(), nb::arg("model") = nb::none(), nb::arg("into") = nb::none(), nb::arg("in_place") = false,
          nb::arg("counts_in_names") = false, nb::arg("within") = nb::none(),
          "Organizes the program: ``by`` is subroutine (with a partitioning ``model`` such as\n"
          "\"Isolated Entry\"), dominance, complexity_depth, source_file, namespace, library or tag. It\n"
          "makes a new tree (\"By Dominance\"…) and gives it; ``in_place`` (or a folder ``into``) writes\n"
          "into this tree, as Ghidra's Modularize By does. ``within`` keeps it to some addresses.")
      .def("delete", [](PyTree& t) { (void)write(t.view, "tree_remove", {{"name", text_field(t.name)}}); }, "Removes the tree, with its modules and fragments. The addresses stay as they are.")
      .def("__eq__",
           [](const PyTree& t, nb::handle other) -> nb::object {
             if (!nb::isinstance<PyTree>(other)) return nb::borrow(Py_NotImplemented);
             const PyTree& o = nb::cast<const PyTree&>(other);
             return nb::bool_(t.view == o.view && t.name == o.name);
           },
           nb::arg("other").none())
      .def("__hash__", [](const PyTree& t) -> Py_hash_t { return PyObject_Hash(nb::make_tuple(reinterpret_cast<std::uintptr_t>(t.view.get()), t.name).ptr()); })
      .def("__repr__", [](const PyTree& t) { return "<ProgramTree " + t.name + ">"; });

  nb::class_<PyTreeSet>(m, "ProgramTreeSet",
                        "A program's trees, by name.\n\n"
                        "    >>> list(p.trees)\n"
                        "    ['Program Tree']\n"
                        "    >>> mine = p.trees.create(\"By module\")")
      .def("__len__", [](const PyTreeSet& s) { return tree_names(s.view).size(); })
      .def("__iter__", [](const PyTreeSet& s) { return nb::iter(nb::cast(tree_names(s.view))); })
      .def("__contains__", [](const PyTreeSet& s, nb::handle name) { return PyUnicode_Check(name.ptr()) && has_tree(s.view, nb::cast<std::string>(name)); },
           nb::arg("other").none())
      .def("__getitem__",
           [](const PyTreeSet& s, const std::string& name) {
             PyTree tree{s.view, name};
             check_tree(tree);
             return tree;
           },
           nb::arg("name"), "The tree of a name. Raises :class:`NotFound` for none.")
      .def(
          "create",
          [](const PyTreeSet& s, const std::string& name) {
            (void)write(s.view, "tree_create", {{"name", text_field(name)}});
            return PyTree{s.view, name};
          },
          nb::arg("name"), "Makes a tree, with a fragment for each memory block, and gives it.")
      .def(
          "merge_fragments",
          [](const PyTreeSet& s, nb::handle address, nb::handle other) {
            (void)write(s.view, "fragment_join", {{"address", address_field(to_address(s.view, address))}, {"other", address_field(to_address(s.view, other))}});
          },
          nb::arg("address").none(), nb::arg("other").none(),
          "In every tree, moves what the fragment holding ``other`` has into the one holding ``address``,\n"
          "and drops the fragment left empty: what joining two memory blocks does to the trees.");

  nb::class_<PyOptionList>(m, "OptionList",
                           "One of a program's lists of stored options: ``p.options[\"Program Information\"]``.\n"
                           "It reads and is written as a dict by option name is.\n\n"
                           "    >>> info = p.options[\"Program Information\"]\n"
                           "    >>> info[\"Executable Format\"], info.get(\"Analyzed\")\n"
                           "    >>> info[\"Reviewed By\"] = \"me\"")
      .def_prop_ro("name", [](const PyOptionList& l) { return l.list; }, "The list's name.")
      .def("__iter__",
           [](const PyOptionList& l) {
             (void)l.view->live();
             std::vector<std::string> names;
             for (const program::StoredOption& option : l.view->program->options()) {
               if (option.list == l.list) names.push_back(option.name);
             }
             return nb::iter(nb::cast(names));
           })
      .def("__len__",
           [](const PyOptionList& l) {
             (void)l.view->live();
             return std::ranges::count_if(l.view->program->options(), [&](const program::StoredOption& option) { return option.list == l.list; });
           })
      .def("__contains__", [](const PyOptionList& l, nb::handle name) { return PyUnicode_Check(name.ptr()) && option_of(l, nb::cast<std::string>(name)) != nullptr; }, nb::arg("other").none())
      .def("__getitem__",
           [](const PyOptionList& l, const std::string& name) {
             const program::StoredOption* option = option_of(l, name);
             if (option == nullptr) raise_error("NotFound", "the program stores no option " + l.list + " / " + name);
             return option_value(l.view, *option);
           },
           nb::arg("name"))
      .def(
          "get",
          [](const PyOptionList& l, const std::string& name, nb::object otherwise) -> nb::object {
            const program::StoredOption* option = option_of(l, name);
            return option != nullptr ? option_value(l.view, *option) : otherwise;
          },
          nb::arg("name"), nb::arg("default") = nb::none(), "The option's value, or ``default`` where the program stores none of that name.")
      .def(
          "type_of",
          [](const PyOptionList& l, const std::string& name) -> std::optional<std::string> {
            const program::StoredOption* option = option_of(l, name);
            return option != nullptr ? std::optional(option_type_name(l.view, option->type)) : std::nullopt;
          },
          nb::arg("name"), "The type an option is stored as (``'boolean'``, ``'int'``, ``'string'`` …), or None for one that isn't stored.")
      .def("items",
           [](const PyOptionList& l) {
             (void)l.view->live();
             nb::list out;
             for (const program::StoredOption& option : l.view->program->options()) {
               if (option.list == l.list) out.append(nb::make_tuple(option.name, option_value(l.view, option)));
             }
             return out;
           },
           "Each option of the list with its value.")
      .def("__setitem__", [](const PyOptionList& l, const std::string& name, nb::handle value) { set_option(l, name, value, std::nullopt); }, nb::arg("name"), nb::arg("value"))
      .def(
          "set", [](const PyOptionList& l, const std::string& name, nb::handle value, const std::optional<std::string>& type) { set_option(l, name, value, type); },
          nb::arg("name"), nb::arg("value"), nb::kw_only(), nb::arg("type") = nb::none(),
          "Sets an option, as ``options[list][name] = value`` does, with the type it is stored as\n"
          "said: one that has a type keeps it, and a new one takes its value's unless told.")
      .def("__repr__", [](const PyOptionList& l) { return "<OptionList " + l.list + ">"; });

  nb::class_<PyOptionSet>(m, "OptionSet",
                          "A program's stored options, in lists by name: what Program Information, the analyzers'\n"
                          "choices and the like are kept as.\n\n"
                          "    >>> list(p.options)\n"
                          "    >>> p.options[\"Program Information\"][\"Compiler\"]")
      .def("__iter__",
           [](const PyOptionSet& s) {
             (void)s.view->live();
             std::vector<std::string> lists;
             for (const program::StoredOption& option : s.view->program->options()) {
               if (std::ranges::find(lists, option.list) == lists.end()) lists.push_back(option.list);
             }
             return nb::iter(nb::cast(lists));
           })
      .def("__contains__",
           [](const PyOptionSet& s, nb::handle name) {
             (void)s.view->live();
             if (!PyUnicode_Check(name.ptr())) return false;
             const std::string list = nb::cast<std::string>(name);
             return std::ranges::any_of(s.view->program->options(), [&](const program::StoredOption& option) { return option.list == list; });
           },
           nb::arg("other").none())
      .def("__getitem__", [](const PyOptionSet& s, const std::string& list) {
             (void)s.view->live();
             return PyOptionList{s.view, list};
           },
           nb::arg("name"), "The list of a name, to read or to write to.");

  nb::class_<PySourceFile>(m, "SourceFile",
                           "A source file the program says some of its addresses came from.\n\n"
                           "    >>> f = p.source_files.add(\"/src/main.c\")\n"
                           "    >>> f.map(42, 0x401000, 4)             # line 42 made these four bytes\n"
                           "    >>> f.entries")
      .def_prop_ro("path", [](const PySourceFile& f) { return file_of(f).path; }, "Its path, as the program has it.")
      .def_prop_ro("name", [](const PySourceFile& f) { return std::string(file_of(f).filename()); }, "Its file name.")
      .def_prop_ro("id_type", [](const PySourceFile& f) { return std::string(kIdTypes[std::clamp(file_of(f).id_type, 0, 6)]); },
                   "What identifies its contents: ``'none'``, ``'unknown'``, ``'timestamp_64'``, ``'md5'``, ``'sha1'``, ``'sha256'`` or ``'sha512'``.")
      .def_prop_ro("identifier", [](const PySourceFile& f) {
                     const std::string id = file_of(f).identifier;
                     return nb::bytes(id.data(), id.size());
                   },
                   "The identifier itself, as bytes: a hash, or a time.")
      .def_prop_ro(
          "resolved_path",
          [](const PySourceFile& f) -> std::optional<std::string> {
            const auto where = f.view->resolve_source(file_of(f));
            if (!where) return std::nullopt;
            return where->string();
          },
          "Where it's read from, as the window's Open Source reads it: Geryon's own transform of it,\n"
          "Ghidra's, then the ``sources.path_map`` setting, else its own path; None where none applies\n"
          "(``sources.use_existing_path`` off). It may not be there: :meth:`read` says.")
      .def(
          "read",
          [](const PySourceFile& f) {
            const auto where = f.view->resolve_source(file_of(f));
            if (!where) raise_error("NotFound", "nothing says where " + f.path + " is read from (sources.use_existing_path is off)");
            std::error_code ec;
            const auto size = std::filesystem::file_size(*where, ec);
            if (ec) raise_error("NotFound", f.path + " isn't at " + where->string());
            constexpr std::uintmax_t kMost = 64U << 20U;
            if (size > kMost) throw nb::value_error((where->string() + " is larger than 64 MiB: it isn't a source file to read whole").c_str());
            std::ifstream in(*where, std::ios::binary);
            if (!in) raise_error("NotFound", f.path + " can't be read at " + where->string());
            const std::string text((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
            // A source that isn't UTF-8 still reads, its odd bytes replaced.
            return nb::steal<nb::str>(PyUnicode_DecodeUTF8(text.data(), static_cast<Py_ssize_t>(text.size()), "replace"));
          },
          "Its text, read from :attr:`resolved_path`, bytes that aren't UTF-8 replaced. :class:`NotFound`\n"
          "where it isn't there.\n\n"
          "    >>> lines = p.source_files[\"/src/main.c\"].read().splitlines()")
      .def_prop_ro(
          "entries",
          [](const PySourceFile& f) {
            const program::SourceFile file = file_of(f);
            nb::list out;
            for (const program::SourceMapEntry& entry : unwrap(f.view->program->source_map())) {
              if (entry.file_id == file.id) out.append(nb::make_tuple(entry.line, PyAddress{f.view, entry.base}, entry.length));
            }
            return out;
          },
          "What it is said to have made: each a line, an address and a length in bytes.")
      .def(
          "map",
          [](PySourceFile& f, int line, nb::handle address, std::int64_t length) {
            changeset::Value::Object fields;
            file_fields(fields, f, "");
            fields.emplace_back("line", changeset::Value::integer(line));
            fields.emplace_back("address", address_field(to_address(f.view, address)));
            fields.emplace_back("length", changeset::Value::integer(length));
            (void)write(f.view, "source_map_add", std::move(fields));
          },
          nb::arg("line"), nb::arg("address").none(), nb::arg("length"), "Says ``length`` bytes from an address came from a line of the file.")
      .def(
          "unmap",
          [](PySourceFile& f, int line, nb::handle address, std::int64_t length) {
            changeset::Value::Object fields;
            file_fields(fields, f, "");
            fields.emplace_back("line", changeset::Value::integer(line));
            fields.emplace_back("address", address_field(to_address(f.view, address)));
            fields.emplace_back("length", changeset::Value::integer(length));
            (void)write(f.view, "source_map_remove", std::move(fields));
          },
          nb::arg("line"), nb::arg("address").none(), nb::arg("length"), "Takes back that ``length`` bytes from an address came from a line of the file.")
      .def(
          "transfer_to",
          [](PySourceFile& f, const PySourceFile& other) {
            if (other.view != f.view) throw nb::value_error("the other source file is another program's");
            changeset::Value::Object fields;
            file_fields(fields, f, "");
            file_fields(fields, other, "to_");
            (void)write(f.view, "source_map_transfer", std::move(fields));
          },
          nb::arg("other"), "Makes all this file is said to have made another file's: for a file that moved.")
      .def(
          "remove",
          [](PySourceFile& f) {
            changeset::Value::Object fields;
            file_fields(fields, f, "");
            (void)write(f.view, "source_file_remove", std::move(fields));
          },
          "Removes the file from the program, with what it is said to have made.")
      .def("__eq__",
           [](const PySourceFile& f, nb::handle other) -> nb::object {
             if (!nb::isinstance<PySourceFile>(other)) return nb::borrow(Py_NotImplemented);
             const PySourceFile& o = nb::cast<const PySourceFile&>(other);
             return nb::bool_(f.view == o.view && f.path == o.path && f.id_type == o.id_type && f.identifier == o.identifier);
           },
           nb::arg("other").none())
      .def("__hash__", [](const PySourceFile& f) -> Py_hash_t { return PyObject_Hash(nb::make_tuple(reinterpret_cast<std::uintptr_t>(f.view.get()), f.path, f.id_type).ptr()); })
      .def("__repr__", [](const PySourceFile& f) { return "<SourceFile " + f.path + ">"; });

  nb::class_<PySourceFileSet>(m, "SourceFileSet",
                              "The source files a program names, and the lines its addresses came from.\n\n"
                              "    >>> [f.path for f in p.source_files]\n"
                              "    >>> p.source_files.lines_at(0x401000)")
      .def("__len__", [](const PySourceFileSet& s) { (void)s.view->live(); return unwrap(s.view->program->source_files()).size(); })
      .def("__iter__",
           [](const PySourceFileSet& s) {
             (void)s.view->live();
             std::vector<PySourceFile> out;
             for (const program::SourceFile& f : unwrap(s.view->program->source_files())) out.push_back({s.view, f.path, f.id_type, f.identifier});
             return nb::iter(nb::cast(out));
           })
      .def(
          "__getitem__",
          [](const PySourceFileSet& s, const std::string& path) {
            (void)s.view->live();
            for (const program::SourceFile& f : unwrap(s.view->program->source_files())) {
              if (f.path == path || f.filename() == path) return PySourceFile{s.view, f.path, f.id_type, f.identifier};
            }
            raise_error("NotFound", "the program has no source file " + path);
          },
          nb::arg("path"), "The source file of a path, or of a file name. Raises :class:`NotFound` for none.")
      .def(
          "add",
          [](const PySourceFileSet& s, const std::string& path, const std::string& id_type, nb::handle identifier) {
            const auto type = std::ranges::find_if(kIdTypes, [&](const char* known) { return id_type == known; });
            if (type == std::end(kIdTypes)) throw nb::value_error("an id type is \"none\", \"unknown\", \"timestamp_64\", \"md5\", \"sha1\", \"sha256\" or \"sha512\"");
            std::string bytes;
            if (!identifier.is_none()) {
              if (!PyBytes_Check(identifier.ptr())) throw nb::type_error("an identifier is bytes: a hash's, or a time's eight");
              const nb::bytes given = nb::borrow<nb::bytes>(identifier);
              bytes.assign(given.c_str(), given.size());
            }
            PySourceFile file{s.view, path, static_cast<int>(type - std::begin(kIdTypes)), bytes};
            changeset::Value::Object fields;
            file_fields(fields, file, "");
            (void)write(s.view, "source_file_add", std::move(fields));
            // The program keeps the path as a file URI normalizes it: the file is found again by what it kept.
            for (const program::SourceFile& f : unwrap(s.view->program->source_files())) {
              if (f.id_type == file.id_type && f.identifier == file.identifier && (f.path == path || f.filename() == last_part(path))) return PySourceFile{s.view, f.path, f.id_type, f.identifier};
            }
            raise_error("Error", "the source file " + path + " was added, and can't be found");
          },
          nb::arg("path"), nb::kw_only(), nb::arg("id_type") = "none", nb::arg("identifier") = nb::none(),
          "Adds a source file by its path (an absolute one, with ``/``), and gives it. ``id_type`` and\n"
          "``identifier`` say what identifies its contents: ``id_type=\"md5\", identifier=bytes.fromhex(…)``.")
      .def(
          "lines_at",
          [](const PySourceFileSet& s, nb::handle address) {
            const program::Address at = to_address(s.view, address);
            (void)s.view->live();
            const std::vector<program::SourceFile> files = unwrap(s.view->program->source_files());
            nb::list out;
            for (const program::SourceMapEntry& entry : unwrap(s.view->program->source_map())) {
              const bool holds = entry.base.space == at.space && at >= entry.base && (entry.length == 0 ? at == entry.base : at.offset - entry.base.offset < entry.length);
              if (!holds) continue;
              const auto file = std::ranges::find_if(files, [&](const program::SourceFile& f) { return f.id == entry.file_id; });
              if (file != files.end()) out.append(nb::make_tuple(PySourceFile{s.view, file->path, file->id_type, file->identifier}, entry.line));
            }
            return out;
          },
          nb::arg("address").none(), "The source lines an address is said to have come from: each a file and a line.");
}

}  // namespace geryon::script::detail
