// A program's data types (p.types): read as Ghidra's data type manager lists them, and defined
// by structured calls.

#include <algorithm>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include <nanobind/stl/optional.h>
#include <nanobind/stl/string.h>
#include <nanobind/stl/vector.h>

#include "bindings.hh"
#include "errors.hh"
#include "geryon/program/data_types.hh"

namespace geryon::script::detail {

namespace {

/// A member of a structure or a union, or a parameter of a function type, as it was when read.
struct PyTypeMember {
  ViewPtr view;
  std::optional<std::string> name;
  std::int64_t type = 0;
  int offset = 0;
  int length = 0;
  int ordinal = 0;
  std::optional<std::string> comment;
  bool parameter = false;
};

[[nodiscard]] const program::DataTypeManager& types_of(const ViewPtr& view) { return view->live().types(); }

[[nodiscard]] const program::DataTypeRecord& record_of(const PyDataType& t) {
  const program::DataTypeRecord* record = types_of(t.view).find(t.id);
  if (record == nullptr) raise_error("NotFound", "the data type is gone");
  return *record;
}

[[nodiscard]] const char* kind_name(const program::DataTypeRecord& t) {
  switch (t.kind) {
    case program::TypeKind::Composite: return t.is_union ? "union" : "struct";
    case program::TypeKind::Array: return "array";
    case program::TypeKind::Pointer: return "pointer";
    case program::TypeKind::Typedef: return "typedef";
    case program::TypeKind::FunctionDef: return "function";
    case program::TypeKind::Enum: return "enum";
    case program::TypeKind::BitField: return "bitfield";
    default: return "builtin";
  }
}

/// The type an op made or found, by the path it gave.
[[nodiscard]] PyDataType type_at(const ViewPtr& view, const changeset::Value& made, const std::string& what) {
  if (made.as_text() != nullptr) {
    if (const program::DataTypeRecord* found = types_of(view).listed_named(*made.as_text())) return {view, found->id};
  }
  raise_error("Error", what + " was made, and can't be found" + (made.as_text() != nullptr ? " at " + *made.as_text() : std::string()));
}

[[nodiscard]] std::optional<std::string> text_or_none(nb::handle value) { return value.is_none() ? std::nullopt : std::optional(nb::cast<std::string>(value)); }

/// A member as a structure, a union or a function type is given it: a (type, name) or
/// (type, name, comment) tuple, a type's name alone, or a dict that says it all.
[[nodiscard]] changeset::Value member_value(nb::handle given, bool parameter) {
  changeset::Value::Object fields;
  const auto put_text = [&](const char* key, const std::optional<std::string>& text) {
    if (text) fields.emplace_back(key, text_field(*text));
  };
  if (PyUnicode_Check(given.ptr()) || nb::isinstance<PyDataType>(given)) {
    fields.emplace_back("type", text_field(type_text(given)));
  } else if (PyTuple_Check(given.ptr()) && nb::len(given) >= 1 && nb::len(given) <= 3) {
    const nb::tuple t = nb::borrow<nb::tuple>(given);
    fields.emplace_back("type", text_field(type_text(t[0])));
    if (nb::len(t) > 1) put_text("name", text_or_none(t[1]));
    if (nb::len(t) > 2) put_text("comment", text_or_none(t[2]));
  } else if (PyDict_Check(given.ptr())) {
    const nb::dict d = nb::borrow<nb::dict>(given);
    for (auto [key, value] : d) {
      const std::string name = nb::cast<std::string>(key);
      if (name == "type") {
        fields.emplace_back("type", text_field(type_text(value)));
      } else if (name == "name" || name == "comment") {
        put_text(name.c_str(), text_or_none(value));
      } else if (!parameter && (name == "length" || name == "offset" || name == "bits")) {
        if (!value.is_none()) fields.emplace_back(name, changeset::Value::integer(nb::cast<std::int64_t>(value)));
      } else {
        throw nb::value_error((std::string(parameter ? "a parameter has a type, a name and a comment" : "a member has a type, a name, a comment, a length, an offset and bits") + ", not \"" + name + "\"").c_str());
      }
    }
    if (std::ranges::none_of(fields, [](const changeset::Value::Member& f) { return f.first == "type"; })) throw nb::value_error("a member needs a type");
  } else {
    throw nb::type_error("a member is a (type, name) or (type, name, comment) tuple, a type's name, or a dict");
  }
  return changeset::Value::object(std::move(fields));
}

[[nodiscard]] changeset::Value members_value(nb::handle members, bool parameter) {
  changeset::Value::List list;
  if (!members.is_none()) {
    for (nb::handle each : members) list.push_back(member_value(each, parameter));
  }
  return changeset::Value::list(std::move(list));
}

/// An enum's values: a dict of names to numbers, or (name, value) and (name, value, comment) tuples.
[[nodiscard]] changeset::Value values_value(nb::handle values) {
  changeset::Value::List list;
  const auto one = [&](nb::handle name, nb::handle value, nb::handle comment) {
    changeset::Value::Object fields{{"name", text_field(nb::cast<std::string>(name))}, {"value", changeset::Value::integer(nb::cast<std::int64_t>(value))}};
    if (!comment.is_none()) fields.emplace_back("comment", text_field(nb::cast<std::string>(comment)));
    list.push_back(changeset::Value::object(std::move(fields)));
  };
  if (PyDict_Check(values.ptr())) {
    for (auto [name, value] : nb::borrow<nb::dict>(values)) one(name, value, nb::none());
  } else {
    for (nb::handle each : values) {
      if (!PyTuple_Check(each.ptr()) || nb::len(each) < 2 || nb::len(each) > 3) throw nb::type_error("an enum's values are a dict of names to numbers, or (name, value) and (name, value, comment) tuples");
      const nb::tuple t = nb::borrow<nb::tuple>(each);
      one(t[0], t[1], nb::len(t) > 2 ? nb::object(t[2]) : nb::none());
    }
  }
  return changeset::Value::list(std::move(list));
}

[[nodiscard]] PyDataType define(const ViewPtr& view, const char* kind, const std::string& path, changeset::Value::Object more, const std::optional<std::string>& description) {
  if (path.empty()) throw nb::value_error("a data type needs a name: \"name\", or \"/category/name\"");
  changeset::Value::Object fields{{"kind", text_field(kind)}, {"path", text_field(path.starts_with('/') ? path : "/" + path)}};
  if (description) fields.emplace_back("description", text_field(*description));
  for (changeset::Value::Member& field : more) fields.push_back(std::move(field));
  return type_at(view, write(view, "type_define", std::move(fields)), "the type " + path);
}

[[nodiscard]] std::vector<PyTypeMember> members_of(const PyDataType& t) {
  const program::DataTypeRecord& record = record_of(t);
  std::vector<PyTypeMember> out;
  for (const program::TypeComponent& c : record.components) out.push_back({t.view, c.name, c.type, c.offset, c.length, c.ordinal, c.comment, false});
  return out;
}

}  // namespace

std::string type_text(nb::handle type) {
  if (nb::isinstance<PyDataType>(type)) {
    const PyDataType& t = nb::cast<const PyDataType&>(type);
    return types_of(t.view).path(record_of(t).id);
  }
  if (PyUnicode_Check(type.ptr())) return nb::cast<std::string>(type);
  throw nb::type_error("a data type is given as it is written (\"int\", \"char *\", \"/net/packet[4]\"), or as one of p.types");
}

std::optional<PyDataType> data_type_of(const ViewPtr& view, std::int64_t id) {
  return types_of(view).find(id) != nullptr ? std::optional(PyDataType{view, id}) : std::nullopt;
}

void bind_types(nb::module_& m) {
  bind_id_iterator<PyDataType>(m, "_DataTypeIterator");

  nb::class_<PyTypeMember>(m, "TypeMember",
                           "A member of a structure or a union, or a parameter of a function type, as it was\n"
                           "when read.\n\n"
                           "    >>> for mem in p.types[\"packet\"].members:\n"
                           "    ...     print(mem.offset, mem.type, mem.name)")
      .def_prop_ro("name", [](const PyTypeMember& mem) { return mem.name; }, "Its name, or None for one that has none.")
      .def_prop_ro("type", [](const PyTypeMember& mem) { return types_of(mem.view).display_name(mem.type); }, "Its data type's name.")
      .def_prop_ro("data_type", [](const PyTypeMember& mem) { return data_type_of(mem.view, mem.type); }, "Its data type, or None for one the program doesn't store (a bit field, undefined bytes).")
      .def_prop_ro("offset", [](const PyTypeMember& mem) { return mem.offset; }, "Where it starts in its structure, in bytes; 0 in a union, and for a parameter.")
      .def_prop_ro("length", [](const PyTypeMember& mem) { return mem.length; }, "Its length in bytes.")
      .def_prop_ro("ordinal", [](const PyTypeMember& mem) { return mem.ordinal; }, "Its place among the members, from 0.")
      .def_prop_ro("comment", [](const PyTypeMember& mem) { return mem.comment; }, "Its comment, or None.")
      .def("__repr__", [](const PyTypeMember& mem) {
        return std::string(mem.parameter ? "<TypeMember parameter " : "<TypeMember ") + (mem.view->closed() ? std::string("?") : types_of(mem.view).display_name(mem.type)) + " " + mem.name.value_or("") + ">";
      });

  nb::class_<PyDataType>(m, "DataType",
                         "One of the program's data types.\n\n"
                         "    >>> t = p.types[\"packet\"]\n"
                         "    >>> t.kind, t.path, t.length\n"
                         "    ('struct', '/net/packet', 12)\n"
                         "    >>> [(mem.offset, mem.type, mem.name) for mem in t.members]")
      .def_prop_ro("name", [](const PyDataType& t) { return types_of(t.view).name(record_of(t).id); }, "Its name: ``'packet'``, ``'char *'``, ``'int[4]'``.")
      .def_prop_ro("path", [](const PyDataType& t) { return types_of(t.view).path(record_of(t).id); }, "Its category and name: ``'/net/packet'``.")
      .def_prop_ro("category", [](const PyDataType& t) { return types_of(t.view).type_category(record_of(t).id); }, "The category it is in: ``'/net'``, ``'/'``.")
      .def_prop_ro("kind", [](const PyDataType& t) { return std::string(kind_name(record_of(t))); },
                   "What it is: ``'struct'``, ``'union'``, ``'enum'``, ``'typedef'``, ``'function'``, ``'pointer'``, ``'array'`` or ``'builtin'``.")
      .def_prop_ro("length", [](const PyDataType& t) { return types_of(t.view).length(record_of(t).id); }, "Its length in bytes; less than 1 for one whose length isn't fixed.")
      .def_prop_ro("alignment", [](const PyDataType& t) { return types_of(t.view).alignment(record_of(t).id); }, "Its alignment in bytes.")
      .def_prop_ro(
          "description",
          [](const PyDataType& t) {
            const program::DataTypeRecord& record = record_of(t);
            return record.kind == program::TypeKind::FunctionDef ? record.comment : record.description;
          },
          "Its description, or None.")
      .def_prop_ro("source_archive", [](const PyDataType& t) { return types_of(t.view).source_archive_name(record_of(t)); },
                   "The archive it came from, by name: the program's own for one defined here, ``'BuiltInTypes'``.")
      .def_prop_ro("members", [](const PyDataType& t) { return members_of(t); }, "A structure's or a union's members, in order; empty for anything else.")
      .def_prop_ro(
          "values",
          [](const PyDataType& t) {
            nb::dict out;
            for (const auto& [name, value] : record_of(t).values) out[nb::str(name.c_str(), name.size())] = value;
            return out;
          },
          "An enum's values, by name; empty for anything else.")
      .def_prop_ro(
          "value_comments",
          [](const PyDataType& t) {
            const program::DataTypeRecord& record = record_of(t);
            nb::dict out;
            for (std::size_t i = 0; i < record.values.size() && i < record.value_comments.size(); ++i) {
              if (record.value_comments[i] && !record.value_comments[i]->empty()) out[nb::str(record.values[i].first.c_str(), record.values[i].first.size())] = *record.value_comments[i];
            }
            return out;
          },
          "The comments of an enum's values that have one, by name.")
      .def_prop_ro(
          "target",
          [](const PyDataType& t) -> std::optional<PyDataType> {
            const program::DataTypeRecord& record = record_of(t);
            const bool has = record.kind == program::TypeKind::Typedef || record.kind == program::TypeKind::Pointer || record.kind == program::TypeKind::Array;
            return has ? data_type_of(t.view, record.target) : std::nullopt;
          },
          "What a typedef stands for, a pointer points to, or an array is of; None for anything else.")
      .def_prop_ro("count", [](const PyDataType& t) { return record_of(t).kind == program::TypeKind::Array ? record_of(t).count : 0; }, "How many elements an array has; 0 for anything else.")
      .def_prop_ro(
          "prototype",
          [](const PyDataType& t) -> std::optional<std::string> {
            const program::DataTypeRecord& record = record_of(t);
            return record.kind == program::TypeKind::FunctionDef ? std::optional(types_of(t.view).prototype(record)) : std::nullopt;
          },
          "A function type's prototype as C, or None for anything else.")
      .def_prop_rw(
          "return_type",
          [](const PyDataType& t) -> std::optional<std::string> {
            const program::DataTypeRecord& record = record_of(t);
            return record.kind == program::TypeKind::FunctionDef ? std::optional(types_of(t.view).display_name(record.target)) : std::nullopt;
          },
          [](PyDataType& t, const std::string& type) {
            if (record_of(t).kind != program::TypeKind::FunctionDef) throw nb::value_error("only a function type returns something");
            (void)write(t.view, "type_function_return", {{"type", text_field(types_of(t.view).path(t.id))}, {"return", text_field(type)}});
          },
          "What a function type returns, by the type's name, or None for anything else. It can be set.")
      .def_prop_ro(
          "params",
          [](const PyDataType& t) {
            std::vector<PyTypeMember> out;
            for (const program::TypeParameter& p : record_of(t).params) out.push_back({t.view, p.name, p.type, 0, p.length, p.ordinal, p.comment, true});
            return out;
          },
          "A function type's parameters, in order; empty for anything else.")
      .def(
          "add",
          [](PyDataType& t, nb::handle type, const std::optional<std::string>& name, const std::optional<int>& length, const std::optional<std::string>& comment) {
            const program::DataTypeRecord& record = record_of(t);
            if (record.kind != program::TypeKind::Composite) throw nb::value_error("only a structure or a union has members to add to");
            changeset::Value::Object fields{{"type", text_field(types_of(t.view).path(t.id))}, {"member", text_field(type_text(type))}};
            if (length) fields.emplace_back("length", changeset::Value::integer(*length));
            if (name) fields.emplace_back("name", text_field(*name));
            if (comment) fields.emplace_back("comment", text_field(*comment));
            (void)write(t.view, "type_member_add", std::move(fields));
          },
          nb::arg("type"), nb::arg("name") = nb::none(), nb::kw_only(), nb::arg("length") = nb::none(), nb::arg("comment") = nb::none(),
          "Adds a member at the end of a structure that isn't packed, or to a union:\n"
          "``t.add(\"int\", \"count\")``. ``length`` is for a type whose length isn't fixed.")
      .def(
          "replace",
          [](PyDataType& t, int offset, nb::handle type, const std::optional<std::string>& name, const std::optional<int>& length, const std::optional<std::string>& comment) {
            const program::DataTypeRecord& record = record_of(t);
            if (record.kind != program::TypeKind::Composite || record.is_union) throw nb::value_error("only a structure has members at offsets");
            changeset::Value::Object fields{{"type", text_field(types_of(t.view).path(t.id))}, {"offset", changeset::Value::integer(offset)}, {"member", text_field(type_text(type))}};
            if (length) fields.emplace_back("length", changeset::Value::integer(*length));
            if (name) fields.emplace_back("name", text_field(*name));
            if (comment) fields.emplace_back("comment", text_field(*comment));
            (void)write(t.view, "type_member_replace", std::move(fields));
          },
          nb::arg("offset"), nb::arg("type"), nb::arg("name") = nb::none(), nb::kw_only(), nb::arg("length") = nb::none(), nb::arg("comment") = nb::none(),
          "Puts a member at an offset of a structure that isn't packed, over what is there:\n"
          "``t.replace(8, \"char[4]\", \"tag\")``.")
      .def(
          "set_argument",
          [](PyDataType& t, int ordinal, nb::handle type, const std::optional<std::string>& name, const std::optional<std::string>& comment) {
            if (record_of(t).kind != program::TypeKind::FunctionDef) throw nb::value_error("only a function type has arguments");
            changeset::Value::Object fields{{"type", text_field(types_of(t.view).path(t.id))}, {"ordinal", changeset::Value::integer(ordinal)}, {"member", text_field(type_text(type))}};
            if (name) fields.emplace_back("name", text_field(*name));
            if (comment) fields.emplace_back("comment", text_field(*comment));
            (void)write(t.view, "type_function_argument", std::move(fields));
          },
          nb::arg("ordinal"), nb::arg("type"), nb::arg("name") = nb::none(), nb::kw_only(), nb::arg("comment") = nb::none(),
          "Sets a function type's argument at a place, from 0; those before it are made if they\n"
          "aren't there.")
      .def("__eq__",
           [](const PyDataType& t, nb::handle other) -> nb::object {
             if (!nb::isinstance<PyDataType>(other)) return nb::borrow(Py_NotImplemented);
             const PyDataType& o = nb::cast<const PyDataType&>(other);
             return nb::bool_(t.view == o.view && t.id == o.id);
           },
           nb::arg("other").none())
      .def("__hash__", [](const PyDataType& t) -> Py_hash_t { return PyObject_Hash(nb::make_tuple(reinterpret_cast<std::uintptr_t>(t.view.get()), t.id).ptr()); })
      .def("__str__", [](const PyDataType& t) { return types_of(t.view).name(record_of(t).id); })
      .def("__repr__", [](const PyDataType& t) {
        const program::DataTypeRecord* record = t.view->closed() ? nullptr : t.view->model->types().find(t.id);
        if (record == nullptr) return std::string("<DataType (gone)>");
        return "<DataType " + std::string(kind_name(*record)) + " " + t.view->model->types().path(t.id) + ">";
      });

  nb::class_<PyTypeSet>(m, "TypeSet",
                        "A program's data types, as its data type manager lists them: by name, or by path.\n\n"
                        "    >>> p.types[\"int\"], p.types[\"/net/packet\"]\n"
                        "    >>> packet = p.types.struct(\"/net/packet\", [(\"int\", \"len\"), (\"char[8]\", \"tag\")])\n"
                        "    >>> p.data.create(0x404000, \"packet\")")
      .def("__len__", [](const PyTypeSet& s) { return types_of(s.view).listed().size(); })
      .def_prop_ro(
          "archives",
          [](const PyTypeSet& s) {
            // Record 0 is the program's own, record 1 the built-in types: neither is an archive it took from.
            std::vector<std::string> names;
            for (const auto& [record, archive] : types_of(s.view).source_archives()) {
              if (record > 1) names.push_back(archive.name);
            }
            std::ranges::sort(names);
            return names;
          },
          "The data type archives its types were taken from, by name, sorted:\n"
          "``['generic_clib_64']``. A type says which is its own with ``source_archive``, and\n"
          "``from_archive()`` takes one more from an archive's file.")
      .def("__iter__",
           [](const PyTypeSet& s) {
             IdIterator<PyDataType> it{s.view, {}, 0};
             for (const program::DataTypeRecord* t : types_of(s.view).listed()) it.ids.push_back(t->id);
             return it;
           })
      .def(
          "__getitem__",
          [](const PyTypeSet& s, const std::string& name) {
            const program::DataTypeRecord* found = types_of(s.view).listed_named(name);
            if (found == nullptr) raise_error("NotFound", "the program has no data type " + name);
            return PyDataType{s.view, found->id};
          },
          nb::arg("name"), "The type of a name or a path: the first, where several categories have one of that name. Raises :class:`NotFound` for none.")
      .def(
          "get",
          [](const PyTypeSet& s, const std::string& name, nb::object otherwise) -> nb::object {
            const program::DataTypeRecord* found = types_of(s.view).listed_named(name);
            return found != nullptr ? nb::cast(PyDataType{s.view, found->id}) : otherwise;
          },
          nb::arg("name"), nb::arg("default") = nb::none(), "As ``types[name]``, with ``default`` where there is no such type.")
      .def(
          "named",
          [](const PyTypeSet& s, const std::string& name) {
            std::vector<PyDataType> out;
            for (const program::DataTypeRecord* t : types_of(s.view).named_like(name)) out.push_back({s.view, t->id});
            return out;
          },
          nb::arg("name"), "Every type of a name, in whatever category, with those renamed ``name.conflict`` for it.")
      .def("__contains__",
           [](const PyTypeSet& s, nb::handle value) {
             if (nb::isinstance<PyDataType>(value)) {
               const PyDataType& t = nb::cast<const PyDataType&>(value);
               return t.view == s.view && types_of(s.view).find(t.id) != nullptr;
             }
             return PyUnicode_Check(value.ptr()) && types_of(s.view).listed_named(nb::cast<std::string>(value)) != nullptr;
           },
           nb::arg("other").none())
      .def(
          "struct",
          [](const PyTypeSet& s, const std::string& path, nb::handle members, const std::optional<std::string>& description, const std::optional<int>& length, const std::optional<int>& packing) {
            changeset::Value::Object more{{"members", members_value(members, false)}};
            if (length) more.emplace_back("length", changeset::Value::integer(*length));
            if (packing) more.emplace_back("packing", changeset::Value::integer(*packing));
            return define(s.view, "struct", path, std::move(more), description);
          },
          nb::arg("path"), nb::arg("members") = nb::none(), nb::kw_only(), nb::arg("description") = nb::none(), nb::arg("length") = nb::none(), nb::arg("packing") = nb::none(),
          "Defines a structure, at a name or a path of categories and a name, and gives it:\n"
          "``p.types.struct(\"/net/packet\", [(\"int\", \"len\"), (\"char[8]\", \"tag\", \"what it is\")])``.\n"
          "A member is a ``(type, name)`` or ``(type, name, comment)`` tuple, a type's name alone, or a\n"
          "dict with ``type``, ``name``, ``comment``, ``length`` (of a type whose length isn't fixed),\n"
          "``offset`` (where it goes, past those before it) and ``bits`` (a bit field's width, in a\n"
          "packed structure). ``packing`` packs it (0 for the default packing). ``length`` makes it\n"
          "that many undefined bytes to begin with, for ``replace`` to put members over.\n\n"
          "As the data type manager resolves a type: one the same at that path is given as it is,\n"
          "and a different one of the name is left alone, this one named ``name.conflict``.")
      .def(
          "union",
          [](const PyTypeSet& s, const std::string& path, nb::handle members, const std::optional<std::string>& description, const std::optional<int>& packing) {
            changeset::Value::Object more{{"members", members_value(members, false)}};
            if (packing) more.emplace_back("packing", changeset::Value::integer(*packing));
            return define(s.view, "union", path, std::move(more), description);
          },
          nb::arg("path"), nb::arg("members") = nb::none(), nb::kw_only(), nb::arg("description") = nb::none(), nb::arg("packing") = nb::none(),
          "Defines a union, its members given as a structure's are, and gives it.")
      .def(
          "enum",
          [](const PyTypeSet& s, const std::string& path, nb::handle values, int size, const std::optional<std::string>& description) {
            return define(s.view, "enum", path, {{"values", values_value(values)}, {"length", changeset::Value::integer(size)}}, description);
          },
          nb::arg("path"), nb::arg("values"), nb::kw_only(), nb::arg("size") = 4, nb::arg("description") = nb::none(),
          "Defines an enum of ``size`` bytes, and gives it. Its values are a dict of names to numbers,\n"
          "or ``(name, value)`` and ``(name, value, comment)`` tuples:\n"
          "``p.types.enum(\"color\", {\"RED\": 0, \"GREEN\": 1})``.")
      .def(
          "typedef",
          [](const PyTypeSet& s, const std::string& path, nb::handle type) { return define(s.view, "typedef", path, {{"type", text_field(type_text(type))}}, std::nullopt); },
          nb::arg("path"), nb::arg("type"), "Defines a typedef of a type as written, and gives it: ``p.types.typedef(\"handle_t\", \"void *\")``.")
      .def(
          "function",
          [](const PyTypeSet& s, const std::string& path, const std::string& returns, nb::handle params, const std::optional<std::string>& description) {
            // A function definition is made empty, and given what it returns and its arguments
            // after: one already at the path that says the same is given as it is.
            const changeset::Value wanted = members_value(params, true);
            const std::string full = path.starts_with('/') ? path : "/" + path;
            const auto text_of = [](const changeset::Value& member, std::string_view key) {
              const changeset::Value* v = member.find(key);
              return v != nullptr && v->as_text() != nullptr ? std::optional(*v->as_text()) : std::nullopt;
            };
            if (const program::DataTypeRecord* there = types_of(s.view).listed_named(full); there != nullptr && there->kind == program::TypeKind::FunctionDef) {
              const program::DataTypeManager& types = types_of(s.view);
              bool same = types.display_name(there->target) == returns && there->params.size() == wanted.as_list()->size();
              for (std::size_t i = 0; same && i < there->params.size(); ++i) {
                const changeset::Value& member = (*wanted.as_list())[i];
                same = types.display_name(there->params[i].type) == text_of(member, "type").value_or("") && there->params[i].name == text_of(member, "name");
              }
              if (same) return PyDataType{s.view, there->id};
            }
            PyDataType made = define(s.view, "function", path, {}, description);
            const std::string at = types_of(s.view).path(made.id);
            (void)write(s.view, "type_function_return", {{"type", text_field(at)}, {"return", text_field(returns)}});
            int ordinal = 0;
            for (const changeset::Value& member : *wanted.as_list()) {
              changeset::Value::Object fields{{"type", text_field(at)}, {"ordinal", changeset::Value::integer(ordinal++)}, {"member", text_field(text_of(member, "type").value_or(""))}};
              if (const auto name = text_of(member, "name")) fields.emplace_back("name", text_field(*name));
              if (const auto comment = text_of(member, "comment")) fields.emplace_back("comment", text_field(*comment));
              (void)write(s.view, "type_function_argument", std::move(fields));
            }
            return made;
          },
          nb::arg("path"), nb::arg("returns") = "void", nb::arg("params") = nb::none(), nb::kw_only(), nb::arg("description") = nb::none(),
          "Defines a function type (a function definition), and gives it: what it returns, and its\n"
          "parameters as ``(type, name)`` tuples or types' names:\n"
          "``p.types.function(\"callback_t\", \"int\", [(\"void *\", \"ctx\"), \"int\"])``.")
      .def(
          "resolve", [](const PyTypeSet& s, const std::string& type) { return type_at(s.view, write(s.view, "type_resolve", {{"type", text_field(type)}}), "the type " + type); },
          nb::arg("type"), "The type as written, a pointer or an array of another made if the program hasn't it yet: ``p.types.resolve(\"packet *[4]\")``.")
      .def(
          "parse",
          [](const PyTypeSet& s, nb::handle files, const std::optional<std::string>& profile, nb::handle includes, nb::handle options, nb::handle maps,
             const std::optional<std::string>& cwd, const std::optional<std::string>& mode, nb::handle standard) {
            // Each a str, or a list of them: one a line, as the dialog's lists and text are.
            const auto lines = [](nb::handle value, const char* what) -> std::optional<std::string> {
              if (value.is_none()) return std::nullopt;
              if (nb::isinstance<nb::str>(value)) return nb::cast<std::string>(value);
              std::string out;
              for (nb::handle item : value) {
                if (!nb::isinstance<nb::str>(item)) throw nb::type_error((std::string(what) + " is a str or a list of them").c_str());
                out += nb::cast<std::string>(item) + "\n";
              }
              return out;
            };
            changeset::Value::Object fields;
            if (profile) fields.emplace_back("profile", text_field(*profile));
            for (const auto& [name, value] : {std::pair{"files", files}, std::pair{"includes", includes}, std::pair{"options", options}}) {
              if (auto text = lines(value, name)) fields.emplace_back(name, text_field(*text));
            }
            if (!maps.is_none()) {
              std::string text;
              if (nb::isinstance<nb::dict>(maps)) {
                for (auto [from, to] : nb::cast<nb::dict>(maps)) text += nb::cast<std::string>(from) + "=" + nb::cast<std::string>(to) + "\n";
              } else if (auto given = lines(maps, "maps")) {
                text = *given;
              }
              fields.emplace_back("maps", text_field(text));
            }
            if (cwd) fields.emplace_back("cwd", text_field(*cwd));
            if (mode) {
              if (*mode != "ghidra" && *mode != "standard") throw nb::value_error("mode is \"ghidra\" or \"standard\"");
              fields.emplace_back("mode", text_field(*mode));
            }
            if (!standard.is_none()) {
              // The standards mode's settings, as the type_parse op names them.
              if (!nb::isinstance<nb::dict>(standard)) throw nb::type_error("standard is a dict of the standards mode's settings");
              static constexpr std::string_view kText[] = {"predefined", "sizes", "includes_case"};
              static constexpr std::string_view kFlags[] = {"apply_with_errors", "compiler_layouts", "categories", "functions_category", "defines",
                                                            "name_function_objects", "rename_typedef_enums", "write_output"};
              for (auto [key, value] : nb::cast<nb::dict>(standard)) {
                const std::string name = nb::cast<std::string>(key);
                if (std::ranges::find(kText, name) != std::end(kText)) {
                  fields.emplace_back(name, text_field(nb::cast<std::string>(value)));
                } else if (std::ranges::find(kFlags, name) != std::end(kFlags)) {
                  fields.emplace_back(name, changeset::Value::boolean(nb::cast<bool>(value)));
                } else if (name == "error_limit") {
                  fields.emplace_back(name, changeset::Value::integer(nb::cast<std::int64_t>(value)));
                } else {
                  throw nb::value_error(("not a standards mode setting: " + name).c_str());
                }
              }
            }
            return to_python(write(s.view, "type_parse", std::move(fields)));
          },
          nb::arg("files") = nb::none(), nb::kw_only(), nb::arg("profile") = nb::none(), nb::arg("includes") = nb::none(), nb::arg("options") = nb::none(),
          nb::arg("maps") = nb::none(), nb::arg("cwd") = nb::none(), nb::arg("mode") = nb::none(), nb::arg("standard") = nb::none(),
          "Parses C headers into the program as Parse C Source does, one step of undo, and\n"
          "says how it went: ``p.types.parse([\"/usr/include/zlib.h\"], options=[\"-D_GNU_SOURCE\"])``.\n"
          "``profile`` is a parser profile (.prf) whose files, options and include paths come first;\n"
          "``files``, ``includes`` and ``options`` are a str or a list of them, one a line;\n"
          "``maps`` are where a profile's paths are here, a dict of prefixes or ``FROM=TO`` lines.\n"
          "``cwd`` is where ``#include \"x\"`` looks first. ``mode`` is ``\"standard\"`` (C17 with the\n"
          "GNU and MSVC extensions, laid out as the compiler does) or ``\"ghidra\"`` (Ghidra's parser,\n"
          "quirks and all); by default one of Ghidra's shipped profiles parses in Ghidra's mode, the\n"
          "rest in the standards mode. ``standard`` is a dict of the standards mode's settings:\n"
          "``predefined``, ``sizes``, ``error_limit``, ``apply_with_errors``, ``compiler_layouts``,\n"
          "``categories``, ``functions_category``, ``defines``, ``name_function_objects``,\n"
          "``rename_typedef_enums``, ``write_output``, ``includes_case``. Gives a dict: ``ok``, ``preprocessed``,\n"
          "``mode``, ``made`` (new types by kind), ``count``, the messages (``cpp``, ``c``) and, where\n"
          "Ghidra's C parser stopped, ``thrown``; the standards mode adds ``errors``, ``warnings``,\n"
          "``skipped``, ``applied``, ``predefined``, and the structures ``laid_out`` as the compiler\n"
          "does, those whose Ghidra layout still differs (``differ``) and those not made (``problems``).")
      .def(
          "from_archive",
          [](const PyTypeSet& s, const std::string& archive, const std::string& type, const std::string& handler) {
            constexpr const char* kHandlers[] = {"default", "replace", "keep", "replace_empty", "dwarf"};
            if (std::ranges::none_of(kHandlers, [&](const char* known) { return handler == known; })) {
              throw nb::value_error("a conflict handler is \"default\" (rename and add), \"replace\", \"keep\", \"replace_empty\" or \"dwarf\"");
            }
            return type_at(s.view, write(s.view, "type_from_archive", {{"archive", text_field(archive)}, {"type", text_field(type)}, {"handler", text_field(handler)}}), "the type " + type);
          },
          nb::arg("archive"), nb::arg("type"), nb::kw_only(), nb::arg("handler") = "default",
          "Brings a type from a data type archive (a ``.gdt`` file, by its path) into the program,\n"
          "with what it is made of, and gives it. ``handler`` says what becomes of a different type\n"
          "of its name already here: ``\"default\"`` renames the new one and adds it, ``\"replace\"``,\n"
          "``\"keep\"``, ``\"replace_empty\"`` (only empty structures give way).");
}

}  // namespace geryon::script::detail
