// gy.Function and a program's functions.

#include <algorithm>
#include <optional>
#include <string>

#include <nanobind/stl/optional.h>
#include <nanobind/stl/string.h>
#include <nanobind/stl/vector.h>

#include "bindings.hh"
#include "errors.hh"
#include "geryon/program/data_types.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/symbols.hh"

namespace geryon::script::detail {

namespace {

/// A function by its symbol's id: it lives in the view's model, whatever handle asked.
[[nodiscard]] const program::Function& function_of(const ViewPtr& view, std::int64_t id) {
  const program::Function* function = view->live().functions().find(id);
  if (function == nullptr || function->symbol == nullptr) raise_error("NotFound", "the function is gone");
  return *function;
}
[[nodiscard]] const program::Function& function_of(const PyFunction& f) { return function_of(f.view, f.id); }

[[nodiscard]] std::string name_of(const PyFunction& f) { return f.view->live().symbols().name(*function_of(f).symbol); }

/// The functions of a name or full name: a full name's first, memory's before external ones, by
/// address.
[[nodiscard]] std::vector<std::int64_t> ids_named(const ViewPtr& view, const std::string& name) {
  const program::FunctionManager& functions = view->live().functions();
  const ProgramView::Names& names = view->names();
  std::vector<std::int64_t> ids;
  for (const auto* index : {&names.function_paths, &names.functions}) {
    const auto [first, last] = index->equal_range(name);
    for (auto it = first; it != last; ++it) {
      if (functions.find(it->second) != nullptr) ids.push_back(it->second);
    }
    if (!ids.empty()) break;
  }
  std::ranges::sort(ids, [&](std::int64_t a, std::int64_t b) {
    const program::Function& fa = *functions.find(a);
    const program::Function& fb = *functions.find(b);
    if (fa.external != fb.external) return !fa.external;
    return fa.entry < fb.entry;
  });
  ids.erase(std::unique(ids.begin(), ids.end()), ids.end());
  return ids;
}

/// The one function a name means, if it means one: the only one of the name, or the only one in
/// memory (a library function's thunk rather than the external function it goes to).
[[nodiscard]] std::optional<std::int64_t> id_named(const ViewPtr& view, const std::string& name) {
  const std::vector<std::int64_t> ids = ids_named(view, name);
  if (ids.empty()) return std::nullopt;
  if (ids.size() == 1) return ids.front();
  const program::FunctionManager& functions = view->live().functions();
  const auto in_memory = std::ranges::count_if(ids, [&](std::int64_t id) { return !functions.find(id)->external; });
  if (in_memory == 1) return ids.front();
  std::string where;
  for (std::int64_t id : ids) where += (where.empty() ? "" : ", ") + address_text(functions.find(id)->entry);
  raise_error("Conflict", std::to_string(ids.size()) + " functions are named " + name + ", at " + where + ": give its full name, or take them all with functions.named()");
}

[[nodiscard]] std::optional<PyFunction> wrap(const ViewPtr& view, const program::Function* function) {
  return function != nullptr ? std::optional(PyFunction{view, function->id}) : std::nullopt;
}

void set_flag(const PyFunction& f, const char* flag, bool on) {
  (void)write(f.view, "function_flag", {{"entry", address_field(function_of(f).entry)}, {"flag", text_field(flag)}, {"on", changeset::Value::boolean(on)}});
}

/// A parameter, a local or the return: found again at each use, by its symbol, or for one that
/// has none (the return, an auto-parameter) by what it is.
struct PyVariable {
  ViewPtr view;
  std::int64_t function = 0;
  std::string kind;  ///< "parameter", "local" or "return"
  std::int64_t symbol = 0;
  int ordinal = -1;
};
/// A function's parameters, or its locals.
struct PyVariableList {
  ViewPtr view;
  std::int64_t function = 0;
  bool parameters = true;
};
/// A function's stack frame.
struct PyStackFrame {
  ViewPtr view;
  std::int64_t function = 0;
};

[[nodiscard]] const program::Function& function_of(const PyVariable& v) { return function_of(v.view, v.function); }

[[nodiscard]] program::Variable variable_of(const PyVariable& v) {
  const program::Function& f = function_of(v);
  const program::FunctionManager& functions = v.view->live().functions();
  if (v.kind == "return") return functions.return_value(f);
  for (program::Variable& each : v.kind == "parameter" ? functions.parameters(f) : functions.local_variables(f)) {
    if (v.symbol != 0 ? each.symbol == v.symbol : (each.symbol == 0 && each.ordinal == v.ordinal)) return std::move(each);
  }
  raise_error("NotFound", "the variable is gone");
}

[[nodiscard]] PyVariable wrap(const ViewPtr& view, std::int64_t function, const program::Variable& v, const char* kind) {
  return {view, function, kind, v.symbol, std::string_view(kind) == "return" ? -1 : v.ordinal};
}

[[nodiscard]] std::vector<PyVariable> variables_of(const PyVariableList& l) {
  const program::Function& f = function_of(l.view, l.function);
  const program::FunctionManager& functions = l.view->live().functions();
  std::vector<PyVariable> out;
  for (const program::Variable& v : l.parameters ? functions.parameters(f) : functions.local_variables(f)) out.push_back(wrap(l.view, l.function, v, l.parameters ? "parameter" : "local"));
  return out;
}

[[nodiscard]] std::string type_of(const PyVariable& v, const program::Variable& found) {
  const listing::ListingModel& model = v.view->live();
  return program::var_type_display(model.types(), model.functions().data_type(found, v.kind == "return"));
}

/// The fields an op finds a function by, and a variable of it.
[[nodiscard]] changeset::Value::Object entry_of(const ViewPtr& view, std::int64_t function) {
  return {{"entry", address_field(function_of(view, function).entry)}};
}
[[nodiscard]] changeset::Value::Object named(const PyVariable& v) {
  changeset::Value::Object fields = entry_of(v.view, v.function);
  fields.emplace_back("name", text_field(variable_of(v).name));
  return fields;
}

/// What `fn.params.add`, `fn.locals.add` and `fn.update` take of a new variable.
void variable_fields(changeset::Value::Object& fields, const std::optional<std::string>& name, const std::optional<std::string>& type, const std::optional<std::int64_t>& stack,
                     const std::optional<std::string>& reg, const std::optional<std::string>& comment, const std::optional<std::string>& source) {
  if (stack && reg) throw nb::value_error("a variable is on the stack or in a register, not both");
  if (name) fields.emplace_back("name", text_field(*name));
  if (type) fields.emplace_back("type", text_field(*type));
  if (stack) fields.emplace_back("stack", changeset::Value::integer(*stack));
  if (reg) fields.emplace_back("register", text_field(*reg));
  if (comment) fields.emplace_back("comment", text_field(*comment));
  if (source) fields.emplace_back("source", source_field(*source));
}

/// One of `fn.update`'s parameters: a dict of what `params.add` takes, or a (type, name) pair.
[[nodiscard]] changeset::Value parameter_value(nb::handle given) {
  changeset::Value::Object fields;
  const auto text = [](nb::handle value) -> std::optional<std::string> { return value.is_none() ? std::nullopt : std::optional(nb::cast<std::string>(value)); };
  if (PyDict_Check(given.ptr())) {
    const nb::dict d = nb::borrow<nb::dict>(given);
    const auto get = [&](const char* key) -> nb::object { return d.contains(key) ? nb::object(d[key]) : nb::none(); };
    for (auto [key, value] : d) {
      const std::string name = nb::cast<std::string>(key);
      if (name != "name" && name != "type" && name != "stack" && name != "register" && name != "comment" && name != "source") {
        throw nb::value_error(("a parameter has a name, a type, a stack offset or a register, a comment and a source, not \"" + name + "\"").c_str());
      }
    }
    const nb::object stack = get("stack");
    variable_fields(fields, text(get("name")), text(get("type")), stack.is_none() ? std::nullopt : std::optional(nb::cast<std::int64_t>(stack)), text(get("register")), text(get("comment")),
                    text(get("source")));
  } else if (PyTuple_Check(given.ptr()) && nb::len(given) == 2) {
    const nb::tuple t = nb::borrow<nb::tuple>(given);
    variable_fields(fields, text(t[1]), text(t[0]), std::nullopt, std::nullopt, std::nullopt, std::nullopt);
  } else if (PyUnicode_Check(given.ptr())) {
    fields.emplace_back("type", text_field(nb::cast<std::string>(given)));
  } else {
    throw nb::type_error("a parameter is a (type, name) pair, a type's name, or a dict with name, type, stack, register, comment, source");
  }
  return changeset::Value::object(std::move(fields));
}

/// The program's function tags, by name: those no function has too.
[[nodiscard]] std::vector<program::FunctionTag> tags_of(const ViewPtr& view) {
  (void)view->live();
  std::vector<program::FunctionTag> tags = unwrap(view->program->function_tags());
  std::ranges::sort(tags, {}, &program::FunctionTag::name);
  return tags;
}

[[nodiscard]] program::FunctionTag tag_of(const PyFunctionTag& tag) {
  for (program::FunctionTag& t : tags_of(tag.view)) {
    if (t.name == tag.name) return std::move(t);
  }
  raise_error("NotFound", "no function tag is called " + tag.name);
}

/// The functions that have a tag: those in memory by address, then the external ones.
[[nodiscard]] std::vector<PyFunction> tagged(const ViewPtr& view, const std::string& tag) {
  std::vector<PyFunction> out;
  for (const program::Function& f : view->live().functions().all()) {
    if (std::ranges::binary_search(f.tags, tag)) out.push_back({view, f.id});
  }
  return out;
}

}  // namespace

void bind_functions(nb::module_& m) {
  bind_id_iterator<PyFunction>(m, "_FunctionIterator");

  nb::class_<PyVariable>(m, "Variable",
                         "A function's parameter, local variable or return, as the program has it.\n\n"
                         "    >>> for v in fn.params: print(v.ordinal, v.type, v.name, v.storage)\n"
                         "    >>> fn.params[0].name = \"count\"\n"
                         "    >>> fn.returns.type = \"int\"")
      .def_prop_rw(
          "name", [](const PyVariable& v) { return v.kind == "return" ? std::string("<RETURN>") : variable_of(v).name; },
          [](PyVariable& v, const std::string& name) {
            if (v.kind == "return") throw nb::value_error("a return has no name to give");
            changeset::Value::Object fields = named(v);
            fields.emplace_back("new_name", text_field(name));
            (void)write(v.view, "variable_rename", std::move(fields));
          },
          "Its name; a return's is ``'<RETURN>'``. Setting it renames the variable.")
      .def_prop_rw(
          "type", [](const PyVariable& v) { return type_of(v, variable_of(v)); },
          [](PyVariable& v, const std::string& type) {
            if (v.kind == "return") {
              changeset::Value::Object fields = entry_of(v.view, v.function);
              fields.emplace_back("type", text_field(type));
              (void)write(v.view, "function_return", std::move(fields));
              return;
            }
            changeset::Value::Object fields = named(v);
            fields.emplace_back("type", text_field(type));
            (void)write(v.view, "variable_retype", std::move(fields));
          },
          "Its data type. Setting it retypes the variable, or for a return sets what the function\n"
          "returns; ``retype(type, force=True)`` moves what is in the way.")
      .def(
          "retype",
          [](PyVariable& v, const std::string& type, bool force) {
            if (v.kind == "return") throw nb::value_error("a return's type is set as fn.returns.type, or fn.return_type");
            changeset::Value::Object fields = named(v);
            fields.emplace_back("type", text_field(type));
            if (force) fields.emplace_back("force", changeset::Value::boolean(true));
            (void)write(v.view, "variable_retype", std::move(fields));
          },
          nb::arg("type"), nb::kw_only(), nb::arg("force") = false,
          "Changes its type. With ``force``, variables that the bigger one now overlaps go.")
      .def_prop_rw(
          "comment",
          [](const PyVariable& v) -> std::optional<std::string> {
            const program::Symbol* symbol = v.symbol != 0 ? v.view->live().symbols().find(v.symbol) : nullptr;
            (void)variable_of(v);
            return symbol != nullptr ? symbol->comment : std::nullopt;
          },
          [](PyVariable& v, const std::optional<std::string>& comment) {
            if (v.kind == "return") throw nb::value_error("a return has no comment");
            changeset::Value::Object fields = named(v);
            fields.emplace_back("comment", text_field(comment.value_or("")));
            (void)write(v.view, "variable_comment", std::move(fields));
          },
          nb::for_setter(nb::arg("comment").none()), "Its comment, or None. It can be set, and cleared with None.")
      .def_prop_ro("storage", [](const PyVariable& v) { return program::storage_string(variable_of(v).storage, v.view->program->registers()); },
                   "Where it is kept: registers, a place on the stack.")
      .def_prop_ro("stack_offset", [](const PyVariable& v) { return variable_of(v).storage.stack_offset(); }, "Its offset in the stack frame, or None for one that isn't on the stack.")
      .def_prop_ro("size", [](const PyVariable& v) { return variable_of(v).storage.size(); }, "The size of its storage, in bytes.")
      .def_prop_ro("kind", [](const PyVariable& v) { return v.kind; }, "``'parameter'``, ``'local'`` or ``'return'``.")
      .def_prop_ro("ordinal", [](const PyVariable& v) { return v.kind == "return" ? -1 : variable_of(v).ordinal; }, "A parameter's place, from 0; -1 for a return.")
      .def_prop_ro("first_use", [](const PyVariable& v) { return variable_of(v).first_use; },
                   "A local's first use: how far into the function, in bytes, it starts to hold its value; 0 for one that holds it throughout.")
      .def_prop_ro(
          "source",
          [](const PyVariable& v) -> std::optional<std::string> {
            if (v.kind == "return") return std::nullopt;
            return v.view->live().symbols().source_name(variable_of(v).source);
          },
          "Where it came from: ``'USER_DEFINED'``, ``'ANALYSIS'``, ``'IMPORTED'``, ``'DEFAULT'``; None for a return.")
      .def_prop_ro("function", [](const PyVariable& v) { return PyFunction{v.view, function_of(v).id}; }, "The function it is of.")
      .def(
          "delete",
          [](PyVariable& v) {
            if (v.kind == "return") throw nb::value_error("a return isn't removed: set its type to void");
            if (v.kind == "parameter") {
              changeset::Value::Object fields = entry_of(v.view, v.function);
              fields.emplace_back("ordinal", changeset::Value::integer(variable_of(v).ordinal));
              (void)write(v.view, "param_remove", std::move(fields));
              return;
            }
            (void)write(v.view, "variable_remove", named(v));
          },
          "Removes the variable.")
      .def("__eq__",
           [](const PyVariable& v, nb::handle other) -> nb::object {
             if (!nb::isinstance<PyVariable>(other)) return nb::borrow(Py_NotImplemented);
             const PyVariable& o = nb::cast<const PyVariable&>(other);
             return nb::bool_(v.view == o.view && v.function == o.function && v.kind == o.kind && v.symbol == o.symbol && (v.symbol != 0 || v.ordinal == o.ordinal));
           },
           nb::arg("other").none())
      .def("__hash__",
           [](const PyVariable& v) -> Py_hash_t { return PyObject_Hash(nb::make_tuple(reinterpret_cast<std::uintptr_t>(v.view.get()), v.function, v.symbol, v.symbol != 0 ? 0 : v.ordinal).ptr()); })
      .def("__repr__", [](const PyVariable& v) {
        if (v.view->closed()) return std::string("<Variable (gone)>");
        const program::Function* f = v.view->model->functions().find(v.function);
        if (f == nullptr) return std::string("<Variable (gone)>");
        const program::FunctionManager& functions = v.view->model->functions();
        std::optional<program::Variable> found;
        if (v.kind == "return") {
          found = functions.return_value(*f);
        } else {
          for (program::Variable& each : v.kind == "parameter" ? functions.parameters(*f) : functions.local_variables(*f)) {
            if (v.symbol != 0 ? each.symbol == v.symbol : (each.symbol == 0 && each.ordinal == v.ordinal)) found = std::move(each);
          }
        }
        if (!found) return std::string("<Variable (gone)>");
        return "<Variable " + v.kind + " " + type_of(v, *found) + " " + (v.kind == "return" ? std::string("<RETURN>") : found->name) + ">";
      });

  nb::class_<PyVariableList>(m, "VariableList",
                             "A function's parameters in order, or its local variables: ``fn.params``, ``fn.locals``.\n"
                             "It reads as a list does, and by a variable's name.\n\n"
                             "    >>> fn.params.add(\"len\", \"size_t\")\n"
                             "    >>> fn.params[\"len\"].type, fn.params[0].name\n"
                             "    >>> fn.locals.add(\"buf\", \"char[16]\", stack=-0x20)")
      .def("__len__", [](const PyVariableList& l) { return variables_of(l).size(); })
      .def("__iter__", [](const PyVariableList& l) { return nb::iter(nb::cast(variables_of(l))); })
      .def(
          "__getitem__",
          [](const PyVariableList& l, nb::handle which) {
            std::vector<PyVariable> all = variables_of(l);
            if (PyUnicode_Check(which.ptr())) {
              const std::string name = nb::cast<std::string>(which);
              for (PyVariable& v : all) {
                if (variable_of(v).name == name) return v;
              }
              raise_error("NotFound", "no " + std::string(l.parameters ? "parameter" : "local variable") + " is named " + name);
            }
            std::int64_t index = nb::cast<std::int64_t>(which);
            if (index < 0) index += static_cast<std::int64_t>(all.size());
            if (index < 0 || index >= static_cast<std::int64_t>(all.size())) throw nb::index_error("no such variable");
            return all[static_cast<std::size_t>(index)];
          },
          nb::arg("which"), "A variable by its place, or by its name.")
      .def("__contains__",
           [](const PyVariableList& l, nb::handle value) {
             if (PyUnicode_Check(value.ptr())) {
               const std::string name = nb::cast<std::string>(value);
               return std::ranges::any_of(variables_of(l), [&](const PyVariable& v) { return variable_of(v).name == name; });
             }
             if (!nb::isinstance<PyVariable>(value)) return false;
             const PyVariable& wanted = nb::cast<const PyVariable&>(value);
             return std::ranges::any_of(variables_of(l), [&](const PyVariable& v) { return v.view == wanted.view && v.function == wanted.function && v.kind == wanted.kind && v.symbol == wanted.symbol && v.ordinal == wanted.ordinal; });
           },
           nb::arg("other").none())
      .def("__eq__",
           [](const PyVariableList& l, nb::handle other) -> nb::object {
             if (nb::isinstance<PyVariableList>(other)) {
               const PyVariableList& o = nb::cast<const PyVariableList&>(other);
               return nb::bool_(l.view == o.view && l.function == o.function && l.parameters == o.parameters);
             }
             if (!PyList_Check(other.ptr()) && !PyTuple_Check(other.ptr())) return nb::borrow(Py_NotImplemented);
             return nb::bool_(nb::cast(variables_of(l)).equal(nb::list(other)));
           },
           nb::arg("other").none())
      .def("__repr__",
           [](const PyVariableList& l) {
             if (l.view->closed() || l.view->model->functions().find(l.function) == nullptr) return std::string("[]");
             return nb::cast<std::string>(nb::repr(nb::cast(variables_of(l))));
           })
      .def(
          "add",
          [](const PyVariableList& l, const std::optional<std::string>& name, const std::optional<std::string>& type, const std::optional<std::int64_t>& stack,
             const std::optional<std::string>& reg, const std::optional<std::string>& comment, const std::optional<std::string>& source) -> std::optional<PyVariable> {
            changeset::Value::Object fields = entry_of(l.view, l.function);
            variable_fields(fields, name, type, stack, reg, comment, source);
            const std::size_t before = variables_of(l).size();
            (void)write(l.view, l.parameters ? "param_add" : "local_add", std::move(fields));
            std::vector<PyVariable> now = variables_of(l);
            if (l.parameters && now.size() > before) return now.back();  // a parameter goes at the end
            if (name) {
              for (PyVariable& v : now) {
                if (variable_of(v).name == *name) return v;
              }
            }
            return std::nullopt;
          },
          nb::arg("name") = nb::none(), nb::arg("type") = nb::none(), nb::kw_only(), nb::arg("stack") = nb::none(), nb::arg("register") = nb::none(),
          nb::arg("comment") = nb::none(), nb::arg("source") = nb::none(),
          "Adds a parameter at the end, or a local variable, and gives it. ``stack`` is its\n"
          "offset in the frame, or ``register`` the register it is in; with neither, a\n"
          "parameter's place is the calling convention's. ``type`` is a data type as written\n"
          "(``\"int\"``, ``\"char *\"``, ``\"packet[4]\"``); a name not given is Ghidra's default one.")
      .def(
          "remove",
          [](const PyVariableList& l, nb::handle which) {
            std::vector<PyVariable> all = variables_of(l);
            std::optional<PyVariable> found;
            if (nb::isinstance<PyVariable>(which)) {
              found = nb::cast<PyVariable>(which);
            } else if (PyUnicode_Check(which.ptr())) {
              const std::string name = nb::cast<std::string>(which);
              for (PyVariable& v : all) {
                if (variable_of(v).name == name) found = v;
              }
              if (!found) raise_error("NotFound", "no variable is named " + name);
            } else {
              std::int64_t index = nb::cast<std::int64_t>(which);
              if (index < 0) index += static_cast<std::int64_t>(all.size());
              if (index < 0 || index >= static_cast<std::int64_t>(all.size())) throw nb::index_error("no such variable");
              found = all[static_cast<std::size_t>(index)];
            }
            if (found->kind == "parameter") {
              changeset::Value::Object fields = entry_of(found->view, found->function);
              fields.emplace_back("ordinal", changeset::Value::integer(variable_of(*found).ordinal));
              (void)write(found->view, "param_remove", std::move(fields));
            } else {
              (void)write(found->view, "variable_remove", named(*found));
            }
          },
          nb::arg("which"), "Removes a variable: by its place, its name, or itself.")
      .def(
          "move",
          [](const PyVariableList& l, int from, int to) {
            if (!l.parameters) throw nb::value_error("local variables have no order to move in");
            changeset::Value::Object fields = entry_of(l.view, l.function);
            fields.emplace_back("from", changeset::Value::integer(from));
            fields.emplace_back("to", changeset::Value::integer(to));
            (void)write(l.view, "param_move", std::move(fields));
          },
          nb::arg("from_"), nb::arg("to"), "Moves a parameter from one place to another: ``fn.params.move(2, 0)``.");

  nb::class_<PyStackFrame>(m, "StackFrame",
                           "A function's stack frame: the variables on its stack, and its sizes.\n\n"
                           "    >>> fn.stack.set(-0x18, \"int\", \"count\")\n"
                           "    >>> [(v.stack_offset, v.name) for v in fn.stack]\n"
                           "    >>> fn.stack.clear(-0x18)")
      .def("__iter__",
           [](const PyStackFrame& s) {
             const program::Function& f = function_of(s.view, s.function);
             const program::FunctionManager& functions = s.view->live().functions();
             std::vector<std::pair<std::int64_t, PyVariable>> found;
             for (const program::Variable& v : functions.parameters(f)) {
               if (const auto offset = v.storage.stack_offset(); offset && v.storage.is_stack()) found.emplace_back(*offset, wrap(s.view, s.function, v, "parameter"));
             }
             for (const program::Variable& v : functions.local_variables(f)) {
               if (const auto offset = v.storage.stack_offset(); offset && v.storage.is_stack()) found.emplace_back(*offset, wrap(s.view, s.function, v, "local"));
             }
             std::ranges::stable_sort(found, {}, [](const auto& each) { return each.first; });
             std::vector<PyVariable> out;
             for (auto& [offset, v] : found) out.push_back(std::move(v));
             return nb::iter(nb::cast(out));
           })
      .def(
          "at",
          [](const PyStackFrame& s, std::int64_t offset) -> std::optional<PyVariable> {
            const program::Function& f = function_of(s.view, s.function);
            const program::FunctionManager& functions = s.view->live().functions();
            for (const bool parameters : {true, false}) {
              for (const program::Variable& v : parameters ? functions.parameters(f) : functions.local_variables(f)) {
                const auto start = v.storage.stack_offset();
                if (v.storage.is_stack() && start && offset >= *start && offset < *start + v.storage.size()) return wrap(s.view, s.function, v, parameters ? "parameter" : "local");
              }
            }
            return std::nullopt;
          },
          nb::arg("offset"), "The variable that holds an offset of the frame, or None.")
      .def(
          "set",
          [](const PyStackFrame& s, std::int64_t offset, const std::string& type, const std::optional<std::string>& name) {
            changeset::Value::Object fields = entry_of(s.view, s.function);
            if (name) fields.emplace_back("name", text_field(*name));
            fields.emplace_back("offset", changeset::Value::integer(offset));
            fields.emplace_back("type", text_field(type));
            (void)write(s.view, "stack_variable", std::move(fields));
          },
          nb::arg("offset"), nb::arg("type"), nb::arg("name") = nb::none(),
          "Makes a stack variable at an offset, as the stack frame editor does: a parameter where\n"
          "the frame keeps parameters, a local elsewhere. What was there gives way.")
      .def(
          "clear",
          [](const PyStackFrame& s, std::int64_t offset) {
            changeset::Value::Object fields = entry_of(s.view, s.function);
            fields.emplace_back("offset", changeset::Value::integer(offset));
            (void)write(s.view, "stack_clear", std::move(fields));
          },
          nb::arg("offset"),
          "Removes the stack variable that holds an offset. As Ghidra's stack frame does, it\n"
          "leaves the function's storage custom: ``fn.custom_storage = False`` gives it back to\n"
          "the calling convention.")
      .def_prop_rw(
          "local_size", [](const PyStackFrame& s) { return function_of(s.view, s.function).local_size; },
          [](PyStackFrame& s, int size) {
            changeset::Value::Object fields = entry_of(s.view, s.function);
            fields.emplace_back("local_size", changeset::Value::integer(size));
            (void)write(s.view, "function_frame", std::move(fields));
          },
          "The size of the frame's local part, in bytes. It can be set.")
      .def_prop_rw(
          "return_offset", [](const PyStackFrame& s) { return function_of(s.view, s.function).return_offset; },
          [](PyStackFrame& s, int offset) {
            changeset::Value::Object fields = entry_of(s.view, s.function);
            fields.emplace_back("return_offset", changeset::Value::integer(offset));
            (void)write(s.view, "function_frame", std::move(fields));
          },
          "The offset of the return address in the frame. It can be set.");

  nb::class_<PyFunction>(m, "Function",
                         "A function.\n\n"
                         "    >>> fn = p.functions[\"main\"]\n"
                         "    >>> fn.name, fn.address, fn.signature\n"
                         "    ('main', Address('00401000'), 'int main(int argc, char * * argv)')\n"
                         "    >>> 0x401004 in fn.body\n"
                         "    True")
      .def_prop_rw(
          "name", [](const PyFunction& f) { return name_of(f); },
          [](PyFunction& f, const std::string& name) {
            (void)write(f.view, "rename", {{"address", address_field(function_of(f).entry)}, {"name", text_field(name_of(f))}, {"new_name", text_field(name)}});
          },
          "Its name, without its namespace. Setting it renames the function: ``fn.name = \"parse_header\"``.")
      .def_prop_ro(
          "full_name", [](const PyFunction& f) { return f.view->live().symbols().path(*function_of(f).symbol); },
          "Its name with its namespaces: ``'std::vector::push_back'``.")
      .def_prop_rw(
          "namespace",
          [](const PyFunction& f) {
            const program::SymbolTable& symbols = f.view->live().symbols();
            const program::Symbol* parent = symbols.find(symbols.parent_namespace(*function_of(f).symbol));
            return parent != nullptr ? symbols.path(*parent) : std::string();
          },
          [](PyFunction& f, nb::handle to) {
            (void)write(f.view, "move", {{"address", address_field(function_of(f).entry)}, {"name", text_field(name_of(f))}, {"namespace", text_field(namespace_path(f.view, to))}});
          },
          nb::for_setter(nb::arg("namespace").none()),
          "The full name of the namespace it is in; empty for the global one. Setting it moves the\n"
          "function there: a full name, a namespace's Symbol, or None for the global one.")
      .def_prop_ro("symbol", [](const PyFunction& f) { return PySymbol{f.view, function_of(f).symbol->id}; }, "Its symbol.")
      .def_prop_ro("address", [](const PyFunction& f) { return PyAddress{f.view, function_of(f).entry}; }, "Its entry point.")
      .def_prop_rw(
          "signature", [](const PyFunction& f) { return f.view->live().signature(function_of(f)); },
          [](PyFunction& f, const std::string& text) { (void)write(f.view, "signature", {{"entry", address_field(function_of(f).entry)}, {"text", text_field(text)}}); },
          "Its prototype as C: ``'int main(int argc, char * * argv)'``. Setting it applies one:\n"
          "``fn.signature = \"int parse(char *buf, size_t n)\"``.")
      .def_prop_ro("body", [](const PyFunction& f) { return make_set(f.view, function_of(f).body); }, "The addresses that are its code. Empty for an external function.")
      .def_prop_ro("size", [](const PyFunction& f) { return listing::ListingModel::body_size(function_of(f)); }, "The size of its body, in bytes.")
      .def_prop_ro("is_external", [](const PyFunction& f) { return function_of(f).external; }, "Whether it is in another program: a library's function.")
      .def_prop_ro("is_thunk", [](const PyFunction& f) { return function_of(f).thunked.has_value(); }, "Whether it only passes control on to another function.")
      .def_prop_rw(
          "thunked",
          [](const PyFunction& f) -> std::optional<PyFunction> {
            const program::Function& function = function_of(f);
            return function.thunked ? wrap(f.view, f.view->live().functions().find(*function.thunked)) : std::nullopt;
          },
          [](PyFunction& f, nb::handle to) {
            changeset::Value::Object fields{{"entry", address_field(function_of(f).entry)}};
            if (!to.is_none()) fields.emplace_back("to", address_field(to_address(f.view, to)));
            (void)write(f.view, "function_thunk", std::move(fields));
          },
          nb::for_setter(nb::arg("to").none()),
          "The function a thunk goes on to, or None. Setting it makes this a thunk of a function\n"
          "(itself, or its entry point), or with None a function of its own again.")
      .def_prop_rw(
          "calling_convention", [](const PyFunction& f) { return f.view->live().functions().convention_name(function_of(f)); },
          [](PyFunction& f, const std::string& name) { (void)write(f.view, "function_convention", {{"entry", address_field(function_of(f).entry)}, {"name", text_field(name)}}); },
          "Its calling convention's name: ``'__stdcall'``, ``'default'`` or ``'unknown'``. It can be\n"
          "set, to one the compiler spec has.")
      .def_prop_rw(
          "return_type",
          [](const PyFunction& f) {
            const listing::ListingModel& model = f.view->live();
            return program::var_type_display(model.types(), model.functions().data_type(model.functions().return_value(function_of(f)), true));
          },
          [](PyFunction& f, const std::string& type) { (void)write(f.view, "function_return", {{"entry", address_field(function_of(f).entry)}, {"type", text_field(type)}}); },
          "What it returns, as a data type's name. It can be set: ``fn.return_type = \"int\"``.")
      .def_prop_rw(
          "purge", [](const PyFunction& f) { return function_of(f).purge; },
          [](PyFunction& f, int purge) { (void)write(f.view, "function_purge", {{"entry", address_field(function_of(f).entry)}, {"purge", changeset::Value::integer(purge)}}); },
          "How many bytes it takes off the stack as it returns, as Ghidra keeps it. It can be set.")
      .def_prop_rw(
          "call_fixup", [](const PyFunction& f) { return function_of(f).call_fixup; },
          [](PyFunction& f, const std::optional<std::string>& name) {
            changeset::Value::Object fields{{"entry", address_field(function_of(f).entry)}};
            if (name) fields.emplace_back("name", text_field(*name));
            (void)write(f.view, "function_call_fixup", std::move(fields));
          },
          nb::for_setter(nb::arg("name").none()),
          "The name of the call fixup that stands for calls to it in the decompiler, or None. It\n"
          "can be set, to a fixup of the compiler spec by its name, and cleared with None.")
      .def_prop_rw(
          "custom_storage", [](const PyFunction& f) { return function_of(f).custom_storage(); }, [](PyFunction& f, bool on) { set_flag(f, "custom", on); },
          "Whether its parameters are kept where they were put, not where its calling convention\n"
          "would put them. It can be set: on, each stays where the convention had it.")
      .def_prop_rw(
          "noreturn", [](const PyFunction& f) { return f.view->live().functions().resolved(function_of(f)).noreturn(); },
          [](PyFunction& f, bool on) { set_flag(f, "noreturn", on); }, "Whether it never returns. It can be set.")
      .def_prop_rw(
          "varargs", [](const PyFunction& f) { return f.view->live().functions().resolved(function_of(f)).varargs(); },
          [](PyFunction& f, bool on) { set_flag(f, "varargs", on); }, "Whether it takes a variable number of arguments. It can be set.")
      .def_prop_rw(
          "inline", [](const PyFunction& f) { return f.view->live().functions().resolved(function_of(f)).is_inline(); },
          [](PyFunction& f, bool on) { set_flag(f, "inline", on); }, "Whether it is marked inline. It can be set.")
      .def_prop_ro("tags", [](const PyFunction& f) { return function_of(f).tags; }, "Its function tags, sorted.")
      .def(
          "add_tag",
          [](PyFunction& f, const std::string& tag) {
            (void)write(f.view, "function_tag", {{"entry", address_field(function_of(f).entry)}, {"tag", text_field(tag)}, {"on", changeset::Value::boolean(true)}});
          },
          nb::arg("tag"), "Gives it a function tag, making the tag if it is new.")
      .def(
          "remove_tag",
          [](PyFunction& f, const std::string& tag) {
            (void)write(f.view, "function_tag", {{"entry", address_field(function_of(f).entry)}, {"tag", text_field(tag)}, {"on", changeset::Value::boolean(false)}});
          },
          nb::arg("tag"), "Takes a function tag off it.")
      .def(
          "delete", [](PyFunction& f) { (void)write(f.view, "function_remove", {{"entry", address_field(function_of(f).entry)}}); },
          "Removes the function; its code and its label stay.")
      .def_prop_ro(
          "params", [](const PyFunction& f) { return PyVariableList{f.view, function_of(f).id, true}; },
          "Its parameters as the program has them, in order (the decompiler's are\n"
          "``decompile().variables``): ``fn.params[0]``, ``fn.params[\"argv\"]``, ``fn.params.add(…)``.")
      .def_prop_ro(
          "locals", [](const PyFunction& f) { return PyVariableList{f.view, function_of(f).id, false}; },
          "Its local variables as the program has them: ``fn.locals.add(\"buf\", \"char[16]\", stack=-0x20)``.")
      .def_prop_ro(
          "returns", [](const PyFunction& f) { return wrap(f.view, function_of(f).id, f.view->live().functions().return_value(function_of(f)), "return"); },
          "What it returns: its type and where it is kept.")
      .def_prop_ro("stack", [](const PyFunction& f) { return PyStackFrame{f.view, function_of(f).id}; }, "Its stack frame: the variables on its stack, and its sizes.")
      .def(
          "commit_params", [](PyFunction& f) { (void)write(f.view, "high_commit_params", {{"entry", address_field(function_of(f).entry)}}); },
          "Makes the parameters and the return the decompiler has found the function's own, as\n"
          "Commit Params/Return does.")
      .def(
          "commit_locals", [](PyFunction& f) { (void)write(f.view, "high_commit_locals", {{"entry", address_field(function_of(f).entry)}}); },
          "Makes the local variables the decompiler has named the function's own, as Commit Local\n"
          "Names does.")
      .def(
          "update",
          [](PyFunction& f, nb::handle params, const std::optional<std::string>& returns, const std::optional<std::string>& convention, const std::string& storage, bool force) {
            changeset::Value::Object fields{{"entry", address_field(function_of(f).entry)}};
            changeset::Value::List list;
            if (!params.is_none()) {
              for (nb::handle each : params) list.push_back(parameter_value(each));
            }
            fields.emplace_back("params", changeset::Value::list(std::move(list)));
            if (returns) fields.emplace_back("return", text_field(*returns));
            if (convention) fields.emplace_back("convention", text_field(*convention));
            const char* mode = storage == "dynamic" ? "dynamic_all" : storage == "formal" ? "dynamic_formal" : storage == "custom" ? "custom" : nullptr;
            if (mode == nullptr) throw nb::value_error("storage is \"dynamic\", \"formal\" or \"custom\"");
            fields.emplace_back("mode", text_field(mode));
            if (force) fields.emplace_back("force", changeset::Value::boolean(true));
            (void)write(f.view, "function_update", std::move(fields));
          },
          nb::arg("params") = nb::none(), nb::kw_only(), nb::arg("returns") = nb::none(), nb::arg("convention") = nb::none(), nb::arg("storage") = "dynamic",
          nb::arg("force") = false,
          "Replaces its parameters and, if given, its return type and calling convention, at once\n"
          "(Function.updateFunction). Each parameter is a ``(type, name)`` pair, a type's name, or\n"
          "a dict with ``name``, ``type``, ``stack`` or ``register``, ``comment`` and ``source``.\n"
          "``storage`` says where they go: ``\"dynamic\"`` where the calling convention puts them,\n"
          "``\"formal\"`` the same with those it adds itself (``this``) left out of the list given,\n"
          "``\"custom\"`` where each says. With ``force``, variables in the way go.\n\n"
          "    >>> fn.update([(\"char *\", \"buf\"), (\"size_t\", \"n\")], returns=\"int\")")
      .def_prop_rw(
          "comment", [](const PyFunction& f) { return comment_at(f.view, function_of(f).entry, 3); },
          [](PyFunction& f, const std::optional<std::string>& text) { write_comment(f.view, function_of(f).entry, 3, text); },
          "Its comment: the plate comment at its entry point, or None. Setting None clears it.")
      .def_prop_rw(
          "repeatable_comment", [](const PyFunction& f) { return comment_at(f.view, function_of(f).entry, 4); },
          [](PyFunction& f, const std::optional<std::string>& text) { write_comment(f.view, function_of(f).entry, 4, text); },
          "Its repeatable comment, which shows wherever it is referred to, or None. Setting None clears it.")
      .def_prop_ro("instructions", [](const PyFunction& f) { return function_instructions(f); }, "The instructions of its body, in address order.")
      .def_prop_ro(
          "blocks", [](const PyFunction& f) { return function_blocks(f); },
          "Its basic blocks, in address order: ``for b in fn.blocks: print(b.start, b.successors)``.")
      .def(
          "pcode", [](const PyFunction& f, const std::string& variant) { return function_pcode(f, variant); }, nb::arg("variant") = "overrides",
          "Its raw p-code: every instruction's, in address order, each op with its instruction's\n"
          "address. ``variant`` is as ``Instruction.pcode_variant`` takes it: ``\"overrides\"`` as the\n"
          "listing has it, ``\"sleigh\"`` as the language alone gives it, ``\"decompiler\"`` with the\n"
          "fixups a decompile is given. ``high_pcode()`` is the decompiler's own form.")
      .def_prop_ro(
          "call_sites", [](const PyFunction& f) { return function_call_sites(f); },
          "The calls to it, and to the thunks that go on to it, by where they are made. Each is a\n"
          ":class:`Reference`: ``site.address`` and ``site.caller``. A thunk's own jump on to\n"
          "the function isn't one, though Ghidra gives it a call's type.")
      .def_prop_ro("callers", [](const PyFunction& f) { return function_callers(f); }, "The functions that call it or a thunk of it, by address.")
      .def_prop_ro("callees", [](const PyFunction& f) { return function_callees(f); }, "The functions it calls, in the order it first calls them.")
      // The graphs are gy.graph.Graph objects, a class of the package's Python half: the stub says
      // Any, since naming geryon.graph there has the stub generator import the package, which
      // makes every class the package's and leaves them out of the native module's stub.
      .def(
          "cfg", [](const PyFunction& f) { return function_cfg(f); }, nb::sig("def cfg(self) -> object"),
          "Its control flow graph as Ghidra's Function Graph has it, a :class:`gy.graph.Graph`\n"
          "(``type`` ``\"Control Flow Graph\"``): a vertex for each basic block of its body, by its\n"
          "start address, named by its label, with ``VertexType`` (``Entry``, ``Exit``, ``Switch``\n"
          "or ``Body``), ``Address``, ``End``, ``FlowType`` (how it's left: ``CONDITIONAL_JUMP``)\n"
          "and, where so, ``Entry`` and ``Exit``; an edge for each flow between two blocks (a\n"
          "recursive call's too), with ``EdgeType`` (``Conditional Jump``), ``FlowType`` and\n"
          "``Role``: ``fall``, ``true``, ``false``, ``jump``, ``computed`` or ``call``. Its root is\n"
          "the entry's block. :class:`NotFound` for an external function, or one with no\n"
          "instruction at its entry.\n\n"
          "    >>> g = fn.cfg()\n"
          "    >>> [(l.header.id, len(l.body)) for l in g.loops()]")
      .def(
          "call_graph",
          [](const PyFunction& f, int depth, std::optional<int> callers, std::optional<int> callees, int per_vertex, bool thunks, bool externals, bool computed,
             bool tail_jumps, bool address_taken, bool libraries, bool data) {
            return function_call_graph(f, depth, callers, callees, per_vertex, thunks, externals, computed, tail_jumps, address_taken, libraries, data);
          },
          nb::arg("depth") = 1, nb::kw_only(), nb::arg("callers") = nb::none(), nb::arg("callees") = nb::none(), nb::arg("per_vertex") = 100,
          nb::arg("fold_thunks") = true, nb::arg("externals") = true, nb::arg("computed") = true, nb::arg("tail_jumps") = false, nb::arg("address_taken") = false,
          nb::arg("by_library") = false, nb::arg("data") = false,
          nb::sig("def call_graph(self, depth: int = 1, *, callers: int | None = None, callees: int | None = None, per_vertex: int = 100, fold_thunks: bool = True, "
                  "externals: bool = True, computed: bool = True, tail_jumps: bool = False, address_taken: bool = False, by_library: bool = False, data: bool = False) "
                  "-> object"),
          "The calls around it, as the call graph explorer draws them, a\n"
          ":class:`gy.graph.Graph` (``type`` ``\"Call Graph\"``): its callers ``callers`` calls\n"
          "away and its callees ``callees`` calls away (``depth`` each, unless given), a vertex\n"
          "for each function by its entry address, with ``Level`` (0 for this one, less for\n"
          "callers, more for callees), ``VertexType`` (``Body`` or ``External``), ``Address``,\n"
          "``Callers``, ``Callees``, ``MoreCallers`` and ``MoreCallees`` (those past\n"
          "``per_vertex`` a vertex shows, the explorer's \"+N more\") and ``Recursion`` (its\n"
          "cycle's number); an edge for each caller and callee, with ``Count``, ``Kinds`` and\n"
          "``Sites``. What counts as a call is the call API's: a thunk folded into its target\n"
          "(``fold_thunks``), externals, computed calls the program resolved, and with\n"
          "``tail_jumps`` and ``address_taken`` those too. ``by_library`` makes each library's\n"
          "functions one vertex; ``data`` adds the globals and strings the functions use.\n\n"
          "    >>> g = fn.call_graph(2)\n"
          "    >>> [v.name for v in g if int(v[\"Level\"]) < 0]   # its callers, two calls back")
      .def_prop_ro(
          "xrefs", [](const PyFunction& f) { return references_to(f.view, function_of(f).entry); }, "Every reference to its entry point: calls, jumps and data.")
      .def_prop_ro("strings", [](const PyFunction& f) { return function_strings(f); }, "The strings its body refers to, by address.")
      .def(
          "high_pcode",
          [](const PyFunction& f, nb::handle style, nb::handle options, nb::handle rules, nb::handle groups, std::optional<double> timeout) {
            return function_high_pcode(f, style, options, rules, groups, timeout);
          },
          nb::arg("style") = nb::none(), nb::kw_only(), nb::arg("options") = nb::none(), nb::arg("rules") = nb::none(), nb::arg("groups") = nb::none(),
          nb::arg("timeout") = nb::none(),
          "Its high p-code: the decompiler's syntax tree under a simplification style, which is\n"
          "``\"decompile\"`` (all of it), ``\"normalize\"`` (everything but type recovery), ``\"register\"``,\n"
          "``\"paramid\"``, ``\"firstpass\"`` (SSA form and nothing more) or ``\"jumptable\"``. The styles are\n"
          "different pipelines, not stages of one. With none given it is the settings' own, which\n"
          "is ``\"decompile\"`` unless they say otherwise. ``options``, ``rules``, ``groups`` and\n"
          "``timeout`` are as ``decompile()`` takes them.")
      .def(
          "compare",
          [](const PyFunction& f, const PyFunction& other, bool ignore_bytes, bool ignore_constants, bool ignore_registers, bool structural, int fold_min_blocks) {
            return function_compare(f, other, ignore_bytes, ignore_constants, ignore_registers, structural, fold_min_blocks);
          },
          nb::arg("other"), nb::kw_only(), nb::arg("ignore_bytes") = false, nb::arg("ignore_constants") = false, nb::arg("ignore_registers") = false,
          nb::arg("structural") = true, nb::arg("fold_min_blocks") = 2,
          nb::sig("def compare(self, other: Function, *, ignore_bytes: bool = False, ignore_constants: bool = False, ignore_registers: bool = False, "
                  "structural: bool = True, fold_min_blocks: int = 2) -> FunctionComparison"),
          "Compares it with another function, of this program or another, as the Compare tab does:\n"
          "a :class:`FunctionComparison`. The ``ignore_*`` options are the Listing view's\n"
          "(``compare.listing.*``): what a matched instruction may differ in and still be the same.\n"
          "``structural`` matches the blocks the correlation leaves by structure too, and\n"
          "``fold_min_blocks`` is the fewest identical blocks the CFG diff folds.\n\n"
          "    >>> old = gy.project.programs[\"/v1/app\"]\n"
          "    >>> fn.compare(old.functions[fn.name]).similarity")
      .def(
          "decompile",
          [](const PyFunction& f, nb::handle options, nb::handle rules, nb::handle groups, std::optional<double> timeout) {
            return function_decompile(f, options, rules, groups, timeout);
          },
          nb::kw_only(), nb::arg("options") = nb::none(), nb::arg("rules") = nb::none(), nb::arg("groups") = nb::none(), nb::arg("timeout") = nb::none(),
          "Decompiles it: ``fn.decompile().c`` is its C. Raises :class:`DecompileError` if the\n"
          "decompiler fails, or takes longer than ``timeout`` seconds (the ``decompiler.timeout``\n"
          "setting's, unless given).\n\n"
          "The decompiler is set as the settings have it for this function: the user's, the\n"
          "project's, the program's and the function's own, as the Decompiler panel shows it.\n"
          "What is given here is on top of that, for this call alone, and is never stored\n"
          "(``gy.decompiler`` lists every name):\n\n"
          "- ``options``: the decompiler's own options by name, each with what it is sent:\n"
          "  ``{\"inferconstptr\": False, \"maxlinewidth\": 120}``. One that takes several values\n"
          "  takes a tuple (``{\"commentinstruction\": (\"header\", True)}``), and a list of them\n"
          "  is sent one after the other.\n"
          "- ``rules``: simplification rules on or off, by name or by class:\n"
          "  ``{\"RuleCollectTerms\": False}``.\n"
          "- ``groups``: groups of actions and rules on or off: ``{\"deadcode\": False}``.\n\n"
          "A simplification style is ``high_pcode()``'s to take: the decompiler writes C under\n"
          "``\"decompile\"`` alone.\n\n"
          "    >>> print(fn.decompile(rules={\"RuleCollectTerms\": False}).c)")
      .def("__eq__",
           [](const PyFunction& f, nb::handle other) -> nb::object {
             if (!nb::isinstance<PyFunction>(other)) return nb::borrow(Py_NotImplemented);
             const PyFunction& o = nb::cast<const PyFunction&>(other);
             return nb::bool_(f.view == o.view && f.id == o.id);
           }, nb::arg("other").none())
      .def("__hash__", [](const PyFunction& f) -> Py_hash_t { return PyObject_Hash(nb::make_tuple(reinterpret_cast<std::uintptr_t>(f.view.get()), f.id).ptr()); })
      .def("__repr__", [](const PyFunction& f) {
        const program::Function* function = f.view->closed() ? nullptr : f.view->model->functions().find(f.id);
        if (function == nullptr || function->symbol == nullptr) return std::string("<Function (gone)>");
        return "<Function " + f.view->model->symbols().path(*function->symbol) + " @ " + address_text(function->entry) + ">";
      });

  nb::class_<PyFunctionTag>(m, "FunctionTag",
                            "A function tag: a word functions are marked with, and the comment that says what\n"
                            "it is for. ``str(tag)`` is its name.\n\n"
                            "    >>> tag = p.tags[\"CRYPTO\"]\n"
                            "    >>> tag.name, tag.comment, [fn.name for fn in tag.functions]")
      .def_prop_rw(
          "name", [](const PyFunctionTag& t) { return tag_of(t).name; },
          [](PyFunctionTag& t, const std::string& name) {
            (void)tag_of(t);
            (void)write(t.view, "tag_rename", {{"tag", text_field(t.name)}, {"new_name", text_field(name)}});
            t.name = name;
          },
          "Its name; set it to rename the tag (onto a name another tag has, :meth:`rename` with ``merge``).")
      .def_prop_rw(
          "comment",
          [](const PyFunctionTag& t) -> std::optional<std::string> {
            std::string comment = tag_of(t).comment;
            return comment.empty() ? std::nullopt : std::optional(std::move(comment));
          },
          [](PyFunctionTag& t, const std::optional<std::string>& comment) {
            (void)tag_of(t);
            (void)write(t.view, "tag_comment", {{"tag", text_field(t.name)}, {"comment", text_field(comment.value_or(""))}});
          },
          nb::arg("comment").none(), "What is said of it, or None; set it to say it.")
      .def(
          "rename",
          [](PyFunctionTag& t, const std::string& name, bool merge) {
            (void)tag_of(t);
            changeset::Value::Object fields{{"tag", text_field(t.name)}, {"new_name", text_field(name)}};
            if (merge) fields.emplace_back("merge", changeset::Value::boolean(true));
            (void)write(t.view, "tag_rename", std::move(fields));
            t.name = name;
          },
          nb::arg("name"), nb::kw_only(), nb::arg("merge") = false,
          "Renames it; onto a name another tag has it's refused (:class:`Conflict`), or with ``merge``\n"
          "its functions go to that tag and it goes.")
      .def(
          "delete",
          [](PyFunctionTag& t) {
            (void)tag_of(t);
            (void)write(t.view, "tag_delete", {{"tag", text_field(t.name)}});
          },
          "Deletes it, taking it off every function that has it.")
      .def_prop_ro(
          "functions",
          [](const PyFunctionTag& t) {
            (void)tag_of(t);
            return tagged(t.view, t.name);
          },
          "The functions that have it: those in memory by address, then the external ones.")
      .def("__eq__",
           [](const PyFunctionTag& t, nb::handle other) -> nb::object {
             if (!nb::isinstance<PyFunctionTag>(other)) return nb::borrow(Py_NotImplemented);
             const PyFunctionTag& o = nb::cast<const PyFunctionTag&>(other);
             return nb::bool_(t.view == o.view && t.name == o.name);
           },
           nb::arg("other").none())
      .def("__hash__", [](const PyFunctionTag& t) -> Py_hash_t { return PyObject_Hash(nb::make_tuple(reinterpret_cast<std::uintptr_t>(t.view.get()), t.name).ptr()); })
      .def("__str__", [](const PyFunctionTag& t) { return t.name; })
      .def("__repr__", [](const PyFunctionTag& t) {
        if (t.view->closed()) return std::string("<FunctionTag (gone)>");
        const std::size_t count = tagged(t.view, t.name).size();
        return "<FunctionTag " + t.name + ": " + std::to_string(count) + (count == 1 ? " function>" : " functions>");
      });

  nb::class_<PyFunctionTagSet>(m, "FunctionTagSet",
                               "A program's function tags, by name: those in use and those no function has.\n"
                               "A function is given one with ``fn.add_tag(name)``, which makes the tag if it is new.\n\n"
                               "    >>> [str(tag) for tag in p.tags]\n"
                               "    >>> for fn in p.tags[\"CRYPTO\"].functions: print(fn.address, fn.name)\n"
                               "    >>> \"CRYPTO\" in p.tags")
      .def("__len__", [](const PyFunctionTagSet& s) { return tags_of(s.view).size(); })
      .def("__iter__",
           [](const PyFunctionTagSet& s) {
             std::vector<PyFunctionTag> out;
             for (program::FunctionTag& t : tags_of(s.view)) out.push_back({s.view, std::move(t.name)});
             return nb::iter(nb::cast(out));
           })
      .def("__getitem__",
           [](const PyFunctionTagSet& s, const std::string& name) {
             PyFunctionTag tag{s.view, name};
             (void)tag_of(tag);
             return tag;
           },
           nb::arg("name"), "The tag of a name. Raises :class:`NotFound` for none.")
      .def(
          "create",
          [](const PyFunctionTagSet& s, const std::string& name, const std::string& comment) {
            changeset::Value::Object fields{{"tag", text_field(name)}};
            if (!comment.empty()) fields.emplace_back("comment", text_field(comment));
            (void)write(s.view, "tag_create", std::move(fields));
            return PyFunctionTag{s.view, name};
          },
          nb::arg("name"), nb::arg("comment") = "", "Makes a tag no function has yet (one of that name stays as it is), and gives it.")
      .def(
          "get",
          [](const PyFunctionTagSet& s, const std::string& name, nb::object fallback) -> nb::object {
            const auto tags = tags_of(s.view);
            if (std::ranges::none_of(tags, [&](const program::FunctionTag& t) { return t.name == name; })) return fallback;
            return nb::cast(PyFunctionTag{s.view, name});
          },
          nb::arg("name"), nb::arg("default") = nb::none(), "As ``tags[name]``, with ``default`` where there is no such tag.")
      .def("__contains__",
           [](const PyFunctionTagSet& s, nb::handle value) {
             std::string name;
             if (nb::isinstance<PyFunctionTag>(value)) {
               name = nb::cast<const PyFunctionTag&>(value).name;
             } else if (PyUnicode_Check(value.ptr())) {
               name = nb::cast<std::string>(value);
             } else {
               return false;
             }
             return std::ranges::any_of(tags_of(s.view), [&](const program::FunctionTag& t) { return t.name == name; });
           },
           nb::arg("other").none());

  nb::class_<PyFunctionSet>(m, "FunctionSet",
                            "A program's functions: those in memory in address order, then the external ones.\n\n"
                            "    >>> len(p.functions)\n"
                            "    >>> for fn in p.functions: print(fn.address, fn.name)\n"
                            "    >>> p.functions[\"main\"]\n"
                            "    >>> p.functions.at(0x401000)\n"
                            "    >>> p.functions.containing(\"main+0x20\")")
      .def("__len__", [](const PyFunctionSet& s) { return s.view->live().functions().all().size(); })
      .def("__iter__",
           [](const PyFunctionSet& s) {
             IdIterator<PyFunction> it{s.view, {}, 0};
             const auto& all = s.view->live().functions().all();
             it.ids.reserve(all.size());
             for (const program::Function& f : all) it.ids.push_back(f.id);
             return it;
           })
      .def(
          "__getitem__",
          [](const PyFunctionSet& s, const std::string& name) {
            const auto id = id_named(s.view, name);
            if (!id) raise_error("NotFound", "no function is named " + name);
            return PyFunction{s.view, *id};
          },
          nb::arg("name"),
          "The function of a name or full name. Raises :class:`NotFound` for none, and\n"
          ":class:`Conflict` where several in memory share the name.")
      .def(
          "get",
          [](const PyFunctionSet& s, const std::string& name, nb::object otherwise) -> nb::object {
            const auto id = id_named(s.view, name);
            return id ? nb::cast(PyFunction{s.view, *id}) : otherwise;
          },
          nb::arg("name"), nb::arg("default") = nb::none(), "As ``functions[name]``, with ``default`` where there is no such function.")
      .def(
          "named",
          [](const PyFunctionSet& s, const std::string& name) {
            std::vector<PyFunction> out;
            for (std::int64_t id : ids_named(s.view, name)) out.push_back({s.view, id});
            return out;
          },
          nb::arg("name"), "Every function of a name or full name: those in memory first, by address.")
      .def(
          "where",
          [](const PyFunctionSet& s, nb::handle name, nb::handle ns, nb::handle tag, const std::optional<bool>& thunk, const std::optional<bool>& external,
             const std::optional<bool>& default_name, nb::handle within) {
            const listing::ListingModel& model = s.view->live();
            const program::SymbolTable& symbols = model.symbols();
            const TextFilter named(name, "name");
            // A namespace's Symbol is that namespace alone; text is a glob over full names.
            const TextFilter in_namespace = nb::isinstance<PySymbol>(ns) ? TextFilter::exactly(namespace_path(s.view, ns)) : TextFilter(ns, "namespace");
            std::optional<std::string> tagged_with;
            if (nb::isinstance<PyFunctionTag>(tag)) {
              tagged_with = nb::cast<const PyFunctionTag&>(tag).name;
            } else if (PyUnicode_Check(tag.ptr())) {
              tagged_with = nb::cast<std::string>(tag);
            } else if (!tag.is_none()) {
              throw nb::type_error("tag= takes a tag's name or a FunctionTag");
            }
            const std::optional<program::AddressSet> inside = addresses_within(s.view, within);
            IdIterator<PyFunction> it{s.view, {}, 0};
            for (const program::Function& f : model.functions().all()) {
              if (thunk && f.thunked.has_value() != *thunk) continue;
              if (external && f.external != *external) continue;
              if (tagged_with && !std::ranges::binary_search(f.tags, *tagged_with)) continue;
              if (inside && (f.external || !inside->contains(f.entry))) continue;
              if (f.symbol == nullptr) continue;
              if (default_name && (symbols.source_name(f.symbol->source) == "DEFAULT") != *default_name) continue;
              if (!named.all() && !named(symbols.name(*f.symbol))) continue;
              if (!in_namespace.all()) {
                const program::Symbol* parent = symbols.find(symbols.parent_namespace(*f.symbol));
                if (!in_namespace(parent != nullptr ? symbols.path(*parent) : std::string())) continue;
              }
              it.ids.push_back(f.id);
            }
            return it;
          },
          nb::kw_only(), nb::arg("name") = nb::none(), nb::arg("namespace") = nb::none(), nb::arg("tag") = nb::none(), nb::arg("thunk") = nb::none(),
          nb::arg("external") = nb::none(), nb::arg("default_name") = nb::none(), nb::arg("within") = nb::none(),
          "The functions that are all of what is asked, in the set's own order:\n"
          "``p.functions.where(name=\"str*\", thunk=False)``. What isn't given isn't asked.\n\n"
          "- ``name``: a glob over the name (``*`` any run of characters, ``?`` any one), or a\n"
          "  compiled ``re`` pattern, which is searched for in it.\n"
          "- ``namespace``: the same over the full name of the namespace it is in (``\"\"`` is the\n"
          "  global one, ``\"std::*\"`` everything under ``std``), or a namespace's Symbol for\n"
          "  that namespace alone.\n"
          "- ``tag``: a function tag it has, by name or as a ``FunctionTag``.\n"
          "- ``thunk``, ``external``: whether it is one.\n"
          "- ``default_name``: whether its name is the one made up for it (``FUN_00401000``).\n"
          "- ``within``: its entry point is in an ``AddressSet``, an ``AddressRange``, a\n"
          "  ``MemoryBlock``, another ``Function``'s body, or between a pair of addresses,\n"
          "  ``(first, last)``.")
      .def("__contains__",
           [](const PyFunctionSet& s, nb::handle value) {
             if (nb::isinstance<PyFunction>(value)) {
               const PyFunction& f = nb::cast<const PyFunction&>(value);
               return f.view == s.view && s.view->live().functions().find(f.id) != nullptr;
             }
             if (PyUnicode_Check(value.ptr())) return !ids_named(s.view, nb::cast<std::string>(value)).empty();
             return false;
           }, nb::arg("other").none())
      .def(
          "create",
          [](const PyFunctionSet& s, nb::handle address, const std::optional<std::string>& name, nb::handle end) {
            const program::Address entry = to_address(s.view, address);
            if (!end.is_none()) {
              // The body given: from the entry to `end`, whatever is there.
              changeset::Value::Object fields{{"entry", address_field(entry)}, {"last", address_field(to_address(s.view, end))}};
              if (name) fields.emplace_back("name", text_field(*name));
              (void)write(s.view, "function_create", std::move(fields));
            } else {
              (void)write(s.view, "function_create_at", {{"entry", address_field(entry)}});
            }
            const program::Function* made = s.view->live().function_at(entry);
            if (made == nullptr) raise_error("Error", "no function was made at " + address_text(entry));
            PyFunction function{s.view, made->id};
            if (name && end.is_none()) {
              (void)write(s.view, "rename", {{"address", address_field(entry)}, {"name", text_field(name_of(function))}, {"new_name", text_field(*name)}});
            }
            return function;
          },
          nb::arg("address").none(), nb::arg("name") = nb::none(), nb::kw_only(), nb::arg("end") = nb::none(),
          "Makes a function at an address as Create Function does, its body worked out from\n"
          "the code there, and names it if a name is given. With ``end`` its body is what is\n"
          "given instead: from the address to ``end``, the last address of it.")
      .def(
          "at", [](const PyFunctionSet& s, nb::handle address) { return wrap(s.view, s.view->live().function_at(to_address(s.view, address))); }, nb::arg("address").none(),
          "The function whose entry point is an address, or None.")
      .def(
          "containing", [](const PyFunctionSet& s, nb::handle address) { return wrap(s.view, s.view->live().function_containing(to_address(s.view, address))); },
          nb::arg("address").none(), "The function whose body holds an address, or None.");
}

}  // namespace geryon::script::detail
