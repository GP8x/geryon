// What every write goes through: a ChangeSet item, applied by the program's view.

#include <memory>
#include <optional>
#include <string>
#include <utility>

#include <nanobind/stl/optional.h>
#include <nanobind/stl/string.h>

#include "bindings.hh"
#include "errors.hh"
#include "geryon/changeset/describe.hh"
#include "host.hh"

namespace geryon::script::detail {

changeset::Value write(const ViewPtr& view, std::string op, changeset::Value::Object fields) {
  changeset::Item item;
  item.op = std::move(op);
  item.fields = std::move(fields);
  return view->write(std::move(item));
}

changeset::Value address_field(const program::Address& address) { return changeset::Value::text(address.str()); }

changeset::Value source_field(const std::string& name) {
  std::string lower;
  for (const char c : name) lower.push_back(static_cast<char>(c >= 'A' && c <= 'Z' ? c - 'A' + 'a' : c));
  if (lower == "user_defined") lower = "user";
  for (const char* known : {"user", "analysis", "imported", "ai", "default"}) {
    if (lower == known) return changeset::Value::text(lower);
  }
  throw nb::value_error(("a source is \"user\", \"analysis\", \"imported\", \"ai\" or \"default\", not \"" + name + "\"").c_str());
}

void write_comment(const ViewPtr& view, const program::Address& address, int kind, const std::optional<std::string>& text) {
  constexpr const char* kKinds[] = {"EOL", "PRE", "POST", "PLATE", "REPEATABLE"};
  (void)write(view, "comment",
              {{"address", address_field(address)}, {"kind", text_field(kKinds[kind])}, {"text", text ? text_field(*text) : changeset::Value()}});
}

namespace {

/// `with p.transaction(name):`.
struct PyTransaction {
  ViewPtr view;
  std::string name;
  bool open = false;
};

/// What a dry run wrote (`with p.dry_run() as cs:`): the items, to look at, keep as JSON, or apply.
struct PyChangeSet {
  ViewPtr view;
  std::shared_ptr<changeset::ChangeSet> changes;
  bool open = false;
};

}  // namespace

/// A field's value as Python has it.
nb::object to_python(const changeset::Value& value) {
  using Kind = changeset::Value::Kind;
  switch (value.kind()) {
    case Kind::Null: return nb::none();
    case Kind::Bool: return nb::bool_(*value.as_bool());
    case Kind::Int: return nb::int_(*value.as_int());
    case Kind::UInt: return nb::int_(*value.as_uint());
    case Kind::Real: return nb::float_(*value.as_real());
    case Kind::Text: return nb::str(value.as_text()->c_str(), value.as_text()->size());
    case Kind::Bytes: return nb::bytes(reinterpret_cast<const char*>(value.as_bytes()->data()), value.as_bytes()->size());
    case Kind::List: {
      nb::list out;
      for (const changeset::Value& item : *value.as_list()) out.append(to_python(item));
      return out;
    }
    case Kind::Object: {
      nb::dict out;
      for (const auto& [key, member] : *value.as_object()) out[key.c_str()] = to_python(member);
      return out;
    }
  }
  return nb::none();
}

nb::object make_transaction(const ViewPtr& view, std::optional<std::string> name) {
  (void)view->live();
  return nb::cast(PyTransaction{view, name.value_or(std::string()), false});
}

nb::object make_changeset(const ViewPtr& view, changeset::ChangeSet changes) {
  (void)view->live();
  return nb::cast(PyChangeSet{view, std::make_shared<changeset::ChangeSet>(std::move(changes)), false});
}

nb::object make_dry_run(const ViewPtr& view, std::optional<std::string> label) {
  (void)view->live();
  auto changes = std::make_shared<changeset::ChangeSet>();
  changes->label = label.value_or(Host::get().run_label());
  changes->origin = "script " + Host::get().run_label();
  return nb::cast(PyChangeSet{view, std::move(changes), false});
}

void bind_writes(nb::module_& m) {
  nb::class_<PyTransaction>(m, "_Transaction")
      .def("__enter__",
           [](nb::handle self) {
             PyTransaction& t = nb::cast<PyTransaction&>(self);
             if (t.open) throw nb::value_error("this transaction is open already");
             t.view->begin_block(t.name, false, nullptr);
             t.open = true;
             return nb::borrow(self);
           })
      .def("__exit__",
           [](PyTransaction& t, nb::handle type, nb::handle, nb::handle) {
             if (!t.open) return false;
             t.open = false;
             t.view->end_block(type.is_none());
             return false;
           },
           nb::arg("type").none(), nb::arg("value").none(), nb::arg("traceback").none());

  nb::class_<PyChangeSet>(m, "ChangeSet",
                          "What a dry run wrote: an ordered list of changes that were tried and taken back.\n\n"
                          "    >>> with p.dry_run() as cs:\n"
                          "    ...     for fn in p.functions:\n"
                          "    ...         if fn.name.startswith(\"FUN_\"): fn.name = \"sub_\" + fn.name[4:]\n"
                          "    >>> len(cs), print(cs)          # what it would do\n"
                          "    >>> cs.apply()                  # does it, as one step of undo")
      .def("__enter__",
           [](nb::handle self) {
             PyChangeSet& cs = nb::cast<PyChangeSet&>(self);
             if (cs.open) throw nb::value_error("this dry run is open already");
             cs.view->begin_block(cs.changes->label, true, cs.changes);
             cs.open = true;
             return nb::borrow(self);
           })
      .def("__exit__",
           [](PyChangeSet& cs, nb::handle, nb::handle, nb::handle) {
             if (!cs.open) return false;
             cs.open = false;
             cs.view->end_block(false);  // a dry run keeps nothing
             return false;
           },
           nb::arg("type").none(), nb::arg("value").none(), nb::arg("traceback").none())
      .def(
          "_reopen",
          [](nb::handle self) {
            PyChangeSet& cs = nb::cast<PyChangeSet&>(self);
            if (cs.open) throw nb::value_error("this dry run is open already");
            // Its changes are tried again in a dry run of the program as it is now: the AI tools'
            // sessions take turns on a program, each putting its own aside for another's.
            std::vector<changeset::Item> items = std::move(cs.changes->items);
            cs.changes->items.clear();
            cs.view->begin_block(cs.changes->label, true, cs.changes);
            cs.open = true;
            for (const changeset::Item& item : items) {
              try {
                (void)cs.view->write(item);
              } catch (...) {
                cs.open = false;
                cs.view->end_block(false);
                cs.changes->items = std::move(items);
                throw;
              }
            }
            return nb::borrow(self);
          },
          "Opens again a dry run that was closed, its changes tried again on the program as it is now.")
      .def_prop_rw(
          "label", [](const PyChangeSet& cs) { return cs.changes->label; }, [](PyChangeSet& cs, const std::string& label) { cs.changes->label = label; },
          "What its step of undo is called when it is applied.")
      .def("__len__", [](const PyChangeSet& cs) { return cs.changes->items.size(); })
      .def_prop_ro(
          "items",
          [](const PyChangeSet& cs) {
            nb::list out;
            for (const changeset::Item& item : cs.changes->items) {
              nb::dict one;
              one["op"] = item.op;
              for (const auto& [key, value] : item.fields) one[key.c_str()] = to_python(value);
              out.append(one);
            }
            return out;
          },
          "The changes, each a dict of its op and the op's fields (docs/reference/changeset.md).")
      .def("to_json", [](const PyChangeSet& cs) { return changeset::to_json(*cs.changes, true); }, "The changes as a ChangeSet document, which ``geryon-cli edit`` applies too.")
      .def(
          "apply",
          [](PyChangeSet& cs) {
            if (cs.open) throw nb::value_error("the dry run is still open: apply it after its `with`");
            // Inside a transaction or a dry run (an AI session's), the changes join it, a write each.
            if (cs.view->block) {
              for (const changeset::Item& item : cs.changes->items) (void)cs.view->write(item);
              return;
            }
            cs.view->apply(*cs.changes);
          },
          "Makes the changes, as one step of undo, all or nothing; inside a transaction or a dry run,\n"
          "they join it. Raises :class:`Conflict` if the program no longer takes them.")
      .def(
          "review",
          [](const PyChangeSet& cs) {
            const std::string text = cs.view->closed() ? changeset::describe(*cs.changes) : changeset::describe(*cs.changes, cs.view->program.get(), cs.view->model.get());
            nb::print(nb::str(text.c_str(), text.size()));
          },
          "Shows the changes for a decision, printing them.")
      .def("__str__",
           [](const PyChangeSet& cs) {
             return cs.view->closed() ? changeset::describe(*cs.changes) : changeset::describe(*cs.changes, cs.view->program.get(), cs.view->model.get());
           })
      .def("__repr__", [](const PyChangeSet& cs) { return "<ChangeSet " + cs.changes->label + ": " + std::to_string(cs.changes->items.size()) + " changes>"; });
}

}  // namespace geryon::script::detail
