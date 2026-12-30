// References, and what follows from them: a function's call sites, callers and callees.

#include <algorithm>
#include <optional>
#include <string>

#include <nanobind/stl/optional.h>
#include <nanobind/stl/string.h>
#include <nanobind/stl/vector.h>

#include "bindings.hh"
#include "errors.hh"
#include "geryon/analysis/calls.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/instructions.hh"
#include "geryon/program/references.hh"
#include "geryon/program/symbols.hh"

namespace geryon::script::detail {

namespace {

[[nodiscard]] std::string type_name(const PyReference& r) { return r.view->live().ref_type_name(r.type); }

[[nodiscard]] PyReference wrap(const ViewPtr& view, const program::Reference& r) { return {view, r.from, r.to, r.type, r.op, r.source, r.primary}; }

[[nodiscard]] std::optional<PyFunction> function_over(const ViewPtr& view, const program::Address& a) {
  const program::Function* f = a.valid() ? view->live().function_containing(a) : nullptr;
  return f != nullptr ? std::optional(PyFunction{view, f->id}) : std::nullopt;
}

/// What scripts count as a call (the one call API the call trees and graphs share): call
/// references, calls through a pointer (an import's), externals; a call to a thunk is one to the
/// function it goes on to.
[[nodiscard]] analysis::calls::Filter call_filter(bool fold_thunks) {
  analysis::calls::Filter filter;
  filter.fold_thunks = fold_thunks;
  return filter;
}

}  // namespace

bool is_call_type(const ViewPtr& view, int type) { return program::flow_type_info(view->live().ref_type_name(type)).call; }

std::vector<PyReference> references_to(const ViewPtr& view, const program::Address& address) {
  const program::ReferenceTable& table = view->live().references();
  std::vector<PyReference> out;
  const auto to = table.to().find(address);
  if (to == table.to().end()) return out;
  for (const program::ReferenceTable::Source& source : to->second) {
    if (!source.from.valid()) continue;  // an entry point's: p.entry_points has those
    PyReference r{view, source.from, address, source.type, source.op, 0, false};
    // The rest of what's known of it is kept with where it comes from.
    if (const auto from = table.from().find(source.from); from != table.from().end()) {
      for (const program::Reference& full : from->second) {
        if (full.to == address && full.op == source.op) {
          r = wrap(view, full);
          break;
        }
      }
    }
    out.push_back(std::move(r));
  }
  return out;
}

std::vector<PyReference> references_from(const ViewPtr& view, const program::Address& address) {
  const program::ReferenceTable& table = view->live().references();
  std::vector<PyReference> out;
  if (const auto from = table.from().find(address); from != table.from().end()) {
    for (const program::Reference& r : from->second) out.push_back(wrap(view, r));
  }
  return out;
}

std::vector<PyReference> references_from(const ViewPtr& view, const std::vector<std::pair<program::Address, program::Address>>& ranges) {
  const program::ReferenceTable& table = view->live().references();
  std::vector<PyReference> out;
  for (const auto& [first, last] : ranges) {
    for (auto it = table.from().lower_bound(first); it != table.from().end() && it->first.space == first.space && it->first <= last; ++it) {
      for (const program::Reference& r : it->second) out.push_back(wrap(view, r));
    }
  }
  return out;
}

std::vector<PyReference> function_call_sites(const PyFunction& function) {
  // The calls to it and to its thunks (a thunk's own jump on, which Ghidra makes a
  // COMPUTED_CALL_TERMINATOR, isn't one), each as its reference.
  const listing::ListingModel& model = function.view->live();
  const program::Function* f = model.functions().find(function.id);
  if (f == nullptr) return {};
  const analysis::calls::ListingReader reader(model);
  const program::ReferenceTable& table = model.references();
  std::vector<PyReference> out;
  for (const analysis::calls::Call& call : analysis::calls::callers(reader, *f, call_filter(true))) {
    for (const analysis::calls::Site& site : call.sites) {
      PyReference r{function.view, site.from, site.to, site.type, site.op, 0, false};
      if (const auto from = table.from().find(site.from); from != table.from().end()) {
        for (const program::Reference& full : from->second) {
          if (full.to == site.to && full.op == site.op) {
            r = wrap(function.view, full);
            break;
          }
        }
      }
      out.push_back(std::move(r));
    }
  }
  std::ranges::stable_sort(out, [](const PyReference& a, const PyReference& b) { return a.from < b.from; });
  return out;
}

std::vector<PyFunction> function_callers(const PyFunction& function) {
  const listing::ListingModel& model = function.view->live();
  const program::Function* f = model.functions().find(function.id);
  if (f == nullptr) return {};
  const analysis::calls::ListingReader reader(model);
  std::vector<PyFunction> out;
  for (const analysis::calls::Call& call : analysis::calls::callers(reader, *f, call_filter(true))) {
    if (call.caller != nullptr) out.push_back({function.view, call.caller->id});
  }
  return out;
}

std::vector<PyFunction> function_callees(const PyFunction& function) {
  // What it calls as it calls them: a thunk it calls is a callee of its own, and a thunk's
  // callee is the function it thunks.
  const listing::ListingModel& model = function.view->live();
  const program::Function* f = model.functions().find(function.id);
  if (f == nullptr) raise_error("NotFound", "the function is gone");
  const analysis::calls::ListingReader reader(model);
  std::vector<PyFunction> out;
  for (const analysis::calls::Call& call : analysis::calls::callees(reader, *f, call_filter(false))) out.push_back({function.view, call.callee->id});
  return out;
}

void bind_references(nb::module_& m) {
  nb::class_<PyReference>(m, "Reference",
                          "A reference from one address to another: a call, a jump, a read, a write.\n\n"
                          "It is address-like, as where it comes from.\n\n"
                          "    >>> for ref in p.refs.to(\"strcpy\"):\n"
                          "    ...     print(ref.from_, ref.type, ref.caller)")
      .def_prop_ro("from_", [](const PyReference& r) { return PyAddress{r.view, r.from}; }, "Where it comes from.")
      .def_prop_ro("address", [](const PyReference& r) { return PyAddress{r.view, r.from}; }, "Where it comes from, as ``from_``: a call site's address.")
      .def_prop_ro("to", [](const PyReference& r) { return PyAddress{r.view, r.to}; }, "Where it goes.")
      .def_prop_ro("type", [](const PyReference& r) { return type_name(r); }, "Its type, by Ghidra's name: ``'UNCONDITIONAL_CALL'``, ``'CONDITIONAL_JUMP'``, ``'READ'``, ``'DATA'`` …")
      .def_prop_ro("operand", [](const PyReference& r) { return r.op; }, "The operand it comes from; -1 for the mnemonic.")
      .def_prop_ro("is_primary", [](const PyReference& r) { return r.primary; }, "Whether it is its operand's primary reference.")
      .def(
          "set_primary",
          [](PyReference& r, bool on) {
            (void)write(r.view, "ref_primary",
                        {{"from", address_field(r.from)}, {"to", address_field(r.to)}, {"op_index", changeset::Value::integer(r.op)}, {"primary", changeset::Value::boolean(on)}});
            r.primary = on;
          },
          nb::arg("on") = true, "Makes it its operand's primary reference, the one the operand shows; or not, with ``False``.")
      .def(
          "delete",
          [](PyReference& r) {
            (void)write(r.view, "ref_remove", {{"from", address_field(r.from)}, {"to", address_field(r.to)}, {"op_index", changeset::Value::integer(r.op)}});
          },
          "Removes the reference.")
      .def_prop_ro("source", [](const PyReference& r) { return r.view->live().symbols().source_name(r.source); }, "Who made it: ``'ANALYSIS'``, ``'USER_DEFINED'`` …")
      .def_prop_ro("is_call", [](const PyReference& r) { return program::flow_type_info(type_name(r)).call; }, "Whether it is a call.")
      .def_prop_ro("is_jump", [](const PyReference& r) { return program::flow_type_info(type_name(r)).jump; }, "Whether it is a jump.")
      .def_prop_ro("is_flow", [](const PyReference& r) { return program::is_flow_ref_type(type_name(r)); }, "Whether control goes along it: a call, a jump or a fall-through.")
      .def_prop_ro("is_data", [](const PyReference& r) { return program::is_data_ref_type(type_name(r)); }, "Whether it refers to data.")
      .def_prop_ro("is_read", [](const PyReference& r) { return program::is_read_ref_type(type_name(r)); }, "Whether it reads what it refers to.")
      .def_prop_ro("is_write", [](const PyReference& r) { return program::is_write_ref_type(type_name(r)); }, "Whether it writes what it refers to.")
      .def_prop_ro("caller", [](const PyReference& r) { return function_over(r.view, r.from); }, "The function it comes from, or None.")
      .def_prop_ro("function", [](const PyReference& r) { return function_over(r.view, r.from); }, "The function it comes from, as ``caller``.")
      .def("__eq__",
           [](const PyReference& r, nb::handle other) -> nb::object {
             if (!nb::isinstance<PyReference>(other)) return nb::borrow(Py_NotImplemented);
             const PyReference& o = nb::cast<const PyReference&>(other);
             return nb::bool_(r.view == o.view && r.from == o.from && r.to == o.to && r.op == o.op && r.type == o.type);
           },
           nb::arg("other").none())
      .def("__hash__",
           [](const PyReference& r) -> Py_hash_t {
             return PyObject_Hash(nb::make_tuple(reinterpret_cast<std::uintptr_t>(r.view.get()), r.from.offset, r.to.offset, r.op, r.type).ptr());
           })
      .def("__repr__", [](const PyReference& r) { return "<Reference " + address_text(r.from) + " -> " + address_text(r.to) + " " + type_name(r) + ">"; });

  nb::class_<PyReferenceSet>(m, "ReferenceSet",
                             "A program's references.\n\n"
                             "    >>> p.refs.to(\"main\")             # who refers to main\n"
                             "    >>> p.refs.from_(0x401004)        # what the instruction there refers to")
      .def(
          "to", [](const PyReferenceSet& s, nb::handle address) { return references_to(s.view, to_address(s.view, address)); }, nb::arg("address").none(),
          "The references to an address, in the order they were made.")
      .def(
          "from_", [](const PyReferenceSet& s, nb::handle address) { return references_from(s.view, to_address(s.view, address)); }, nb::arg("address").none(),
          "The references from an address, by operand.")
      .def(
          "add",
          [](const PyReferenceSet& s, nb::handle from, nb::handle to, const std::string& kind, int operand, const std::optional<std::int64_t>& offset,
             const std::optional<std::string>& source) {
            changeset::Value::Object fields{{"from", address_field(to_address(s.view, from))},
                                            {"to", address_field(to_address(s.view, to))},
                                            {"op_index", changeset::Value::integer(operand)},
                                            {"type", text_field(kind)}};
            if (offset) fields.emplace_back("offset", changeset::Value::integer(*offset));
            if (source) fields.emplace_back("source", source_field(*source));
            (void)write(s.view, offset ? "ref_offset" : "ref_memory", std::move(fields));
          },
          nb::arg("src").none(), nb::arg("dst").none(), nb::kw_only(), nb::arg("kind") = "DATA", nb::arg("operand") = 0, nb::arg("offset") = nb::none(),
          nb::arg("source") = nb::none(),
          "Adds a memory reference from an operand of the code unit at ``src`` to ``dst``, of a\n"
          "type by Ghidra's name: ``p.refs.add(insn, \"s_hello\", kind=\"DATA\", operand=1)``.\n"
          "With ``offset`` it is an offset reference: ``dst`` is that far from its base, which is\n"
          "what the operand shows. ``source`` says who it is from, a user if not given.")
      .def(
          "add_stack",
          [](const PyReferenceSet& s, nb::handle from, std::int64_t offset, const std::string& kind, int operand) {
            (void)write(s.view, "ref_stack",
                        {{"from", address_field(to_address(s.view, from))},
                         {"op_index", changeset::Value::integer(operand)},
                         {"offset", changeset::Value::integer(offset)},
                         {"type", text_field(kind)}});
          },
          nb::arg("src").none(), nb::arg("offset"), nb::kw_only(), nb::arg("kind") = "DATA", nb::arg("operand") = 0,
          "Adds a reference from an operand to the stack, at an offset in its function's frame:\n"
          "``p.refs.add_stack(insn, -0x10, kind=\"WRITE\", operand=0)``.")
      .def(
          "add_register",
          [](const PyReferenceSet& s, nb::handle from, const std::string& reg, const std::string& kind, int operand) {
            (void)write(s.view, "ref_register",
                        {{"from", address_field(to_address(s.view, from))}, {"op_index", changeset::Value::integer(operand)}, {"register", text_field(reg)}, {"type", text_field(kind)}});
          },
          nb::arg("src").none(), nb::arg("register"), nb::kw_only(), nb::arg("kind") = "DATA", nb::arg("operand") = 0,
          "Adds a reference from an operand to a register, by its name.")
      .def(
          "add_external",
          [](const PyReferenceSet& s, nb::handle from, const std::string& library, const std::string& label, nb::handle address, const std::string& kind, int operand) {
            changeset::Value::Object fields{{"from", address_field(to_address(s.view, from))},
                                            {"library", text_field(library)},
                                            {"label", text_field(label)},
                                            {"op_index", changeset::Value::integer(operand)},
                                            {"type", text_field(kind)}};
            if (!address.is_none()) fields.emplace_back("address", address_field(to_address(s.view, address)));
            const changeset::Value made = write(s.view, "ref_external", std::move(fields));
            // The location's own address, in the EXTERNAL space, which is where the reference goes.
            std::optional<PyAddress> to;
            if (made.as_text() != nullptr) to = PyAddress{s.view, to_address(s.view, nb::str(made.as_text()->c_str()))};
            return to;
          },
          nb::arg("src").none(), nb::arg("library"), nb::arg("label"), nb::kw_only(), nb::arg("address") = nb::none(), nb::arg("kind") = "DATA", nb::arg("operand") = 0,
          "Adds a reference from an operand to a library's label, the library and the location\n"
          "made if they aren't there: ``p.refs.add_external(insn, \"libc.so.6\", \"puts\",\n"
          "kind=\"UNCONDITIONAL_CALL\")``. ``address`` is where the label is in the library, if\n"
          "known. It gives the location's EXTERNAL address, which ``p.externals`` has too.")
      .def(
          "clear", [](const PyReferenceSet& s, nb::handle from) { (void)write(s.view, "ref_clear_from", {{"from", address_field(to_address(s.view, from))}}); },
          nb::arg("src").none(), "Removes every reference from the code unit at ``src``.")
      .def(
          "remove",
          [](const PyReferenceSet& s, nb::handle from, nb::handle to, int operand) {
            (void)write(s.view, "ref_remove",
                        {{"from", address_field(to_address(s.view, from))}, {"to", address_field(to_address(s.view, to))}, {"op_index", changeset::Value::integer(operand)}});
          },
          nb::arg("src").none(), nb::arg("dst").none(), nb::kw_only(), nb::arg("operand") = 0, "Removes the reference from an operand at ``src`` to ``dst``.");
}

}  // namespace geryon::script::detail
