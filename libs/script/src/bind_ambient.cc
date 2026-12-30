// The application's state of the moment: gy.program, gy.here and gy.selection.

#include <optional>
#include <string>

#include <nanobind/stl/optional.h>
#include <nanobind/stl/string.h>

#include "bindings.hh"
#include "errors.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/symbols.hh"
#include "host.hh"

namespace geryon::script::detail {

namespace {

struct PyLocation {
  ViewPtr view;
  program::Address address;
};

/// The application's state, and the script's view of the program in front, brought up to date:
/// asking is a step of the script's own, with nothing of a view in hand.
struct Now {
  ViewPtr view;  ///< none where no program is in front
  Ambient::State state;
};

[[nodiscard]] Now now() {
  Now out;
  // A Python analyzer's is the analysis's program, and no more.
  if (const std::shared_ptr<ProgramView>& analysis = Host::current().analysis; analysis != nullptr) {
    if (!analysis->closed()) out.view = analysis;
    return out;
  }
  // A run about a program of its own (an extension's column's) has it, and no more; the chat's
  // tools have the cursor and selection too, while it's that program that's in front.
  if (const RunContext* context = Host::current().context; context != nullptr && context->program != nullptr) {
    out.state.program = context->program;
    const Ambient& ambient = Host::get().ambient();
    if (context->front_here && ambient.state) {
      Ambient::State front;
      {
        nb::gil_scoped_release release;  // the application may have to reach another thread of its own
        front = ambient.state();
      }
      if (front.program == context->program) {
        out.state.here = std::move(front.here);
        out.state.selection = std::move(front.selection);
        out.state.highlight = std::move(front.highlight);
      }
    }
  } else {
    const Ambient& ambient = Host::get().ambient();
    if (!ambient.state) return out;
    nb::gil_scoped_release release;  // the application may have to reach another thread of its own
    out.state = ambient.state();
  }
  if (out.state.program == nullptr) return out;
  ViewPtr view = out.state.program->view();
  Host::get().sync_views();
  if (!view->closed()) out.view = std::move(view);
  return out;
}

[[nodiscard]] std::optional<program::Address> address_of(const ViewPtr& view, const Ambient::Place& place) {
  const program::AddressSpace* space = view->program->addresses().find(place.space);
  return space != nullptr ? std::optional(program::Address{space, place.offset}) : std::nullopt;
}

[[nodiscard]] std::optional<PyFunction> function_over(const PyLocation& l) {
  const program::Function* f = l.view->live().function_containing(l.address);
  return f != nullptr ? std::optional(PyFunction{l.view, f->id}) : std::nullopt;
}

}  // namespace

void bind_ambient(nb::module_& m) {
  nb::class_<PyLocation>(m, "Location",
                         "A place in a program: where the cursor is. It is address-like.\n\n"
                         "    >>> gy.here\n"
                         "    <Location 00401004 in main>\n"
                         "    >>> gy.here.function.name, gy.here.instruction.mnemonic\n"
                         "    ('main', 'CALL')")
      .def_prop_ro("program", [](const PyLocation& l) { return PyProgram{l.view}; }, "The program it is in.")
      .def_prop_ro("address", [](const PyLocation& l) { return PyAddress{l.view, l.address}; }, "Its address.")
      .def_prop_ro("function", [](const PyLocation& l) { return function_over(l); }, "The function whose body holds it, or None.")
      .def_prop_ro(
          "instruction",
          [](const PyLocation& l) -> std::optional<PyInstruction> {
            const auto start = l.view->live().instruction_over(l.address);
            return start ? std::optional(PyInstruction{l.view, *start}) : std::nullopt;
          },
          "The instruction whose bytes hold it, or None.")
      .def_prop_ro(
          "data",
          [](const PyLocation& l) -> std::optional<PyData> {
            const program::DefinedData* data = l.view->live().defined_data_containing(l.address);
            return data != nullptr ? std::optional(PyData{l.view, data->address}) : std::nullopt;
          },
          "The defined data whose bytes hold it, or None.")
      .def_prop_ro(
          "symbol",
          [](const PyLocation& l) -> std::optional<PySymbol> {
            const program::Symbol* symbol = l.view->live().primary_symbol(l.address);
            return symbol != nullptr ? std::optional(PySymbol{l.view, symbol->id}) : std::nullopt;
          },
          "The primary symbol stored at it, or None.")
      .def("__repr__", [](const PyLocation& l) {
        std::string text = "<Location " + address_text(l.address);
        if (!l.view->closed()) {
          if (const program::Function* f = l.view->model->function_containing(l.address); f != nullptr && f->symbol != nullptr) {
            text += " in " + l.view->model->symbols().path(*f->symbol);
          }
        }
        return text + ">";
      });

  m.def(
      "_ambient_program", []() -> std::optional<PyProgram> {
        Now n = now();
        return n.view != nullptr ? std::optional(PyProgram{std::move(n.view)}) : std::nullopt;
      },
      "The program in front in the application, or None: gy.program.");
  m.def(
      "_ambient_program_at",
      [](const std::string& path) -> std::optional<PyProgram> {
        const Ambient& ambient = Host::get().ambient();
        if (!ambient.program_at) return std::nullopt;
        std::shared_ptr<SharedProgram> shared;
        {
          nb::gil_scoped_release release;  // the application answers on a thread of its own
          shared = ambient.program_at(path);
        }
        if (shared == nullptr) return std::nullopt;
        ViewPtr view = shared->view();
        Host::get().sync_views();
        return view->closed() ? std::nullopt : std::optional(PyProgram{std::move(view)});
      },
      nb::arg("path"), "One of the application's open programs by its path, or None: an AI tool's other program.");
  m.def(
      "_ambient_here", []() -> std::optional<PyLocation> {
        const Now n = now();
        if (n.view == nullptr || !n.state.here) return std::nullopt;
        const auto address = address_of(n.view, *n.state.here);
        return address ? std::optional(PyLocation{n.view, *address}) : std::nullopt;
      },
      "Where the cursor is in the program in front, or None: gy.here.");
  m.def(
      "_ambient_selection", []() -> std::optional<PyAddressSet> {
        const Now n = now();
        if (n.view == nullptr) return std::nullopt;
        PyAddressSet set{n.view, {}};
        for (const auto& [first, last] : n.state.selection) {
          const auto a = address_of(n.view, first), b = address_of(n.view, last);
          if (a && b && a->space == b->space) set.set.add(*a, *b);
        }
        return set;
      },
      "What's selected in the program in front (empty for nothing), or None with no program: gy.selection.");
  m.def(
      "_ambient_highlight", []() -> std::optional<PyAddressSet> {
        const Now n = now();
        if (n.view == nullptr) return std::nullopt;
        PyAddressSet set{n.view, {}};
        for (const auto& [first, last] : n.state.highlight) {
          const auto a = address_of(n.view, first), b = address_of(n.view, last);
          if (a && b && a->space == b->space) set.set.add(*a, *b);
        }
        return set;
      },
      "The program in front's Program Highlight (empty for none), or None with no program: gy.highlight.");
}

}  // namespace geryon::script::detail
