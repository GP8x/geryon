// The decompiler: a function's C with its tokens and variables, many functions at once, and an
// instruction's raw p-code.

#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <deque>
#include <memory>
#include <mutex>
#include <optional>
#include <string>

#include <nanobind/stl/optional.h>
#include <nanobind/stl/string.h>
#include <nanobind/stl/vector.h>

#include "bindings.hh"
#include "errors.hh"
#include "geryon/decomp/decomp_settings.hh"
#include "geryon/decomp/decompiler.hh"
#include "geryon/decomp/high.hh"
#include "geryon/decomp/high_text.hh"
#include "geryon/decomp/markup.hh"
#include "geryon/decomp/pcode_graphs.hh"
#include "geryon/lang/sleigh.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/symbols.hh"
#include "host.hh"

namespace geryon::script::detail {

namespace {

/// A decompile's result, read; `decoded` is none where the decompiler failed, with why in `error`.
struct PyDecompiled {
  ViewPtr view;
  std::int64_t function = 0;
  std::shared_ptr<const decomp::DecodedFunction> decoded;
  std::string error;
};

struct PyToken {
  ViewPtr view;
  std::string text, kind;
  int line = 0;
  std::optional<program::Address> address;
  std::optional<std::string> variable;
};

struct PyHighVariable {
  std::string name, type;
  std::optional<std::string> storage;
  bool parameter = false;
  int size = 0;
};

/// Decompiles under way: what's come back, for whoever waits on it.
struct Pending {
  std::mutex mutex;
  std::condition_variable changed;
  std::deque<std::pair<std::int64_t, Result<decomp::Decompiled>>> finished;  ///< by function
  std::vector<std::uint64_t> tickets;
  std::size_t outstanding = 0;
};

/// What gy.Program.decompile_many's iterator walks. When the last holder lets go, what's still
/// queued or running is taken off the decompilers' hands.
struct Many {
  ViewPtr view;
  std::shared_ptr<Pending> pending = std::make_shared<Pending>();

  explicit Many(ViewPtr v) : view(std::move(v)) {}
  Many(const Many&) = delete;
  Many& operator=(const Many&) = delete;
  ~Many() { cancel(); }
  void cancel() {
    if (view == nullptr || view->pool == nullptr) return;
    std::vector<std::uint64_t> tickets;
    {
      std::lock_guard lock(pending->mutex);
      if (pending->outstanding == 0) return;
      tickets = pending->tickets;
    }
    for (std::uint64_t ticket : tickets) view->pool->cancel(ticket);
  }
};

struct PyDecompileMany {
  std::shared_ptr<Many> many;
};

constexpr const char* kTokenKinds[] = {"syntax", "variable", "op", "function", "type", "field", "bitfield", "label", "comment", "case"};

[[nodiscard]] std::string type_text(const decomp::HighType& type) {
  switch (type.kind) {
    case decomp::HighType::Kind::Void: return "void";
    case decomp::HighType::Kind::Pointer: return (type.target != nullptr ? type_text(*type.target) : std::string("void")) + " *";
    case decomp::HighType::Kind::Array: return (type.target != nullptr ? type_text(*type.target) : std::string("undefined")) + "[" + std::to_string(type.count) + "]";
    case decomp::HighType::Kind::Base: break;
  }
  return type.name.empty() ? "undefined" + std::to_string(type.size) : type.name;
}

/// One of an option's parameters, as the decompiler reads it: on or off, a number, text.
[[nodiscard]] std::string parameter_text(nb::handle value) {
  if (PyBool_Check(value.ptr())) return value.ptr() == Py_True ? "on" : "off";
  if (PyLong_Check(value.ptr())) return std::to_string(nb::cast<std::int64_t>(value));
  if (PyUnicode_Check(value.ptr())) return nb::cast<std::string>(value);
  throw nb::type_error("an option's value is True or False, a number, text, a tuple of up to three of those, or a list of such to send it more than once");
}

/// One sending of an option: a value, or a tuple of up to three.
[[nodiscard]] decomp::DecompileOption option_sent(const std::string& name, nb::handle value) {
  decomp::DecompileOption option{name, {}, {}, {}};
  if (!PyTuple_Check(value.ptr())) {
    option.p1 = parameter_text(value);
    return option;
  }
  const nb::tuple parts = nb::borrow<nb::tuple>(value);
  if (parts.size() == 0 || parts.size() > 3) throw nb::value_error(("the option \"" + name + "\" takes one to three values").c_str());
  std::string* const into[] = {&option.p1, &option.p2, &option.p3};
  for (std::size_t i = 0; i < parts.size(); ++i) *into[i] = parameter_text(parts[i]);
  return option;
}

/// What a call asks of the decompiler besides the function: how long it may take, and
/// what it does differently, which nothing stores.
struct Asked {
  std::optional<std::chrono::milliseconds> timeout;
  decomp::DecompileOverrides overrides;
};

[[nodiscard]] Asked asked_of(nb::handle style, nb::handle options, nb::handle rules, nb::handle groups, std::optional<double> timeout) {
  Asked asked;
  if (timeout) {
    if (*timeout <= 0) throw nb::value_error("a timeout is a number of seconds above 0");
    asked.timeout = std::chrono::milliseconds(static_cast<std::int64_t>(*timeout * 1000));
  }
  if (!style.is_none()) {
    if (!PyUnicode_Check(style.ptr())) throw nb::type_error("style= takes a simplification style's name");
    asked.overrides.style = nb::cast<std::string>(style);
  }
  const auto named = [](nb::handle given, const char* keyword, const auto& each) {
    if (given.is_none()) return;
    if (!PyDict_Check(given.ptr())) throw nb::type_error((std::string(keyword) + "= takes a dict, by name").c_str());
    for (const auto& [key, value] : nb::borrow<nb::dict>(given)) {
      if (!PyUnicode_Check(key.ptr())) throw nb::type_error((std::string(keyword) + "= takes a dict, by name").c_str());
      each(nb::cast<std::string>(key), value);
    }
  };
  named(options, "options", [&](const std::string& name, nb::handle value) {
    if (PyList_Check(value.ptr())) {
      for (nb::handle one : value) asked.overrides.options.push_back(option_sent(name, one));
    } else {
      asked.overrides.options.push_back(option_sent(name, value));
    }
  });
  const auto switched = [&](std::vector<std::pair<std::string, bool>>& into, const char* keyword) {
    return [&into, keyword](const std::string& name, nb::handle value) {
      if (!PyBool_Check(value.ptr())) throw nb::type_error((std::string(keyword) + "= says True or False of each name").c_str());
      into.emplace_back(name, value.ptr() == Py_True);
    };
  };
  named(rules, "rules", switched(asked.overrides.rules, "rules"));
  named(groups, "groups", switched(asked.overrides.groups, "groups"));
  return asked;
}

/// The root action a setup decompiles under: the call's or the processes' style, unless the
/// settings pick another.
[[nodiscard]] std::string style_of(const decomp::DecompileSetup& setup) {
  std::string style = setup.style;
  for (const decomp::DecompileOption& option : setup.options) {
    if (option.element == "setaction") style = option.p1;
  }
  return style;
}

/// The setups of one call's decompiles: the settings at each function's scope, then
/// what the call asks. Most functions have nothing of their own, and share the program's.
class Setups {
 public:
  Setups(ProgramView& view, Asked asked) : view_(view), store_(unwrap(view.settings_store())), asked_(std::move(asked)) { common_ = made(view_.scopes.context); }

  [[nodiscard]] std::shared_ptr<const decomp::DecompileSetup> of(const program::Function& function) const {
    const settings::Context own = view_.scopes.of(function.entry);
    return store_->has_layers(settings::Scope::Function, own.function) ? made(own) : common_;
  }

 private:
  [[nodiscard]] std::shared_ptr<const decomp::DecompileSetup> made(const settings::Context& context) const {
    auto setup = std::make_shared<decomp::DecompileSetup>();
    setup->options = decomp::decompile_options(*store_, context);
    setup->timeout = asked_.timeout;
    if (auto done = decomp::apply_overrides(*setup, asked_.overrides); !done) throw nb::value_error(done.error().message.c_str());
    return setup;
  }

  ProgramView& view_;
  const settings::Store* store_;
  Asked asked_;
  std::shared_ptr<const decomp::DecompileSetup> common_;
};

/// What came back, read into what the API gives.
[[nodiscard]] PyDecompiled read(const ViewPtr& view, std::int64_t function, Result<decomp::Decompiled> done) {
  PyDecompiled out{view, function, nullptr, {}};
  if (!done) {
    out.error = done.error().message;
    return out;
  }
  if (done->status != decomp::Decompiled::Status::Ok) {
    constexpr const char* kWhy[] = {"", "the decompiler failed", "the decompiler took too long", "the decompile was stopped"};
    out.error = !done->error.empty() ? done->error : kWhy[static_cast<int>(done->status)];
    return out;
  }
  auto decoded = decomp::decode_function(*view->ids, view->program->addresses(), done->output);
  if (!decoded) {
    out.error = decoded.error().message;
    return out;
  }
  if (decoded->lines.empty()) {
    out.error = !done->error.empty() ? done->error : "the decompiler gave no C";
    return out;
  }
  out.decoded = std::make_shared<const decomp::DecodedFunction>(std::move(*decoded));
  return out;
}

/// Waits, without Python's lock, until `ready`; Ctrl+C (or a cancel) ends the wait with its
/// exception, after `abandon` has taken the work back.
template <class Ready, class Abandon>
void wait_for(Pending& pending, Ready ready, Abandon abandon) {
  const NoSync holding;  // looking for signals can run Python
  for (;;) {
    {
      nb::gil_scoped_release release;
      std::unique_lock lock(pending.mutex);
      if (pending.changed.wait_for(lock, std::chrono::milliseconds(100), ready)) return;
    }
    if (PyErr_CheckSignals() != 0) {
      abandon();
      throw nb::python_error();
    }
    if (Host::get().cancel_requested()) {
      abandon();
      PyErr_SetNone(PyExc_KeyboardInterrupt);
      throw nb::python_error();
    }
  }
}

[[nodiscard]] const decomp::DecodedFunction& decoded_of(const PyDecompiled& d) {
  if (d.decoded == nullptr) raise_error("DecompileError", d.error);
  return *d.decoded;
}

[[nodiscard]] std::string name_of(const PyDecompiled& d) {
  if (d.view->closed()) return "?";
  const program::Function* f = d.view->model->functions().find(d.function);
  return f != nullptr && f->symbol != nullptr ? d.view->model->symbols().path(*f->symbol) : std::string("?");
}

[[nodiscard]] std::vector<PyToken> tokens_of(const PyDecompiled& d) {
  const decomp::DecodedFunction& decoded = decoded_of(d);
  std::vector<PyToken> out;
  for (std::size_t line = 0; line < decoded.lines.size(); ++line) {
    for (const decomp::CToken& token : decoded.lines[line].tokens) {
      PyToken t{d.view, token.text, kTokenKinds[static_cast<std::size_t>(token.kind)], static_cast<int>(line), token.address, {}};
      if (decoded.tree) {
        // Where its op is, and whose variable its varnode is.
        if (const int op = token.op >= 0 ? decoded.tree->op(static_cast<std::uint32_t>(token.op)) : -1; op >= 0 && !t.address) {
          t.address = decoded.tree->ops[static_cast<std::size_t>(op)].address;
        }
        if (const int varnode = token.varnode >= 0 ? decoded.tree->varnode(token.varnode) : -1; varnode >= 0) {
          const decomp::HighVarnode& node = decoded.tree->varnodes[static_cast<std::size_t>(varnode)];
          if (!t.address && node.def >= 0) t.address = decoded.tree->ops[static_cast<std::size_t>(node.def)].address;
          const int high = node.high;
          if (high >= 0) {
            if (const decomp::HighSymbol* symbol = decoded.locals.find(decoded.tree->variables[static_cast<std::size_t>(high)].symbol)) t.variable = symbol->name;
          }
        }
      }
      if (!t.variable && token.symbol != 0) {
        if (const decomp::HighSymbol* symbol = decoded.locals.find(token.symbol)) t.variable = symbol->name;
      }
      out.push_back(std::move(t));
    }
  }
  return out;
}

}  // namespace

namespace {

/// Decompiles one function now, ahead of anything queued, and waits for it.
[[nodiscard]] Result<decomp::Decompiled> decompile_now(ProgramView& view, std::int64_t id, std::shared_ptr<const decomp::DecompileSetup> setup) {
  const program::Function* f = view.live().functions().find(id);
  if (f == nullptr) raise_error("NotFound", "the function is gone");
  if (f->external) raise_error("DecompileError", view.model->symbols().path(*f->symbol) + " is an external function: its code is in another program");
  decomp::DecompilerPool* pool = unwrap(view.decompiler());
  auto pending = std::make_shared<Pending>();
  pending->outstanding = 1;
  const std::uint64_t ticket = pool->submit(
      *f, decomp::DecompilerPool::Priority::Interactive,
      [pending, id](const program::Function&, Result<decomp::Decompiled> done) {
        std::lock_guard lock(pending->mutex);
        pending->finished.emplace_back(id, std::move(done));
        pending->outstanding = 0;
        pending->changed.notify_all();
      },
      std::move(setup));
  wait_for(*pending, [&] { return !pending->finished.empty(); }, [&] { pool->cancel(ticket); });
  return std::move(pending->finished.front().second);
}

[[nodiscard]] Result<decomp::Decompiled> decompile_now(const ViewPtr& view, std::int64_t id, std::shared_ptr<const decomp::DecompileSetup> setup) {
  return decompile_now(*view, id, std::move(setup));
}

/// A decompile's syntax tree with what scripts read of it, worked out once: the tree is as the
/// decompiler gave it, whatever the program has become since.
struct HighData {
  ViewPtr view;
  std::int64_t function = 0;
  std::string style;
  std::shared_ptr<const decomp::DecodedFunction> decoded;
  std::vector<std::string> ops, varnodes;  ///< each as text
  std::string text, json;
  [[nodiscard]] const decomp::HighTree& tree() const { return *decoded->tree; }
};
using HighPtr = std::shared_ptr<const HighData>;

struct PyHighPcode {
  HighPtr data;
};
struct PyHighBlock {
  HighPtr data;
  int index = 0;
};
struct PyHighOp {
  HighPtr data;
  int index = 0;
};
struct PyHighVarnode {
  HighPtr data;
  int index = 0;
};

[[nodiscard]] PyHighVariable variable_of(const ViewPtr& view, const decomp::DecodedFunction& decoded, const decomp::HighSymbol& symbol) {
  // Its size is its variable's; its storage says only where it starts.
  int size = symbol.size;
  if (decoded.tree) {
    if (const int variable = decomp::symbol_variable(*decoded.tree, symbol.id); variable >= 0) {
      const int representative = decoded.tree->variables[static_cast<std::size_t>(variable)].representative;
      if (representative >= 0) size = decoded.tree->varnodes[static_cast<std::size_t>(representative)].size;
    }
  }
  program::VariableStorage storage = symbol.storage;
  for (program::Varnode& part : storage.varnodes) {
    if (part.size == 0) part.size = size;
  }
  const bool placed = storage.kind == program::VariableStorage::Kind::Varnodes && !storage.varnodes.empty();
  return {symbol.name, type_text(symbol.type), placed ? std::optional(program::storage_string(storage, view->program->registers())) : std::nullopt,
          symbol.is_parameter(), size};
}

/// A p-code graph of the tree, as a gy.graph.Graph: Ghidra's PCodeCfgGraphTask's and
/// PCodeDfgGraphTask's graphs and the slice graph, Geryon's additions as the options say.
[[nodiscard]] nb::object pcode_graph_of(const HighData& d, decomp::PcodeGraphKind kind, const decomp::PcodeGraphOptions& options, std::optional<program::Address> at,
                                        const std::vector<int>& varnodes = {}, bool forward = true, const std::string& what = {}) {
  const listing::ListingModel* model = d.view->model.get();
  const program::Function* f = model->functions().find(d.function);
  const decomp::PcodeGraphSource source{d.tree(), d.decoded->locals, d.view->program->addresses(), decomp::pcode_register_names(*d.view->program),
                                        f != nullptr && f->symbol != nullptr ? model->symbols().name(*f->symbol) : std::string(),
                                        [model](std::uint64_t id) {
                                          const program::Symbol* symbol = model->symbols().find(static_cast<std::int64_t>(id));
                                          return symbol != nullptr ? model->symbols().name(*symbol) : std::string();
                                        }};
  decomp::PcodeGraph g;
  switch (kind) {
    case decomp::PcodeGraphKind::ControlFlow: g = decomp::pcode_control_flow_graph(source, options, at); break;
    case decomp::PcodeGraphKind::DataFlow: g = decomp::pcode_data_flow_graph(source, options); break;
    case decomp::PcodeGraphKind::Combined: g = decomp::pcode_combined_graph(source, options); break;
    case decomp::PcodeGraphKind::Selected: g = decomp::pcode_selected_graph(source, options, at.value_or(program::Address{})); break;
    case decomp::PcodeGraphKind::Slice: g = decomp::pcode_slice_graph(source, options, varnodes, forward, what); break;
  }
  return native_graph(std::move(g.graph), g.focus, g.label_attribute, d.view->path);
}

template <class Handle>
[[nodiscard]] nb::object same_handle(const Handle& a, nb::handle other) {
  if (!nb::isinstance<Handle>(other)) return nb::borrow(Py_NotImplemented);
  const Handle& b = nb::cast<const Handle&>(other);
  return nb::bool_(a.data == b.data && a.index == b.index);
}

template <class Handle>
[[nodiscard]] Py_hash_t hash_handle(const Handle& a, int kind) {
  return PyObject_Hash(nb::make_tuple(reinterpret_cast<std::uintptr_t>(a.data.get()), a.index, kind).ptr());
}

}  // namespace

/// The function of a handle, as the program has it now.
[[nodiscard]] const program::Function& function_now(const ViewPtr& view, std::int64_t id) {
  const program::Function* function = view->live().functions().find(id);
  if (function == nullptr) raise_error("NotFound", "the function is gone");
  return *function;
}

nb::object function_decompile(const PyFunction& function, nb::handle options, nb::handle rules, nb::handle groups, std::optional<double> timeout) {
  const ViewPtr& view = function.view;
  const auto setup = Setups(*view, asked_of(nb::none(), options, rules, groups, timeout)).of(function_now(view, function.id));
  PyDecompiled result = read(view, function.id, decompile_now(view, function.id, setup));
  if (result.decoded == nullptr) {
    // The decompiler writes C under its "decompile" style alone: another, picked in the
    // settings, leaves only the syntax tree, which high_pcode() reads.
    const std::string style = style_of(*setup);
    const std::string why = style == "decompile" ? std::string() : " (the settings have the simplification style \"" + style + "\", which gives no C: " + std::string(decomp::catalog::kRootActionSetting) + ")";
    raise_error("DecompileError", name_of(result) + ": " + result.error + why);
  }
  return nb::cast(std::move(result));
}

std::shared_ptr<const decomp::DecodedFunction> decoded_function(const PyFunction& function) {
  const nb::object made = function_decompile(function, nb::none(), nb::none(), nb::none(), std::nullopt);
  return nb::cast<const PyDecompiled&>(made).decoded;
}

nb::object function_high_pcode(const PyFunction& function, nb::handle style_asked, nb::handle options, nb::handle rules, nb::handle groups, std::optional<double> timeout) {
  const ViewPtr& view = function.view;
  // The same setup as decompile() asks for, where nothing more is asked: it shares its cache.
  const auto setup = Setups(*view, asked_of(style_asked, options, rules, groups, timeout)).of(function_now(view, function.id));
  const std::string style = style_of(*setup);
  Result<decomp::Decompiled> done = decompile_now(view, function.id, setup);
  const std::string name = view->model->symbols().path(*view->model->functions().find(function.id)->symbol);
  if (!done) raise_error("DecompileError", name + ": " + done.error().message);
  if (done->status != decomp::Decompiled::Status::Ok) {
    constexpr const char* kWhy[] = {"", "the decompiler failed", "the decompiler took too long", "the decompile was stopped"};
    raise_error("DecompileError", name + ": " + (!done->error.empty() ? done->error : std::string(kWhy[static_cast<int>(done->status)])));
  }
  auto decoded = decomp::decode_function(*view->ids, view->program->addresses(), done->output);
  if (!decoded) raise_error("DecompileError", name + ": " + decoded.error().message);
  if (!decoded->tree) raise_error("DecompileError", name + ": the decompiler gave no syntax tree" + (done->error.empty() ? std::string() : ": " + done->error));

  auto data = std::make_shared<HighData>();
  data->view = view;
  data->function = function.id;
  data->style = style;
  data->decoded = std::make_shared<const decomp::DecodedFunction>(std::move(*decoded));
  // Names as they are now: a register's from the program, a variable's from the decompile, a
  // global's from the program's symbols.
  decomp::HighFormat format;
  const listing::ListingModel* model = view->model.get();
  const decomp::DecodedFunction* read_from = data->decoded.get();
  format.register_name = [model](program::Address a, int size) {
    const program::Register* reg = model->program().registers().at(a.space, a.offset, size);
    return reg != nullptr ? reg->name : std::string();
  };
  format.symbol_name = [model, read_from](std::uint64_t id) {
    if (const decomp::HighSymbol* local = read_from->locals.find(id)) return local->name;
    const program::Symbol* symbol = model->symbols().find(static_cast<std::int64_t>(id));
    return symbol != nullptr ? model->symbols().name(*symbol) : std::string();
  };
  const decomp::HighTree& tree = data->tree();
  for (std::size_t i = 0; i < tree.ops.size(); ++i) data->ops.push_back(decomp::high_op(tree, static_cast<int>(i), format));
  for (std::size_t i = 0; i < tree.varnodes.size(); ++i) data->varnodes.push_back(decomp::high_varnode(tree, static_cast<int>(i), format));
  data->text = decomp::high_text(tree, format);
  data->json = decomp::high_json(tree, format);
  return nb::cast(PyHighPcode{std::move(data)});
}

nb::object decompile_many(const ViewPtr& view, nb::handle functions, nb::handle options, nb::handle rules, nb::handle groups, std::optional<double> timeout) {
  const listing::ListingModel& model = view->live();
  std::vector<const program::Function*> wanted;
  if (functions.is_none()) {
    for (const program::Function& f : model.functions().all()) {
      if (!f.external) wanted.push_back(&f);
    }
  } else {
    const NoSync holding;  // the iterable may be Python code
    for (nb::handle item : functions) {
      if (!nb::isinstance<PyFunction>(item)) throw nb::type_error("decompile_many takes functions");
      const PyFunction& given = nb::cast<const PyFunction&>(item);
      const program::Function* f = given.view == view ? model.functions().find(given.id) : nullptr;
      if (f == nullptr) raise_error("NotFound", "a function given isn't one of this program's, or is gone");
      if (!f->external) wanted.push_back(f);
    }
  }
  decomp::DecompilerPool* pool = unwrap(view->decompiler());
  const Setups setups(*view, asked_of(nb::none(), options, rules, groups, timeout));
  auto many = std::make_shared<Many>(view);
  many->pending->outstanding = wanted.size();
  for (const program::Function* f : wanted) {
    const std::uint64_t ticket = pool->submit(
        *f, decomp::DecompilerPool::Priority::Batch,
        [pending = many->pending, id = f->id](const program::Function&, Result<decomp::Decompiled> done) {
          std::lock_guard lock(pending->mutex);
          pending->finished.emplace_back(id, std::move(done));
          --pending->outstanding;
          pending->changed.notify_all();
        },
        setups.of(*f));
    std::lock_guard lock(many->pending->mutex);
    many->pending->tickets.push_back(ticket);
  }
  return nb::cast(PyDecompileMany{std::move(many)});
}

std::vector<PyPcodeOp> instruction_pcode(const ViewPtr& view, const program::Address& address, PcodeVariant variant) {
  listing::ListingModel& model = view->live();
  if (!model.is_instruction(address)) raise_error("NotFound", "no instruction starts at " + address_text(address));
  std::vector<lang::PcodeOpData> ops = unwrap(model.pcode_ops(address, variant != PcodeVariant::Sleigh));
  // As a decompile is served it: a call fixup or a callother fixup in place of the op that asks for one.
  if (variant == PcodeVariant::Decompiler) ops = unwrap(view->seen_pcode())->of(address, std::move(ops));
  std::vector<PyPcodeOp> out;
  for (const lang::PcodeOpData& op : ops) {
    PyPcodeOp one{view, address, std::string(op.opcode), {}, {}, {}};
    if (op.output) one.output = PyVarnode{view, op.output->space, op.output->offset, op.output->size};
    for (const lang::PcodeVarnode& in : op.inputs) one.inputs.push_back({view, in.space, in.offset, in.size});
    // Each op as the listing's PCode field writes one.
    const auto lines = model.format_ops(std::span<const lang::PcodeOpData>(&op, 1), false);
    one.text = lines.empty() ? std::string(op.opcode) : lines.back().text();
    while (!one.text.empty() && one.text.front() == ' ') one.text.erase(one.text.begin());
    out.push_back(std::move(one));
  }
  return out;
}

namespace {

/// A decompiler-side edit of one of a function's variables, given as itself or by its name.
void high_edit(const PyDecompiled& d, const char* op, nb::handle variable, const char* key, const std::string& value) {
  std::string name;
  if (nb::isinstance<PyHighVariable>(variable)) {
    name = nb::cast<const PyHighVariable&>(variable).name;
  } else if (PyUnicode_Check(variable.ptr())) {
    name = nb::cast<std::string>(variable);
  } else {
    throw nb::type_error("a variable is given as itself (one of decompile().variables) or by its name");
  }
  const program::Function* function = d.view->live().functions().find(d.function);
  if (function == nullptr) raise_error("NotFound", "the function is gone");
  (void)write(d.view, op, {{"entry", address_field(function->entry)}, {"name", text_field(name)}, {key, text_field(value)}});
}

}  // namespace

void ProgramView::attach_decompile(changeset::Item& item) {
  std::erase_if(item.fields, [](const changeset::Value::Member& field) { return field.first == "decompiled"; });
  const changeset::Value* entry = item.get("entry");
  const auto at = entry != nullptr && entry->as_text() != nullptr ? program->addresses().parse(*entry->as_text()) : std::nullopt;
  const program::Function* function = at ? live().function_at(*at) : nullptr;
  if (function == nullptr) return;  // the op says what's wrong with it
  // As the function's own scope has the decompiler set: what decompile() showed the script.
  Result<decomp::Decompiled> done = decompile_now(*this, function->id, Setups(*this, {}).of(*function));
  const std::string name = model->symbols().path(*function->symbol);
  if (!done) raise_error("DecompileError", name + ": " + done.error().message);
  if (done->status != decomp::Decompiled::Status::Ok) {
    constexpr const char* kWhy[] = {"", "the decompiler failed", "the decompiler took too long", "the decompile was stopped"};
    raise_error("DecompileError", name + ": " + (!done->error.empty() ? done->error : std::string(kWhy[static_cast<int>(done->status)])));
  }
  const auto* bytes = reinterpret_cast<const std::uint8_t*>(done->output.data());
  item.fields.emplace_back("decompiled", changeset::Value::bytes(changeset::Value::Bytes(bytes, bytes + done->output.size())));
}

void bind_decompile(nb::module_& m) {
  nb::class_<PyVarnode>(m, "Varnode",
                        "A p-code varnode: some bytes of an address space.\n\n"
                        "    >>> op = insn.pcode[0]\n"
                        "    >>> v = op.output\n"
                        "    >>> v.space, v.offset, v.size, v.register, str(v)\n"
                        "    ('register', 0, 8, 'RAX', '(register, 0x0, 8)')")
      .def_prop_ro("space", [](const PyVarnode& v) { return v.space; }, "Its address space: ``'register'``, ``'unique'``, ``'const'``, ``'ram'`` …")
      .def_prop_ro("offset", [](const PyVarnode& v) { return v.offset; }, "Its offset there; a constant's value.")
      .def_prop_ro("size", [](const PyVarnode& v) { return v.size; }, "Its size in bytes.")
      .def_prop_ro("is_constant", [](const PyVarnode& v) { return v.space == "const"; }, "Whether it is a constant.")
      .def_prop_ro("is_register", [](const PyVarnode& v) { return v.space == "register"; }, "Whether it is in the register space.")
      .def_prop_ro("is_unique", [](const PyVarnode& v) { return v.space == "unique"; }, "Whether it is a temporary of the instruction's.")
      .def_prop_ro(
          "register",
          [](const PyVarnode& v) -> std::optional<std::string> {
            (void)v.view->live();
            const program::AddressSpace* space = v.view->program->addresses().find(v.space);
            if (space == nullptr || space->type != program::SpaceType::Register) return std::nullopt;
            const program::Register* reg = v.view->program->registers().at(space, v.offset, v.size);
            return reg != nullptr ? std::optional(reg->name) : std::nullopt;
          },
          "The register it is, by name, or None.")
      .def_prop_ro(
          "address",
          [](const PyVarnode& v) -> std::optional<PyAddress> {
            (void)v.view->live();
            const program::AddressSpace* space = v.view->program->addresses().find(v.space);
            if (space == nullptr || !space->is_memory()) return std::nullopt;
            return PyAddress{v.view, program::Address{space, v.offset}};
          },
          "The address it is at, for one in memory, or None.")
      .def("__eq__",
           [](const PyVarnode& v, nb::handle other) -> nb::object {
             if (!nb::isinstance<PyVarnode>(other)) return nb::borrow(Py_NotImplemented);
             const PyVarnode& o = nb::cast<const PyVarnode&>(other);
             return nb::bool_(v.space == o.space && v.offset == o.offset && v.size == o.size);
           },
           nb::arg("other").none())
      .def("__hash__", [](const PyVarnode& v) -> Py_hash_t { return PyObject_Hash(nb::make_tuple(v.space, v.offset, v.size).ptr()); })
      .def("__str__",
           [](const PyVarnode& v) {
             char offset[32];
             std::snprintf(offset, sizeof offset, "0x%llx", static_cast<unsigned long long>(v.offset));
             return "(" + v.space + ", " + offset + ", " + std::to_string(v.size) + ")";
           })
      .def("__repr__", [](const PyVarnode& v) {
        char offset[32];
        std::snprintf(offset, sizeof offset, "0x%llx", static_cast<unsigned long long>(v.offset));
        return "<Varnode (" + v.space + ", " + offset + ", " + std::to_string(v.size) + ")>";
      });

  nb::class_<PyPcodeOp>(m, "PcodeOp",
                        "A raw p-code op of an instruction.\n\n"
                        "    >>> for op in insn.pcode:\n"
                        "    ...     print(op.opcode, op.output, op.inputs, \"|\", op)\n"
                        "    COPY (register, 0x0, 8) [<Varnode (const, 0x2a, 8)>] | RAX = COPY 0x2a:8")
      .def_prop_ro("address", [](const PyPcodeOp& op) { return PyAddress{op.view, op.address}; }, "The instruction it is of.")
      .def_prop_ro("opcode", [](const PyPcodeOp& op) { return op.opcode; }, "Its opcode, by Ghidra's name: ``'COPY'``, ``'INT_ADD'``, ``'CALL'`` …")
      .def_prop_ro("output", [](const PyPcodeOp& op) { return op.output; }, "The varnode it writes, or None.")
      .def_prop_ro("inputs", [](const PyPcodeOp& op) { return op.inputs; }, "The varnodes it reads.")
      .def_prop_ro("text", [](const PyPcodeOp& op) { return op.text; }, "The op as the listing's P-code field writes it: ``'RAX = COPY 0x2a:8'``.")
      .def("__str__", [](const PyPcodeOp& op) { return op.text; })
      .def("__repr__", [](const PyPcodeOp& op) { return "<PcodeOp " + address_text(op.address) + " " + op.text + ">"; });

  nb::class_<PyToken>(m, "Token",
                      "A token of decompiled C.\n\n"
                      "    >>> for t in fn.decompile().tokens:\n"
                      "    ...     if t.kind == \"function\": print(t.line, t.text, t.address)")
      .def_prop_ro("text", [](const PyToken& t) { return t.text; }, "Its text.")
      .def_prop_ro(
          "kind", [](const PyToken& t) { return t.kind; },
          "What it is: ``'syntax'``, ``'variable'``, ``'op'``, ``'function'``, ``'type'``, ``'field'``,\n``'bitfield'``, ``'label'``, ``'comment'`` or ``'case'``.")
      .def_prop_ro("line", [](const PyToken& t) { return t.line; }, "The line of the C it is on, from 0.")
      .def_prop_ro(
          "address", [](const PyToken& t) -> std::optional<PyAddress> { return t.address ? std::optional(PyAddress{t.view, *t.address}) : std::nullopt; },
          "The address of the code it stands for, or None.")
      .def_prop_ro("variable", [](const PyToken& t) { return t.variable; }, "The name of the variable it is, or None.")
      .def("__str__", [](const PyToken& t) { return t.text; })
      .def("__repr__", [](const PyToken& t) { return "<Token " + t.kind + " '" + t.text + "'>"; });

  nb::class_<PyHighVariable>(m, "HighVariable",
                             "A variable as the decompiler has it: a parameter or a local.\n\n"
                             "    >>> for v in fn.decompile().variables:\n"
                             "    ...     print(v.type, v.name, v.storage, v.is_parameter)")
      .def_prop_ro("name", [](const PyHighVariable& v) { return v.name; }, "Its name.")
      .def_prop_ro("type", [](const PyHighVariable& v) { return v.type; }, "Its data type, as C.")
      .def_prop_ro("size", [](const PyHighVariable& v) { return v.size; }, "Its size in bytes.")
      .def_prop_ro("storage", [](const PyHighVariable& v) { return v.storage; }, "Where it is kept (a register, a place on the stack), or None for one with no fixed place.")
      .def_prop_ro("is_parameter", [](const PyHighVariable& v) { return v.parameter; }, "Whether it is one of the function's parameters.")
      .def("__repr__", [](const PyHighVariable& v) { return "<HighVariable " + v.type + " " + v.name + ">"; });

  nb::class_<PyDecompiled>(m, "Decompiled",
                           "What the decompiler makes of a function.\n\n"
                           "    >>> d = p.functions[\"main\"].decompile()\n"
                           "    >>> print(d.c)\n"
                           "    >>> [v.name for v in d.variables]\n\n"
                           "From ``decompile_many`` a function the decompiler failed on comes back too, with\n"
                           "``ok`` False and why in ``error``.")
      .def_prop_ro("function", [](const PyDecompiled& d) { return PyFunction{d.view, d.function}; }, "The function decompiled.")
      .def_prop_ro("ok", [](const PyDecompiled& d) { return d.decoded != nullptr; }, "Whether the decompiler gave C.")
      .def_prop_ro(
          "error", [](const PyDecompiled& d) -> std::optional<std::string> { return d.decoded != nullptr ? std::nullopt : std::optional(d.error); },
          "Why it failed, or None.")
      .def_prop_ro("c", [](const PyDecompiled& d) { return decomp::c_text(decoded_of(d).lines); }, "The C, as text. Raises :class:`DecompileError` if the decompile failed.")
      .def_prop_ro(
          "lines",
          [](const PyDecompiled& d) {
            std::vector<std::string> lines;
            const std::string text = decomp::c_text(decoded_of(d).lines);
            for (std::size_t at = 0; at < text.size();) {
              const std::size_t end = text.find('\n', at);
              lines.push_back(text.substr(at, end == std::string::npos ? std::string::npos : end - at));
              if (end == std::string::npos) break;
              at = end + 1;
            }
            return lines;
          },
          "The C's lines.")
      .def_prop_ro("tokens", [](const PyDecompiled& d) { return tokens_of(d); }, "The C's tokens, each with its line, and the address and variable it stands for.")
      .def_prop_ro(
          "variables",
          [](const PyDecompiled& d) {
            const decomp::DecodedFunction& decoded = decoded_of(d);
            (void)d.view->live();
            std::vector<PyHighVariable> out;
            for (const decomp::HighSymbol& symbol : decoded.locals.symbols) out.push_back(variable_of(d.view, decoded, symbol));
            return out;
          },
          "The function's parameters and locals as the decompiler has them.")
      .def(
          "rename",
          [](const PyDecompiled& d, nb::handle variable, const std::string& name) { high_edit(d, "high_rename", variable, "new_name", name); },
          nb::arg("variable"), nb::arg("name"),
          "Renames one of its variables (itself, or its name), as the decompiler's Rename Variable\n"
          "does: a variable the program doesn't have yet is made, where the decompiler has it.\n"
          "The edit works from the function as it is now, where the variable is found by its\n"
          "name; decompile again to see it.\n\n"
          "    >>> d = fn.decompile()\n"
          "    >>> d.rename(\"iVar1\", \"count\")\n"
          "    >>> print(fn.decompile().c)")
      .def(
          "retype",
          [](const PyDecompiled& d, nb::handle variable, const std::string& type) { high_edit(d, "high_retype", variable, "type", type); },
          nb::arg("variable"), nb::arg("type"), "Changes the type of one of its variables (itself, or its name), as Retype Variable does.")
      .def(
          "isolate",
          [](const PyDecompiled& d, nb::handle variable, const std::string& name) { high_edit(d, "high_isolate", variable, "new_name", name); },
          nb::arg("variable"), nb::arg("name"),
          "Splits one of its variables out from those the decompiler merged it with, under a new\n"
          "name, as Split Out as New Variable does.")
      .def("__str__", [](const PyDecompiled& d) { return decomp::c_text(decoded_of(d).lines); })
      .def("__repr__", [](const PyDecompiled& d) { return "<Decompiled " + name_of(d) + (d.decoded != nullptr ? ">" : " (failed)>"); });

  nb::class_<PyHighVarnode>(m, "HighVarnode",
                            "A varnode of high p-code: one value in the decompiler's SSA form, with the op that\n"
                            "writes it and the ops that read it.\n\n"
                            "    >>> v = hp.ops[0].output\n"
                            "    >>> v.text, v.size, v.defn, v.uses, v.high")
      .def_prop_ro(
          "space", [](const PyHighVarnode& v) -> std::optional<std::string> {
            const decomp::HighVarnode& node = v.data->tree().varnodes[static_cast<std::size_t>(v.index)];
            return node.space != nullptr ? std::optional(node.space->name) : std::nullopt;
          },
          "Its address space: ``'register'``, ``'unique'``, ``'const'``, ``'ram'``, ``'stack'`` …; None for what isn't an address.")
      .def_prop_ro("offset", [](const PyHighVarnode& v) { return v.data->tree().varnodes[static_cast<std::size_t>(v.index)].offset; }, "Its offset there; a constant's value.")
      .def_prop_ro("size", [](const PyHighVarnode& v) { return v.data->tree().varnodes[static_cast<std::size_t>(v.index)].size; }, "Its size in bytes.")
      .def_prop_ro(
          "is_constant",
          [](const PyHighVarnode& v) {
            const decomp::HighVarnode& node = v.data->tree().varnodes[static_cast<std::size_t>(v.index)];
            return node.space != nullptr && node.space->type == program::SpaceType::Constant;
          },
          "Whether it is a constant.")
      .def_prop_ro("is_input", [](const PyHighVarnode& v) { return v.data->tree().varnodes[static_cast<std::size_t>(v.index)].input; }, "Whether it comes into the function: nothing in it writes it.")
      .def_prop_ro("is_persistent", [](const PyHighVarnode& v) { return v.data->tree().varnodes[static_cast<std::size_t>(v.index)].persists; }, "Whether it outlives the function: a global.")
      .def_prop_ro("is_addr_tied", [](const PyHighVarnode& v) { return v.data->tree().varnodes[static_cast<std::size_t>(v.index)].addr_tied; }, "Whether it is tied to its address.")
      .def_prop_ro(
          "register",
          [](const PyHighVarnode& v) -> std::optional<std::string> {
            const decomp::HighVarnode& node = v.data->tree().varnodes[static_cast<std::size_t>(v.index)];
            if (node.space == nullptr || node.space->type != program::SpaceType::Register) return std::nullopt;
            const program::Register* reg = v.data->view->program->registers().at(node.space, node.offset, node.size);
            return reg != nullptr ? std::optional(reg->name) : std::nullopt;
          },
          "The register it is, by name, or None.")
      .def_prop_ro(
          "address",
          [](const PyHighVarnode& v) -> std::optional<PyAddress> {
            const decomp::HighVarnode& node = v.data->tree().varnodes[static_cast<std::size_t>(v.index)];
            if (node.space == nullptr || !node.space->is_memory()) return std::nullopt;
            return PyAddress{v.data->view, program::Address{node.space, node.offset}};
          },
          "The address it is at, for one in memory, or None.")
      .def_prop_ro(
          "defn",
          [](const PyHighVarnode& v) -> std::optional<PyHighOp> {
            const int def = v.data->tree().varnodes[static_cast<std::size_t>(v.index)].def;
            return def >= 0 ? std::optional(PyHighOp{v.data, def}) : std::nullopt;
          },
          "The op that writes it, or None for an input or a constant.")
      .def_prop_ro(
          "uses",
          [](const PyHighVarnode& v) {
            std::vector<PyHighOp> out;
            for (const int op : v.data->tree().varnodes[static_cast<std::size_t>(v.index)].reads) out.push_back({v.data, op});
            return out;
          },
          "The ops that read it.")
      .def_prop_ro(
          "high",
          [](const PyHighVarnode& v) -> std::optional<PyHighVariable> {
            const decomp::HighTree& tree = v.data->tree();
            const int high = tree.varnodes[static_cast<std::size_t>(v.index)].high;
            if (high < 0) return std::nullopt;
            const std::uint64_t id = tree.variables[static_cast<std::size_t>(high)].symbol;
            if (id == 0) return std::nullopt;
            if (const decomp::HighSymbol* local = v.data->decoded->locals.find(id)) return variable_of(v.data->view, *v.data->decoded, *local);
            // A global: the program's own symbol.
            if (v.data->view->closed()) return std::nullopt;
            const program::Symbol* symbol = v.data->view->model->symbols().find(static_cast<std::int64_t>(id));
            if (symbol == nullptr) return std::nullopt;
            return PyHighVariable{v.data->view->model->symbols().name(*symbol), {}, std::nullopt, false, tree.varnodes[static_cast<std::size_t>(v.index)].size};
          },
          "The variable it is part of, where that has a name: a parameter, a local or a global. None otherwise.")
      .def_prop_ro("text", [](const PyHighVarnode& v) { return v.data->varnodes[static_cast<std::size_t>(v.index)]; }, "The varnode as the P-code panel writes it.")
      .def("__eq__", [](const PyHighVarnode& v, nb::handle other) { return same_handle(v, other); }, nb::arg("other").none())
      .def("__hash__", [](const PyHighVarnode& v) { return hash_handle(v, 1); })
      .def("__str__", [](const PyHighVarnode& v) { return v.data->varnodes[static_cast<std::size_t>(v.index)]; })
      .def("__repr__", [](const PyHighVarnode& v) { return "<HighVarnode " + v.data->varnodes[static_cast<std::size_t>(v.index)] + ">"; });

  nb::class_<PyHighOp>(m, "HighOp",
                       "An op of high p-code.\n\n"
                       "    >>> for op in hp.ops:\n"
                       "    ...     print(op.address, op.opcode, op.output, op.inputs)")
      .def_prop_ro(
          "address", [](const PyHighOp& op) { return PyAddress{op.data->view, op.data->tree().ops[static_cast<std::size_t>(op.index)].address}; },
          "The instruction it comes from.")
      .def_prop_ro("seq", [](const PyHighOp& op) { return op.data->tree().ops[static_cast<std::size_t>(op.index)].uniq; }, "Its sequence number, which tells the ops of one instruction apart.")
      .def_prop_ro(
          "opcode", [](const PyHighOp& op) { return std::string(lang::pcode_op_name(op.data->tree().ops[static_cast<std::size_t>(op.index)].code)); },
          "Its opcode, by Ghidra's name: ``'COPY'``, ``'INT_ADD'``, ``'CALL'``, ``'MULTIEQUAL'`` …")
      .def_prop_ro(
          "inputs",
          [](const PyHighOp& op) {
            std::vector<PyHighVarnode> out;
            for (const int v : op.data->tree().ops[static_cast<std::size_t>(op.index)].inputs) out.push_back({op.data, v});
            return out;
          },
          "The varnodes it reads.")
      .def_prop_ro(
          "output",
          [](const PyHighOp& op) -> std::optional<PyHighVarnode> {
            const int out = op.data->tree().ops[static_cast<std::size_t>(op.index)].output;
            return out >= 0 ? std::optional(PyHighVarnode{op.data, out}) : std::nullopt;
          },
          "The varnode it writes, or None.")
      .def_prop_ro(
          "block",
          [](const PyHighOp& op) -> std::optional<PyHighBlock> {
            const int block = op.data->tree().ops[static_cast<std::size_t>(op.index)].block;
            return block >= 0 ? std::optional(PyHighBlock{op.data, block}) : std::nullopt;
          },
          "The basic block it is in.")
      .def_prop_ro("text", [](const PyHighOp& op) { return op.data->ops[static_cast<std::size_t>(op.index)]; }, "The op as the P-code panel writes it.")
      .def("__eq__", [](const PyHighOp& op, nb::handle other) { return same_handle(op, other); }, nb::arg("other").none())
      .def("__hash__", [](const PyHighOp& op) { return hash_handle(op, 2); })
      .def("__str__", [](const PyHighOp& op) { return op.data->ops[static_cast<std::size_t>(op.index)]; })
      .def("__repr__", [](const PyHighOp& op) { return "<HighOp " + op.data->ops[static_cast<std::size_t>(op.index)] + ">"; });

  nb::class_<PyHighBlock>(m, "HighBlock",
                          "A basic block of high p-code: its ops in order, and the blocks control comes from\n"
                          "and goes to.\n\n"
                          "    >>> for b in hp.blocks:\n"
                          "    ...     print(b.index, [s.index for s in b.successors], len(b.ops))")
      .def_prop_ro("index", [](const PyHighBlock& b) { return b.index; }, "Which block it is, from 0.")
      .def_prop_ro(
          "ops",
          [](const PyHighBlock& b) {
            std::vector<PyHighOp> out;
            for (const int op : b.data->tree().blocks[static_cast<std::size_t>(b.index)].ops) out.push_back({b.data, op});
            return out;
          },
          "Its ops, in order.")
      .def_prop_ro(
          "predecessors",
          [](const PyHighBlock& b) {
            std::vector<PyHighBlock> out;
            for (const int other : b.data->tree().blocks[static_cast<std::size_t>(b.index)].in) out.push_back({b.data, other});
            return out;
          },
          "The blocks control comes from.")
      .def_prop_ro(
          "successors",
          [](const PyHighBlock& b) {
            std::vector<PyHighBlock> out;
            for (const int other : b.data->tree().blocks[static_cast<std::size_t>(b.index)].out) out.push_back({b.data, other});
            return out;
          },
          "The blocks control goes to.")
      .def_prop_ro(
          "body", [](const PyHighBlock& b) { return make_set(b.data->view, b.data->tree().blocks[static_cast<std::size_t>(b.index)].cover); },
          "The addresses it covers.")
      .def("__eq__", [](const PyHighBlock& b, nb::handle other) { return same_handle(b, other); }, nb::arg("other").none())
      .def("__hash__", [](const PyHighBlock& b) { return hash_handle(b, 3); })
      .def("__repr__", [](const PyHighBlock& b) {
        return "<HighBlock " + std::to_string(b.index) + ": " + std::to_string(b.data->tree().blocks[static_cast<std::size_t>(b.index)].ops.size()) + " ops>";
      });

  nb::class_<PyHighPcode>(m, "HighPcode",
                          "A function's high p-code: the decompiler's syntax tree, as one of its simplification\n"
                          "styles leaves it. It is what the decompiler gave when asked, whatever the\n"
                          "program has become since.\n\n"
                          "    >>> hp = fn.high_pcode(style=\"normalize\")\n"
                          "    >>> for blk in hp.blocks:\n"
                          "    ...     for op in blk.ops:\n"
                          "    ...         print(op.seq, op.opcode, op.output, op.inputs)\n"
                          "    >>> v = hp.varnodes[0]; v.defn; v.uses; v.high\n"
                          "    >>> print(hp)")
      .def_prop_ro("function", [](const PyHighPcode& h) { return PyFunction{h.data->view, h.data->function}; }, "The function it is of.")
      .def_prop_ro("style", [](const PyHighPcode& h) { return h.data->style; }, "The simplification style it was made with.")
      .def_prop_ro(
          "blocks",
          [](const PyHighPcode& h) {
            std::vector<PyHighBlock> out;
            for (std::size_t i = 0; i < h.data->tree().blocks.size(); ++i) out.push_back({h.data, static_cast<int>(i)});
            return out;
          },
          "Its basic blocks.")
      .def_prop_ro(
          "ops",
          [](const PyHighPcode& h) {
            std::vector<PyHighOp> out;
            for (std::size_t i = 0; i < h.data->tree().ops.size(); ++i) out.push_back({h.data, static_cast<int>(i)});
            return out;
          },
          "Every op.")
      .def_prop_ro(
          "varnodes",
          [](const PyHighPcode& h) {
            std::vector<PyHighVarnode> out;
            for (std::size_t i = 0; i < h.data->tree().varnodes.size(); ++i) out.push_back({h.data, static_cast<int>(i)});
            return out;
          },
          "Every varnode.")
      .def(
          "control_flow_graph",
          [](const PyHighPcode& h, nb::handle location, int max_code_lines, bool branches) {
            decomp::PcodeGraphOptions o;
            o.max_code_lines = max_code_lines;
            o.branches = branches;
            const std::optional<program::Address> at = location.is_none() ? std::nullopt : std::optional(to_address(h.data->view, location));
            return pcode_graph_of(*h.data, decomp::PcodeGraphKind::ControlFlow, o, at);
          },
          nb::arg("location") = nb::none(), nb::kw_only(), nb::arg("max_code_lines") = 10, nb::arg("branches") = true,
          "Its control flow as Ghidra's Graph Control Flow makes it (PCodeCfgGraphTask): a vertex per\n"
          "block, its \"Code\" its ops, typed Entry, Exit, Body or Switch, focused at `location`; with\n"
          "`branches`, a conditional's edges named true and false (\"Branch\"). ``gy.graph.show`` draws it\n"
          "as the P-code graph tab does.")
      .def(
          "data_flow_graph",
          [](const PyHighPcode& h, bool slots, bool variables) {
            decomp::PcodeGraphOptions o;
            o.slots = slots;
            o.variables = variables;
            return pcode_graph_of(*h.data, decomp::PcodeGraphKind::DataFlow, o, std::nullopt);
          },
          nb::kw_only(), nb::arg("slots") = true, nb::arg("variables") = true,
          "Its data flow as Ghidra's Graph Data Flow makes it (PCodeDfgGraphTask): each op and the varnodes\n"
          "it reads and writes; with `slots`, each edge's input slot or \"out\" (\"Slot\"), with `variables`,\n"
          "each varnode's variable and size (\"Variable\", \"Size\", \"Label\").")
      .def(
          "combined_graph",
          [](const PyHighPcode& h, bool slots, bool variables) {
            decomp::PcodeGraphOptions o;
            o.slots = slots;
            o.variables = variables;
            return pcode_graph_of(*h.data, decomp::PcodeGraphKind::Combined, o, std::nullopt);
          },
          nb::kw_only(), nb::arg("slots") = true, nb::arg("variables") = true,
          "GraphASTAndFlowScript's graph: the data flow, with an edge from each op to the next in its block\n"
          "(\"Within Block\") and from each block's last op to the first of each block it goes to (\"Between\n"
          "Blocks\").")
      .def(
          "selected_graph",
          [](const PyHighPcode& h, nb::handle address, bool slots, bool variables) {
            decomp::PcodeGraphOptions o;
            o.slots = slots;
            o.variables = variables;
            return pcode_graph_of(*h.data, decomp::PcodeGraphKind::Selected, o, to_address(h.data->view, address));
          },
          nb::arg("address"), nb::kw_only(), nb::arg("slots") = true, nb::arg("variables") = true,
          "GraphSelectedASTScript's graph: the data flow of the ops at one address.")
      .def(
          "slice_graph",
          [](const PyHighPcode& h, const PyHighVarnode& v, bool forward, bool whole_variable, bool slots, bool variables) {
            if (v.data != h.data) throw nb::value_error("the varnode is another high p-code's");
            decomp::PcodeGraphOptions o;
            o.slots = slots;
            o.variables = variables;
            std::vector<int> from = whole_variable ? decomp::pcode_variable_instances(h.data->tree(), v.index) : std::vector<int>{v.index};
            return pcode_graph_of(*h.data, decomp::PcodeGraphKind::Slice, o, std::nullopt, from, forward, h.data->varnodes[static_cast<std::size_t>(v.index)]);
          },
          nb::arg("varnode"), nb::kw_only(), nb::arg("forward") = true, nb::arg("whole_variable") = true, nb::arg("slots") = true, nb::arg("variables") = true,
          "A slice graph: the data flow graph of what flows from `varnode` (`forward`) or into it,\n"
          "from every instance of its variable unless `whole_variable` is False.")
      .def_prop_ro("text", [](const PyHighPcode& h) { return h.data->text; }, "Every block and op, as the P-code panel writes them.")
      .def("to_json", [](const PyHighPcode& h) { return h.data->json; }, "The blocks, ops and varnodes as JSON text: ``json.loads(hp.to_json())``.")
      .def("__str__", [](const PyHighPcode& h) { return h.data->text; })
      .def("__repr__", [](const PyHighPcode& h) {
        return "<HighPcode " + h.data->style + ": " + std::to_string(h.data->tree().blocks.size()) + " blocks, " + std::to_string(h.data->tree().ops.size()) + " ops>";
      });

  nb::class_<PyDecompileMany>(m, "_DecompileMany")
      .def("__iter__", [](nb::handle self) { return nb::borrow(self); })
      .def("__next__", [](PyDecompileMany& walk) {
        Many& many = *walk.many;
        Pending& pending = *many.pending;
        {
          std::lock_guard lock(pending.mutex);
          if (pending.finished.empty() && pending.outstanding == 0) throw nb::stop_iteration();
        }
        wait_for(pending, [&] { return !pending.finished.empty(); }, [&] { many.cancel(); });
        std::pair<std::int64_t, Result<decomp::Decompiled>> next = [&] {
          std::lock_guard lock(pending.mutex);
          auto front = std::move(pending.finished.front());
          pending.finished.pop_front();
          return front;
        }();
        (void)many.view->live();
        return read(many.view, next.first, std::move(next.second));
      });
}

}  // namespace geryon::script::detail
