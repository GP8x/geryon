// ObjcMessageAnalyzer (Ghidra 12.2's Objective-C module): the _objc_msgSend functions and the
// __objc_stubs given their signatures, then every function in __text decompiled, and each send
// whose receiver and selector can be named from the p-code commented "[receiver selector:arg]",
// given a reference to the method it reaches (CALL_OVERRIDE_UNCONDITIONAL by default), and for a
// class outside the program, a method made in the EXTERNAL block. It needs the type metadata
// analyzer's ID, SEL and class_t types, and the decompiler (ParallelDecompiler and a standalone
// DecompInterface for the stubs), whose syntax trees libs/decomp gives.

#include <algorithm>
#include <chrono>
#include <map>
#include <memory>
#include <mutex>
#include <numeric>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

#include "analyzers.hh"
#include "geryon/decomp/decomp_settings.hh"
#include "geryon/decomp/markup.hh"
#include "geryon/decomp/pool.hh"
#include "geryon/edit/editor.hh"
#include "geryon/edit/type_maker.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/data.hh"
#include "geryon/program/data_types.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/references.hh"
#include "geryon/program/symbols.hh"
#include "objc.hh"

namespace geryon::analysis {

namespace {

using edit::DataType;
using edit::DataTypePtr;
using objc::EditFailure;
using objc::JavaError;
using program::Address;
namespace fo = formats::objc;

constexpr std::string_view kName = "Objective-C Message Analyzer";
constexpr std::string_view kCallOverrides = "Use CALL_OVERRIDE_UNCONDITIONAL references";
constexpr std::string_view kLogFailures = "Log message fix failures";
constexpr std::string_view kMsgSend = "_objc_msgSend";          // Objc1Constants.OBJC_MSG_SEND
constexpr std::string_view kStubs = "__objc_stubs";             // Objc2Constants.OBJC2_STUBS
constexpr std::string_view kStubConvention = "__objc_msgSend_stub";  // ObjcSourceLanguageSpecExtension.OBJC_MSGSEND_STUBS
constexpr int kMaxDepth = 10;                                   // MAX_RECURSION_DEPTH
constexpr int kCall = 7, kCallInd = 8;                          // PcodeOp.CALL, CALLIND
constexpr std::size_t kBatch = 64;                              // how many are decompiled at once

bool fatal(const Error& e) { return e.code == Errc::Io || e.code == Errc::Internal; }

std::string hex(std::uint64_t v) {
  static constexpr char kDigits[] = "0123456789abcdef";
  std::string out;
  do {
    out.insert(out.begin(), kDigits[v & 15]);
    v >>= 4;
  } while (v != 0);
  return out;
}

/// The value of a Data, as getValue gives it, so far as this needs: a String, an Address, a
/// Scalar (its toString), or nothing (a structure's, or none).
struct Value {
  enum class Kind { None, String, Address, Scalar } kind = Kind::None;
  std::string text;
  Address address;
};

/// A Data as Listing.getDataAt and getComponent give it: where it is and its type. Undefined
/// where nothing's defined there.
struct DataRef {
  Address at;
  std::int64_t type = 0;  ///< 0: undefined (Data.isDefined false)
  int length = 1;
};

/// The p-code of one HighFunction.
struct Tree {
  const decomp::HighTree* tree = nullptr;
  const decomp::HighLocals* locals = nullptr;
  Address entry;  ///< the function's, looked up again as the program changes
  [[nodiscard]] const decomp::HighVarnode* vn(int i) const { return i < 0 ? nullptr : &tree->varnodes[static_cast<std::size_t>(i)]; }
  [[nodiscard]] const decomp::HighOp* def(int i) const {
    const decomp::HighVarnode* v = vn(i);
    return v == nullptr || v->def < 0 ? nullptr : &tree->ops[static_cast<std::size_t>(v->def)];
  }
};

class Run {
 public:
  struct DataTypes {
    std::int64_t id = 0, sel = 0, class_t = 0, message_ref = 0;
    DataTypePtr objc_super;  ///< made here, resolved where it's first used
  };

  Run(Manager& m, bool call_overrides, bool log_failures, DataTypes& types, std::map<std::string, int>& offsets)
      : m_(m), call_overrides_(call_overrides), log_failures_(log_failures), types_(types), offsets_(offsets) {}
  ~Run() = default;
  Run(const Run&) = delete;
  Run& operator=(const Run&) = delete;

  Manager& manager() { return m_; }
  listing::ListingModel& model() { return m_.model(); }
  const program::Program& program() { return m_.program(); }
  edit::Editor& ed() { return m_.editor(); }
  void log(std::string message) { m_.log(std::string(kName), std::move(message)); }

  /// An edit as its own step; what Java throws for it is `java_class`.
  void edit(std::string_view java_class, const std::function<Result<void>()>& body) {
    auto r = m_.step(std::string(kName), body);
    if (r) return;
    if (fatal(r.error())) throw EditFailure(r.error());
    throw JavaError(std::string(java_class), r.error().message);
  }

  // --- program queries ----------------------------------------------------------------------

  /// getAddressInProgram: the default space's address of an offset, none past it.
  std::optional<Address> in_program(std::uint64_t offset) {
    const program::AddressSpace* s = program().addresses().default_space();
    if (offset > s->max_offset()) return std::nullopt;
    return Address{s, offset};
  }

  const program::MemoryBlock* block(std::optional<Address> a) {
    if (!a) return nullptr;
    return program().block_at(*a);
  }
  bool block_named(std::optional<Address> a, std::string_view name) {
    const program::MemoryBlock* b = block(a);
    return b != nullptr && b->name == name;
  }

  /// SymbolTable.getPrimarySymbol's name: a stored symbol's, else the dynamic one's; none where
  /// there's neither.
  std::optional<std::string> primary_name(Address a) {
    if (a.space == nullptr) return std::nullopt;
    if (const program::Symbol* s = model().primary_symbol(a)) return model().symbols().name(*s);
    if (model().has_dynamic_symbol(a)) return model().dynamic_name(a);
    return std::nullopt;
  }

  const program::Function* function_at(Address a) { return a.space == nullptr ? nullptr : model().function_at(a); }
  std::string function_name(const program::Function& f) { return model().symbols().name(*f.symbol); }

  /// Namespace.getName of the function's parent.
  std::string parent_name(Address entry) {
    const program::Function* f = function_at(entry);
    if (f == nullptr) throw JavaError("NullPointerException", "");
    const std::int64_t parent = model().symbols().parent_namespace(*f->symbol);
    if (parent == 0) return "Global";
    const program::Symbol* s = model().symbols().find(parent);
    return s == nullptr ? std::string() : model().symbols().name(*s);
  }

  /// Listing.getDataAt: defined data starting at `a`, or an undefined unit where nothing's
  /// defined over it; none for an instruction, the middle of data, or no memory.
  std::optional<DataRef> data_at(Address a) {
    if (block(a) == nullptr) return std::nullopt;
    if (const auto unit = model().defined_unit(a)) {
      if (unit->instruction || unit->first != a) return std::nullopt;
    }
    const auto& all = model().defined_data();
    if (const auto it = all.find(a); it != all.end()) return DataRef{a, it->second.type, it->second.length};
    return DataRef{a, 0, 1};
  }

  /// Listing.getDefinedDataAt.
  std::optional<DataRef> defined_data_at(Address a) {
    auto d = data_at(a);
    if (!d || d->type == 0) return std::nullopt;
    return d;
  }

  /// Listing.getDataContaining: the top-level data holding `a`.
  std::optional<DataRef> data_containing(Address a) {
    if (const program::DefinedData* d = model().defined_data_containing(a)) return DataRef{d->address, d->type, d->length};
    return data_at(a);
  }

  /// Data.getComponent(i): none for one past its components (or of what has none).
  std::optional<DataRef> component(const DataRef& d, int index) {
    if (d.type == 0) return std::nullopt;
    const program::DataTypeManager& types = model().types();
    const program::DataTypeRecord* r = types.find(types.typedef_base(d.type));
    if (r == nullptr) return std::nullopt;
    if (r->kind == program::TypeKind::Composite) {
      // DataDB.getComponent: by ordinal, undefined fillers included.
      std::vector<program::TypeComponent> comps = r->components;
      std::ranges::sort(comps, {}, &program::TypeComponent::ordinal);
      const int count = r->is_union ? static_cast<int>(comps.size()) : std::max(r->num_components, static_cast<int>(comps.size()));
      if (index < 0 || index >= count) return std::nullopt;
      for (const program::TypeComponent& c : comps) {
        if (c.ordinal == index) return DataRef{Address{d.at.space, d.at.offset + static_cast<std::uint64_t>(c.offset)}, c.type, c.length};
      }
      // An undefined filler: its offset is where the components before it end.
      int offset = 0;
      for (const program::TypeComponent& c : comps) {
        if (c.ordinal < index) offset = std::max(offset, c.offset + c.length - (index - c.ordinal - 1));
      }
      return DataRef{Address{d.at.space, d.at.offset + static_cast<std::uint64_t>(offset)}, 0, 1};
    }
    if (r->kind == program::TypeKind::Array) {
      if (index < 0 || index >= r->count) return std::nullopt;
      const int length = types.length(r->target);
      return DataRef{Address{d.at.space, d.at.offset + static_cast<std::uint64_t>(index) * static_cast<std::uint64_t>(length)}, r->target, length};
    }
    return std::nullopt;
  }

  /// Data.getValue.
  Value value(const DataRef& d) {
    Value v;
    const program::DataTypeManager& types = model().types();
    if (d.type == 0) {
      // Undefined: a Scalar of its byte.
      const std::vector<std::uint8_t> b = model().bytes(d.at, 1);
      if (b.empty()) return v;
      v.kind = Value::Kind::Scalar;
      v.text = "0x" + hex(b[0]);
      return v;
    }
    const std::int64_t base = types.typedef_base(d.type);
    if (program::is_pointer(types, base)) {
      const int size = types.length(base);
      const std::vector<std::uint8_t> b = model().bytes(d.at, size);
      if (static_cast<int>(b.size()) != size) return v;
      std::uint64_t stored = 0;
      for (int i = 0; i < size; ++i) stored |= std::uint64_t{b[static_cast<std::size_t>(program().big_endian() ? size - 1 - i : i)]} << (8 * i);
      const std::optional<Address> to = program::pointer_address(program(), d.at, stored, size);
      if (!to) return v;
      v.kind = Value::Kind::Address;
      v.address = *to;
      return v;
    }
    const program::DefinedData top{d.at, d.type, d.length};
    const program::StringData s = program::string_data(program(), types, model().data_settings(), top);
    if (s.is_string) {
      if (!s.value) return v;
      v.kind = Value::Kind::String;
      v.text = utf8(*s.value);
      return v;
    }
    const program::DataTypeRecord* r = types.find(base);
    if (r != nullptr && r->kind == program::TypeKind::Builtin) {
      // An integer's (or undefined's) Scalar: signed ones show their sign.
      const int size = types.length(base);
      if (size < 1 || size > 8) return v;
      const std::vector<std::uint8_t> b = model().bytes(d.at, size);
      if (static_cast<int>(b.size()) != size) return v;
      std::uint64_t raw = 0;
      for (int i = 0; i < size; ++i) raw |= std::uint64_t{b[static_cast<std::size_t>(program().big_endian() ? size - 1 - i : i)]} << (8 * i);
      const bool is_signed = r->builtin != nullptr && r->builtin->is_signed > 0;
      v.kind = Value::Kind::Scalar;
      if (is_signed && size < 8 && (raw >> (8 * size - 1)) != 0) raw |= ~0ULL << (8 * size);
      v.text = is_signed && static_cast<std::int64_t>(raw) < 0 ? "-0x" + hex(0 - raw) : "0x" + hex(raw);
      return v;
    }
    return v;
  }

  static std::string utf8(const std::u32string& s) {
    std::string out;
    for (const char32_t c : s) {
      if (c < 0x80) {
        out.push_back(static_cast<char>(c));
      } else if (c < 0x800) {
        out.push_back(static_cast<char>(0xc0 | (c >> 6)));
        out.push_back(static_cast<char>(0x80 | (c & 0x3f)));
      } else if (c < 0x10000) {
        out.push_back(static_cast<char>(0xe0 | (c >> 12)));
        out.push_back(static_cast<char>(0x80 | ((c >> 6) & 0x3f)));
        out.push_back(static_cast<char>(0x80 | (c & 0x3f)));
      } else {
        out.push_back(static_cast<char>(0xf0 | (c >> 18)));
        out.push_back(static_cast<char>(0x80 | ((c >> 12) & 0x3f)));
        out.push_back(static_cast<char>(0x80 | ((c >> 6) & 0x3f)));
        out.push_back(static_cast<char>(0x80 | (c & 0x3f)));
      }
    }
    return out;
  }

  /// Data.isPointer.
  bool is_pointer(const DataRef& d) { return d.type != 0 && program::is_pointer(model().types(), model().types().typedef_base(d.type)); }

  // Symbols by name, as SymbolTable.getSymbols(name, namespace) and getGlobalSymbols find them.
  const std::vector<const program::Symbol*>& named(const std::string& name) {
    if (index_commits_ != ed().commits()) {
      by_name_.clear();
      for (const program::Symbol& s : model().symbols().all()) by_name_[s.stored_name].push_back(&s);
      index_commits_ = ed().commits();
    }
    static const std::vector<const program::Symbol*> kNone;
    const auto it = by_name_.find(name);
    return it == by_name_.end() ? kNone : it->second;
  }
  std::vector<const program::Symbol*> symbols_in(const std::string& name, std::int64_t parent) {
    std::vector<const program::Symbol*> out;
    for (const program::Symbol* s : named(name)) {
      if (s->parent == parent) out.push_back(s);
    }
    return out;
  }
  bool is_type(const program::Symbol& s, std::string_view kind) { return model().symbols().type_name(s) == kind; }
  /// SymbolTable.getClassSymbol(name, null): the global class of the name.
  const program::Symbol* class_symbol(const std::string& name) {
    for (const program::Symbol* s : symbols_in(name, 0)) {
      if (is_type(*s, "Class")) return s;
    }
    return nullptr;
  }
  bool external(const program::Symbol& s) { return model().symbols().external(s); }

  // --- p-code ---------------------------------------------------------------------------------

  static bool is_constant(const decomp::HighVarnode& v) { return v.special.has_value() || (v.space != nullptr && v.space->type == program::SpaceType::Constant); }
  /// Varnode.isAddress: in a RAM space.
  static bool is_address(const decomp::HighVarnode& v) { return !v.special && v.space != nullptr && v.space->type == program::SpaceType::Ram; }
  static std::uint64_t offset(const decomp::HighVarnode& v) { return v.special ? *v.special : v.offset; }
  /// Varnode.getAddress.
  Address address_of(const decomp::HighVarnode& v) {
    if (v.special) return Address{program().addresses().find("const"), *v.special};
    return Address{v.space, v.offset};
  }

  /// getAddressFromVarnode: an address or constant's own address; else the first of its
  /// defining op's inputs that gives an address in memory, as the program's address; else the
  /// varnode's own.
  std::optional<Address> address_from(const Tree& t, int index, int depth) {
    const decomp::HighVarnode* v = t.vn(index);
    if (v == nullptr) return std::nullopt;
    if (depth >= kMaxDepth) return std::nullopt;
    if (!is_address(*v) && !is_constant(*v)) {
      const decomp::HighOp* def = t.def(index);
      if (def == nullptr) return std::nullopt;
      for (const int input : def->inputs) {
        if (m_.monitor().canceled()) throw Canceled();
        std::optional<Address> a = address_from(t, input, depth + 1);
        if (!a) continue;
        a = in_program(a->offset);
        if (a && program().block_at(*a) != nullptr) return a;
      }
    }
    if (v->space == nullptr && !v->special) return std::nullopt;  // a join or an unknown space: no program address
    return address_of(*v);
  }

  std::optional<std::string> symbol_name_from(const Tree& t, int index) {
    const std::optional<Address> a = address_from(t, index, 0);
    if (!a) return std::nullopt;
    return primary_name(*a);
  }

  bool is_stub(std::optional<Address> a) { return block_named(a, kStubs); }

  /// isObjcMsgSendCall: the target's symbol is an _objc_msgSend (its thunk, its pointer), or
  /// _read$UNIX2003, or the target is a stub.
  bool is_msgsend_call(const Tree& t, int input, std::optional<Address> target) {
    const std::optional<std::string> name = symbol_name_from(t, input);
    if (!name) return false;
    if (name->starts_with(kMsgSend) || *name == "_read$UNIX2003" || name->starts_with("thunk" + std::string(kMsgSend)) || name->starts_with("PTR_" + std::string(kMsgSend))) return true;
    return is_stub(target);
  }

  bool is_alloc_call(const Tree& t, int input) {
    const std::optional<std::string> name = symbol_name_from(t, input);
    return name && name->starts_with("_objc_alloc");
  }

  /// isStructReturnCall: an address there and a symbol with "stret" in it (a symbol that isn't
  /// there is Java's NullPointerException).
  bool is_stret_call(const Tree& t, int input) {
    if (!address_from(t, input, 0)) return false;
    const std::optional<std::string> name = symbol_name_from(t, input);
    if (!name) throw JavaError("NullPointerException", "");
    return name->find("stret") != std::string::npos;
  }

  /// isSuper2Call: the varnode's one reader is a CALL to an _objc_msgSendSuper2.
  bool is_super2_call(const Tree& t, int index) {
    const decomp::HighVarnode* v = t.vn(index);
    if (v == nullptr || v->reads.size() != 1) return false;
    const decomp::HighOp& op = t.tree->ops[static_cast<std::size_t>(v->reads.front())];
    if (op.code != kCall || op.inputs.empty()) return false;
    const decomp::HighVarnode* called = t.vn(op.inputs.front());
    if (called == nullptr) throw JavaError("NullPointerException", "");
    const std::optional<Address> a = in_program(offset(*called));
    if (!a) return false;
    const program::Function* f = function_at(*a);
    if (f == nullptr) throw JavaError("NullPointerException", "");
    return function_name(*f).starts_with("_objc_msgSendSuper2");
  }

  /// HighVariable.getName, of the varnode's variable: its symbol's name, or "UNNAMED", or none.
  std::optional<std::string> high_name(const Tree& t, int index) {
    const decomp::HighVarnode* v = t.vn(index);
    if (v == nullptr || v->high < 0) return std::nullopt;
    const decomp::HighVariable& h = t.tree->variables[static_cast<std::size_t>(v->high)];
    const decomp::HighSymbol* local = h.symbol != 0 && t.locals != nullptr ? t.locals->find(h.symbol) : nullptr;
    switch (h.kind) {
      case decomp::HighVariable::Kind::Local:
      case decomp::HighVariable::Kind::Param:
        if (local == nullptr) return std::nullopt;
        return h.offset < 0 ? local->name : std::string("UNNAMED");
      case decomp::HighVariable::Kind::Other:
        return local != nullptr && h.offset < 0 ? local->name : std::string("UNNAMED");
      case decomp::HighVariable::Kind::Global: {
        if (h.offset >= 0) return std::nullopt;
        if (local != nullptr) return local->name;
        if (const program::Symbol* s = model().symbols().find(static_cast<std::int64_t>(h.symbol))) return model().symbols().name(*s);
        // A synthesized symbol: SymbolUtilities.getDynamicName of where the variable is.
        if (v->space != nullptr) return model().dynamic_name(Address{v->space, v->offset});
        return std::nullopt;
      }
      case decomp::HighVariable::Kind::Constant:
        return local != nullptr ? std::optional(local->name) : std::nullopt;
    }
    return std::nullopt;
  }

  // --- names -----------------------------------------------------------------------------------

  /// getNameForVarnode: what a receiver, selector or argument is, followed back through what
  /// defines it; any Java exception on the way is null.
  std::optional<std::string> name_for(const Tree& t, int index, bool is_class, bool is_method, int depth, int num_inputs) {
    try {
      return name_for_unguarded(t, index, is_class, is_method, depth, num_inputs);
    } catch (const JavaError&) {
      return std::nullopt;
    }
  }

  std::optional<std::string> name_for_unguarded(const Tree& t, int index, bool is_class, bool is_method, int depth, int num_inputs) {
    if (depth >= kMaxDepth) return std::string("<<unknown>>");
    const decomp::HighVarnode* v = t.vn(index);
    if (v == nullptr) return std::nullopt;
    std::optional<std::string> name;
    if (is_address(*v) || is_constant(*v)) name = name_from_offset(offset(*v), is_class, is_method);
    const decomp::HighOp* def = t.def(index);
    if (def == nullptr) {
      if (!name) name = param_name_or_offset(t, index, is_class, is_method, num_inputs);
      return name;
    }
    if (is_super2_call(t, index) && !is_method) return super_class_name(t.entry);
    std::vector<int> inputs = def->inputs;
    if (inputs.empty()) throw JavaError("ArrayIndexOutOfBoundsException", "Index 0 out of bounds for length 0");
    const std::optional<Address> target = address_from(t, inputs[0], 0);
    if (is_msgsend_call(t, inputs[0], target)) {
      const std::optional<std::string> sym = symbol_name_from(t, inputs[0]);
      const std::size_t class_index = sym && sym->find("stret") != std::string::npos ? 2 : 1;
      if (inputs.size() <= class_index) {
        const decomp::HighOp* call = t.def(inputs[0]);
        if (call == nullptr) return std::nullopt;
        if (call->inputs.size() <= class_index) throw JavaError("ArrayIndexOutOfBoundsException", "");
        inputs = {call->inputs[class_index]};
      } else {
        inputs = {inputs[class_index]};
      }
      num_inputs = 1;
    } else if (is_class && is_alloc_call(t, inputs[0])) {
      if (inputs.size() <= 1) throw JavaError("ArrayIndexOutOfBoundsException", "");
      inputs = {inputs[1]};
    }
    // getIndexOfAddress: the first input in RAM.
    for (const int input : inputs) {
      const decomp::HighVarnode* in = t.vn(input);
      if (in == nullptr || !is_address(*in)) continue;
      if (std::optional<std::string> found = name_from_offset(offset(*in), is_class, is_method)) return found;
      break;
    }
    // Each input in turn; the last one's name is what's given.
    for (const int input : inputs) name = name_for(t, input, is_class, is_method, depth + 1, static_cast<int>(inputs.size()));
    return name;
  }

  /// getSuperClassName: for each symbol of the function's namespace's name, in __objc_data, the
  /// class's superclass's name (the last one's).
  std::optional<std::string> super_class_name(Address entry) {
    std::optional<std::string> name;
    const std::string ns = parent_name(entry);
    std::vector<const program::Symbol*> all = named(ns);
    for (const program::Symbol* s : all) {
      if (!s->address.valid()) continue;
      if (!block_named(s->address, "__objc_data")) continue;
      const std::optional<DataRef> d = data_at(s->address);
      if (!d) throw JavaError("NullPointerException", "");
      const std::optional<DataRef> superclass = component(*d, 1);
      if (!superclass) throw JavaError("NullPointerException", "");
      name = name_from_data(true, false, s->address, *superclass);
    }
    return name;
  }

  /// getParamNameOrOffset: a variable's name ("param_1" alone only where it was the one input,
  /// and for a receiver its function's namespace); else, for an argument, its hex offset.
  std::optional<std::string> param_name_or_offset(const Tree& t, int index, bool is_class, bool is_method, int num_inputs) {
    std::optional<std::string> name;
    if (t.vn(index)->high >= 0) {
      name = high_name(t, index);
      if (name && *name == "param_1") {
        if (num_inputs == 1) {
          if (is_class) name = parent_name(t.entry);
        } else {
          name.reset();
        }
      }
    }
    if (!name && !is_class && !is_method) {
      // "0x" + Long.toString(offset, 16): a signed long's digits.
      const auto o = static_cast<std::int64_t>(offset(*t.vn(index)));
      name = o < 0 ? "0x-" + hex(0 - static_cast<std::uint64_t>(o)) : "0x" + hex(static_cast<std::uint64_t>(o));
    }
    return name;
  }

  /// getNameFromOffset: what's at an address, by the block it's in.
  std::optional<std::string> name_from_offset(std::uint64_t off, bool is_class, bool is_method) {
    const std::optional<Address> a = in_program(off);
    if (!a) return std::nullopt;
    const program::MemoryBlock* b = block(a);
    if (b == nullptr) return std::nullopt;
    std::optional<std::string> name;
    if (b->name == "__objc_ivar" || b->name == "__objc_const") {
      name = ivar_name(*a);
    } else if (b->name == "__objc_msgrefs") {
      name = fixup_method_name(*a);
    } else if (b->name == "__cfstring") {
      name = cf_string(*a);
      if (name) name = quoted(*name);
    } else if (b->name == "__data") {
      name = data_name(*a);
      if (name) name = quoted(*name);
    } else {
      const std::optional<DataRef> d = data_at(*a);
      if (!d) {
        const program::Function* f = function_at(*a);
        if (f != nullptr && function_name(*f).find(kMsgSend) == std::string::npos) return return_type_name(*f);
        return std::nullopt;
      }
      name = name_from_data(is_class, is_method, *a, *d);
    }
    return name;
  }

  /// A string with a leading backslash doubled, in quotes.
  static std::string quoted(std::string s) {
    if (s.starts_with("\\")) s = "\\" + s;
    return "\"" + s + "\"";
  }

  /// Function.getReturnType().getName().
  std::string return_type_name(const program::Function& f) {
    const program::FunctionManager& functions = model().functions();
    const program::VarType t = functions.data_type(functions.return_value(functions.resolved(f)), true);
    return var_type_name(t);
  }

  std::string var_type_name(const program::VarType& t) {
    switch (t.kind) {
      case program::VarType::Kind::Stored: return t.id == 0 ? "undefined" : model().types().name(t.id);
      case program::VarType::Kind::Undefined: return t.size <= 0 ? "undefined" : t.size <= 8 ? "undefined" + std::to_string(t.size) : "undefined1[" + std::to_string(t.size) + "]";
      case program::VarType::Kind::Void: return "void";
      case program::VarType::Kind::Pointer: return t.target == nullptr ? "pointer" : var_type_name(*t.target) + " *";
      case program::VarType::Kind::Placeholder: return t.name;
    }
    return "undefined";
  }

  /// getNameFromData.
  std::optional<std::string> name_from_data(bool is_class, bool is_method, Address a, const DataRef& d) {
    if (d.type == 0) return label_from_undefined(a);
    const Value v = value(d);
    if (v.kind == Value::Kind::String) return !is_class && !is_method ? "\"" + v.text + "\"" : v.text;
    if (v.kind == Value::Kind::Address) {
      // A pointer to itself has no name.
      if (v.address.offset == a.offset) return std::nullopt;
      return name_from_offset(v.address.offset, is_class, is_method);
    }
    if (std::optional<std::string> name = class_name2(a)) return name;
    return value_at(a);
  }

  /// getDataName: a pointer's string, or a structure's second component's (a protocol's name).
  std::optional<std::string> data_name(Address a) {
    const std::optional<DataRef> d = data_at(a);
    if (!d) throw JavaError("NullPointerException", "");
    std::optional<Address> name_at;
    if (is_pointer(*d)) {
      const Value v = value(*d);
      if (v.kind == Value::Kind::Address) name_at = v.address;
    } else {
      const std::optional<DataRef> c = component(*d, 1);
      if (!c) return std::nullopt;
      const Value v = value(*c);
      if (v.kind == Value::Kind::Address) {
        name_at = v.address;
      } else if (v.kind != Value::Kind::None) {
        throw JavaError("ClassCastException", "");
      }
    }
    if (!name_at) throw JavaError("NullPointerException", "");
    const std::optional<DataRef> nd = data_at(*name_at);
    if (!nd) throw JavaError("NullPointerException", "");
    const Value nv = value(*nd);
    if (nv.kind == Value::Kind::String) return nv.text;
    if (block_named(name_at, "__cfstring")) return cf_string(*name_at);
    return std::nullopt;
  }

  /// getValueAtAddress: a Scalar's text.
  std::optional<std::string> value_at(Address a) {
    const std::optional<DataRef> d = data_at(a);
    if (!d) throw JavaError("NullPointerException", "");
    const Value v = value(*d);
    if (v.kind == Value::Kind::Scalar) return v.text;
    return std::nullopt;
  }

  /// getCFString: the string a CFString's third component points to.
  std::optional<std::string> cf_string(Address a) {
    const std::optional<DataRef> d = data_at(a);
    if (!d) throw JavaError("NullPointerException", "");
    const std::optional<DataRef> c = component(*d, 2);
    if (!c) throw JavaError("NullPointerException", "");
    const Value p = value(*c);
    if (p.kind != Value::Kind::Address) throw JavaError(p.kind == Value::Kind::None ? "NullPointerException" : "ClassCastException", "");
    const std::optional<DataRef> s = data_at(p.address);
    if (!s) throw JavaError("NullPointerException", "");
    const Value sv = value(*s);
    if (sv.kind == Value::Kind::String) return sv.text;
    return std::nullopt;
  }

  /// getIvarName: from a reference to the variable's offset in an __objc_const ivar_t, its
  /// type's class and its name, "<class>::<name>".
  std::optional<std::string> ivar_name(Address a) {
    if (!data_at(a)) throw JavaError("NullPointerException", "");
    // Data.getReferenceIteratorTo: in the order they were added, an entry point's among them,
    // whose from address is in no block (Java's quirk: that's a NullPointerException, so an
    // exported variable's offset is never named once it's an entry point first).
    std::vector<Address> froms;
    const auto& to = model().references().to();
    if (const auto it = to.find(a); it != to.end()) {
      for (const program::ReferenceTable::Source& src : it->second) froms.push_back(src.from);
    }
    for (const Address& from : froms) {
      const program::MemoryBlock* b = from.valid() ? block(from) : nullptr;
      if (b == nullptr) throw JavaError("NullPointerException", "");
      if (b->name != "__objc_const") continue;
      const std::optional<DataRef> list = data_containing(from);
      if (!list) throw JavaError("NullPointerException", "");
      const int count = num_components(*list);
      for (int i = 2; i < count; ++i) {
        const std::optional<DataRef> ivar = component(*list, i);
        if (!ivar) throw JavaError("NullPointerException", "");
        if (ivar->at != from) continue;
        const std::optional<DataRef> type_ptr = component(*ivar, 2);
        if (!type_ptr) throw JavaError("NullPointerException", "");
        const Value tv = value(*type_ptr);
        std::optional<std::string> class_name;
        if (tv.kind == Value::Kind::Address) {
          const std::optional<DataRef> type_data = data_at(tv.address);
          if (!type_data) throw JavaError("NullPointerException", "");
          class_name = class_name_from_ivar(*type_data);
        }
        if (!class_name) class_name = "";
        const std::optional<DataRef> name_ptr = component(*ivar, 1);
        if (!name_ptr) throw JavaError("NullPointerException", "");
        const Value nv = value(*name_ptr);
        if (nv.kind == Value::Kind::Address) {
          const std::optional<DataRef> name_data = data_at(nv.address);
          if (!name_data) throw JavaError("NullPointerException", "");
          const Value s = value(*name_data);
          if (s.kind != Value::Kind::String && s.kind != Value::Kind::None) throw JavaError("ClassCastException", "");
          return *class_name + "::" + (s.kind == Value::Kind::String ? s.text : std::string("null"));
        }
      }
    }
    return std::nullopt;
  }

  int num_components(const DataRef& d) {
    if (d.type == 0) return 0;
    const program::DataTypeRecord* r = model().types().find(model().types().typedef_base(d.type));
    if (r == nullptr) return 0;
    if (r->kind == program::TypeKind::Composite) return r->is_union ? static_cast<int>(r->components.size()) : std::max(r->num_components, static_cast<int>(r->components.size()));
    if (r->kind == program::TypeKind::Array) return r->count;
    return 0;
  }

  /// getClassNameFromIvarData: @"Name" is Name, _name is name.
  std::optional<std::string> class_name_from_ivar(const DataRef& d) {
    const Value v = value(d);
    if (v.kind != Value::Kind::String) return std::nullopt;
    std::string type = v.text;
    if (type.starts_with("@\"")) {
      if (type.size() < 3) throw JavaError("StringIndexOutOfBoundsException", "");
      type = type.substr(2, type.size() - 3);
    } else if (type.starts_with("_")) {
      type = type.substr(1);
    }
    return type;
  }

  /// getFixupMethodName: the string a message_ref's sel points to.
  std::optional<std::string> fixup_method_name(Address a) {
    const std::optional<DataRef> d = data_at(a);
    if (!d) throw JavaError("NullPointerException", "");
    const std::optional<DataRef> c = component(*d, 1);
    if (!c) throw JavaError("NullPointerException", "");
    const Value p = value(*c);
    if (p.kind != Value::Kind::Address) throw JavaError(p.kind == Value::Kind::None ? "NullPointerException" : "ClassCastException", "");
    const std::optional<DataRef> s = data_at(p.address);
    if (!s) throw JavaError("NullPointerException", "");
    const Value sv = value(*s);
    if (sv.kind == Value::Kind::String) return sv.text;
    if (sv.kind == Value::Kind::None) return std::nullopt;
    throw JavaError("ClassCastException", "");
  }

  /// getLabelFromUndefinedData: the primary symbol's name, a class's prefix cut off; none for
  /// an _objc_msgSend.
  std::optional<std::string> label_from_undefined(Address a) {
    std::optional<std::string> name = primary_name(a);
    if (!name) return std::nullopt;
    constexpr std::string_view kClassPrefix = "_OBJC_CLASS_$_";
    // Java's: the prefix's length cut from the start, wherever it was found.
    if (name->find(kClassPrefix) != std::string::npos) return name->substr(kClassPrefix.size());
    if (name->find(kMsgSend) != std::string::npos) return std::nullopt;
    return name;
  }

  /// getClassName2: a class_t's class_rw_t's name, where each is where it should be; whatever's
  /// thrown is null.
  std::optional<std::string> class_name2(Address to) {
    const int name_index = program().addresses().default_space()->pointer_size() * 8 == 32 ? 4 : 3;
    const std::optional<DataRef> cls = defined_data_at(to);
    if (!cls) return std::nullopt;
    const std::optional<DataRef> rw_ptr = component(*cls, 4);
    if (!rw_ptr) return std::nullopt;
    const Value rv = value(*rw_ptr);
    if (rv.kind != Value::Kind::Address) return std::nullopt;
    if (!block_named(rv.address, "__objc_const")) return std::nullopt;
    const std::optional<DataRef> rw = defined_data_at(rv.address);
    if (!rw) return std::nullopt;
    const std::optional<DataRef> name_ptr = component(*rw, name_index);
    if (!name_ptr) return std::nullopt;
    const Value nv = value(*name_ptr);
    if (nv.kind != Value::Kind::Address) return std::nullopt;
    if (!block_named(nv.address, "__cstring") && !block_named(nv.address, "__objc_classname")) return std::nullopt;
    const std::optional<DataRef> name = defined_data_at(nv.address);
    if (!name) return std::nullopt;
    const Value s = value(*name);
    if (s.kind != Value::Kind::String) return std::nullopt;
    return s.text;
  }

  /// getIvarNameFromQualifiedName and getClassNameFromQualifiedName: split("::")[1], so what
  /// follows the first "::" (String.split drops trailing empty parts, and none is Java's
  /// ArrayIndexOutOfBoundsException).
  static std::string ivar_from_qualified(const std::string& q) {
    if (q.find("::") == std::string::npos) return q;
    std::vector<std::string> parts;
    for (std::size_t at = 0;;) {
      const std::size_t next = q.find("::", at);
      parts.push_back(q.substr(at, next == std::string::npos ? std::string::npos : next - at));
      if (next == std::string::npos) break;
      at = next + 2;
    }
    while (!parts.empty() && parts.back().empty()) parts.pop_back();
    if (parts.size() < 2) throw JavaError("ArrayIndexOutOfBoundsException", "Index 1 out of bounds for length " + std::to_string(parts.size()));
    return parts[1];
  }

  // --- messages ----------------------------------------------------------------------------

  struct Message {
    std::string receiver, selector;
    const decomp::HighOp* op = nullptr;
    int vararg = 0;
    Address target;
  };

  class Canceled : public std::exception {};

  /// findMessages: each CALL or CALLIND to an _objc_msgSend or a stub whose receiver and selector
  /// (a stub's from its own decompile) can be named.
  std::vector<Message> find_messages(const Tree& t) {
    std::vector<int> order(t.tree->ops.size());
    std::iota(order.begin(), order.end(), 0);
    // getPcodeOps: SequenceNumber order.
    std::ranges::sort(order, [&](int a, int b) {
      const decomp::HighOp& x = t.tree->ops[static_cast<std::size_t>(a)];
      const decomp::HighOp& y = t.tree->ops[static_cast<std::size_t>(b)];
      if (x.address != y.address) return x.address < y.address;
      return static_cast<std::int32_t>(x.uniq) < static_cast<std::int32_t>(y.uniq);
    });
    std::vector<Message> out;
    for (const int i : order) {
      if (m_.monitor().canceled()) throw Canceled();
      const decomp::HighOp& op = t.tree->ops[static_cast<std::size_t>(i)];
      if (op.code != kCall && op.code != kCallInd) continue;
      if (op.inputs.empty()) throw JavaError("ArrayIndexOutOfBoundsException", "Index 0 out of bounds for length 0");
      const std::optional<Address> target = address_from(t, op.inputs[0], 0);
      if (!is_msgsend_call(t, op.inputs[0], target)) continue;
      const std::size_t shift = is_stret_call(t, op.inputs[0]) ? 1 : 0;
      const bool stub = is_stub(target);
      if (op.inputs.size() <= 1 + shift || (!stub && op.inputs.size() <= 2 + shift)) {
        const std::size_t index = op.inputs.size() <= 1 + shift ? 1 + shift : 2 + shift;
        throw JavaError("ArrayIndexOutOfBoundsException", "Index " + std::to_string(index) + " out of bounds for length " + std::to_string(op.inputs.size()));
      }
      const int receiver_param = op.inputs[1 + shift];
      const std::optional<std::string> receiver = name_for(t, receiver_param, true, false, 0, 1);
      const std::optional<std::string> selector = stub ? process_stub(*target) : name_for(t, op.inputs[2 + shift], false, true, 0, 1);
      if (receiver && selector) {
        out.push_back({strip_class_prefix(*receiver), *selector, &op, static_cast<int>(3 + shift), *target});
      }
    }
    return out;
  }

  /// ObjcUtils.stripClassPrefix.
  static std::string strip_class_prefix(const std::string& name) {
    for (std::string_view prefix : {"_OBJC_CLASS_$_", "_OBJC_METACLASS_$_"}) {
      if (name.starts_with(prefix)) return name.substr(prefix.size());
    }
    return name;
  }

  /// processStub: the stub decompiled (5 seconds) and its first message's selector; a stub still
  /// named FUN_ is named for it.
  std::optional<std::string> process_stub(Address stub) {
    const program::Function* func = function_at(stub);
    if (func == nullptr) throw JavaError("NullPointerException", "");
    std::optional<decomp::DecodedFunction> decoded = decompile(*func, std::chrono::seconds(5));
    if (!decoded || !decoded->tree) return std::nullopt;
    const Tree t{&*decoded->tree, &decoded->locals, stub};
    const std::vector<Message> messages = find_messages(t);
    if (messages.empty()) return std::nullopt;
    const std::string selector = messages.front().selector;
    func = function_at(stub);
    if (func != nullptr && function_name(*func).starts_with("FUN_")) {
      const std::int64_t id = func->symbol->id;
      try {
        edit("InvalidInputException", [&]() -> Result<void> { return ed().rename_symbol(id, selector, ed().analysis_source()); });
      } catch (const JavaError&) {
        // oh well, just cosmetic
      }
    }
    return selector;
  }

  /// fixMsgSendCalls.
  void fix_calls(const Tree& t) {
    if (function_at(t.entry) == nullptr) return;
    const std::vector<Message> messages = find_messages(t);
    for (const Message& msg : messages) {
      if (m_.monitor().canceled()) throw Canceled();
      std::vector<std::optional<std::string>> params;
      for (std::size_t i = static_cast<std::size_t>(msg.vararg); i < msg.op->inputs.size(); ++i) {
        const std::optional<std::string> v = name_for(t, msg.op->inputs[i], false, false, 0, 1);
        params.push_back(v ? std::optional(ivar_from_qualified(*v)) : std::nullopt);
      }
      update_external_block(msg);
      comment_and_reference(msg, params);
    }
  }

  /// Message.toString of the record: its fields as Java's records print them.
  std::string message_text(const Message& msg) {
    return "Message[receiver=" + msg.receiver + ", selector=" + msg.selector + ", function=" + current_name(msg) + ", op=" + std::string("…") + ", varargParamIndex=" +
           std::to_string(msg.vararg) + ", addr=" + program::ghidra_address_string(msg.target) + "]";
  }
  std::string current_name(const Message& msg) {
    const program::Function* f = model().functions().containing(msg.op->address);
    return f == nullptr ? std::string("null") : function_name(*f);
  }

  /// updateExternalBlock: for a receiver whose class symbol is in the EXTERNAL block, the
  /// selector made a function there in the class's namespace, at the class's address and the
  /// next offset the class has, thunking a new location in the class's library.
  void update_external_block(const Message& msg) {
    const std::string class_name = msg.receiver;
    const std::string method = msg.selector;
    std::string objc_class = "_OBJC_CLASS_$_" + class_name;
    std::vector<const program::Symbol*> globals = symbols_in(objc_class, 0);
    if (globals.empty()) {
      // Java's quirk: it looks again with the same empty list, so the metaclass name is only
      // what the EXTERNAL symbol is looked up by.
      objc_class = "_OBJC_METACLASS_$_" + class_name;
      if (log_failures_) log("Couldn't find class symbol for " + message_text(msg));
      return;
    }
    const program::MemoryBlock* b = block(globals.front()->address);
    if (b == nullptr) throw JavaError("NullPointerException", "");
    // MemoryBlock.isExternalBlock: the block named EXTERNAL.
    if (b->name != "EXTERNAL") return;
    const Address class_at = globals.front()->address;
    try {
      std::int64_t class_ns = 0;
      if (const program::Symbol* cls = class_symbol(class_name)) {
        class_ns = cls->id;
      } else {
        edit("DuplicateNameException", [&]() -> Result<void> {
          auto made = ed().create_class(0, class_name, ed().analysis_source());
          if (!made) return std::unexpected(made.error());
          class_ns = *made;
          return {};
        });
      }
      if (!symbols_in(method, class_ns).empty()) return;
      const int offset = offsets_.contains(class_name) ? offsets_.at(class_name) : 1;
      const int max = objc::executable_format(program()) == "Mac OS X Mach-O" ? 0x100 : program().pointer_size();  // MachoProgramBuilder.UNDEFINED_SYMBOL_SPACING
      if (offset >= max) {
        log("No more space reserved in EXTERNAL block to create method: " + message_text(msg));
        return;
      }
      const Address at{class_at.space, class_at.offset + static_cast<std::uint64_t>(offset)};
      std::int64_t func = 0;
      edit("InvalidInputException", [&]() -> Result<void> {
        auto made = ed().create_function(at, {{at, at}}, method, 0, ed().analysis_source());
        if (!made) return std::unexpected(made.error());
        func = *made;
        return {};
      });
      // getExternalSymbol(name): the external one of the class's name, whose library the new
      // location goes in.
      const program::Symbol* ext = nullptr;
      for (const program::Symbol* s : named(objc_class)) {
        if (external(*s)) {
          ext = s;
          break;
        }
      }
      if (ext != nullptr) {
        const program::Symbol* lib = model().symbols().find(ext->parent);
        const std::string library = lib == nullptr ? std::string("<EXTERNAL>") : model().symbols().name(*lib);
        edit("InvalidInputException", [&]() -> Result<void> {
          auto loc = ed().add_external_location(library, method, std::nullopt, ed().imported_source());
          if (!loc) return std::unexpected(loc.error());
          auto target = ed().external_location_function(loc->first);
          if (!target) return std::unexpected(target.error());
          return ed().set_thunked_function(func, *target);
        });
      }
      const std::vector<edit::NewVariable> params = {variable("self", edit::TypeSpec::stored(types_.id)), variable("op", edit::TypeSpec::stored(types_.sel))};
      edit("InvalidInputException", [&]() -> Result<void> {
        if (auto r = ed().update_function(func, std::string("__cdecl"), return_variable(), params, edit::FunctionUpdate::DynamicAllParams, true, ed().analysis_source()); !r) {
          return r;
        }
        if (auto r = ed().set_varargs(func, true); !r) return r;
        return ed().move_symbol(func, class_ns);
      });
      offsets_[class_name] = offset + 1;
    } catch (const JavaError& e) {
      log("ERROR: Failed to update EXTERNAL block for " + class_name + "." + method + " - " + e.what());
    }
  }

  edit::NewVariable variable(const std::string& name, edit::TypeSpec type) {
    edit::NewVariable v;
    v.name = name;
    v.type = std::move(type);
    v.source = ed().user_source();  // new ParameterImpl(name, dt, program)
    return v;
  }
  std::optional<edit::NewVariable> return_variable() {
    edit::NewVariable v;
    v.type = edit::TypeSpec::stored(types_.id);
    return v;
  }

  /// setCommentAndReference: the reference to what the send reaches, and, where the instruction
  /// has no EOL comment, "[receiver selector:arg ...]".
  void comment_and_reference(const Message& msg, const std::vector<std::optional<std::string>>& params) {
    const std::optional<Address> call = in_program(msg.op->address.offset);
    std::string class_name = msg.receiver;
    std::string method = msg.selector;
    const std::string qualified = class_name;
    if (class_name.find("::") != std::string::npos) class_name = ivar_from_qualified(qualified);
    if (!call) throw JavaError("NullPointerException", "");  // getInstructionAt(null)
    set_reference(*call, class_name, method, 0);
    const auto unit = model().defined_unit(*call);
    if (!unit || !unit->instruction || unit->first != *call) return;
    auto existing = ed().comment(*call, edit::CommentKind::Eol);
    if (!existing) throw EditFailure(existing.error());
    if (*existing) return;
    class_name = ivar_from_qualified(qualified);
    method += method.find(':') != std::string::npos ? "]" : " ]";
    // String.split(":"): trailing empty strings dropped.
    std::vector<std::string> split;
    for (std::size_t at = 0;;) {
      const std::size_t colon = method.find(':', at);
      split.push_back(method.substr(at, colon == std::string::npos ? std::string::npos : colon - at));
      if (colon == std::string::npos) break;
      at = colon + 1;
    }
    while (!split.empty() && split.back().empty()) split.pop_back();
    if (split.empty()) split.emplace_back();
    std::string text = "[" + class_name + " " + split[0];
    for (std::size_t i = 1; i < split.size(); ++i) {
      if (i - 1 < params.size()) {
        text += ":" + params[i - 1].value_or("null") + " ";
      } else {
        // The decompiler found fewer arguments than the method takes.
        text += ":<<unknown>> ";
      }
      text += split[i];
    }
    // builder.delete(length - 2, length - 1): the character before the last.
    if (text.size() < 2) throw JavaError("StringIndexOutOfBoundsException", "");
    text.erase(text.size() - 2, 1);
    edit("RuntimeException", [&]() -> Result<void> { return ed().set_comment(*call, edit::CommentKind::Eol, text); });
  }

  /// setReference: to the class's one method of the name, or up the class's superclasses where
  /// it has none; a call through a stub gets the method's signature (without its selector) as an
  /// override there.
  void set_reference(Address from, const std::string& class_name, const std::string& method, int depth) {
    if (depth > 512) throw fo::StackOverflow();
    const program::Symbol* cls = class_symbol(class_name);
    if (cls == nullptr) return;
    const std::int64_t ns = cls->id;
    const std::vector<const program::Symbol*> functions = symbols_in(method, ns);
    if (functions.empty()) {
      // Walk up the superclass chain to see if the method is inherited.
      const auto it = class_map_->find(model().symbols().name(*cls));
      if (it == class_map_->end()) throw JavaError("NullPointerException", "");
      if (it->second.size() == 1) {
        const fo::Class* super = it->second.front()->superclass;
        if (super != nullptr && super->data) set_reference(from, super->data->name.value_or(""), method, depth + 1);
        return;
      }
    }
    if (functions.size() != 1) return;
    const auto& refs_from = model().references().from();
    std::optional<Address> original;
    if (const auto it = refs_from.find(from); it != refs_from.end() && !it->second.empty()) original = it->second.front().to;
    const Address to = functions.front()->address;
    const int type = ed().ref_type(call_overrides_ ? "CALL_OVERRIDE_UNCONDITIONAL" : "UNCONDITIONAL_CALL");
    edit("RuntimeException", [&]() -> Result<void> {
      if (auto r = ed().add_memory_reference(from, to, type, ed().analysis_source(), 0); !r) return r;
      return ed().set_reference_primary(from, to, 0, true);
    });
    if (original && is_stub(original)) {
      const program::Function* target = function_at(to);
      if (target == nullptr) return;
      try {
        write_stub_override(from, *target);
      } catch (const JavaError& e) {
        log(e.type + ": " + e.what());
      }
    }
  }

  /// The override for a call through a stub: FunctionDefinitionDataType(func, true), its second
  /// argument dropped where it's a SEL, with the stubs' convention.
  void write_stub_override(Address callsite, const program::Function& target) {
    auto edit_of = ed().function_edit(target.symbol->id);
    if (!edit_of) throw EditFailure(edit_of.error());
    edit::FunctionEdit signature = *edit_of;
    std::erase_if(signature.params, [](const edit::EditedVariable& p) { return p.automatic; });
    if (signature.params.size() >= 2 && signature.params[1].type.kind == edit::TypeSpec::Kind::Stored && signature.params[1].type.id == types_.sel) {
      signature.params.erase(signature.params.begin() + 1);
    }
    signature.convention = std::string(kStubConvention);
    const program::Function* caller = model().functions().containing(callsite);
    if (caller == nullptr) throw JavaError("NullPointerException", "");
    const std::int64_t id = caller->symbol->id;
    edit("InvalidInputException", [&]() -> Result<void> { return ed().write_call_override(id, callsite, signature); });
  }

  // --- the decompiles ------------------------------------------------------------------------

  /// The standalone DecompInterface (processStub's): one decompile of `f`, none where it fails.
  std::optional<decomp::DecodedFunction> decompile(const program::Function& f, std::chrono::milliseconds timeout) {
    if (!pool_) open_pool();
    auto setup = std::make_shared<decomp::DecompileSetup>(*setup_);
    setup->timeout = timeout;
    std::optional<Result<decomp::Decompiled>> got;
    pool_->submit(f, decomp::DecompilerPool::Priority::Batch, [&](const program::Function&, Result<decomp::Decompiled> done) { got = std::move(done); }, setup);
    pool_->wait();
    if (!got || !*got || (*got)->status != decomp::Decompiled::Status::Ok) return std::nullopt;
    auto decoded = decomp::decode_function(*ids_, program().addresses(), (*got)->output);
    if (!decoded) return std::nullopt;
    return std::move(*decoded);
  }

  void open_pool() {
    auto pool = decomp::DecompilerPool::open(model(), analysis_pool_options(m_));
    if (!pool) throw EditFailure(pool.error());
    pool_ = std::move(*pool);
    // setupDecompiler: no C, the syntax tree, "decompile", unreachable code kept.
    setup_ = std::make_shared<decomp::DecompileSetup>();
    setup_->options = decomp::analysis_decompile_options(false);
    setup_->c_code = false;
    setup_->syntax_tree = true;
    setup_->style = "decompile";
    setup_->timeout = std::chrono::seconds(60);  // DecompilerCallback's
    ids_.emplace(program().profile());
  }

  /// ParallelDecompiler.decompileFunctions over `functions`, each fixMsgSendCalls'd. Java's
  /// threads write as each finishes; here a batch at a time, in entry order. A Java exception
  /// out of one ends the queue there (the rest aren't done), and is logged.
  Result<void> decompile_all(const std::vector<Address>& functions) {
    if (functions.empty()) return {};
    try {
      if (!pool_) open_pool();
      for (std::size_t first = 0; first < functions.size(); first += kBatch) {
        if (m_.monitor().canceled()) return {};
        std::mutex mutex;
        std::map<Address, Result<decomp::Decompiled>> results;
        for (std::size_t i = first; i < std::min(first + kBatch, functions.size()); ++i) {
          const program::Function* f = function_at(functions[i]);
          if (f == nullptr) continue;
          const Address entry = functions[i];
          pool_->submit(*f, decomp::DecompilerPool::Priority::Batch,
                        [&, entry](const program::Function&, Result<decomp::Decompiled> done) {
                          const std::lock_guard<std::mutex> lock(mutex);
                          results.emplace(entry, std::move(done));
                        },
                        setup_);
        }
        pool_->wait();
        for (auto& [entry, result] : results) {
          if (m_.monitor().canceled()) return {};
          // getHighFunction is null for a decompile that failed or timed out.
          if (!result || result->status != decomp::Decompiled::Status::Ok) continue;
          auto decoded = decomp::decode_function(*ids_, program().addresses(), result->output);
          if (!decoded || !decoded->tree) continue;
          const Tree t{&*decoded->tree, &decoded->locals, entry};
          try {
            fix_calls(t);
          } catch (const JavaError& e) {
            log(e.type + ": " + e.what());
            return {};
          }
        }
      }
    } catch (const Canceled&) {
      return {};
    } catch (const EditFailure& e) {
      return std::unexpected(e.error);
    }
    return {};
  }

  const std::map<std::string, std::vector<const fo::Class*>>* class_map_ = nullptr;

 private:
  Manager& m_;
  bool call_overrides_, log_failures_;
  DataTypes& types_;
  std::map<std::string, int>& offsets_;
  std::unique_ptr<decomp::DecompilerPool> pool_;
  std::shared_ptr<decomp::DecompileSetup> setup_;
  std::optional<decomp::Ids> ids_;
  std::map<std::string, std::vector<const program::Symbol*>> by_name_;
  std::uint64_t index_commits_ = ~0ULL;
};

/// ObjcMessageAnalyzer.
class MessageAnalyzer final : public Analyzer {
 public:
  MessageAnalyzer() : Analyzer(std::string(kName), "Analyzes _objc_msgSend information.", AnalyzerType::Function) {
    set_default_enabled(true);
    set_priority(priority::kData - 2);  // DATA_ANALYSIS.before().before()
    add_option({std::string(kCallOverrides), true,
                "Applies CALL_OVERRIDE_UNCONDITIONAL references instead of UNCONDITIONAL_CALL references to _objc_msgSend calls. This makes the decompiler look nice.",
                {}});
    add_option({std::string(kLogFailures), false, "Log message fix failures during analysis (useful for debugging).", {}});
  }

  /// canAnalyze: Objective-C 2 with stubs, or with an external _objc_msgSend.
  [[nodiscard]] bool can_analyze(const program::Program& p) const override {
    if (!objc::is_objc2(p)) return false;
    if (std::ranges::any_of(p.blocks(), [](const program::MemoryBlock& b) { return b.name == kStubs; })) return true;
    auto symbols = program::SymbolTable::load(p);
    if (!symbols) return false;
    return std::ranges::any_of(symbols->all(), [&](const program::Symbol& s) { return symbols->external(s) && symbols->name(s).starts_with(kMsgSend); });
  }

  void analysis_ended(Manager&) override {
    metadata_.reset();
    class_map_.clear();
  }

  [[nodiscard]] Result<bool> added(Manager& manager, const program::AddressSet& given) override {
    if (manager.decompiler().binary.empty()) return false;
    const program::Program& p = manager.program();
    // set.intersect(getLoadedAndInitializedAddressSet()).
    program::AddressSet set;
    const program::AddressSet loaded = p.loaded_and_initialized();
    for (const program::AddressSet::Range& r : given.ranges()) {
      for (const program::AddressSet::Range& l : loaded.ranges()) {
        if (l.first.space != r.first.space) continue;
        const Address first = std::max(r.first, l.first), last = std::min(r.last, l.last);
        if (first <= last) set.add(first, last);
      }
    }
    try {
      if (!metadata_) {
        const objc::ProgramMemory memory(manager.model());
        metadata_ = std::make_unique<fo::Objc2>(fo::parse_objc2(memory, !p.big_endian(), p.pointer_size(), objc::blocks(p)));
        for (const fo::Class* c : metadata_->classes) {
          if (!c->data) continue;
          // Collectors.groupingBy: a class without a name is a NullPointerException, which nothing
          // here catches.
          if (!c->data->name) return fail(Errc::Internal, "java.lang.NullPointerException: element cannot be mapped to a null key");
          class_map_[*c->data->name].push_back(c);
        }
      }
    } catch (const formats::IoError& e) {
      manager.log(name(), std::string("Failed to parse Objective-C type metadata: ") + e.what());
      return false;
    } catch (const fo::StackOverflow&) {
      return fail(Errc::Internal, "java.lang.StackOverflowError (Ghidra 12.2's analysis aborts here)");
    } catch (const std::out_of_range& e) {
      return fail(Errc::Internal, std::string("java.lang.AddressOutOfBoundsException: ") + e.what());
    }
    if (!types_) {
      auto t = data_types(manager);
      if (!t) return std::unexpected(t.error());
      if (!*t) return false;
      types_ = **t;
    }
    Run run(manager, option_bool(kCallOverrides), option_bool(kLogFailures), *types_, offsets_);
    run.class_map_ = &class_map_;
    try {
      fix_signatures(run);
    } catch (const EditFailure& e) {
      return std::unexpected(e.error);
    } catch (const JavaError& e) {
      return fail(Errc::Internal, "java.lang." + e.type + ": " + e.what());
    }
    // getFunctionsInTextSection: the functions starting in the set, in __text.
    std::vector<Address> functions;
    for (const auto& [entry, f] : manager.model().functions().entries()) {
      if (!set.contains(entry)) continue;
      const program::MemoryBlock* b = p.block_at(entry);
      if (b != nullptr && b->name == "__text") functions.push_back(entry);
    }
    try {
      if (auto r = run.decompile_all(functions); !r) return std::unexpected(r.error());
    } catch (const fo::StackOverflow&) {
      return fail(Errc::Internal, "java.lang.StackOverflowError (Ghidra 12.2's analysis aborts here)");
    }
    return true;
  }

 private:
  /// getDataTypes: ID, SEL, class_t and message_ref (else ID) from /_objc2_, and objc_super made.
  Result<std::optional<Run::DataTypes>> data_types(Manager& manager) {
    const program::DataTypeManager& types = manager.model().types();
    const auto find = [&](std::string_view name) -> std::int64_t {
      for (const program::DataTypeRecord* r : types.named_like(name)) {
        if (r->name == name && types.path(r->id) == "/_objc2_/" + std::string(name)) return r->id;
      }
      return 0;
    };
    Run::DataTypes out;
    out.id = find("ID");
    out.sel = find("SEL");
    out.class_t = find("class_t");
    out.message_ref = find("message_ref");
    if (out.message_ref == 0) out.message_ref = out.id;
    if (out.id == 0 || out.sel == 0 || out.message_ref == 0 || out.class_t == 0) {
      manager.log(name(), "ERROR: Required Objective-C data type not found in data type manager");
      manager.log(name(), "Try adding libobjc.dylib");
      return std::optional<Run::DataTypes>{};
    }
    return std::optional<Run::DataTypes>{out};
  }

  /// fixMsgSendSignatures: every function in memory named _objc_msgSend... or in the stubs.
  void fix_signatures(Run& run) {
    Manager& m = run.manager();
    listing::ListingModel& model = m.model();
    edit::Editor& ed = m.editor();
    const int ptr = m.program().pointer_size();
    std::vector<Address> entries;
    for (const auto& [entry, f] : model.functions().entries()) entries.push_back(entry);
    for (const Address& entry : entries) {
      if (m.monitor().canceled()) return;
      const program::Function* func = model.function_at(entry);
      if (func == nullptr) continue;
      const std::string name = model.symbols().name(*func->symbol);
      const program::MemoryBlock* b = m.program().block_at(entry);
      const bool stub = b != nullptr && b->name == kStubs;
      if (!name.starts_with(kMsgSend) && !stub) continue;
      const std::int64_t id = func->symbol->id;
      const edit::TypeSpec id_type = edit::TypeSpec::stored(types_->id), sel = edit::TypeSpec::stored(types_->sel);
      const auto message_ref_ptr = [&] { return edit::TypeSpec::pointer(edit::TypeSpec::stored(types_->message_ref), ptr); };
      const auto super_ptr = [&] { return edit::TypeSpec::pointer(edit::TypeSpec::stored(objc_super(run)), ptr); };
      std::vector<edit::NewVariable> params;
      if (name == "_objc_msgSend") {
        params = {run.variable("self", id_type), run.variable("op", sel)};
      } else if (name == "_objc_msgSend_fixup") {
        params = {run.variable("self", id_type), run.variable("message_ref", message_ref_ptr())};
      } else if (name == "_objc_msgSend_stret") {
        edit::TypeSpec pointer;  // new PointerDataType(null, pointerSize)
        pointer.kind = edit::TypeSpec::Kind::Pointer;
        pointer.count = ptr;
        params = {run.variable("stretAddr", pointer), run.variable("self", id_type), run.variable("op", sel)};
      } else if (name == "_objc_msgSendSuper" || name == "_objc_msgSendSuper2") {
        params = {run.variable("super", super_ptr()), run.variable("op", sel)};
      } else if (name == "_objc_msgSendSuper_fixup" || name == "_objc_msgSendSuper2_fixup") {
        params = {run.variable("super", super_ptr()), run.variable("message_ref", message_ref_ptr())};
      } else if (stub) {
        params = {run.variable("self", id_type)};
      } else {
        run.log("Unsupported _objc_msgSend variant: " + name);
      }
      std::string convention = "unknown";
      if (stub) {
        auto known = model.functions().conventions().find(kStubConvention);  // DataTypeManager.getCallingConvention
        if (known != nullptr) convention = std::string(kStubConvention);
      }
      try {
        // The namespace, then the name, then the signature.
        std::int64_t parent = 0;
        if (stub) parent = stubs_namespace(run);
        {
          // A stub moved into objc_stub, and the linker's _objc_msgSend$<selector> named as its
          // selector, aren't overwrites of the imported name: outside the policy.
          struct Restore {
            Manager& m;
            bool was;
            ~Restore() { m.set_unpoliced(was); }
          } restore{m, m.set_unpoliced(false)};
          m.set_unpoliced(stub || restore.was);
          run.edit("DuplicateNameException", [&]() -> Result<void> { return ed.move_symbol(id, parent); });
          const std::string prefix = std::string(kMsgSend) + "$";
          if (stub && name.starts_with(prefix)) {
            run.edit("DuplicateNameException", [&]() -> Result<void> { return ed.rename_symbol(id, name.substr(prefix.size()), ed.analysis_source()); });
          }
        }
        run.edit("InvalidInputException", [&]() -> Result<void> {
          if (auto r = ed.update_function(id, convention, run.return_variable(), params, edit::FunctionUpdate::DynamicAllParams, true, ed.analysis_source()); !r) return r;
          return ed.set_varargs(id, true);
        });
      } catch (const JavaError& e) {
        if (e.type != "DuplicateNameException" && e.type != "InvalidInputException" && e.type != "CircularDependencyException") throw;
        run.log("Failed to fix up function signature function for: " + name);
      }
    }
  }

  /// The objc_super structure, resolved the first time it's needed.
  std::int64_t objc_super(Run& run) {
    if (super_id_) return *super_id_;
    Manager& m = run.manager();
    edit::TypeMaker maker(m.editor());
    const int ptr = m.program().pointer_size();
    run.edit("IllegalArgumentException", [&]() -> Result<void> {
      DataTypePtr s = maker.structure({"_objc2_"}, "objc_super", 0);
      auto id = maker.stored(types_->id);
      if (!id) return std::unexpected(id.error());
      if (auto r = maker.add(*s, *id, -1, "receiver", std::nullopt); !r) return r;
      auto cls = maker.stored(types_->class_t);
      if (!cls) return std::unexpected(cls.error());
      auto p = maker.pointer(*cls, ptr);
      if (!p) return std::unexpected(p.error());
      if (auto r = maker.add(*s, *p, -1, "super_class", std::nullopt); !r) return r;
      auto resolved = maker.resolve(s, edit::ConflictHandler::Default);
      if (!resolved) return std::unexpected(resolved.error());
      super_id_ = *(*resolved)->program_id;
      return {};
    });
    maker.release();
    return *super_id_;
  }

  /// getStubsNamespace: objc_stub in the global namespace, made as need be.
  std::int64_t stubs_namespace(Run& run) {
    Manager& m = run.manager();
    edit::Editor& ed = m.editor();
    std::int64_t id = 0;
    run.edit("DuplicateNameException", [&]() -> Result<void> {
      auto found = ed.find_namespace(0, "objc_stub", true);
      if (!found) return std::unexpected(found.error());
      if (*found) {
        id = **found;
        return {};
      }
      auto made = ed.create_namespace(0, "objc_stub", ed.analysis_source());
      if (!made) return std::unexpected(made.error());
      id = *made;
      return {};
    });
    return id;
  }

  std::unique_ptr<fo::Objc2> metadata_;
  std::map<std::string, std::vector<const fo::Class*>> class_map_;
  std::optional<Run::DataTypes> types_;  ///< dataTypes: kept past the end of a run, as Java keeps it
  std::optional<std::int64_t> super_id_;
  std::map<std::string, int> offsets_;  ///< classExternalSymbolOffset, never cleared
};

}  // namespace

void add_objc_message_analyzer(std::vector<std::unique_ptr<Analyzer>>& out) { out.push_back(std::make_unique<MessageAnalyzer>()); }

}  // namespace geryon::analysis
