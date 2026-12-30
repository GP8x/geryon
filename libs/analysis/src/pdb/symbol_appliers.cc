// The PDB applicator's symbols: SymbolApplierFactory's appliers, as processSymbols runs the direct
// ones over the globals, publics, modules and thunks, and as the function internals run the
// deferrable ones (functions, with what's nested in them) again. Under the default options a
// function's variables, block comments and instruction labels aren't applied, so what's nested
// comes down to the blocks' nesting and the static locals.

#include <regex>

#include "geryon/analysis/pseudo.hh"
#include "geryon/analysis/symbolic.hh"
#include "geryon/formats/pdb/dbi.hh"
#include "geryon/formats/pdb/symbols.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/data.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/symbols.hh"
#include "pdb/applicator_internal.hh"

namespace geryon::analysis::pdb {

namespace {

using edit::TypeMaker;
using K = DataType::Kind;

/// Which applier SymbolApplierFactory gives a symbol, by its PDB_ID.
enum class Sym {
  None, Typedef, End, Data, Public, Function, Label, Block, With, RegisterRelative, Reference, Trampoline, ManagedProcedure, SeparatedCode,
  PeCoffSection, PeCoffGroup, LocalOptimized, DefinedRange, FrameAndProcedure, UsingNamespace, ManagedSlot, ProcedureIdEnd, OemDefined
};

Sym symbol_applier(int id) {
  switch (id) {
    case 0x0004: case 0x000b: case 0x1003: case 0x1004: case 0x1108: case 0x1109: return Sym::Typedef;
    case 0x0006: return Sym::End;
    case 0x0101: case 0x0102: case 0x0201: case 0x0202: case 0x1007: case 0x1008: case 0x1020: case 0x1021: case 0x110c: case 0x110d:
    case 0x111c: case 0x111d: return Sym::Data;
    case 0x0103: case 0x0203: case 0x1009: case 0x110e: return Sym::Public;
    case 0x0104: case 0x0105: case 0x0106: case 0x0204: case 0x0205: case 0x0206: case 0x0300: case 0x0301: case 0x100a: case 0x100b:
    case 0x1010: case 0x1011: case 0x1015: case 0x1016: case 0x1102: case 0x110f: case 0x1110: case 0x1114: case 0x1115: case 0x1118:
    case 0x1119: case 0x1146: case 0x1147: case 0x1148: case 0x1149: case 0x114a: case 0x114b: case 0x1155: case 0x1156: return Sym::Function;
    case 0x0109: case 0x0209: case 0x1105: return Sym::Label;
    case 0x0107: case 0x0207: case 0x1103: return Sym::Block;
    case 0x0108: case 0x0208: case 0x1104: return Sym::With;
    case 0x010c: case 0x020c: case 0x100d: case 0x1111: return Sym::RegisterRelative;
    case 0x0400: case 0x0401: case 0x0403: case 0x1125: case 0x1126: case 0x1127: case 0x1128: case 0x1129: return Sym::Reference;
    case 0x112c: return Sym::Trampoline;
    case 0x101a: case 0x101b: case 0x112a: case 0x112b: return Sym::ManagedProcedure;
    case 0x1132: return Sym::SeparatedCode;
    case 0x1136: return Sym::PeCoffSection;
    case 0x1137: return Sym::PeCoffGroup;
    case 0x1133: case 0x113e: return Sym::LocalOptimized;
    case 0x113f: case 0x1140: case 0x1141: case 0x1142: case 0x1143: case 0x1144: case 0x1145: case 0x1150: case 0x1157: return Sym::DefinedRange;
    case 0x1012: return Sym::FrameAndProcedure;
    case 0x1029: case 0x1124: return Sym::UsingNamespace;
    case 0x1024: case 0x1120: return Sym::ManagedSlot;
    case 0x114f: return Sym::ProcedureIdEnd;
    case 0x0404: return Sym::OemDefined;
    default: return Sym::None;
  }
}

/// DirectSymbolApplier: what processSymbols applies.
bool direct(Sym s) {
  switch (s) {
    case Sym::Data: case Sym::Label: case Sym::PeCoffSection: case Sym::Public: case Sym::None: case Sym::OemDefined: case Sym::PeCoffGroup:
    case Sym::Trampoline: case Sym::Typedef: case Sym::Function: case Sym::SeparatedCode: case Sym::ManagedProcedure: return true;
    default: return false;
  }
}

/// NestableSymbolApplier: what a function's block applies.
bool nestable(Sym s) {
  switch (s) {
    case Sym::Data: case Sym::Block: case Sym::End: case Sym::ProcedureIdEnd: case Sym::Label: case Sym::LocalOptimized: case Sym::DefinedRange:
    case Sym::FrameAndProcedure: case Sym::UsingNamespace: case Sym::With: case Sym::ManagedSlot: case Sym::OemDefined: case Sym::SeparatedCode:
    case Sym::RegisterRelative: return true;
    default: return false;
  }
}

bool is_thunk(int id) { return id == 0x0106 || id == 0x0206 || id == 0x1102; }

/// getValidatedSymbol.
template <class T>
const T& validated(const fp::MsSymbolPtr& s) {
  const auto* t = dynamic_cast<const T*>(s.get());
  if (t == nullptr) throw JavaError("ghidra.util.exception.AssertException", "Invalid symbol type: " + s->class_name());
  return *t;
}

/// AbstractProcedureMsSymbol, as FunctionSymbolApplier reads one.
struct Procedure {
  std::int64_t end_pointer = 0, length = 0, debug_start = 0, debug_end = 0;
  std::optional<fp::RecordNumber> type;  ///< none: a thunk's NO_TYPE
  int segment = 0;
  std::int64_t offset = 0;
  std::string name;
  bool noreturn = false;
};

Procedure procedure(const fp::MsSymbolPtr& s) {
  Procedure p;
  if (const auto* t = dynamic_cast<const fp::ProcedureStartSymbol*>(s.get())) {
    p = {t->end_pointer, t->procedure_length, t->debug_start_offset, t->debug_end_offset, t->type_record, t->segment, t->offset, t->name, t->flags.does_not_return()};
  } else if (const auto* i = dynamic_cast<const fp::ProcedureStartIa64Symbol*>(s.get())) {
    p = {i->end_pointer, i->procedure_length, i->debug_start_offset, i->debug_end_offset, i->type_record, i->segment, i->offset, i->name, i->flags.does_not_return()};
  } else if (const auto* m = dynamic_cast<const fp::ProcedureStartMipsSymbol*>(s.get())) {
    p = {m->end_pointer, m->procedure_length, m->debug_start_offset, m->debug_end_offset, m->type_record, m->segment, m->offset, m->name, false};
  } else if (const auto* k = dynamic_cast<const fp::ThunkSymbol*>(s.get())) {
    p = {k->end_pointer, k->length, 0, k->length, std::nullopt, k->segment, k->offset, k->name, false};
  } else {
    throw JavaError("ghidra.util.exception.AssertException", "Invalid symbol type: " + s->class_name());
  }
  return p;
}

const fp::RecordNumber kNoType = fp::RecordNumber::type(0);

bool is_void_or_undefined(const DataTypePtr& t) {
  return t == nullptr || t->kind == K::Default ||
         (t->kind == K::BuiltIn && t->builtin != nullptr && t->builtin->class_name.starts_with("ghidra.program.model.data.Undefined"));
}

}  // namespace

// --- The appliers ------------------------------------------------------------------------------

class SymbolAppliers {
 public:
  explicit SymbolAppliers(Applicator& a) : a_(a) {}

  /// procSymNew: a PdbException ends the symbol (Msg.info only).
  void apply(fp::MsSymbolIterator& iter) {
    try {
      const Sym s = symbol_applier(iter.peek()->pdb_id);
      if (!direct(s)) {
        iter.next();
        return;
      }
      switch (s) {
        case Sym::Public: public_symbol(iter); break;
        case Sym::Data: data(iter); break;
        case Sym::Label: label(iter); break;
        case Sym::Typedef: typedef_symbol(iter); break;
        case Sym::Trampoline: trampoline(iter); break;
        case Sym::PeCoffGroup: coff_group(iter); break;
        case Sym::Function: function(iter); break;
        case Sym::SeparatedCode: separated_code(iter); break;
        case Sym::ManagedProcedure: managed_procedure(iter); break;
        default: iter.next(); break;  // NoSymbolApplier, PeCoffSection, OemDefined
      }
    } catch (const fp::PdbError&) {
      // "Error applying symbol to program: ..."
    }
  }

  /// procSymDeferred.
  void apply_deferred(fp::MsSymbolIterator& iter) {
    try {
      switch (symbol_applier(iter.peek()->pdb_id)) {
        case Sym::Function: deferred_function(iter); break;
        case Sym::SeparatedCode: deferred_separated_code(iter); break;
        case Sym::ManagedProcedure: {
          const fp::MsSymbolPtr sym = iter.next();
          (void)process_end(validated<fp::ManagedProcedureSymbol>(sym).end_pointer, iter);
          break;
        }
        default: iter.next(); break;
      }
    } catch (const fp::PdbError&) {
      // "Error during deferred processing of symbol to program: ..."
    }
  }

 private:
  Applicator& a_;

  listing::ListingModel& model() { return a_.manager.model(); }
  edit::Editor& ed() { return a_.manager.editor(); }
  int imported() { return ed().imported_source(); }

  // PublicSymbolApplier.
  void public_symbol(fp::MsSymbolIterator& iter) {
    const fp::MsSymbolPtr sym = iter.next();
    const auto& s = validated<fp::PublicSymbol>(sym);
    const PdbAddress at = a_.address(s.segment, s.offset);
    if (a_.invalid_address(at, s.name)) return;
    // witnessSymbolNameAtAddress never finds a symbol of the name (see AddressManager), so the
    // symbol is always made.
    a_.state_.addresses.witness(at);
    a_.create_symbol(at.address, s.name, false);
    if (guid_label(at.address, s.name)) {
      const DataTypePtr guid = a_.maker.builtin("ghidra.app.util.datatype.microsoft.GuidDataType");
      if (guid == nullptr) return;
      a_.step([&]() -> Result<void> {
        // DataUtilities.createData(..., CLEAR_ALL_UNDEFINED_CONFLICT_DATA): a CodeUnitInsertionException is ignored.
        auto made = ed().apply_data(at.address, edit::TypeSpec::of(*guid->builtin), model(), edit::ClearData::Undefined);
        if (!made && !java_failure(made.error())) return made;
        return {};
      });
    }
  }

  /// GuidUtil.isGuidLabel: "_GUID_" and a GUID that's what the bytes there say.
  bool guid_label(program::Address at, const std::string& name) {
    if (!name.starts_with("_GUID_")) return false;
    std::string guid = name.substr(6);
    for (char& c : guid) {
      if (c == '_') c = '-';
    }
    // new GUID(guidString): 36 characters with the dashes, or 32 without.
    const auto hex = [](std::string_view s) { return !s.empty() && s.find_first_not_of("0123456789abcdefABCDEF") == std::string_view::npos; };
    const std::string_view g = guid;
    bool valid = false;
    if (g.size() == 36 && g[8] == '-' && g[13] == '-' && g[18] == '-' && g[23] == '-') {
      valid = hex(g.substr(0, 8)) && hex(g.substr(9, 4)) && hex(g.substr(14, 4)) && hex(g.substr(19, 4)) && hex(g.substr(24));
    } else if (g.size() == 32) {
      valid = hex(g);
    }
    if (!valid) return false;
    // GuidDataType's representation, which ends with the GUID's text.
    const std::vector<std::uint8_t> b = model().bytes(at, 16);
    if (b.size() < 16) return false;
    const bool big = model().program().big_endian();
    const auto word = [&](int i) {
      std::uint32_t v = 0;
      for (int k = 0; k < 4; ++k) v |= static_cast<std::uint32_t>(b[static_cast<std::size_t>(4 * i + (big ? 3 - k : k))]) << (8 * k);
      return v;
    };
    char out[40];
    int n = std::snprintf(out, sizeof out, "%08x-%04x-%04x-", word(0), word(1) & 0xffff, word(1) >> 16);
    for (int i = 0; i < 4; ++i) {
      n += std::snprintf(out + n, sizeof out - static_cast<std::size_t>(n), "%02x", (word(2) >> (8 * i)) & 0xff);
      if (i == 1) out[n++] = '-';
    }
    for (int i = 0; i < 4; ++i) n += std::snprintf(out + n, sizeof out - static_cast<std::size_t>(n), "%02x", (word(3) >> (8 * i)) & 0xff);
    return std::string_view(out, static_cast<std::size_t>(n)).ends_with(guid);
  }

  static bool java_failure(const Error& e) { return e.code != Errc::Io && e.code != Errc::Internal; }

  // DataSymbolApplier.
  void data(fp::MsSymbolIterator& iter) {
    const fp::MsSymbolPtr sym = iter.next();
    const auto& s = validated<fp::DataSymbol>(sym);
    const PdbAddress at = a_.address(s.internals.segment, s.internals.offset);
    if (a_.invalid_address(at, s.internals.name)) return;
    if (s.internals.name.find("`vftable'") == std::string::npos) (void)create_data(s, at.address);
    a_.create_symbol(at.address, s.internals.name, false);
  }

  /// createData(address): the data symbol's type laid down there, unless that's a function's.
  bool create_data(const fp::DataSymbol& s, program::Address at) {
    const fp::RecordNumber& n = s.internals.type_record;
    if (n == kNoType) return false;
    DataTypePtr dt;
    a_.step([&]() -> Result<void> {
      dt = a_.completed_data_type(n);
      return {};
    });
    if (dt == nullptr) return false;
    const std::string name = TypeMaker::name_of(*dt);
    if (a_.image_base() == at && name != "_IMAGE_DOS_HEADER") return false;  // squashing some noise
    if (dt->kind == K::Function) return true;
    // DataTypeInstance.getDataTypeInstance: a typedef of a function's as a pointer to it.
    edit::TypeSpec spec = edit::TypeSpec::stored(dt->program_id.value_or(0));
    int length = 0;
    const DataTypePtr& base = TypeMaker::typedef_base(dt);
    const bool pointer_to_it = dt->kind == K::Typedef && base != nullptr && base->kind == K::Function;
    if (pointer_to_it) {
      spec = edit::TypeSpec::pointer(spec);
      length = a_.maker.organization().pointer_size;
    } else {
      if (!dt->program_id && dt->kind == K::BuiltIn) spec = edit::TypeSpec::of(*dt->builtin);
      length = a_.maker.length(*dt);
    }
    if (length < 0) {
      a_.log("Error: Failed to apply datatype " + name + " at " + program::ghidra_address_string(at));
      return false;
    }
    place_data(at, dt, spec, pointer_to_it ? length : a_.maker.length(*dt), length, name);
    return true;
  }

  /// createData(address, dataType, dataTypeLength).
  void place_data(program::Address at, const DataTypePtr& dt, const edit::TypeSpec& spec, int type_length, int length, const std::string& name) {
    const std::string where = program::ghidra_address_string(at);
    const program::DefinedData* existing = nullptr;
    if (const auto unit = model().defined_unit(at)) {
      if (unit->instruction || unit->first != at) {
        a_.log("Warning: Did not create data type \"" + name + "\" at address " + where + " due to conflict");
        return;
      }
      const program::DefinedData* d = model().defined_data_containing(at);
      if (d != nullptr && d->address == at) existing = d;
    }
    if (type_length <= 0 && length <= 0) {
      a_.log("Unknown dataTypeLength specified at address " + where + " for " + name);
      return;
    }
    DataTypePtr existing_type;
    if (existing != nullptr) {
      existing_type = existing->type != 0 ? must(a_.maker.stored(existing->type)) : nullptr;
      // isEquivalent (a string's array: never one the program has), isEquivalent2, isEquivalent.
      if (equivalent2(existing_type, existing->type, dt)) return;
    }
    const program::Address end = add(at, length - 1);
    std::string failure;
    if (existing == nullptr || replaceable(existing_type)) {
      a_.step([&]() -> Result<void> { return ed().clear_code_units(at, end, false, model()); });
      a_.step([&]() -> Result<void> {
        const std::optional<int> given = existing != nullptr || type_length == -1 ? std::optional<int>(length) : std::nullopt;
        auto made = ed().create_data(at, spec, model(), false, given);
        if (!made) {
          if (!java_failure(made.error())) return made;
          failure = made.error().message;
        }
        return {};
      });
      if (!failure.empty()) a_.log(std::string(existing == nullptr ? "Unable to create " : "Unable to replace ") + name + " at 0x" + where + ": " + failure);
      return;
    }
    a_.log("Warning: Did not create data type \"" + name + "\" at address " + where + ".  Preferring existing datatype \"" +
           (existing_type != nullptr ? TypeMaker::name_of(*existing_type) : std::string("undefined")) + "\"");
  }

  /// isEquivalent2, then the existing type's isEquivalent.
  bool equivalent2(const DataTypePtr& existing, std::int64_t existing_id, const DataTypePtr& dt) {
    if (existing != nullptr && dt != nullptr && existing->program_id && dt->program_id && *existing->program_id == *dt->program_id) return true;
    if (existing == nullptr || dt == nullptr) return false;
    const auto same = [&](const DataTypePtr& x, const DataTypePtr& y) -> bool {
      if (x == nullptr || y == nullptr) return x == y;
      if (x->program_id) return must(ed().equivalent(*x->program_id, y));
      if (y->program_id) return must(ed().equivalent(*y->program_id, x));
      return x->kind == K::BuiltIn && y->kind == K::BuiltIn && x->builtin == y->builtin;
    };
    if (existing->kind == K::Array && dt->kind == K::Array) {
      if (same(existing->target, dt->target)) return true;
    } else if (existing->kind == K::Pointer && dt->kind == K::Array) {
      if (same(existing->target, dt->target)) return true;
    }
    if (existing_id != 0 && must(ed().equivalent(existing_id, dt))) return true;
    return false;
  }

  /// isDataReplaceable: a pointer to or array of undefined, or undefined itself.
  static bool replaceable(const DataTypePtr& t) {
    if (t != nullptr && (t->kind == K::Pointer || t->kind == K::Array)) return t->target == nullptr || t->target->kind == K::Default;
    return is_void_or_undefined(t) && !(t != nullptr && t->kind == K::BuiltIn && t->builtin != nullptr && t->builtin->class_name.ends_with("VoidDataType"));
  }

  // LabelSymbolApplier.
  void label(fp::MsSymbolIterator& iter) {
    const fp::MsSymbolPtr sym = iter.next();
    const auto& s = validated<fp::LabelSymbol>(sym);
    const PdbAddress at = a_.address(s.segment, s.offset);
    if (a_.invalid_address(at, s.name)) return;
    if (!s.flags.function_indication()) {
      a_.create_symbol(at.address, s.name, false);
      return;
    }
    // applyFunction.
    a_.create_symbol(at.address, s.name, false);
    const std::optional<std::int64_t> f = a_.one_byte_function(at.address);
    if (!f) return;
    const program::Function* function = model().function_at(PseudoDisassembler::normalized(model().program(), at.address));
    if (function == nullptr || function->thunked) return;
    if (ed().source_priority(function->signature_source()) < ed().source_priority(imported())) {
      a_.step([&]() -> Result<void> { return ed().set_noreturn(*f, s.flags.does_not_return()); });
    }
  }

  // TypedefSymbolApplier.
  void typedef_symbol(fp::MsSymbolIterator& iter) {
    const fp::MsSymbolPtr sym = iter.next();
    const auto& s = validated<fp::UserDefinedTypeSymbol>(sym);
    const fp::MsTypePtr type = a_.type_record(s.type_record);
    a_.step([&]() -> Result<void> {
      const DataTypePtr dt = a_.completed_data_type(s.type_record);
      if (dt == nullptr) return {};
      if (const auto* complex = dynamic_cast<const fp::ComplexType*>(type.get()); complex != nullptr && complex->complex_name == s.name) return {};
      // getTypedefsCategory of the name's path: the typedef is its last part, in the rest.
      std::vector<std::string> category = a_.categories().typedefs(a_.current_module(), SymbolPath::parse(s.name).replace_invalid_chars(a_.profile));
      const std::string name = category.back();
      category.pop_back();
      const DataTypePtr td = must(a_.maker.typedef_type(category, name, dt));
      (void)a_.resolve(must(a_.maker.typedef_replacement(td)));
      return {};
    });
  }

  // TrampolineSymbolApplier.
  void trampoline(fp::MsSymbolIterator& iter) {
    const fp::MsSymbolPtr sym = iter.next();
    const auto& s = validated<fp::TrampolineSymbol>(sym);
    const PdbAddress target_at = a_.address(s.target_section, s.target_offset);
    const PdbAddress at = a_.address(s.thunk_section, s.thunk_offset);
    std::optional<std::int64_t> target, thunk;
    if (!a_.invalid_address(target_at, "thunk target")) target = a_.one_byte_function(target_at.address);
    if (!a_.invalid_address(at, "thunk symbol")) thunk = a_.one_byte_function(at.address);
    if (target && thunk) a_.step([&]() -> Result<void> { return ed().set_thunked_function(*thunk, *target); });
  }

  // PeCoffGroupSymbolApplier (the refinement it records is only reported).
  void coff_group(fp::MsSymbolIterator& iter) {
    const fp::MsSymbolPtr sym = iter.next();
    const auto& s = validated<fp::CoffGroupSymbol>(sym);
    const PdbAddress at = a_.address(s.segment, s.offset);
    if (a_.invalid_address(at, s.name)) return;
    a_.create_symbol(at.address, s.name, false);
  }

  /// AbstractBlockContextApplier.processEndSymbol: the END the record points to, taken.
  bool process_end(std::int64_t end, fp::MsSymbolIterator& iter) {
    iter.init_get_by_offset(end);
    const fp::MsSymbolPtr s = iter.peek();
    if (s->pdb_id == 0x0006) {
      iter.next();
      return true;
    }
    a_.log("PDB: Expecting EndMsSymbol termation of function but found " + s->class_name());
    return false;
  }

  // FunctionSymbolApplier.
  void function(fp::MsSymbolIterator& iter) {
    const fp::MsSymbolPtr sym = iter.next();
    const Procedure p = procedure(sym);
    const PdbAddress at = a_.address(p.segment, p.offset);
    if (!process_end(p.end_pointer, iter)) {
      a_.log("PDB: Failed to process function at address " + at.str());
      return;
    }
    if (a_.invalid_address(at, p.name)) {
      a_.log("PDB: Failed to process function at address: " + at.str());
      return;
    }
    const std::optional<std::int64_t> f = a_.one_byte_function(at.address);
    if (!f) return;
    const bool signature = set_function_definition(p, *f, at.address);
    a_.create_symbol(at.address, reconciled_path(p), signature);
  }

  /// getReconciledSymbolPath: a member function's class predefined, and an anonymous namespace's
  /// name taken from the class's path.
  SymbolPath reconciled_path(const Procedure& p) {
    SymbolPath path = SymbolPath::parse(p.name);
    const fp::MsTypePtr type = a_.type_record(p.type.value_or(kNoType));
    const auto* member = dynamic_cast<const fp::MemberFunctionType*>(type.get());
    if (member == nullptr) return path;
    const std::optional<SymbolPath> container = complex_type_symbol_path(a_, member->containing_class);
    a_.predefine_class(container);
    const fp::MsTypePtr pt = a_.type_record(member->this_pointer);
    if (const auto* ptr = dynamic_cast<const fp::PointerType*>(pt.get()); ptr != nullptr && !(ptr->underlying == member->containing_class)) {
      a_.predefine_class(complex_type_symbol_path(a_, member->containing_class));  // the containing class again, as Java has it
    }
    if (!p.name.starts_with("`anonymous namespace'") && !p.name.starts_with("anonymous-namespace")) return path;
    if (!container) throw JavaError("java.lang.NullPointerException", "containerSymbolPath is null");
    if (container->parts.size() != path.parts.size() - 1) return path;  // "Unmatched symbol path size ..."
    for (std::size_t i = 0; i < container->parts.size(); ++i) {
      if (container->parts[i] == path.parts[i]) continue;
      if (i != 0) return path;  // "Mismatch symbol path nodes ..."
      path.parts[i] = container->parts[i];
    }
    return path;
  }

  /// setFunctionDefinition.
  bool set_function_definition(const Procedure& p, std::int64_t id, program::Address at) {
    if (!p.type) return false;  // a thunk
    const program::Function* function = model().function_at(PseudoDisassembler::normalized(model().program(), at));
    // getSignatureSource: a thunk's is its thunked function's.
    if (function != nullptr && ed().source_priority(model().functions().signature_source(*function)) >= ed().source_priority(imported())) return false;
    a_.step([&]() -> Result<void> {
      if (auto r = ed().set_thunked_function(id, std::nullopt); !r) return r;
      return ed().set_noreturn(id, p.noreturn);
    });
    const fp::MsTypePtr type = a_.type_record(*p.type);
    const Applier applier = applier_for(type->pdb_id);
    if (applier != Applier::Procedure && applier != Applier::MemberFunction) {
      a_.log("Error: Failed to resolve datatype RecordNumber " + p.type->str() + " at " + program::ghidra_address_string(at));
      return false;
    }
    DataTypePtr dt;
    a_.step([&]() -> Result<void> {
      dt = a_.completed_data_type(*p.type);
      return {};
    });
    if (dt == nullptr || dt->kind != K::Function) return false;
    // A copy named for the function, applied by ApplyFunctionSignatureCmd.
    DataType def = *dt;
    edit::Editor::PrototypeOutcome outcome;
    std::string function_name;
    a_.step([&]() -> Result<void> {
      auto name = ed().function_name(id);
      if (!name) return std::unexpected(name.error());
      function_name = *name;
      def.name = *name;
      auto applied = ed().apply_signature(id, def, imported());
      if (!applied) return std::unexpected(applied.error());
      outcome = *applied;
      return {};
    });
    if (outcome.kind != edit::Editor::PrototypeOutcome::Kind::Applied) {
      a_.log("PDB Warning: Failed to apply signature to function at address " + program::ghidra_address_string(at) + " due to " + outcome.message +
             "; dataType: " + function_name);
      return false;
    }
    return true;
  }

  // SeparatedCodeSymbolApplier.
  void separated_code(fp::MsSymbolIterator& iter) {
    const fp::MsSymbolPtr sym = iter.next();
    const auto& s = validated<fp::SeparatedCodeSymbol>(sym);
    const PdbAddress at = a_.address(s.section, s.offset);
    if (!process_end(s.end_pointer, iter)) {
      a_.log("PDB: Failed to process function at address " + at.str());
      return;
    }
    if (a_.invalid_address(at, "CompilerSeparatedCode" + at.str())) return;
    // applyPlateComment.
    const PdbAddress parent = a_.address(s.parent_section, s.parent_offset);
    a_.add_to_plate_unique(at.address, "PDB: Separated code (from the compiler): " + at.str() + " - " +
                                           program::ghidra_address_string(add(at.address, s.length - 1)) + " for parent address: " + parent.str());
  }

  // ManagedProcedureSymbolApplier: Ghidra doesn't apply these yet.
  void managed_procedure(fp::MsSymbolIterator& iter) {
    const fp::MsSymbolPtr sym = iter.next();
    const auto& s = validated<fp::ManagedProcedureSymbol>(sym);
    if (!process_end(s.end_pointer, iter)) a_.log("PDB: Failed to process function at address " + a_.address(s.segment, s.offset).str());
  }

  // --- Deferred ---------------------------------------------------------------------------------

  /// BlockNestingContext, with what the nested appliers ask of the one they're in.
  /// BlockNestingContext and its BlockCommentsManager, with what the nested appliers ask of the
  /// one they're in.
  struct Context {
    int nesting = 0;
    PdbAddress current;
    bool function = false;  ///< a FunctionSymbolApplier's
    PdbAddress function_address;
    std::string function_name;
    std::int64_t debug_start = 0;  ///< the procedure's debug start offset
    std::map<std::string, int> register_changes;  ///< RegisterChangeCalculator's, by register
    // The block comments, each address's in the order they came, the addresses as a HashMap
    // gives them back.
    std::map<program::Address, std::string> pre, post;
    std::vector<program::Address> pre_order, post_order;
  };

  /// FunctionSymbolApplier.deferredApply.
  void deferred_function(fp::MsSymbolIterator& iter) {
    const fp::MsSymbolPtr sym = iter.next();
    const Procedure p = procedure(sym);
    const PdbAddress at = a_.address(p.segment, p.offset);
    a_.set_function_length(at, static_cast<int>(p.length));
    if (a_.existing_function(at) == nullptr) {
      if (!process_end(p.end_pointer, iter)) a_.log("PDB: Failed to process function at address " + at.str());
      return;
    }
    Context c;
    c.function = true;
    c.function_address = at;
    c.function_name = p.name;
    c.debug_start = p.debug_start;
    deferred_processing(iter, c, block_address(at, p.debug_start), p.name, p.debug_end - p.debug_start);
  }

  /// SeparatedCodeSymbolApplier.deferredApply: its block from its parent pointer.
  void deferred_separated_code(fp::MsSymbolIterator& iter) {
    const fp::MsSymbolPtr sym = iter.next();
    const auto& s = validated<fp::SeparatedCodeSymbol>(sym);
    const PdbAddress at = a_.address(s.section, s.offset);
    const PdbAddress block = block_address(at, s.parent_pointer);
    Context c;
    deferred_processing(iter, c, block, "CompilerSeparatedCode" + block.str(), s.end_pointer - s.parent_pointer);
  }

  /// address.add(start): a marker's EXTERNAL space takes it as well.
  static PdbAddress block_address(const PdbAddress& at, std::int64_t start) {
    if (at.kind != PdbAddress::Kind::Real) return at;
    return PdbAddress::real(add(at.address, start));
  }

  /// deferredProcessing: what's nested, until the block's END, then the block comments.
  void deferred_processing(fp::MsSymbolIterator& iter, Context& c, const PdbAddress& block, const std::string& name, std::int64_t length) {
    begin_block(c, block, name, length);
    while (c.nesting > 0 && iter.has_next()) {
      const Sym s = symbol_applier(iter.peek()->pdb_id);
      if (!nestable(s)) {
        iter.next();
        continue;
      }
      const fp::MsSymbolPtr sym = iter.next();
      switch (s) {
        case Sym::Data: nested_data(c, sym); break;
        case Sym::Label: nested_label(c, sym); break;
        case Sym::Block: {
          const auto& b = validated<fp::BlockSymbol>(sym);
          begin_block(c, a_.address(b.segment, b.offset), b.name, b.length);
          break;
        }
        case Sym::With: {
          const auto& w = validated<fp::WithSymbol>(sym);
          begin_block(c, a_.address(w.segment, w.offset), w.expression, w.length);
          break;
        }
        case Sym::SeparatedCode: {
          const auto& sc = validated<fp::SeparatedCodeSymbol>(sym);
          begin_block(c, a_.address(sc.section, sc.offset), std::nullopt, 0);
          break;
        }
        case Sym::End:
        case Sym::ProcedureIdEnd:
          if (--c.nesting < 0) a_.log("Block Nesting went negative for ending block that began at " + c.current.str());
          break;
        case Sym::RegisterRelative:
          if (c.function && a_.options.apply_function_variables) function_variable(c, validated<fp::RegisterRelativeSymbol>(sym));
          break;
        // A frame size only the variables would use; S_LOCAL and its ranges do nothing yet in Java.
        default: break;
      }
    }
    apply_comments(c);
  }

  /// PdbRegisterNameToProgramRegisterMapper.getRegister: the program's register of the PDB's name
  /// ("fbp" is RBP), as Program.getRegister finds it whatever its case.
  [[nodiscard]] const program::Register* program_register(std::string name) const {
    if (name == "fbp") name = "RBP";
    const auto& registers = a_.manager.program().registers();
    if (const program::Register* r = registers.find(name)) return r;
    std::string upper = name, lower = name;
    for (char& ch : upper) ch = static_cast<char>(std::toupper(static_cast<unsigned char>(ch)));
    for (char& ch : lower) ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
    if (const program::Register* r = registers.find(upper)) return r;
    return registers.find(lower);
  }

  /// CallDepthChangeInfo's evaluator: nothing to decide, only the stack pointer followed.
  class DepthEvaluator final : public ContextEvaluator {
   public:
    bool evaluate_reference(VarnodeContext&, const FlowInstruction&, int, program::Address, int, const std::string&) override { return false; }
    Constant evaluate_constant(VarnodeContext&, const FlowInstruction&, int, std::uint64_t, int, const program::AddressSpace*, const std::string&) override { return {}; }
  };

  /// RegisterChangeCalculator.getRegChange (Ghidra 12.2 never makes the calculator, so
  /// Apply Function Variables throws here; it's made as its commented-out code intends): the
  /// register's value relative to the stack pointer at the procedure's debug start, as
  /// CallDepthChangeInfo over [entry, debug start] has it, else INVALID_STACK_DEPTH_CHANGE.
  int register_change(Context& c, const program::Function& f, const program::Register& reg, const program::Register& sp) {
    if (const auto it = c.register_changes.find(reg.name); it != c.register_changes.end()) return it->second;
    constexpr int kInvalid = 0x7ffffffe;  // Function.INVALID_STACK_DEPTH_CHANGE
    int change = kInvalid;
    if (!f.thunked) {
      const program::Address debug_start{f.entry.space, (f.entry.offset + static_cast<std::uint64_t>(c.debug_start)) & f.entry.space->max_offset()};
      DepthEvaluator evaluator;
      SymbolicPropagator propagator(a_.manager, &evaluator);
      propagator.context().record_start_states({debug_start});
      propagator.set_register(f.entry, sp);
      program::AddressSet scope;
      scope.add(f.entry, debug_start);
      (void)propagator.flow_constants(f.entry, &scope);
      // getRegisterValue: a constant, or a value relative to the stack pointer; anything else none.
      if (const OptVn v = propagator.context().start_register_varnode_value(reg, debug_start, true);
          v && (propagator.context().is_constant(*v) || propagator.context().is_stack_symbolic(*v))) {
        change = static_cast<int>(static_cast<std::uint32_t>(v->offset));
      }
    }
    c.register_changes[reg.name] = change;
    return change;
  }

  /// RegisterRelativeSymbolApplier.createFunctionVariable, under Apply Function Variables: one
  /// relative to the stack pointer is a stack variable at its offset after the prolog's change,
  /// of its type, IMPORTED ("name@offset" where the name is taken); what's at that offset but
  /// doesn't start there is cleared, and one that starts there takes the type and name.
  void function_variable(Context& c, const fp::RegisterRelativeSymbol& s) {
    const program::Function* f = a_.existing_function(c.function_address);
    if (f == nullptr) {
      a_.log("Could not create stack variable for non-existent function.");
      return;
    }
    const program::Register* reg = program_register(s.register_name.str());
    const std::string& sp_name = a_.manager.program().compiler_spec().stack_pointer;
    const program::Register* sp = sp_name.empty() ? nullptr : a_.manager.program().registers().find(sp_name);
    if (reg == nullptr || reg != sp) return;  // fbp and the rest: not yet in Java either
    const int change = register_change(c, *f, *reg, *sp);
    const int offset = static_cast<int>(static_cast<std::uint32_t>(s.offset + change));
    DataTypePtr dt;
    a_.step([&]() -> Result<void> {
      dt = a_.completed_data_type(s.type_record);
      // createVariable's dataType.clone(program's manager): a primitive's pointer resolved too.
      if (dt != nullptr && !dt->program_id && dt->kind != K::BuiltIn) dt = a_.resolve(dt);
      return {};
    });
    if (dt == nullptr) return;
    std::optional<edit::TypeSpec> spec;
    if (dt->program_id) {
      spec = edit::TypeSpec::stored(*dt->program_id);
    } else if (dt->kind == K::BuiltIn && dt->builtin != nullptr) {
      spec = edit::TypeSpec::of(*dt->builtin);
    }
    if (!spec) return;
    const std::int64_t id = f->id;
    char hex[16];
    std::snprintf(hex, sizeof hex, "%x", static_cast<unsigned>(offset));
    const std::string alternate = s.name + "@" + hex;
    const auto duplicate = [](const Error& e) { return e.message.find("already exists in namespace") != std::string::npos; };
    a_.step([&]() -> Result<void> {
      // FunctionStackFrame.getVariableContaining over the stack variables (their last varnodes).
      const program::Function* now = a_.existing_function(c.function_address);
      if (now == nullptr) return {};
      struct Held {
        const program::Variable* v;
        int at, size;
      };
      std::vector<Held> held;
      for (const auto* list : {&now->auto_params, &now->params, &now->locals}) {
        for (const program::Variable& v : *list) {
          if (v.storage.varnodes.empty()) continue;
          const auto& last = v.storage.varnodes.back();
          if (last.address.space == nullptr || last.address.space->type != program::SpaceType::Stack) continue;
          held.push_back({&v, static_cast<int>(static_cast<std::int64_t>(last.address.offset)), static_cast<int>(last.size)});
        }
      }
      std::ranges::sort(held, {}, &Held::at);
      const Held* containing = nullptr;
      for (const Held& h : held) {
        if (h.at == offset) {
          containing = &h;
          break;
        }
      }
      if (containing == nullptr) {
        const auto after = std::ranges::upper_bound(held, offset, {}, &Held::at);
        if (after != held.begin() && std::prev(after)->at + std::prev(after)->size > offset) containing = &*std::prev(after);
      }
      const auto failed = [&] {
        a_.log("Unable to create stack variable " + s.name + " at offset " + std::to_string(offset) + " in " + c.function_name);
        return Result<void>{};
      };
      if (containing == nullptr || containing->at != offset) {
        if (containing != nullptr) {
          if (auto r = ed().clear_stack_variable(id, containing->at); !r) return failed();
        }
        auto made = ed().create_stack_variable(id, s.name, offset, spec, imported());
        if (!made && duplicate(made.error())) made = ed().create_stack_variable(id, alternate, offset, spec, imported());
        if (!made) return failed();
        return {};
      }
      const std::int64_t symbol = containing->v->symbol;
      if (symbol == 0) return failed();
      if (auto r = ed().retype_variable(symbol, *spec, true, ed().analysis_source()); !r) return failed();
      auto renamed = ed().rename_symbol(symbol, s.name, imported());
      if (!renamed && duplicate(renamed.error())) renamed = ed().rename_symbol(symbol, alternate, imported());
      if (!renamed) return failed();
      return {};
    });
  }

  /// BlockNestingContext.beginBlock: a pre comment at the block's start and a post one at its end,
  /// indented by its level, where the option asks for them.
  void begin_block(Context& c, const PdbAddress& at, const std::optional<std::string>& name, std::int64_t length) {
    ++c.nesting;
    c.current = at;
    if (!a_.options.apply_code_scope_block_comments) return;
    if (a_.invalid_address(at, name.value_or("null"))) return;
    std::string indent;
    for (int i = 0; i < c.nesting; ++i) indent += "   ";
    const std::string base = "level " + std::to_string(c.nesting) + ", length " + std::to_string(length);
    std::string pre = indent + "PDB: Block Beg, " + base;
    if (name && !name->empty()) pre += " (" + *name + ")";
    // addPreComment appends, addPostComment puts the new one first.
    if (auto [it, added] = c.pre.try_emplace(at.address, pre); added) {
      c.pre_order.push_back(at.address);
    } else {
      it->second += "\n" + pre;
    }
    const program::Address end = add(at.address, length <= 0 ? 0 : length - 1);
    const std::string post = indent + "PDB: Block End, " + base;
    if (auto [it, added] = c.post.try_emplace(end, post); added) {
      c.post_order.push_back(end);
    } else {
      it->second = post + "\n" + it->second;
    }
  }

  /// BlockCommentsManager.applyTo: each added to what's there, a post comment at the start of the
  /// code unit holding its address (none: dropped).
  void apply_comments(Context& c) {
    if (c.pre.empty() && c.post.empty()) return;
    const listing::ListingModel& model = a_.manager.model();
    a_.step([&]() -> Result<void> {
      const auto append = [&](program::Address at, edit::CommentKind kind, const std::string& text) -> Result<void> {
        auto existing = ed().comment(at, kind);
        if (!existing) return std::unexpected(existing.error());
        return ed().set_comment(at, kind, *existing ? **existing + "\n" + text : text);
      };
      for (const program::Address& at : program::java_hash_order(c.pre_order)) {
        if (auto r = append(at, edit::CommentKind::Pre, c.pre[at]); !r) return r;
      }
      for (const program::Address& at : program::java_hash_order(c.post_order)) {
        program::Address unit = at;
        if (const auto defined = model.defined_unit(at)) {
          unit = defined->first;
        } else if (model.program().block_at(at) == nullptr) {
          continue;  // "PDB error: null Code unit"
        }
        if (auto r = append(unit, edit::CommentKind::Post, c.post[at]); !r) return r;
      }
      return {};
    });
  }

  /// DataSymbolApplier.applyTo: a function's static local, laid down and named with a plate.
  void nested_data(Context& c, const fp::MsSymbolPtr& sym) {
    const auto& s = validated<fp::DataSymbol>(sym);
    if (!c.function) return;
    const PdbAddress at = a_.address(s.internals.segment, s.internals.offset);
    if (a_.invalid_address(at, s.internals.name)) return;
    (void)create_data(s, at.address);
    DataTypePtr dt;
    a_.step([&]() -> Result<void> {
      dt = a_.completed_data_type(s.internals.type_record);
      return {};
    });
    // setLocalVariable.
    if (s.internals.name.find_first_not_of(" \t\n\r\f\v") == std::string::npos) return;
    a_.create_symbol(at.address, s.internals.name, false, "PDB: static local for function (" + c.function_address.str() + "): " + c.function_name);
  }

  /// LabelSymbolApplier.applyTo: where instruction labels are applied and this one isn't
  /// excluded, a label, in the function's namespace unless it's the function's own name.
  void nested_label(Context& c, const fp::MsSymbolPtr& sym) {
    const auto& s = validated<fp::LabelSymbol>(sym);
    if (!a_.options.apply_instruction_labels) return;
    if (std::regex_search(s.name, std::regex(a_.options.exclude_instruction_labels))) return;
    const PdbAddress at = a_.address(s.segment, s.offset);
    if (a_.invalid_address(at, s.name)) return;
    std::string label = s.name;
    if (c.function) {
      if (const program::Function* f = a_.existing_function(c.function_address); f != nullptr && f->symbol != nullptr) {
        // NamespaceUtils.getNamespaceQualifiedName(function, label, true).
        const program::SymbolTable& symbols = a_.manager.model().symbols();
        if (symbols.name(*f->symbol) != label) label = symbols.path(*f->symbol) + "::" + label;
      }
    }
    a_.create_symbol(at.address, label, false);
  }
};

// --- The applicator's symbol services ----------------------------------------------------------

bool Applicator::invalid_address(const PdbAddress& a, const std::string& name) {
  // A remap to nothing is Java's null: not a marker, so used, and dereferenced at once.
  if (a.kind == PdbAddress::Kind::Null) throw JavaError("java.lang.NullPointerException", "the remapped address of " + name + " is null");
  if (a.kind == PdbAddress::Kind::Bad) {
    log("Invalid address encountered for: " + name);
    return true;
  }
  return a.kind != PdbAddress::Kind::Real;
}

void Applicator::create_symbol(program::Address a, const std::string& name, bool new_signature, const std::optional<std::string>& plate) {
  // getCleanSymbolPath.
  constexpr std::string_view kThunk = "[thunk]:";
  const std::string text = name.starts_with(kThunk) ? name.substr(kThunk.size()) : name;
  create_symbol_internal(a, SymbolPath::parse(text).replace_invalid_chars(profile), new_signature, plate);
}

void Applicator::create_symbol(program::Address a, const SymbolPath& path, bool new_signature) {
  create_symbol_internal(a, SymbolPath::of(standardize_underscores(path).parts).replace_invalid_chars(profile), new_signature, std::nullopt);
}

void Applicator::create_symbol_internal(program::Address a, const SymbolPath& path, bool new_signature, const std::optional<std::string>& plate) {
  // The address's primary symbol, a dynamic one being a default label in the global namespace.
  const listing::ListingModel& model = manager.model();
  const program::SymbolTable& symbols = model.symbols();
  const program::Symbol* existing = model.primary_symbol(a);
  const bool dynamic = existing == nullptr && model.has_dynamic_symbol(a);
  if ((existing == nullptr && !dynamic) || new_signature) return do_create_symbol(a, path, true, plate);
  edit::Editor& ed = manager.editor();
  if (existing != nullptr && existing->type == symbols.function_type && existing->source == ed.default_source()) return do_create_symbol(a, path, true, plate);
  if (const program::Function* f = model.function_at(a); f != nullptr && ed.source_priority(model.functions().signature_source(*f)) >= ed.source_priority(ed.imported_source())) {
    return do_create_symbol(a, path, false, plate);
  }
  if (existing != nullptr && symbols.parent_namespace(*existing) != 0) {
    // preferNewSymbolOverExistingNamespacedSymbol: only a vftable's or vbtable's.
    if (!path.name().starts_with("??_7") && !path.name().starts_with("??_8")) return do_create_symbol(a, path, false, plate);
  }
  const bool existing_mangled = existing != nullptr && symbols.name(*existing).starts_with("?");
  if (existing_mangled && !new_signature) return do_create_symbol(a, path, false, plate);
  if (path.parent()) return do_create_symbol(a, path, true, plate);
  if (path.name().starts_with("?") && !existing_mangled) return do_create_symbol(a, path, true, plate);
  do_create_symbol(a, path, false, plate);
}

void Applicator::do_create_symbol(program::Address a, const SymbolPath& path, bool make_primary, const std::optional<std::string>& plate) {
  edit::Editor& ed = manager.editor();
  const int imported = ed.imported_source();
  std::optional<std::int64_t> label;
  step([&]() -> Result<void> {
    // An InvalidInputException is logged, the rest of the symbol left.
    const auto warn = [&](const Error& e) -> Result<void> {
      if (e.code != Errc::InvalidArgument) return std::unexpected(e);
      log("PDB Warning: Unable to create symbol at " + program::ghidra_address_string(a) + " due to exception: ghidra.util.exception.InvalidInputException: " +
          e.message + "; symbolPathName: " + path.path());
      return {};
    };
    // NamespaceUtils.createNamespaceHierarchy of the parent's path, parsed again.
    std::int64_t ns = 0;
    if (const auto parent = path.parent()) {
      for (const std::string& part : SymbolPath::parse(parent->path()).parts) {
        auto found = ed.find_namespace_at(ns, part, a);
        if (!found) return std::unexpected(found.error());
        if (*found) {
          ns = **found;
          continue;
        }
        auto made = ed.create_namespace(ns, part, imported);
        if (!made) return warn(made.error());
        ns = *made;
      }
    }
    auto made = ed.create_label(a, path.name(), ns, imported);
    if (!made) return warn(made.error());
    label = *made;
    return {};
  });
  if (label && make_primary) {
    // SetLabelPrimaryCmd, where the symbol isn't primary already.
    step([&]() -> Result<void> {
      const program::Symbol* s = manager.model().symbols().find(*label);
      if (s != nullptr && manager.model().symbols().primary(*s)) return {};
      auto r = ed.set_label_primary(*label);
      if (!r && r.error().code == Errc::NotFound) return {};
      return r;
    });
  }
  if (plate) add_to_plate_unique(a, *plate);
}

bool Applicator::add_to_plate_unique(program::Address a, std::string comment) {
  if (comment.find_first_not_of(" \t\n\r\f\v") == std::string::npos) return false;
  step([&]() -> Result<void> {
    edit::Editor& ed = manager.editor();
    auto plate = ed.comment(a, edit::CommentKind::Plate);
    if (!plate) return std::unexpected(plate.error());
    if (*plate && (*plate)->find(comment) != std::string::npos) return {};
    if (*plate && !comment.ends_with('\n')) comment += '\n';
    return ed.set_comment(a, edit::CommentKind::Plate, comment + plate->value_or(""));
  });
  return true;
}

std::optional<std::int64_t> Applicator::one_byte_function(program::Address a) {
  listing::ListingModel& model = manager.model();
  const program::Address entry = PseudoDisassembler::normalized(model.program(), a);
  if (const program::Function* f = model.function_at(entry)) return f->id;
  std::optional<std::int64_t> made;
  bool failed = false;
  step([&]() -> Result<void> {
    program::AddressSet body;
    body.add(entry, entry);
    auto r = manager.editor().create_function_with_body(entry, body, model);
    if (!r) {
      if (r.error().code == Errc::Io || r.error().code == Errc::Internal) return std::unexpected(r.error());
      failed = true;
      return {};
    }
    made = *r;
    return {};
  });
  if (made) return made;
  if (failed) log("Failed to apply function at address " + program::ghidra_address_string(a) + "; attempting to use possible existing function");
  const program::Function* f = model.function_at(entry);
  return f != nullptr ? std::optional<std::int64_t>(f->id) : std::nullopt;
}

const program::Function* Applicator::existing_function(const PdbAddress& a) {
  if (a.kind != PdbAddress::Kind::Real) return nullptr;
  return manager.model().function_at(a.address);
}

// --- processSymbols ----------------------------------------------------------------------------

std::optional<fp::MsSymbolIterator> Applicator::group_iterator(int n) const {
  if (!dbi_ || n < 0 || n > dbi_->num_modules()) return std::nullopt;
  if (n == 0) return dbi_->symbol_iterator();
  (void)dbi_->module_information(n);
  return dbi_->module(n).symbol_iterator();
}

namespace {

bool is_typedef(const fp::MsSymbolPtr& s) { return symbol_applier(s->pdb_id) == Sym::Typedef; }

}  // namespace

void Applicator::process_symbols() {
  SymbolAppliers appliers(*this);
  const auto globals = [&] {
    // processGlobalSymbolsNoTypedefs.
    if (!dbi_) return;
    fp::MsSymbolIterator iter = dbi_->symbol_iterator();
    for (const std::int64_t offset : dbi_->global_symbol_information().modified_hash_record_symbol_offsets()) {
      iter.init_get_by_offset(offset);
      if (!iter.has_next()) break;
      if (!is_typedef(iter.peek())) appliers.apply(iter);
    }
  };
  const fp::TypeProgramInterface* tpi = pdb.tpi();
  if (tpi == nullptr) throw JavaError("java.lang.NullPointerException", "getTypeProgramInterface() is null");
  if (tpi->type_index_max_exclusive() == tpi->type_index_min()) {
    process_public_symbols();
    globals();
  } else {
    globals();
    process_public_symbols();
  }
  if (!dbi_) return;
  // processModuleSymbols.
  for (int n = 1; n <= dbi_->num_modules(); ++n) {
    current_module_ = n;
    auto iter = group_iterator(n);
    if (!iter) continue;
    iter->init_get();
    while (iter->has_next()) appliers.apply(*iter);
  }
  // processThunkSymbolsFromNonLinkerModules.
  for (int n = 1; n <= dbi_->num_modules(); ++n) {
    if (n == linker_module_) continue;
    auto iter = group_iterator(n);
    if (!iter) continue;
    while (iter->has_next()) {
      if (is_thunk(iter->peek()->pdb_id)) {
        appliers.apply(*iter);
      } else {
        iter->next();
      }
    }
  }
}

void Applicator::process_public_symbols() {
  if (!dbi_) return;
  auto iter = group_iterator(0);
  if (!iter) return;
  SymbolAppliers appliers(*this);
  for (const std::int64_t offset : dbi_->public_symbol_information().modified_hash_record_symbol_offsets()) {
    iter->init_get_by_offset(offset);
    if (!iter->has_next()) break;
    appliers.apply(*iter);
  }
}

void Applicator::process_global_typedefs() {
  // processGlobalTypdefSymbols: only the typedefs.
  if (!dbi_) return;
  auto iter = group_iterator(0);
  if (!iter) return;
  SymbolAppliers appliers(*this);
  for (const std::int64_t offset : dbi_->global_symbol_information().modified_hash_record_symbol_offsets()) {
    iter->init_get_by_offset(offset);
    if (!iter->has_next()) break;
    if (is_typedef(iter->peek())) appliers.apply(*iter);
  }
}

void Applicator::deferred_function_processing() {
  if (!dbi_) return;
  SymbolAppliers appliers(*this);
  // doDeferredProcessGlobalSymbolsNoTypedefs.
  fp::MsSymbolIterator globals = dbi_->symbol_iterator();
  for (const std::int64_t offset : dbi_->global_symbol_information().modified_hash_record_symbol_offsets()) {
    globals.init_get_by_offset(offset);
    if (!globals.has_next()) break;
    if (!is_typedef(globals.peek())) appliers.apply_deferred(globals);
  }
  // doDeferredProcessModuleSymbols.
  for (int n = 1; n <= dbi_->num_modules(); ++n) {
    current_module_ = n;
    auto iter = group_iterator(n);
    if (!iter) continue;
    iter->init_get();
    while (iter->has_next()) {
      if (!is_typedef(iter->peek())) {
        appliers.apply_deferred(*iter);
      } else {
        iter->next();
      }
    }
  }
}

}  // namespace geryon::analysis::pdb
