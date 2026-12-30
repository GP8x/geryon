// A C prototype applied to a function: parsed as CParserUtils.parseSignature parses a
// TYPEINFO_CMT, then applied as FunctionsXmlMgr's ApplyFunctionSignatureCmd applies it.

#include <charconv>
#include <functional>
#include <set>

#include "cparser/parser.hh"
#include "definition_spec.hh"
#include "function_records.hh"
#include "geryon/edit/editor.hh"
#include "records.hh"

namespace geryon::edit {

using namespace detail;
using db::Record;

namespace {

/// The parser's type as the editor resolves one.
TypeSpec spec_of(const cparser::TypeRef& t) {
  using K = cparser::Type::Kind;
  if (!t) return TypeSpec::stored(0);
  switch (t->kind) {
    case K::Default: return TypeSpec::stored(0);
    case K::Builtin:
      if (t->builtin->kind == "pointer") {  // resolve keeps these as a row of Pointers, not a built-in
        int bits = 0;
        const std::string_view name = t->builtin->name;
        std::from_chars(name.data() + 7, name.data() + name.size(), bits);
        TypeSpec p;
        p.kind = TypeSpec::Kind::Pointer;
        p.count = bits / 8;
        return p;
      }
      return TypeSpec::of(*t->builtin);
    case K::Stored: return TypeSpec::stored(t->id);
    case K::Pointer: {
      TypeSpec p;
      p.kind = TypeSpec::Kind::Pointer;
      if (t->target) p.target = std::make_shared<const TypeSpec>(spec_of(t->target));
      return p;
    }
    case K::Array: return TypeSpec::array(spec_of(t->target), t->count);
    case K::Structure:
    case K::Union: {
      DefinedType d;
      d.what = t->kind == K::Union ? DefinedType::What::Union : DefinedType::What::Structure;
      d.name = t->name;
      d.packing = 0;  // setPackingEnabled(true)
      return TypeSpec::of(std::move(d));
    }
    case K::Enum: {
      DefinedType d;
      d.what = DefinedType::What::Enum;
      d.name = t->name;
      d.length = t->length;
      return TypeSpec::of(std::move(d));
    }
    case K::Function: {
      const cparser::Function& f = *t->function;
      DefinedType d;
      d.what = DefinedType::What::Function;
      d.category = f.category;
      d.name = f.name;
      if (f.result && f.result->kind != K::Default) d.target = spec_of(f.result);
      DefinedType::Signature sig{{}, f.varargs, f.noreturn, f.convention};
      for (const cparser::Argument& a : f.arguments) {
        d.parameters.push_back(spec_of(a.type));
        sig.names.push_back(a.name);
      }
      d.signature = std::move(sig);
      return TypeSpec::of(std::move(d));
    }
  }
  return TypeSpec::stored(0);
}

/// An exception Java's apply would catch, rather than the database failing.
bool java_failure(const Error& e) { return e.code != Errc::Io && e.code != Errc::Internal; }

}  // namespace

Result<Editor::PrototypeOutcome> Editor::apply_prototype(std::int64_t id, std::string_view text, int source) {
  // getKnownCallingConventionNames: the compiler spec's, and those the program has stored.
  std::set<std::string, std::less<>> known;
  const program::CallingConventions* all = conventions();
  if (all != nullptr) {
    for (std::string& n : all->names()) known.insert(std::move(n));
  }
  if (writer_->find_table("Calling Conventions") != nullptr) {
    auto scanned = writer_->scan("Calling Conventions", [&](const Record& r) {
      known.insert(r.values[0].bytes);
      return true;
    });
    if (!scanned) return std::unexpected(scanned.error());
  }
  const cparser::Environment env{&types(), (*profile_).builtins, (*profile_).default_organization(),
                                 [&](std::string_view name) { return known.contains(name); }};
  auto parsed = cparser::parse_signature(env, text);
  if (!parsed) return PrototypeOutcome{PrototypeOutcome::Kind::Unparsed, parsed.error().unsupported, parsed.error().why};
  const cparser::Function& sig = *parsed;
  const auto failed = [](std::string why) { return PrototypeOutcome{PrototypeOutcome::Kind::Failed, false, std::move(why)}; };

  if (auto renamed = signature_rename(id, sig.name, source); !renamed) {
    return std::unexpected(renamed.error());
  } else if (*renamed) {
    return failed(**renamed);
  }
  auto chosen = signature_convention(id, sig.convention);
  if (!chosen) return std::unexpected(chosen.error());
  const std::optional<std::string>& convention = *chosen;

  // createParameters.
  NewVariable result;
  result.type = spec_of(sig.result);
  std::vector<NewVariable> params;
  const std::size_t first = convention == "__thiscall" && !sig.arguments.empty() && sig.arguments[0].name == kThisName ? 1 : 0;
  for (std::size_t i = first; i < sig.arguments.size(); ++i) {
    const cparser::Argument& a = sig.arguments[i];
    cparser::TypeRef type = cparser::clone(env, a.type);
    if (a.name == kReturnPointerName) {
      if (cparser::is_pointer(env, type) && (cparser::equivalent(env, type, sig.result) || cparser::is_void(env, sig.result))) {
        // ReturnParameterImpl.setDataType: void (or a typedef of it) takes <VOID> storage; anything
        // else can't fit the unassigned storage.
        const cparser::TypeRef pointee = cparser::element(env, type);
        const cparser::TypeRef base = cparser::is_typedef(env, pointee) ? cparser::typedef_base(env, pointee) : pointee;
        if (!cparser::is_void(env, base)) return failed("Current storage can't be resized: <UNASSIGNED>");
        result.type = spec_of(pointee);
      }
      continue;  // what should be an auto-parameter goes
    }
    // settleCDataType: an array is passed as a pointer to its element.
    if (type->kind == cparser::Type::Kind::Array) type = cparser::pointer_to(type->target);
    NewVariable p;
    p.name = a.name;
    p.type = spec_of(type);
    p.source = a.name.empty() || program::is_default_parameter_name(a.name) ? default_source_ : user_source_;
    params.push_back(std::move(p));
  }
  if (auto r = update_function(id, convention, result, std::move(params), FunctionUpdate::DynamicFormalParams, false, source); !r) {
    if (!java_failure(r.error())) return std::unexpected(r.error());
    return failed(r.error().message);
  }
  if (auto r = set_varargs(id, sig.varargs); !r) return std::unexpected(r.error());
  if (sig.noreturn) {
    if (auto r = set_noreturn(id, true); !r) return std::unexpected(r.error());
  }
  if (auto r = update_stack_purge(id); !r) return std::unexpected(r.error());
  return PrototypeOutcome{};
}

Result<std::optional<std::string>> Editor::signature_rename(std::int64_t id, std::string_view name, int source) {
  // setName (RENAME_IF_DEFAULT): a function with a default name takes the signature's, a label of
  // it there going.
  auto function = symbol(id);
  if (!function) return std::unexpected(function.error());
  if (auto valid = check_name(name); !valid) return std::optional<std::string>(valid.error().message);
  if (symbol_name(*function) == name || source_of(*function) != default_source_) return std::optional<std::string>{};
  const std::int64_t parent = parent_of(*function);
  auto here = symbols_at(function->values[kAddress].integer);
  if (!here) return std::unexpected(here.error());
  for (const Record& s : *here) {
    if (static_cast<int>(s.values[kType].integer) != label_type_ || symbol_name(s) != name || parent_of(s) != parent) continue;
    if (auto gone = delete_symbol(s); !gone) return std::unexpected(gone.error());
    break;
  }
  if (auto renamed = rename_symbol(id, name, source); !renamed) {
    if (!java_failure(renamed.error())) return std::unexpected(renamed.error());
    return std::optional<std::string>("Function name conflict occurred when applying function signature.");
  }
  return std::optional<std::string>{};
}

Result<std::optional<std::string>> Editor::signature_convention(std::int64_t id, std::string_view wanted, bool preserve) {
  // getCallingConvention: the signature's if the compiler spec has it, else (or where it's to be
  // preserved) the function's own.
  const program::CallingConventions* all = conventions();
  auto data = function_data(id);
  if (!data) return std::unexpected(data.error());
  std::optional<std::string> convention;
  if (all != nullptr && all->find(wanted) != nullptr) convention = std::string(wanted);
  auto current = convention_name(*data);
  if (!current) return std::unexpected(current.error());
  if (all != nullptr && all->find(*current) != nullptr && (!convention || preserve)) convention = *current;
  return convention;
}

namespace detail {

/// Whether a definition's type is one the program doesn't have and can't take as a spec: a named
/// type of another manager, or a pointer or array of one.
bool foreign(const DataTypePtr& t) {
  using K = DataType::Kind;
  if (t == nullptr || t->program_id || t->kind == K::Default || t->kind == K::BuiltIn) return false;
  if (t->kind == K::Pointer || t->kind == K::Array) return foreign(t->target);
  return true;
}

/// A type of a function definition, as the editor takes it: one the program doesn't have resolved
/// into it whole (DataTypeManagerDB.resolve with the default handler, as ParameterDB.setDataType).
Result<TypeSpec> definition_spec(const DataTypePtr& t, const ForeignResolver& resolve) {
  using K = DataType::Kind;
  if (t == nullptr || t->kind == K::Default) return TypeSpec::stored(0);
  if (t->program_id) return TypeSpec::stored(*t->program_id);
  if (foreign(t)) {
    auto id = resolve(t);
    if (!id) return std::unexpected(id.error());
    return TypeSpec::stored(*id);
  }
  switch (t->kind) {
    case K::BuiltIn: return TypeSpec::of(*t->builtin);
    case K::Pointer: {
      TypeSpec p;
      p.kind = TypeSpec::Kind::Pointer;
      if (t->target) {
        auto target = definition_spec(t->target, resolve);
        if (!target) return std::unexpected(target.error());
        p.target = std::make_shared<const TypeSpec>(std::move(*target));
      }
      p.count = t->length > 0 ? t->length : 0;
      return p;
    }
    case K::Array: {
      auto element = definition_spec(t->target, resolve);
      if (!element) return std::unexpected(element.error());
      return TypeSpec::array(std::move(*element), t->count);
    }
    default: return fail(Errc::InvalidArgument, "a signature's type the program doesn't have: " + t->name);
  }
}

}  // namespace detail

Result<Editor::PrototypeOutcome> Editor::apply_signature(std::int64_t id, const DataType& definition, int source, SignatureOptions options) {
  const auto failed = [](std::string why) { return PrototypeOutcome{PrototypeOutcome::Kind::Failed, false, std::move(why)}; };
  if (options.rename_if_default) {
    if (auto renamed = signature_rename(id, definition.name, source); !renamed) {
      return std::unexpected(renamed.error());
    } else if (*renamed) {
      return failed(**renamed);
    }
  }
  auto chosen = signature_convention(id, definition.convention, options.preserve_convention);
  if (!chosen) return std::unexpected(chosen.error());
  const std::optional<std::string>& convention = *chosen;
  const ForeignResolver resolve_foreign = [this](const DataTypePtr& t) { return resolve(t, ConflictHandler::Default); };
  const auto definition_spec = [&](const DataTypePtr& t) { return detail::definition_spec(t, resolve_foreign); };

  // createParameters: a 'this' first goes under __thiscall; a return pointer becomes the return.
  NewVariable result;
  auto result_spec = definition_spec(definition.target);
  if (!result_spec) return std::unexpected(result_spec.error());
  result.type = std::move(*result_spec);
  const auto is_void = [](const DataTypePtr& t) {
    return t != nullptr && t->kind == DataType::Kind::BuiltIn && t->builtin != nullptr && t->builtin->class_name == "ghidra.program.model.data.VoidDataType";
  };
  std::vector<NewVariable> params;
  const auto& args = definition.parameters;
  const std::size_t first = convention == "__thiscall" && !args.empty() && args[0].name == kThisName ? 1 : 0;
  for (std::size_t i = first; i < args.size(); ++i) {
    const DataType::Parameter& a = args[i];
    DataTypePtr type = a.type;
    const std::string name = a.name.value_or("");
    if (name == kReturnPointerName) {
      if (type != nullptr && type->kind == DataType::Kind::Pointer) {
        bool same = is_void(definition.target);
        if (!same && definition.target != nullptr && type->program_id) {
          auto eq = equivalent(*type->program_id, definition.target);
          if (!eq) return std::unexpected(eq.error());
          same = *eq;
        }
        if (same) {
          const DataTypePtr pointee = type->target;
          if (!is_void(pointee) && !(pointee != nullptr && pointee->kind == DataType::Kind::Typedef && is_void(pointee->target))) {
            return failed("Current storage can't be resized: <UNASSIGNED>");
          }
          auto spec = definition_spec(pointee);
          if (!spec) return std::unexpected(spec.error());
          result.type = std::move(*spec);
        }
      }
      continue;
    }
    // settleCDataType: only a TypedefDataType or ArrayDataType, not one the program has.
    DataTypePtr settled = type;
    if (settled != nullptr && !settled->program_id && settled->kind == DataType::Kind::Typedef) settled = settled->target;
    NewVariable p;
    if (settled != nullptr && !settled->program_id && settled->kind == DataType::Kind::Array) {
      auto element = definition_spec(settled->target);
      if (!element) return std::unexpected(element.error());
      p.type = TypeSpec::pointer(std::move(*element));
    } else {
      auto spec = definition_spec(type);
      if (!spec) return std::unexpected(spec.error());
      p.type = std::move(*spec);
    }
    p.name = name;
    p.comment = a.comment;
    p.source = name.empty() || program::is_default_parameter_name(name) ? default_source_ : user_source_;
    params.push_back(std::move(p));
  }
  if (auto r = update_function(id, convention, result, std::move(params), FunctionUpdate::DynamicFormalParams, false, source); !r) {
    if (!java_failure(r.error())) return std::unexpected(r.error());
    return failed(r.error().message);
  }
  if (auto r = set_varargs(id, definition.varargs); !r) return std::unexpected(r.error());
  if (definition.noreturn) {
    if (auto r = set_noreturn(id, true); !r) return std::unexpected(r.error());
  }
  if (auto r = update_stack_purge(id); !r) return std::unexpected(r.error());
  return PrototypeOutcome{};
}

Result<void> Editor::update_stack_purge(std::int64_t id) {
  auto end = thunk_end(id);
  if (!end) return std::unexpected(end.error());
  auto data = function_data(*end);
  if (!data) return std::unexpected(data.error());
  // Function.isStackPurgeSizeValid.
  if (data->values[kPurge].integer <= 0xffffff) return {};
  const program::PrototypeModel* model = convention_of(*data);
  if (model == nullptr) return {};
  if (model->extrapop() != program::PrototypeModel::kUnknownExtrapop) return set_stack_purge(*end, 0);
  // Function.getParameters' first varnodes, the auto-parameters with them.
  std::vector<program::VariableStorage> storages;
  if ((data->values[kFunctionFlags].integer & kCustomStorage) != 0) {
    auto variables = variables_of(*end);
    if (!variables) return std::unexpected(variables.error());
    for (const Record& p : (*variables)->params) {
      auto s = storage_of(p);
      if (!s) return std::unexpected(s.error());
      storages.push_back(std::move(*s));
    }
  } else {
    auto layout = dynamic_layout(*end, *data);
    if (!layout) return std::unexpected(layout.error());
    for (const NewVariable& a : layout->autos) storages.push_back(a.storage);
    for (const program::VariableStorage& s : layout->params) storages.push_back(s);
  }
  int purge = 0;
  if (!storages.empty()) {
    std::int64_t low = 0xfffffff0LL, high = 0;
    for (const program::VariableStorage& s : storages) {
      if (s.varnodes.empty()) return {};  // UNKNOWN_STACK_DEPTH_CHANGE: none set
      const program::Varnode& v = s.varnodes.front();
      if (v.address.space == nullptr || v.address.space->type != program::SpaceType::Stack) continue;
      const auto offset = static_cast<std::int64_t>(v.address.offset);
      low = std::min(low, offset);
      high = std::max(high, offset + v.size);
    }
    if (high > low) {
      int diff = static_cast<int>(high - low);
      const int align = model->stack_parameter_alignment();
      if (const int rem = align > 0 ? diff % align : 0; rem != 0) diff += align - rem;
      purge += diff;
    }
  }
  if (purge < 0) return {};
  return set_stack_purge(*end, purge);
}

}  // namespace geryon::edit
