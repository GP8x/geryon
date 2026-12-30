// Function Comparison's applies: FunctionUtility's name, namespace and signature
// of a function of another program (or this one), and DataTypeCleaner's skeleton types.

#include <algorithm>
#include <chrono>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include "definition_spec.hh"
#include "function_records.hh"
#include "geryon/edit/editor.hh"
#include "geryon/edit/type_maker.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/symbols.hh"
#include "records.hh"
#include "type_resolve.hh"

namespace geryon::edit {

using namespace detail;
using db::Record;
using program::VariableStorage;

namespace {

/// Namespace.getName(true) of a namespace in another program: "Global" for the global one.
std::string other_full_name(const program::SymbolTable& symbols, std::int64_t id) {
  if (id == 0) return "Global";
  const program::Symbol* s = symbols.find(id);
  return s != nullptr ? symbols.path(*s) : "Global";
}

/// VariableStorage.clone(program): the same varnodes in this program's spaces, by their names.
VariableStorage cloned_storage(const VariableStorage& storage, const program::Program& to) {
  if (storage.kind != VariableStorage::Kind::Varnodes) return storage;
  return program::parse_storage(program::serialize_storage(storage), to.addresses());
}

}  // namespace

// --- DataTypeCleaner -------------------------------------------------------------------------

Editor::Cleaner::~Cleaner() {
  // The copies may point at each other (a structure holding a pointer to itself).
  for (const auto& [from, t] : copies_) {
    t->target.reset();
    t->components.clear();
    t->parameters.clear();
  }
}

// resolve into the scratch manager: each type once, a composite's record made before what it
// holds (StructureDB's record, then doReplaceWith), so composites come in the order made.
DataTypePtr Editor::Cleaner::copy(const DataTypePtr& type) {
  if (type == nullptr) return type;
  if (const auto it = copies_.find(type.get()); it != copies_.end()) return it->second;
  auto out = std::make_shared<DataType>(*type);
  copies_[type.get()] = out;
  originals_.push_back(type);
  if (out->is_composite()) composites_.push_back(out);
  out->target = copy(type->target);
  for (DataType::Component& c : out->components) c.type = copy(c.type);
  for (DataType::Parameter& p : out->parameters) p.type = copy(p.type);
  return out;
}

// targetContainsComposite: a type of its base name in its category here that's equivalent.
Result<bool> Editor::Cleaner::retained(const DataTypePtr& composite) {
  Resolver resolver(editor_);
  resolver.set_shallow(true);
  const std::string base(program::without_conflict(composite->name));
  auto candidates = resolver.maker().by_base_name(composite->category, base);
  if (!candidates) {
    resolver.cut_views();
    return std::unexpected(candidates.error());
  }
  bool found = false;
  for (const DataTypePtr& candidate : *candidates) {
    if (candidate == nullptr || !candidate->program_id) continue;
    auto same = editor_.equivalent(*candidate->program_id, composite);
    if (!same) {
      resolver.cut_views();
      return std::unexpected(same.error());
    }
    if (*same) {
      found = true;
      break;
    }
  }
  resolver.cut_views();
  return found;
}

Result<DataTypePtr> Editor::Cleaner::clean(const DataTypePtr& type) {
  DataTypePtr out = copy(type);
  const std::int64_t now = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count();
  // getAllComposites, by id: each not yet emptied and not here already becomes an empty one.
  for (const DataTypePtr& c : composites_) {
    if (c->not_yet_defined) continue;
    auto keep = retained(c);
    if (!keep) return std::unexpected(keep.error());
    if (*keep) continue;
    // c.replaceWith(new StructureDataType(path, name, 0)) or UnionDataType: no components, no
    // packing, the default alignment, its description kept; a change made now.
    c->components.clear();
    c->num_components = 0;
    c->length = 0;
    c->measured = 0;
    c->packing = -1;
    c->min_alignment = 0;
    c->alignment = 1;
    c->not_yet_defined = true;
    c->empty = true;
    c->last_change = now;
  }
  return out;
}

// --- FunctionUtility -------------------------------------------------------------------------

Result<std::string> Editor::namespace_full_name(std::int64_t id) {
  if (id == 0) return std::string("Global");
  std::vector<std::string> parts;
  std::int64_t at = id;
  for (int depth = 0; at != 0 && depth < 64; ++depth) {
    auto r = symbol(at);
    if (!r) return std::unexpected(r.error());
    parts.push_back(symbol_name(*r));
    at = r->values[kParent].integer;
  }
  std::string out;
  for (auto it = parts.rbegin(); it != parts.rend(); ++it) {
    if (!out.empty()) out += "::";
    out += *it;
  }
  return out;
}

Result<std::int64_t> Editor::target_namespace(const program::SymbolTable& symbols, std::int64_t other) {
  if (other == 0) return std::int64_t{0};
  const program::Symbol* s = symbols.find(other);
  if (s == nullptr) return std::int64_t{0};
  auto parent = target_namespace(symbols, symbols.parent_namespace(*s));
  if (!parent) return parent;
  const std::string name = symbols.name(*s);
  auto found = find_namespace(*parent, name);  // SymbolTable.getNamespace: a function's too
  if (!found) return std::unexpected(found.error());
  if (found->has_value()) return **found;
  if (s->type == symbols.class_type) return create_class(*parent, name, s->source);
  if (s->type == symbols.library_type) return add_external_library(name, std::nullopt, s->source);
  return create_namespace(*parent, name, s->source);
}

Result<void> Editor::apply_function_name(std::int64_t id, const ApplySource& from) {
  const program::SymbolTable& symbols = from.model.symbols();
  const program::Symbol* source_symbol = from.function.symbol;
  if (source_symbol == nullptr) return fail(Errc::NotFound, "the other function has no symbol");
  const std::string name = symbols.name(*source_symbol);
  // getOrCreateSourceNamespaceInTarget: where the full names match, the target's own.
  auto record = symbol(id);
  if (!record) return std::unexpected(record.error());
  std::int64_t target_parent = record->values[kParent].integer;
  // FunctionSymbol.getParentNamespace: a default thunk lives in its thunked function's.
  for (int depth = 0; depth < 16; ++depth) {
    if (static_cast<int>(record->values[kType].integer) != function_type_ || source_of(*record) != default_source_) break;
    if (writer_->find_table(kThunkFunctions) == nullptr) break;
    auto thunk = writer_->get(kThunkFunctions, record->key);
    if (!thunk || !thunk->has_value()) break;
    auto target = symbol((**thunk).values[0].integer);
    if (!target) break;
    record = std::move(target);
    target_parent = record->values[kParent].integer;
  }
  const std::int64_t source_parent = symbols.parent_namespace(*source_symbol);
  auto target_name = namespace_full_name(target_parent);
  if (!target_name) return std::unexpected(target_name.error());
  std::int64_t parent = target_parent;
  if (*target_name != other_full_name(symbols, source_parent)) {
    auto made = target_namespace(symbols, source_parent);
    if (!made) return std::unexpected(made.error());
    parent = *made;
  }
  return rename_and_move_symbol(id, name, parent, source_symbol->source);
}

Result<void> Editor::apply_function_signature(std::int64_t id, const ApplySource& from, bool empty_composites) {
  auto end = thunk_end(id);
  if (!end) return std::unexpected(end.error());
  const program::Program& other = from.model.program();
  const program::FunctionManager& functions = from.model.functions();
  const program::Function& source = from.function;
  const program::Function& resolved = functions.resolved(source);
  // isSameLanguageAndCompilerSpec.
  const bool same_language = other.language_id() == program_->language_id() && other.compiler_spec_id() == program_->compiler_spec_id();

  // determineCallingConventionName.
  auto data = function_data(*end);
  if (!data) return std::unexpected(data.error());
  auto current_convention = convention_name(*data);
  if (!current_convention) return std::unexpected(current_convention.error());
  const std::string source_convention = functions.convention_name(source);
  std::string convention = *current_convention;
  if (source_convention == "__thiscall") {
    convention = source_convention;
  } else {
    bool take = same_language;
    if (take && source_convention != "default") {
      auto known = knows_calling_convention(source_convention);
      if (!known) return std::unexpected(known.error());
      if (!generic_calling_convention(source_convention) && !*known) take = false;
    }
    if (take) convention = source_convention;
  }
  // determineCustomStorageUse.
  const bool custom = resolved.custom_storage() && same_language;

  const CaptureSource capture{other.profile(), from.model.symbols(), functions, from.model.types()};
  std::map<std::int64_t, DataTypePtr> made;
  struct Release {
    std::map<std::int64_t, DataTypePtr>& made;
    ~Release() { release_archive_types(made); }
  } release{made};
  std::optional<Cleaner> cleaner;
  if (empty_composites) cleaner.emplace(*this);
  // prepareDataType: cleaned, and with the default handler resolved only as updateFunction does.
  const auto prepared = [&](const program::VarType& t) -> Result<DataTypePtr> {
    auto type = variable_type(capture, t, made);
    if (!type) return type;
    if (cleaner) return cleaner->clean(*type);
    return type;
  };
  const auto zero_length = [](const DataTypePtr& t) { return t != nullptr && t->zero_length(); };

  // determineReturnValue.
  const program::Variable source_return = functions.return_value(source);
  auto return_type = prepared(functions.data_type(source_return, true));
  if (!return_type) return std::unexpected(return_type.error());
  VariableStorage return_storage = custom ? cloned_storage(source_return.storage, *program_) : VariableStorage{};
  if (zero_length(*return_type)) return_storage = VariableStorage{};

  // determineParameters.
  struct Param {
    std::string name;
    DataTypePtr type;
    VariableStorage storage;
    int source = 0;
    std::optional<std::string> comment;
  };
  std::vector<Param> params;
  const program::SymbolTable& other_symbols = from.model.symbols();
  for (const program::Variable& v : functions.parameters(source)) {
    Param p;
    p.name = v.name;
    auto type = prepared(functions.data_type(v));
    if (!type) return std::unexpected(type.error());
    p.type = *type;
    p.storage = custom ? cloned_storage(v.storage, *program_) : VariableStorage{};
    if (zero_length(p.type)) p.storage = VariableStorage{};
    // An auto-parameter's source is ANALYSIS (AutoParameterImpl), with no comment.
    p.source = v.symbol == 0 ? analysis_source_ : v.source;
    if (v.symbol != 0) {
      if (const program::Symbol* s = other_symbols.find(v.symbol)) p.comment = s->comment;
    }
    params.push_back(std::move(p));
  }

  // setUniqueParameterNames: a name a variable here (not a parameter) has gets a number.
  auto children = writer_->keys_where(kSymbols, static_cast<int>(kParent), long_value(id));
  if (!children) return std::unexpected(children.error());
  std::map<std::string, int> variable_types;  // getVariableSymbol: the first by its stored name
  for (const db::Value& child : *children) {
    auto c = symbol(child.integer);
    if (!c) return std::unexpected(c.error());
    const int type = static_cast<int>(c->values[kType].integer);
    if (type != parameter_type_ && type != local_type_) continue;
    variable_types.emplace(c->values[kName].bytes, type);
  }
  std::set<std::string> so_far;
  for (Param& p : params) {
    const std::string base = p.name;
    std::string name = base;
    if (!name.empty() && !program::is_default_parameter_name(name)) {
      int count = 0;
      for (auto it = variable_types.find(name); it != variable_types.end(); it = variable_types.find(name)) {
        // Java loops forever on a name an earlier parameter took that a variable here has too.
        if (!so_far.contains(name) && it->second == parameter_type_) break;
        name = base + std::to_string(++count);
      }
    }
    so_far.insert(name);
    p.name = name;
  }

  // updateFunction's own: without custom storage an explicit 'this' goes under __thiscall, a
  // return storage pointer becomes the return, and (all parameters given) a default first one of
  // a pointer's size goes under __thiscall; then the return's type is resolved, then each
  // parameter's in turn.
  const bool is_thiscall = convention == "__thiscall";
  const auto is_pointer = [](const DataTypePtr& t) { return t != nullptr && t->kind == DataType::Kind::Pointer; };
  DataTypePtr result_type = *return_type;
  if (!custom) {
    bool this_removed = false;
    if (is_thiscall) {
      const auto it = std::ranges::find_if(params, [&](const Param& p) { return p.name == "this" && is_pointer(p.type); });
      if (it != params.end()) {
        params.erase(it);
        this_removed = true;
      }
    }
    const auto ret = std::ranges::find_if(params, [&](const Param& p) { return p.name == "__return_storage_ptr__" && is_pointer(p.type); });
    if (ret != params.end()) {
      result_type = ret->type->target;
      params.erase(ret);
    }
    if (!this_removed && is_thiscall && !params.empty() && params.front().source == default_source_) {
      // Variable.getLength of the parameter as made: its type as its manager measures it.
      const DataTypePtr& t = params.front().type;
      int length = -1;
      if (t != nullptr) length = t->measured.value_or(t->kind == DataType::Kind::Pointer ? (t->length > 0 ? t->length : other.pointer_size()) : -1);
      if (length == types().organization().pointer_size) params.erase(params.begin());
    }
  }
  const ForeignResolver resolve_foreign = [this](const DataTypePtr& t) { return resolve(t, ConflictHandler::Default); };
  NewVariable result;
  auto result_spec = definition_spec(result_type, resolve_foreign);
  if (!result_spec) return std::unexpected(result_spec.error());
  result.type = std::move(*result_spec);
  result.storage = return_storage;
  std::vector<NewVariable> news;
  for (Param& p : params) {
    NewVariable n;
    n.name = p.name;
    auto spec = definition_spec(p.type, resolve_foreign);
    if (!spec) return std::unexpected(spec.error());
    n.type = std::move(*spec);
    n.storage = std::move(p.storage);
    n.source = p.source;
    n.comment = std::move(p.comment);
    news.push_back(std::move(n));
  }
  const FunctionUpdate how = custom ? FunctionUpdate::CustomStorage : FunctionUpdate::DynamicFormalParams;
  if (auto r = update_function(id, convention, result, std::move(news), how, true, functions.signature_source(source)); !r) return r;

  // applyInline, applyNoReturn, applyVarArgs, applyCallFixup.
  auto after = function_data(*end);
  if (!after) return std::unexpected(after.error());
  const int flags = static_cast<int>(after->values[kFunctionFlags].integer);
  if (((flags & kInline) != 0) != resolved.is_inline()) {
    if (auto r = set_inline(id, resolved.is_inline()); !r) return r;
  }
  if (((flags & kNoReturn) != 0) != resolved.noreturn()) {
    if (auto r = set_noreturn(id, resolved.noreturn()); !r) return r;
  }
  if (((flags & kVarArg) != 0) != resolved.varargs()) {
    if (auto r = set_varargs(id, resolved.varargs()); !r) return r;
  }
  auto fixup = call_fixup(id);
  if (!fixup) return std::unexpected(fixup.error());
  if (*fixup != resolved.call_fixup && same_language) {
    if (auto r = set_call_fixup(id, resolved.call_fixup); !r) return r;
  }
  return apply_function_name(id, from);
}

}  // namespace geryon::edit
