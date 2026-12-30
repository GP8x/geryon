#include <algorithm>
#include <array>
#include <charconv>
#include <map>

#include "function_records.hh"
#include "geryon/decomp/markup.hh"
#include "geryon/decomp/specs.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/prototype.hh"
#include "geryon/program/registers.hh"
#include "records.hh"

namespace geryon::edit {

using namespace detail;
using db::Record;
using decomp::DecodedFunction;
using decomp::HighSymbol;
using decomp::HighVarnode;
using decomp::HighVariable;
using program::Address;
using program::VariableStorage;

namespace {

bool same_storage(const VariableStorage& a, const VariableStorage& b) { return program::serialize_storage(a) == program::serialize_storage(b); }

// VariableStorage.equals: unlike compareTo, how it's passed counts.
bool storage_equals(const VariableStorage& a, const VariableStorage& b) {
  const auto automatic = [](const VariableStorage& s) { return s.auto_param != VariableStorage::Auto::None; };
  return automatic(a) == automatic(b) && a.forced_indirect == b.forced_indirect && same_storage(a, b);
}

bool overlap(const VariableStorage& a, const VariableStorage& b) {
  for (const program::Varnode& x : a.varnodes) {
    for (const program::Varnode& y : b.varnodes) {
      // The last bytes, since a stack offset can run up to the top of the space.
      if (x.address.space == y.address.space && x.address.offset <= y.address.offset + static_cast<std::uint64_t>(y.size) - 1 &&
          y.address.offset <= x.address.offset + static_cast<std::uint64_t>(x.size) - 1) {
        return true;
      }
    }
  }
  return false;
}

int variable_of(const DecodedFunction& high, std::uint64_t symbol) { return high.tree ? decomp::symbol_variable(*high.tree, symbol) : -1; }

int representative_of(const DecodedFunction& high, int variable) { return variable < 0 ? -1 : high.tree->variables[static_cast<std::size_t>(variable)].representative; }

}  // namespace

TypeSpec Editor::type_of_high(const decomp::HighType& type) {
  using Kind = decomp::HighType::Kind;
  switch (type.kind) {
    case Kind::Void: return *parse_type("void");
    case Kind::Pointer: {
      const bool fits = type.size == types().organization().pointer_size || type.size > 8;
      if (type.target == nullptr) return TypeSpec{.kind = TypeSpec::Kind::Pointer, .target = nullptr, .count = fits ? 0 : type.size};
      return TypeSpec::pointer(type_of_high(*type.target), fits ? 0 : type.size);
    }
    case Kind::Array: return TypeSpec::array(type.target != nullptr ? type_of_high(*type.target) : TypeSpec::stored(0), type.count);
    case Kind::Base: break;
  }
  // decodeDataType: a size the decompiler made up comes back as undefined bytes.
  if (type.name.empty() && type.size > 0) return undefined_type(type.size);
  if (static_cast<std::int64_t>(type.id) > 0) return TypeSpec::stored(static_cast<std::int64_t>(type.id));
  // The name can be Java's for it (java_type_name), and the id isn't.
  if (decomp::java_output(*program_)) {
    for (const compat::BuiltinType& b : (*profile_).builtins) {
      if (decomp::core_type_id((*profile_), b.name) != type.id) continue;
      if (auto named = parse_type(b.name)) return *named;
    }
  }
  auto named = parse_type(type.name);
  return named ? *named : TypeSpec::stored(0);
}

Address Editor::entry_of(std::int64_t id) {
  auto record = Editor::symbol(id);
  return record ? program_->decode(record->values[kAddress].integer) : Address{};
}

// The decompiler leaves a mapped symbol's size to its type.
DecodedFunction Editor::with_sizes(const DecodedFunction& high) {
  DecodedFunction out = high;
  const auto sized = [&](HighSymbol& s) {
    int length = type_length(type_of_high(s.type));
    if (s.type.kind == decomp::HighType::Kind::Base && static_cast<std::int64_t>(s.type.id) <= 0) {
      if (const auto built_in = decomp::built_in_length(types().organization(), s.type.name)) length = *built_in;
    }
    s.size = s.storage.size() != 0 ? s.storage.size() : length;
    if (s.storage.varnodes.size() == 1 && s.storage.varnodes.front().size == 0) s.storage.varnodes.front().size = length;
    // As stored: the decompiler's stack offsets are wider.
    if (s.storage.kind == VariableStorage::Kind::Varnodes) s.storage = program::parse_storage(program::serialize_storage(s.storage), program_->addresses());
  };
  std::ranges::for_each(out.locals.symbols, sized);
  std::ranges::for_each(out.locals.equates, sized);
  if (out.locals.return_storage.varnodes.size() == 1 && out.locals.return_storage.varnodes.front().size == 0) {
    out.locals.return_storage.varnodes.front().size = type_length(type_of_high(out.locals.return_type));
  }
  return out;
}

// AbstractDecompilerAction.checkFullCommit.
bool Editor::needs_full_commit(std::int64_t id, const DecodedFunction& high, const HighSymbol* symbol) {
  if (symbol != nullptr && !symbol->is_parameter()) return false;
  auto now = function_edit(id);
  if (!now) return true;
  const std::vector<int>& params = high.locals.params;
  if (params.size() != now->params.size()) return true;
  for (std::size_t i = 0; i < params.size(); ++i) {
    const HighSymbol& param = high.locals.symbols[static_cast<std::size_t>(params[i])];
    if (param.index != static_cast<int>(i)) return true;
    if (!same_storage(param.storage, now->params[i].storage)) return true;
  }
  return false;
}

Result<void> Editor::write_union_facet(std::int64_t id, const TypeSpec& type, int field, Address at, std::uint64_t hash, bool address_based, int source) {
  // UnionFacetSymbol.isUnionType: a union, or a pointer to one, past typedefs.
  const program::DataTypeManager& known = types();
  const auto union_id = [&](std::int64_t t, bool through_pointer) -> std::optional<std::int64_t> {
    const program::DataTypeRecord* r = known.find(t);
    const auto past_typedefs = [&] {
      while (r != nullptr && r->kind == program::TypeKind::Typedef) r = known.find(r->target);
    };
    past_typedefs();
    if (through_pointer && r != nullptr && r->kind == program::TypeKind::Pointer) {
      r = known.find(r->target);
      past_typedefs();
    }
    if (r == nullptr || r->kind != program::TypeKind::Composite || !r->is_union) return std::nullopt;
    return r->id;
  };
  const Address entry = entry_of(id);
  const int first_use = static_cast<int>(at.offset - entry.offset);
  auto variables = variables_of(id);
  if (!variables) return std::unexpected(variables.error());
  constexpr std::string_view kBase = "unionfacet";
  // FunctionDB's locals order (VariableUtilities.compare), which decides which facet is found.
  std::vector<program::Variable> ordered;
  std::map<std::int64_t, const Record*> by_key;
  for (const Record& local : (*variables)->locals) {
    auto storage = storage_of(local);
    if (!storage) return std::unexpected(storage.error());
    program::Variable v;
    v.symbol = local.key.integer;
    v.storage = *storage;
    v.first_use = static_cast<int>(local.values[kVariableOffset].integer);
    ordered.push_back(std::move(v));
    by_key[local.key.integer] = &local;
  }
  program::sort_locals(ordered);
  // Facets of types that are no longer unions go; everything else is passed over.
  std::vector<Record> facets;
  for (const program::Variable& v : ordered) {
    const Record& local = *by_key.at(v.symbol);
    const VariableStorage* storage = &v.storage;
    if (!storage->is_hash()) continue;  // VariableFilter.UNIQUE_VARIABLE_FILTER
    if (!variable_name(local, *storage).starts_with(kBase)) continue;
    const db::Value& stored = local.values[kDataType];
    if (stored.null || !union_id(stored.integer, true)) {
      if (auto r = remove_variable(local.key.integer); !r) return r;
      continue;
    }
    facets.push_back(local);
  }
  // UnionFacetSymbol.buildSymbolName.
  const auto hex = [](std::uint64_t v) {
    char text[17];
    const auto [end, ec] = std::to_chars(text, text + sizeof text, v, 16);
    (void)ec;
    return std::string(text, end);
  };
  std::string name = std::string(kBase) + (address_based ? "a" : "") + std::to_string(field + 1) + "_" + hex(at.offset);
  std::optional<Record> preexisting;
  bool collision = false;
  for (const Record& local : facets) {
    auto storage = storage_of(local);
    if (!storage) return std::unexpected(storage.error());
    const int offset = static_cast<int>(local.values[kVariableOffset].integer);
    if (address_based && offset == first_use) {
      if (!preexisting) {
        preexisting = local;
      } else if (auto r = remove_variable(local.key.integer); !r) {  // an address's facet overrides the others there
        return r;
      }
    } else if (!address_based && offset == first_use && storage->varnodes.front().address.offset == hash) {
      preexisting = local;
    } else if (variable_name(local, *storage).starts_with(name)) {
      collision = true;
    }
  }
  // A partial union is its union, and an address's facet is of the union a pointer points to.
  TypeSpec facet = type;
  if (address_based && facet.kind == TypeSpec::Kind::Pointer && facet.target != nullptr) facet = *facet.target;
  if (facet.kind == TypeSpec::Kind::Stored && address_based) {
    const program::DataTypeRecord* r = known.find(facet.id);
    if (r != nullptr && r->kind == program::TypeKind::Pointer && r->target != 0) facet = TypeSpec::stored(r->target);
  }
  if (collision) name += "_" + hex(static_cast<std::uint32_t>(hash));  // getComparable
  if (preexisting) {
    auto storage = storage_of(*preexisting);
    if (!storage) return std::unexpected(storage.error());
    if (variable_name(*preexisting, *storage) != name) {
      if (auto r = rename_symbol(preexisting->key.integer, name, source); !r) return r;
    }
    auto wanted = resolve_type(facet);
    if (!wanted) return std::unexpected(wanted.error());
    const db::Value& stored = preexisting->values[kDataType];
    if (stored.null || stored.integer != *wanted) return retype_variable(preexisting->key.integer, TypeSpec::stored(*wanted), false, source);
    return {};
  }
  NewVariable fresh;
  fresh.name = name;
  fresh.type = facet;
  fresh.first_use = first_use;
  fresh.storage.kind = VariableStorage::Kind::Varnodes;
  fresh.storage.varnodes.push_back({Address{program_->addresses().hash_space(), hash}, type_length(facet)});
  auto made = add_local(id, fresh, user_source());
  if (!made) return std::unexpected(made.error());
  return {};
}

// HighSymbol.resolveStorage.
HighSymbol Editor::resolved(const DecodedFunction& high, HighSymbol symbol, int representative) {
  const auto hash_storage = [&](std::uint64_t hash, std::optional<Address> at) {
    VariableStorage storage;
    storage.kind = VariableStorage::Kind::Varnodes;
    symbol.size = type_length(type_of_high(symbol.type));
    storage.varnodes.push_back({Address{program_->addresses().hash_space(), hash}, symbol.size});
    symbol.storage = std::move(storage);
    symbol.hash = hash;
    if (at) symbol.first_use = at;
  };
  if (symbol.hash && *symbol.hash != 0) {
    hash_storage(*symbol.hash, std::nullopt);
    return symbol;
  }
  if (symbol.size == 0) symbol.size = symbol.storage.size();
  if (representative < 0 || !high.tree) return symbol;
  if (!symbol.hash && !decomp::requires_dynamic_storage(*high.tree, representative)) return symbol;
  const decomp::DynamicHash found = decomp::dynamic_hash(*high.tree, representative);
  hash_storage(found.hash, found.address);
  return symbol;
}

// HighFunction.splitOutMergeGroup.
Result<HighSymbol> Editor::split_out(const DecodedFunction& high, const HighSymbol& symbol, int varnode) {
  const decomp::HighTree& tree = *high.tree;
  const HighVarnode& spot = tree.varnodes[static_cast<std::size_t>(varnode)];
  if (spot.high < 0) return symbol;
  const HighVariable& variable = tree.variables[static_cast<std::size_t>(spot.high)];
  std::vector<int> others;
  for (const int instance : variable.instances) {
    if (tree.varnodes[static_cast<std::size_t>(instance)].group != spot.group) others.push_back(instance);
  }
  if (others.empty()) return symbol;
  const bool param = variable.kind == HighVariable::Kind::Param;
  if (variable.kind != HighVariable::Kind::Local && !param) return fail(Errc::InvalidArgument, "Variable " + symbol.name + " is speculatively merged but not a local");
  const HighVarnode& old = tree.varnodes[static_cast<std::size_t>(variable.representative)];
  if (old.group == spot.group) return symbol;
  HighSymbol fresh = symbol;
  fresh.id = 0;
  fresh.category = -1;
  fresh.index = -1;
  fresh.hash.reset();
  // buildStorage.
  if (spot.join) {
    fresh.storage = *spot.join;
  } else {
    if (spot.space == nullptr) return fail(Errc::InvalidArgument, "Bad storage node");
    fresh.storage = VariableStorage{};
    fresh.storage.kind = VariableStorage::Kind::Varnodes;
    fresh.storage.varnodes.push_back({Address{spot.space, spot.offset}, spot.size});
  }
  // A mapped symbol's size is its storage's (MappedEntry.getSize): a join's pieces, not the
  // varnode's logical size (an x87 register holding a double is ST0:10 though the value is 8).
  fresh.size = fresh.storage.size();
  fresh.first_use = spot.def >= 0 ? std::optional(tree.ops[static_cast<std::size_t>(spot.def)].address) : std::nullopt;
  return fresh;
}

// HighFunctionDBUtil.commitParamsToDatabase.
Result<void> Editor::commit_parameters(std::int64_t id, const DecodedFunction& high, bool use_types, ReturnCommit return_commit, int source) {
  auto end = thunk_end(id);
  if (!end) return std::unexpected(end.error());
  auto now = function_edit(*end);
  if (!now) return std::unexpected(now.error());
  const decomp::HighLocals& locals = high.locals;

  NewVariable current;
  current.type = now->result.type;
  if (now->custom_storage) current.storage = now->result.storage;
  NewVariable result = current;
  bool new_return = false;  // otherwise Java's is the function's own, which is whatever it becomes
  if (return_commit != ReturnCommit::None) {
    const TypeSpec type = type_of_high(locals.return_type);
    if (!(use_types && return_commit == ReturnCommit::CommitNoVoid && is_void(type))) {
      new_return = true;
      result.type = use_types ? type : undefined_type(type_length(type));
      // new ReturnParameterImpl: the decompiler can leave a return in a temporary, and that's that.
      auto checked = check_storage(locals.return_storage, *result.type, true, *end);
      if (!checked) return std::unexpected(checked.error());
      result.storage = std::move(*checked);
    }
  }
  std::vector<NewVariable> params;
  for (const int index : locals.params) {
    const HighSymbol& p = locals.symbols[static_cast<std::size_t>(index)];
    NewVariable v;
    v.name = p.name;
    const TypeSpec type = type_of_high(p.type);
    v.type = use_types ? type : undefined_type(p.storage.size() != 0 ? p.storage.size() : type_length(type));
    v.storage = p.storage;
    if (auto checked = check_storage(p.storage, *v.type, true, *end); !checked) return std::unexpected(checked.error());
    // VariableUtilities.checkStorage: the type can be wider here than the decompiler was told.
    if (const int length = type_length(type); use_types && p.storage.kind == VariableStorage::Kind::Varnodes && p.storage.size() != 0 && length != p.storage.size() && !is_float(type)) {
      const bool shrinks = length < p.storage.size() && p.storage.varnodes.size() == 1 && p.storage.varnodes.front().address.space == program_->addresses().register_space();
      if (!shrinks) return fail(Errc::InvalidArgument, "Storage size does not match data type size: " + std::to_string(length));
    }
    v.source = program::is_default_parameter_name(p.name) ? default_source_ : user_source_;
    params.push_back(std::move(v));
  }
  // getPrototypeModelForCommit.
  std::string model = locals.convention;
  if (const program::CallingConventions* all = conventions(); all != nullptr && (model.empty() || model == "unknown" || all->find(model) == nullptr)) {
    const program::PrototypeModel* fallback = all->default_model();
    model = fallback != nullptr ? fallback->name() : std::string();
  }
  const std::optional<std::string> convention = model.empty() ? std::nullopt : std::optional(model);
  auto updated = update_function(*end, convention, result, params, FunctionUpdate::DynamicAllParams, true, source);
  if (!updated && (updated.error().message.starts_with("Duplicate") || updated.error().message.starts_with("Parameter name conflicts"))) {
    // changeConflictingSymbolNames: what's in the way takes a number.
    for (const NewVariable& p : params) {
      auto found = find_variable(*end, p.name);
      if (!found) return std::unexpected(found.error());
      if (!found->has_value()) continue;
      auto in_way = Editor::symbol(**found);
      if (!in_way) return std::unexpected(in_way.error());
      for (int i = 1;; ++i) {
        const std::string name = p.name + "_" + std::to_string(i);
        if (rename_symbol(**found, name, source_of(*in_way))) break;
        if (i > 1000) break;
      }
    }
    updated = update_function(*end, convention, std::nullopt, params, FunctionUpdate::DynamicAllParams, true, source);
  }
  if (!updated) return updated;
  auto after = function_edit(*end);
  if (!after) return std::unexpected(after.error());
  bool custom = params.size() != after->params.size();
  for (std::size_t i = 0; !custom && i < params.size(); ++i) custom = !same_storage(params[i].storage, after->params[i].storage);
  if (new_return) custom = custom || !storage_equals(result.storage, after->result.storage);
  if (custom) {
    // Without a new one, Java's return is the function's own, as the switch to custom storage leaves it.
    const std::optional<NewVariable> wanted = new_return ? std::optional(result) : std::nullopt;
    if (auto r = update_function(*end, convention, wanted, params, FunctionUpdate::CustomStorage, true, source); !r) return r;
  }
  if (locals.varargs != after->varargs) return set_varargs(*end, locals.varargs);
  return {};
}

// HighFunctionDBUtil.updateDBVariable, for what isn't global.
Result<void> Editor::update_high_variable(std::int64_t id, const DecodedFunction& high, HighSymbol symbol, int representative, std::optional<std::string> name,
                                          std::optional<TypeSpec> type, int source) {
  auto end = thunk_end(id);
  if (!end) return std::unexpected(end.error());
  symbol.size = symbol.size != 0 ? symbol.size : symbol.storage.size() != 0 ? symbol.storage.size() : type_length(type_of_high(symbol.type));
  bool resized = false;
  if (type) {
    const int length = type_length(*type);
    if (length <= 0) return fail(Errc::InvalidArgument, "Data type is not fixed-length: " + type_text(*type));
    resized = length != symbol.size;
  }
  auto data = function_data(*end);
  if (!data) return std::unexpected(data.error());
  const bool custom_function = (data->values[kFunctionFlags].integer & kCustomStorage) != 0;

  if (symbol.is_parameter()) {
    // getDatabaseParameter.
    const auto slot = static_cast<std::size_t>(symbol.index);
    auto now = function_edit(*end);
    if (!now) return std::unexpected(now.error());
    // The decompiler says what's automatic whatever's stored: Java commits, finds it so, and
    // stops there.
    if (symbol.is_this || symbol.is_hidden) return fail(Errc::InvalidArgument, "Auto-parameter may not be modified");
    if (slot < now->params.size() && now->params[slot].automatic) return fail(Errc::InvalidArgument, "Cannot modify auto-parameter: " + now->params[slot].name);
    if (slot >= now->params.size() || !storage_equals(now->params[slot].storage, symbol.storage)) {
      if (auto r = commit_parameters(*end, high, true, ReturnCommit::None, analysis_source_); !r) return r;
      now = function_edit(*end);
      if (!now) return std::unexpected(now.error());
      if (slot >= now->params.size() || !storage_equals(now->params[slot].storage, symbol.storage)) {
        return fail(Errc::InvalidArgument, "Parameter commit failed for function at " + program::ghidra_address_string(entry_of(*end)));
      }
    }
    const std::size_t autos = static_cast<std::size_t>(std::ranges::count_if(now->params, &EditedVariable::automatic));
    auto variables = variables_of(*end);
    if (!variables) return std::unexpected(variables.error());
    const Record& param = (*variables)->params[slot - autos];
    const std::int64_t param_id = param.key.integer;
    if (type) {
      if (resized && custom_function) {
        auto fit = resize_storage(symbol.storage, *type, true, *end);
        if (!fit) return std::unexpected(fit.error());
        if (auto r = retype_variable(param_id, *type, *fit, false, source); !r) return r;
      } else if (auto r = retype_variable(param_id, *type, false, source); !r) {
        return r;
      }
    }
    if (name) {
      auto fresh = Editor::symbol(param_id);
      if (!fresh) return std::unexpected(fresh.error());
      auto storage = storage_of(*fresh);
      if (!storage) return std::unexpected(storage.error());
      if (*name != variable_name(*fresh, *storage)) return rename_symbol(param_id, *name, source);
    }
    return {};
  }

  // resolveStorage has nothing to go by for these.
  if (symbol.hash && *symbol.hash == 0 && variable_of(high, symbol.id) < 0) return fail(Errc::InvalidArgument, symbol.name + " isn't used anywhere the decompiler can say");
  symbol = resolved(high, std::move(symbol), representative);
  VariableStorage storage = symbol.storage;
  // DynamicHash found nothing that sets it apart, so it has no first use to be stored by.
  if (storage.is_hash() && storage.varnodes.front().address.offset == 0) return fail(Errc::InvalidArgument, "The decompiler can't say which variable this is");
  const std::optional<Address> at = symbol.first_use;
  const Address entry = entry_of(id);  // a thunk's own: Java subtracts before passing it on
  const int first_use = at ? static_cast<int>(at->offset - entry.offset) : 0;

  // clearConflictingLocalVariables. A thunk says it has no locals, though new ones are passed on.
  auto variables = variables_of(*end);
  if (!variables) return std::unexpected(variables.error());
  const std::vector<Record> none;
  const std::vector<Record>& locals = *end == id ? (*variables)->locals : none;
  std::optional<Record> match;
  if (storage.is_hash()) {
    for (const Record& local : locals) {
      auto theirs = storage_of(local);
      if (!theirs) return std::unexpected(theirs.error());
      if (theirs->is_hash() && theirs->varnodes.front().address.offset == storage.varnodes.front().address.offset) {
        match = local;
        break;
      }
    }
  } else {
    for (const Record& local : locals) {
      if (static_cast<int>(local.values[kVariableOffset].integer) != first_use) continue;
      auto theirs = storage_of(local);
      if (!theirs) return std::unexpected(theirs.error());
      if (!overlap(*theirs, storage)) continue;
      if (!match && same_storage(*theirs, storage)) {
        match = local;
        continue;
      }
      if (auto r = remove_variable(local.key.integer); !r) return r;
    }
  }

  // gatherMergeSet: a whole multi-merge is changed together, unless it's being resized.
  std::vector<std::int64_t> list;
  if (match && !resized) {
    auto all = variables_of(*end);
    if (!all) return std::unexpected(all.error());
    std::map<std::string, Record> by_name;
    const auto name_of = [&](const Record& r) -> Result<std::string> {
      auto s = storage_of(r);
      if (!s) return std::unexpected(s.error());
      return variable_name(r, *s);
    };
    for (const auto* records : {&(*all)->params, &(*all)->locals}) {
      for (const Record& r : *records) {
        auto n = name_of(r);
        if (!n) return std::unexpected(n.error());
        by_name[*n] = r;
      }
    }
    auto seed_name = name_of(*match);
    if (!seed_name) return std::unexpected(seed_name.error());
    std::string base = *seed_name;
    if (const auto dollar = base.rfind('$'); dollar != std::string::npos) base.resize(dollar);
    auto seed_type = type_of(*match);
    if (!seed_type) return std::unexpected(seed_type.error());
    bool saw_seed = false;
    for (int index = 0;; ++index) {
      const auto it = by_name.find(index == 0 ? base : base + "$" + std::to_string(index));
      if (it == by_name.end()) break;
      auto their_type = type_of(it->second);
      if (!their_type) return std::unexpected(their_type.error());
      if (type_text(*their_type) != type_text(*seed_type)) break;
      const bool is_param = static_cast<int>(it->second.values[kType].integer) == parameter_type_;
      auto their_storage = storage_of(it->second);
      if (!their_storage) return std::unexpected(their_storage.error());
      if (index != 0 && (is_param || their_storage->is_stack())) break;
      saw_seed = saw_seed || it->second.key.integer == match->key.integer;
      list.push_back(it->second.key.integer);
    }
    if (!saw_seed) list = {match->key.integer};
  } else if (match) {
    list = {match->key.integer};
  }

  const bool uses_hash = storage.is_hash();
  if (!type) {
    if (!list.empty()) {
      auto first = Editor::symbol(list.front());
      if (!first) return std::unexpected(first.error());
      auto kept = type_of(*first);
      if (!kept) return std::unexpected(kept.error());
      type = *kept;
    } else {
      type = undefined_type(symbol.size);
    }
  }
  if (resized) {
    if (uses_hash) {
      return fail(Errc::InvalidArgument, "Variable size (" + std::to_string(symbol.size) + ") may not be changed: type '" + type_text(*type) + "' length is " + std::to_string(type_length(*type)));
    }
    auto fit = resize_storage(storage, *type, true, *end);
    if (!fit) return std::unexpected(fit.error());
    storage = *fit;
  }
  if (list.empty()) {
    // createLocalVariable, and LocalVariableImpl's rule.
    if (!storage.varnodes.empty() && storage.varnodes.back().address.space->is_stack() && first_use != 0) {
      return fail(Errc::InvalidArgument, "Stack-based variable must have firstUseOffset of 0");
    }
    NewVariable v;
    v.type = *type;
    v.storage = storage;
    v.first_use = first_use;
    auto made = add_local(*end, v, source);
    if (!made) return std::unexpected(made.error());
    // Variable.getRegister: VariableStorage takes any address but the stack's that the language
    // has a register at, so a register mapped into memory (AVR's R0..R31) is one too.
    if (!storage.varnodes.empty() && !storage.varnodes.front().address.space->is_stack() && at) {
      const program::Varnode& v0 = storage.varnodes.front();
      if (const program::Register* reg = program_->registers().at(v0.address.space, v0.address.offset, v0.size)) {
        if (auto r = add_register_reference(*at, -1, Address{reg->space, reg->offset}, ref_type("WRITE"), source); !r) return r;
      }
    }
    list = {*made};
  } else if (resized) {
    if (auto r = retype_variable(list.front(), *type, storage, true, source); !r) return r;
  } else {
    for (const std::int64_t variable : list) {
      if (auto r = retype_variable(variable, *type, false, source); !r) return r;
    }
  }
  const bool renaming = name.has_value();
  const std::string wanted = name.value_or(symbol.name);
  std::string current = wanted;
  int index = 0;
  for (const std::int64_t variable : list) {
    auto renamed = rename_symbol(variable, current, source);
    if (!renamed) {
      if (renaming) return renamed;
      if (auto r = rename_symbol(variable, "", default_source_); !r) return r;
      break;
    }
    ++index;
    current = wanted + "$" + std::to_string(index);
  }
  return {};
}

// isSymbolInFunction, which asks the function decompiled, labels and all. A thunk's variables are
// what it thunks, where the name would only fail after the parameters had gone in.
Result<void> Editor::check_high_name(std::int64_t id, std::int64_t end, std::string_view name) {
  auto found = symbols_in_function(id, name);
  if (!found) return std::unexpected(found.error());
  if (!found->empty() || !check_variable_name(end, name, -1)) return fail(Errc::InvalidArgument, "Duplicate name");
  return {};
}

Result<void> Editor::rename_high_variable(std::int64_t id, const DecodedFunction& given, const HighSymbol& spot, int varnode, std::string_view name, int source) {
  auto end = thunk_end(id);
  if (!end) return std::unexpected(end.error());
  const DecodedFunction high = with_sizes(given);
  const HighSymbol& symbol = *high.locals.find(spot.id);
  if (auto clash = check_high_name(id, *end, name); !clash) return clash;
  auto data = function_data(*end);
  if (!data) return std::unexpected(data.error());
  const bool commit = needs_full_commit(*end, high, &symbol);
  HighSymbol target = symbol;
  int representative = representative_of(high, variable_of(high, symbol.id));
  if (!commit && varnode >= 0 && !symbol.name_lock && high.tree) {
    auto split = split_out(high, symbol, varnode);
    if (!split) return std::unexpected(split.error());
    if (split->id == 0) representative = varnode;
    target = std::move(*split);
  }
  if (commit) {
    const int signature = static_cast<int>((data->values[kFunctionFlags].integer & kSignatureSource) >> kSignatureShift);
    if (auto r = commit_parameters(*end, high, false, ReturnCommit::None, signature); !r) return r;
  }
  return update_high_variable(id, high, std::move(target), representative, std::string(name), std::nullopt, source);
}

Result<void> Editor::retype_high_variable(std::int64_t id, const DecodedFunction& given, const HighSymbol& spot, int varnode, const TypeSpec& type) {
  auto end = thunk_end(id);
  if (!end) return std::unexpected(end.error());
  const DecodedFunction high = with_sizes(given);
  const HighSymbol& symbol = *high.locals.find(spot.id);
  auto data = function_data(*end);
  if (!data) return std::unexpected(data.error());
  const bool commit = needs_full_commit(*end, high, &symbol);
  HighSymbol target = symbol;
  int representative = representative_of(high, variable_of(high, symbol.id));
  if (!commit && varnode >= 0 && high.tree) {
    auto split = split_out(high, symbol, varnode);
    if (!split) return std::unexpected(split.error());
    if (split->id == 0) representative = varnode;
    target = std::move(*split);
  }
  if (commit) {
    const int signature = static_cast<int>((data->values[kFunctionFlags].integer & kSignatureSource) >> kSignatureShift);
    if (auto r = commit_parameters(*end, high, signature != default_source_, ReturnCommit::None, user_source_); !r) return r;
  }
  return update_high_variable(id, high, std::move(target), representative, std::nullopt, type, user_source_);
}

bool Editor::high_return_needs_commit(std::int64_t id, const DecodedFunction& given) {
  auto end = thunk_end(id);
  if (!end) return false;
  return needs_full_commit(*end, with_sizes(given), nullptr);
}

Result<void> Editor::retype_high_return(std::int64_t id, const DecodedFunction& given, const TypeSpec& type) {
  auto end = thunk_end(id);
  if (!end) return std::unexpected(end.error());
  const DecodedFunction high = with_sizes(given);
  if (needs_full_commit(*end, high, nullptr)) {
    if (auto r = commit_parameters(*end, high, false, ReturnCommit::None, user_source_); !r) return r;
  }
  return set_return_type(id, type, user_source_);
}

Result<void> Editor::commit_high_variable_type(std::int64_t id, const DecodedFunction& given, const HighSymbol& spot, int varnode, const TypeSpec& type) {
  // FillOutStructureCmd: the variable split out at the use first (as the command splits it before
  // tracing), then HighFunctionDBUtil.updateDBVariable alone, no commit of the rest.
  const DecodedFunction high = with_sizes(given);
  const HighSymbol* found = high.locals.find(spot.id);
  if (found == nullptr) return fail(Errc::NotFound, "no such variable");
  HighSymbol target = *found;
  int representative = representative_of(high, variable_of(high, found->id));
  if (varnode >= 0 && high.tree) {
    auto split = split_out(high, *found, varnode);
    if (!split) return std::unexpected(split.error());
    if (split->id == 0) representative = varnode;
    target = std::move(*split);
  }
  return update_high_variable(id, high, std::move(target), representative, std::nullopt, type, user_source_);
}

Result<void> Editor::update_db_variable(std::int64_t id, const DecodedFunction& given, const HighSymbol& spot, std::optional<std::string> name, std::optional<TypeSpec> type,
                                        int source) {
  const DecodedFunction high = with_sizes(given);
  const HighSymbol* found = high.locals.find(spot.id);
  if (found == nullptr) return fail(Errc::NotFound, "no such variable");
  const int representative = representative_of(high, variable_of(high, found->id));
  return update_high_variable(id, high, *found, representative, std::move(name), std::move(type), source);
}

Result<void> Editor::isolate_high_variable(std::int64_t id, const DecodedFunction& given, const HighSymbol& spot, int varnode, std::string_view name, int source) {
  auto end = thunk_end(id);
  if (!end) return std::unexpected(end.error());
  const DecodedFunction high = with_sizes(given);
  const HighSymbol& symbol = *high.locals.find(spot.id);
  if (name != symbol.name) {
    if (auto clash = check_high_name(id, *end, name); !clash) return clash;
  }
  if (varnode < 0 || !high.tree) return fail(Errc::InvalidArgument, "Put the cursor on a use of the variable");
  auto split = split_out(high, symbol, varnode);
  if (!split) return std::unexpected(split.error());
  TypeSpec type = type_of_high(split->type);
  // Undefined.isUndefined, then AbstractIntegerDataType.getUnsignedDataType.
  const std::string text = type_text(type);
  const auto digits = text.find_first_not_of("0123456789", 9);
  if (text == "undefined" || (text.starts_with("undefined") && (digits == std::string::npos || text[digits] == '['))) {
    const int length = type_length(type);
    const auto& org = types().organization();
    constexpr std::array<std::string_view, 8> kUnsigned = {"byte", "word", "uint3", "dword", "uint5", "uint6", "uint7", "qword"};
    std::string wanted;
    if (length == 16) {
      wanted = "uint16";
    } else if (length >= 1 && length <= 8) {
      wanted = length == org.int_size ? "uint" : length == org.short_size ? "ushort" : length == org.long_size ? "ulong" : length == org.long_long_size ? "ulonglong"
                                                                                                                         : std::string(kUnsigned[static_cast<std::size_t>(length - 1)]);
    }
    if (!wanted.empty()) {
      if (auto found = parse_type(wanted)) type = *found;
    }
  }
  const int representative = split->id == 0 ? varnode : representative_of(high, variable_of(high, symbol.id));
  return update_high_variable(id, high, std::move(*split), representative, std::string(name), type, source);
}

Result<void> Editor::commit_high_parameters(std::int64_t id, const DecodedFunction& high) {
  auto end = thunk_end(id);
  if (!end) return std::unexpected(end.error());
  auto data = function_data(*end);
  if (!data) return std::unexpected(data.error());
  const int signature = static_cast<int>((data->values[kFunctionFlags].integer & kSignatureSource) >> kSignatureShift);
  return commit_parameters(*end, with_sizes(high), true, ReturnCommit::Commit, signature == user_source_ ? user_source_ : analysis_source_);
}

Result<void> Editor::commit_analyzed_parameters(std::int64_t id, const DecodedFunction& high, bool commit_void) {
  auto end = thunk_end(id);
  if (!end) return std::unexpected(end.error());
  return commit_parameters(*end, with_sizes(high), true, commit_void ? ReturnCommit::Commit : ReturnCommit::CommitNoVoid, analysis_source_);
}

Result<void> Editor::commit_high_locals(std::int64_t id, const DecodedFunction& given, int source) {
  auto end = thunk_end(id);
  if (!end) return std::unexpected(end.error());
  const DecodedFunction high = with_sizes(given);
  // resolveStorage has nothing to go by for these, and Java stops there, part way through.
  for (const HighSymbol& s : high.locals.symbols) {
    if (s.is_parameter()) continue;
    if (s.hash && *s.hash == 0 && variable_of(high, s.id) < 0) return fail(Errc::InvalidArgument, s.name + " isn't used anywhere the decompiler can say");
    const VariableStorage storage = resolved(high, s, representative_of(high, variable_of(high, s.id))).storage;
    if (storage.is_hash() && storage.varnodes.front().address.offset == 0) return fail(Errc::InvalidArgument, s.name + " can't be told from what's around it");
  }
  // clearObsoleteDynamicLocalsFromDatabase: a thunk says it has no locals, unlike its parameters.
  auto variables = variables_of(*end);
  if (!variables) return std::unexpected(variables.error());
  for (const Record& local : (*variables)->locals) {
    if (*end != id) break;
    auto storage = storage_of(local);
    if (!storage) return std::unexpected(storage.error());
    if (!storage->is_hash()) continue;
    // isValidUniqueVariable: a constant counts here, as HighConstant attaches to a dynamic symbol.
    const auto attached = [&](const HighSymbol& s) {
      return variable_of(high, s.id) >= 0 || (high.tree && std::ranges::any_of(high.tree->variables, [&](const decomp::HighVariable& v) { return v.symbol == s.id && v.kind == decomp::HighVariable::Kind::Constant; }));
    };
    bool valid = false;
    for (const HighSymbol* s : high.locals.in_map_order()) {
      valid = valid || (s->hash && *s->hash == storage->varnodes.front().address.offset && attached(*s));
    }
    if (!valid) {
      if (auto r = remove_variable(local.key.integer); !r) return r;
    }
  }
  for (const HighSymbol* s : high.locals.in_map_order()) {
    if (s->is_parameter()) continue;
    // A failure here is logged and passed over, as commitLocalNamesToDatabase does.
    (void)update_high_variable(id, high, *s, representative_of(high, variable_of(high, s->id)), std::nullopt, std::nullopt, source);
  }
  return {};
}

}  // namespace geryon::edit
