#include <algorithm>
#include <cctype>
#include <functional>
#include <map>
#include <set>
#include <sstream>

#include "function_records.hh"
#include "geryon/program/address_set.hh"
#include "geryon/program/data_types.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/prototype.hh"
#include "geryon/program/registers.hh"
#include "geryon/program/symbols.hh"
#include "records.hh"

namespace geryon::edit {

using namespace detail;
using db::Record;
using program::Address;
using program::VariableStorage;

namespace {

std::string_view trimmed(std::string_view text) {
  while (!text.empty() && std::isspace(static_cast<unsigned char>(text.front())) != 0) text.remove_prefix(1);
  while (!text.empty() && std::isspace(static_cast<unsigned char>(text.back())) != 0) text.remove_suffix(1);
  return text;
}

std::vector<std::string> words(std::string_view text) {
  std::istringstream in{std::string(text)};
  std::vector<std::string> out;
  for (std::string word; in >> word;) out.push_back(std::move(word));
  return out;
}

bool can_parse_name(std::string_view text) { return text.find_first_of("()*[], ") == std::string_view::npos; }
bool can_parse_type(std::string_view text) { return text.find_first_of("()<>,") == std::string_view::npos; }

Result<std::string> parsed_name(const std::map<std::string, std::string>& replaced, const std::string& name) {
  if (const auto it = replaced.find(name); it != replaced.end()) return it->second;
  if (!can_parse_name(name)) return fail(Errc::InvalidArgument, "Can't parse name: " + name);
  return name;
}

void substitute(std::string& text, std::string_view search, std::string_view with) {
  if (const auto at = text.find(search); at != std::string::npos) text.replace(at, search.size(), with);
}

}  // namespace

std::string Editor::type_text(const TypeSpec& type) {
  switch (type.kind) {
    case TypeSpec::Kind::Stored: return types().name(type.id);
    case TypeSpec::Kind::Builtin: return std::string(type.builtin->name);
    case TypeSpec::Kind::Pointer: {
      std::string out = type.target != nullptr ? type_text(*type.target) + " *" : std::string("pointer");
      if (type.count != 0) out += std::to_string(type.count * 8);
      return out;
    }
    case TypeSpec::Kind::Defined: return type.defined->name;
    case TypeSpec::Kind::Array: return type_text(*type.target) + "[" + std::to_string(type.count) + "]";
  }
  return {};
}

Result<FunctionEdit> Editor::function_edit(std::int64_t id) {
  auto record = symbol(id);
  if (!record) return std::unexpected(record.error());
  auto end = thunk_end(id);
  if (!end) return std::unexpected(end.error());
  auto data = function_data(*end);
  if (!data) return std::unexpected(data.error());
  auto variables = variables_of(*end);
  if (!variables) return std::unexpected(variables.error());
  auto convention = convention_name(*data);
  if (!convention) return std::unexpected(convention.error());

  FunctionEdit edit;
  edit.name = symbol_name(*record);
  edit.parent = parent_of(*record);
  edit.convention = *convention;
  const auto flags = data->values[kFunctionFlags].integer;
  edit.custom_storage = (flags & kCustomStorage) != 0;
  edit.varargs = (flags & kVarArg) != 0;
  edit.is_inline = (flags & kInline) != 0;
  edit.noreturn = (flags & kNoReturn) != 0;
  auto fixup = call_fixup(*end);
  if (!fixup) return std::unexpected(fixup.error());
  edit.call_fixup = *fixup;

  edit.result.type = TypeSpec::stored(data->values[kReturnType].integer);
  if (edit.custom_storage && !data->values[kReturnStorage].null) {
    edit.result.storage = program::parse_storage(data->values[kReturnStorage].bytes, program_->addresses());
  }
  if (is_void(edit.result.type)) edit.result.storage = VariableStorage{.kind = VariableStorage::Kind::Void, .varnodes = {}};

  std::vector<VariableStorage> dynamic;
  if (!edit.custom_storage) {
    auto layout = dynamic_layout(*end, *data);
    if (!layout) return std::unexpected(layout.error());
    for (const NewVariable& automatic : layout->autos) {
      edit.params.push_back({.name = automatic.name, .type = automatic.type.value_or(TypeSpec{}), .storage = automatic.storage, .automatic = true});
    }
    dynamic = std::move(layout->params);
    if (!is_void(edit.result.type)) edit.result.storage = layout->result;
  }
  for (std::size_t i = 0; i < (*variables)->params.size(); ++i) {
    const Record& p = (*variables)->params[i];
    auto type = type_of(p);
    if (!type) return std::unexpected(type.error());
    auto storage = storage_of(p);
    if (!storage) return std::unexpected(storage.error());
    const std::string name = variable_name(p, *storage);
    edit.params.push_back({.name = program::is_default_parameter_name(name) ? std::string() : name,
                           .type = *type,
                           .storage = edit.custom_storage || i >= dynamic.size() ? *storage : dynamic[i]});
  }
  return edit;
}

std::string Editor::signature_text(const FunctionEdit& edit) {
  std::string out = type_text(edit.result.type) + " " + edit.name + " (";
  bool first = true;
  int ordinal = 1;
  for (const EditedVariable& p : edit.params) {
    if (p.automatic) continue;
    if (!first) out += ", ";
    first = false;
    out += type_text(p.type) + " " + (p.name.empty() ? "param_" + std::to_string(ordinal) : p.name);
    ++ordinal;
  }
  if (edit.varargs) {
    if (!edit.params.empty()) out += ", ";
    out += "...";
  } else if (edit.params.empty()) {
    out += "void";
  }
  return out + ")";
}

Result<FunctionEdit> Editor::definition_edit(std::optional<std::int64_t> id) {
  FunctionEdit edit;
  edit.name = "newFunction";
  edit.convention = "unknown";
  edit.result.type = TypeSpec::stored(0);
  if (!id) return edit;
  if (auto r = index_types(); !r) return std::unexpected(r.error());
  const program::DataTypeRecord* t = types().find(*id);
  if (t == nullptr || t->kind != program::TypeKind::FunctionDef) return fail(Errc::NotFound, "no function definition " + std::to_string(*id));
  edit.name = types().name(*id);
  edit.result.type = TypeSpec::stored(t->target > 0 ? t->target : 0);
  edit.varargs = (t->flags & 1) != 0;
  edit.noreturn = (t->flags & 2) != 0;
  edit.convention = types().calling_convention_name(t->calling_convention);
  for (const program::TypeParameter& p : t->params) edit.params.push_back({.name = p.name.value_or(""), .type = TypeSpec::stored(p.type), .storage = {}});
  return edit;
}

std::string Editor::definition_prototype(std::optional<std::int64_t> id) {
  // getPrototypeString(false): the return's display name, the name, then each argument's type and
  // name (param_N for none stored, as ParameterDefinitionDB.getName gives it), "..." or "void".
  const program::DataTypeRecord* t = id ? types().find(*id) : nullptr;
  if (t == nullptr) return "undefined newFunction(void)";
  // getReturnType: DEFAULT where the id finds nothing.
  const bool returns = t->target >= 0 && (t->target == 0 || types().find(t->target) != nullptr);
  std::string out = (returns ? types().display_name(t->target) : std::string("undefined")) + " " + types().name(*id) + "(";
  for (std::size_t i = 0; i < t->params.size(); ++i) {
    const program::TypeParameter& p = t->params[i];
    out += types().display_name(p.type) + " " + p.name.value_or("param_" + std::to_string(i + 1));
    if (i + 1 < t->params.size() || (t->flags & 1) != 0) out += ", ";
  }
  const bool varargs = (t->flags & 1) != 0;
  if (varargs) {
    out += "...";
  } else if (t->params.empty()) {
    out += "void";
  }
  return out + ")";
}

std::vector<std::string> Editor::defined_calling_convention_names() {
  std::set<std::string> names;
  if (const program::CallingConventions* all = conventions()) {
    for (const std::string& n : all->names()) names.insert(n);
  } else {
    names = {"__cdecl", "__fastcall", "__stdcall", "__thiscall", "__vectorcall"};
  }
  return {names.begin(), names.end()};
}

Result<void> Editor::parse_signature(FunctionEdit& edit, std::string_view given, bool definition) {
  // cleanUpSignatureText: what the signature holds already can be read back, whatever it's called.
  std::map<std::string, TypeSpec> known;
  std::map<std::string, std::string> replaced_names;
  std::string text(given);
  std::function<void(const TypeSpec&)> cache = [&](const TypeSpec& type) {
    known[type_text(type)] = type;
    if (type.target != nullptr) cache(*type.target);
    if (type.kind == TypeSpec::Kind::Stored && type.id != 0) {
      if (const program::DataTypeRecord* t = types().find(type.id); t != nullptr && t->target > 0) cache(TypeSpec::stored(t->target));
    }
  };
  const auto swap_type = [&](const TypeSpec& type, const std::string& replacement) {
    const std::string name = type_text(type);
    if (can_parse_type(name)) return;
    known[replacement] = type;
    substitute(text, name, replacement);
  };
  const auto swap_name = [&](const std::string& name, const std::string& replacement) {
    if (can_parse_name(name)) return;
    replaced_names[replacement] = name;
    substitute(text, name, replacement);
  };
  cache(edit.result.type);
  swap_type(edit.result.type, "__REPLACE_DT_NAME__");
  swap_name(edit.name, "__REPLACE_NAME__");
  int ordinal = 0;
  for (const EditedVariable& p : edit.params) {
    if (p.automatic) continue;
    cache(p.type);
    swap_type(p.type, "__REPLACE_DT_NAME__" + std::to_string(ordinal));
    if (!p.name.empty()) swap_name(p.name, "__REPLACE_NAME__" + std::to_string(ordinal));
    ++ordinal;
  }
  const auto resolve = [&](const std::string& name) -> std::optional<TypeSpec> {
    if (const auto it = known.find(name); it != known.end()) return it->second;
    // DataTypeParser with AllowedDataTypes.FIXED_LENGTH: one of no fixed length (a dynamic type, a
    // function definition) is "Fixed-length data-type required", which the parser swallows.
    auto type = parse_type(name);
    if (!type || type_length(*type) < 0) return std::nullopt;
    return *type;
  };

  // The return type and the name are what comes before the bracket. `int *f` means `int * f`.
  const auto open = text.find('(');
  const auto close = text.find(')');
  if (open == std::string::npos) return fail(Errc::InvalidArgument, "Can't find function name");
  std::vector<std::string> head = words(std::string_view(text).substr(0, open));
  if (head.size() >= 2) {
    std::string& last = head.back();
    const auto stars = last.find_first_not_of('*');
    if (stars != 0 && stars != std::string::npos) {
      head[head.size() - 2] += " " + last.substr(0, stars);
      last.erase(0, stars);
    }
  }
  if (head.size() < 2) return fail(Errc::InvalidArgument, "Can't find function name");
  auto full_name = parsed_name(replaced_names, head.back());
  if (!full_name) return std::unexpected(full_name.error());
  std::vector<std::string> path;
  std::string_view rest = *full_name;
  for (auto at = rest.find("::"); at != std::string_view::npos; at = rest.find("::")) {
    path.emplace_back(rest.substr(0, at));
    rest.remove_prefix(at + 2);
  }
  std::string return_name;
  for (std::size_t i = 0; i + 1 < head.size(); ++i) return_name += (i == 0 ? "" : " ") + head[i];
  const std::optional<TypeSpec> result = resolve(return_name);
  if (!result) return fail(Errc::InvalidArgument, "Can't resolve return type: " + return_name);

  // extractArguments.
  if (close == std::string::npos || open >= close) return fail(Errc::InvalidArgument, "Can't parse function arguments");
  if (const std::string_view after = trimmed(std::string_view(text).substr(close + 1)); !after.empty()) {
    return fail(Errc::InvalidArgument, "Unexpected trailing text at end of function: " + std::string(after));
  }
  const std::string_view args = trimmed(std::string_view(text).substr(open + 1, close - open - 1));
  std::vector<EditedVariable> params;
  bool varargs = false;
  const auto is_void_text = [](std::string_view s) {
    return s.size() == 4 && std::ranges::equal(s, std::string_view("void"), [](char a, char b) { return std::tolower(static_cast<unsigned char>(a)) == b; });
  };
  if (!args.empty() && !is_void_text(args)) {
    // String.split(","): the pieces, trailing empty ones dropped.
    std::vector<std::string_view> pieces;
    for (std::string_view left = args;;) {
      const auto comma = left.find(',');
      pieces.push_back(left.substr(0, comma));
      if (comma == std::string_view::npos) break;
      left.remove_prefix(comma + 1);
    }
    while (!pieces.empty() && pieces.back().empty()) pieces.pop_back();
    for (const std::string_view piece : pieces) {
      const std::string arg(trimmed(piece));
      if (arg == "...") {
        // addParameter skips it; hasVarArgs reads it below.
      } else if (arg.empty()) {
        return fail(Errc::InvalidArgument, "Missing parameter");
      } else if (const std::optional<TypeSpec> whole = resolve(arg)) {
        params.push_back({.name = {}, .type = *whole, .storage = {}});
      } else {
        const auto space = arg.rfind(' '), star = arg.rfind('*');
        if (space == std::string::npos) return fail(Errc::InvalidArgument, "Can't resolve datatype: " + arg);
        const auto name_at = std::max(space, star == std::string::npos ? space : star) + 1;
        auto name = parsed_name(replaced_names, std::string(trimmed(std::string_view(arg).substr(name_at))));
        if (!name) return std::unexpected(name.error());
        const std::string type_name(trimmed(std::string_view(arg).substr(0, name_at)));
        const std::optional<TypeSpec> type = resolve(type_name);
        if (!type) return fail(Errc::InvalidArgument, "Can't resolve datatype: " + type_name);
        params.push_back({.name = !definition && program::is_default_parameter_name(*name) ? std::string() : *name, .type = *type, .storage = {}});
      }
    }
  }
  // hasVarArgs: what's between the last comma and the first bracket is "...", so `int f(...)`
  // with no comma has none.
  if (const auto last_comma = text.rfind(','); last_comma != std::string::npos && last_comma < close) {
    varargs = trimmed(std::string_view(text).substr(last_comma + 1, close - last_comma - 1)) == "...";
  }

  // setFunctionData, with what custom storage keeps (reconcileCustomStorage).
  if (edit.custom_storage) {
    std::vector<EditedVariable> old = edit.params;
    std::set<std::size_t> old_matched, new_matched;
    for (std::size_t i = 0; i < params.size(); ++i) {
      const std::string name = params[i].name.empty() ? "param_" + std::to_string(i + 1) : params[i].name;
      for (std::size_t j = 0; j < old.size(); ++j) {
        const std::string was = old[j].name.empty() ? "param_" + std::to_string(j + 1) : old[j].name;
        if (was == name && type_length(old[j].type) == type_length(params[i].type)) {
          old_matched.insert(j);
          new_matched.insert(i);
          params[i].storage = old[j].storage;
          break;
        }
      }
    }
    for (std::size_t i = 0; i < params.size() && i < old.size(); ++i) {
      if (old_matched.contains(i) || new_matched.contains(i)) break;
      if (type_length(old[i].type) != type_length(params[i].type)) break;
      params[i].storage = old[i].storage;
    }
  }
  edit.name = std::string(rest);
  if (!path.empty()) edit.new_namespace = std::move(path);
  // setParameterFormalDataType and adjustStorageSize.
  if (type_text(*result) != type_text(edit.result.type)) {
    edit.result.type = *result;
    VariableStorage& storage = edit.result.storage;
    const int size = type_length(*result);
    if (is_void(*result)) {
      storage = VariableStorage{.kind = VariableStorage::Kind::Void, .varnodes = {}};
    } else if (storage.kind == VariableStorage::Kind::Void) {
      storage = VariableStorage{};
    } else if (edit.custom_storage && size > 0 && size != storage.size() && storage.varnodes.size() == 1) {
      program::Varnode v = storage.varnodes.front();
      int wanted = size;
      if (const program::Register* reg = program_->registers().at(v.address.space, v.address.offset, v.size)) {
        const program::Register& base = program_->registers().all()[static_cast<std::size_t>(reg->base)];
        if (wanted > base.num_bytes) {
          v.address.offset = base.offset;
          wanted = base.num_bytes;
        } else if (base.big_endian) {
          v.address.offset = base.offset + static_cast<std::uint64_t>(base.num_bytes - wanted);
        }
      }
      v.size = wanted;
      storage.varnodes = {v};
    }
  }
  edit.params = std::move(params);
  edit.varargs = varargs;
  return {};
}

std::vector<const program::Function*> Editor::functions_overlapping(const program::AddressSet& set, const listing::ListingModel& model) {
  std::vector<const program::Function*> out;
  std::set<const program::Function*> seen;
  const auto& bodies = model.functions().bodies();
  for (const program::AddressSet::Range& r : set.ranges()) {
    auto it = bodies.upper_bound(r.first);
    if (it != bodies.begin() && std::prev(it)->second.first.space == r.first.space && r.first.offset <= std::prev(it)->second.last.offset) --it;
    for (; it != bodies.end() && it->first <= r.last; ++it) {
      if (seen.insert(it->second.function).second) out.push_back(it->second.function);
    }
  }
  return out;
}

Result<std::int64_t> Editor::create_function_at(Address entry, listing::ListingModel& model) {
  std::vector<Address> referring;
  return create_function_at(entry, model, referring);
}

namespace {

/// getFunctionBody, stopping at the functions there are now: those made earlier in the step too.
Result<program::AddressSet> body_from(Address from, listing::ListingModel& model, Editor& editor) {
  program::AddressSet start;
  start.add(from);
  if (!model.is_instruction(from)) return start;
  listing::ListingModel::FlowFilter filter;
  filter.computed_call = filter.conditional_call = filter.unconditional_call = filter.pointers = false;
  filter.into_functions = filter.data = false;
  filter.same_space = true;
  // What the step holds is read from the database: the first read that fails is the flow's error.
  std::optional<Error> failed;
  filter.is_function = [&](Address a) {
    auto here = editor.function_at(a);
    if (!here && !failed) failed = here.error();
    return here && here->has_value();
  };
  filter.next_symbol = [&](Address a) -> std::optional<Address> {
    auto next = editor.next_symbol_address(a);
    if (!next && !failed) failed = next.error();
    return next ? *next : std::nullopt;
  };
  program::AddressSet flow = model.flows_from(start, filter);
  if (failed) return std::unexpected(*failed);
  return flow;
}

}  // namespace

// subtractBodyFromExisting, over the functions and bodies as this step has them: one cut, or a
// thunk's function made, earlier in it shows.
Result<program::AddressSet> Editor::subtract_body(Address entry, program::AddressSet body, listing::ListingModel& model) {
  auto overlapping = functions_holding(body);
  if (!overlapping) return std::unexpected(overlapping.error());
  for (const std::int64_t id : *overlapping) {
    const Address other = entry_of(id);
    if (other == entry) continue;
    auto held = body_of(id);
    if (!held) return std::unexpected(held.error());
    program::AddressSet theirs;
    std::uint64_t size = 0;
    for (const auto& [first, last] : *held) {
      theirs.add(first, last);
      size += last.offset - first.offset + 1;
    }
    if (size == 1) {
      auto flow = body_from(other, model, *this);
      if (!flow) return std::unexpected(flow.error());
      theirs = std::move(*flow);
      if (theirs.contains(entry)) continue;
    }
    const Address end = other < entry ? body.last() : Address{other.space, other.offset - 1};
    program::AddressSet kept = theirs;
    kept.remove(entry, end);
    if (!(kept == theirs)) {
      Ranges ranges;
      for (const auto& r : kept.ranges()) ranges.emplace_back(r.first, r.last);
      if (set_function_body(id, ranges)) theirs = kept;
    }
    for (const auto& r : theirs.ranges()) body.remove(r.first, r.last);
  }
  return body;
}

Result<std::int64_t> Editor::create_function_at(Address entry, listing::ListingModel& model, std::vector<Address>& referring) {
  // CreateFunctionCmd.applyTo: an OverlappingFunctionException tries once more (sometimes a thunk
  // that's been resolved clears the way), with what the first try made (the thunked functions, a
  // body cut) still there. A thunk's own target is made the same way, so each level of a chain of
  // jumps has its second try.
  auto made = create_function_once(entry, model, referring);
  if (!made && is_overlapping_function(made.error())) made = create_function_once(entry, model, referring);
  return made;
}

Result<std::int64_t> Editor::create_function_once(Address entry, listing::ListingModel& model, std::vector<Address>& referring) {
  auto existing = function_at(entry);
  if (!existing) return std::unexpected(existing.error());
  if (existing->has_value()) return fail(Errc::InvalidArgument, "There's a function here already");
  auto flow = body_from(entry, model, *this);
  if (!flow) return std::unexpected(flow.error());
  auto subtracted = subtract_body(entry, std::move(*flow), model);
  if (!subtracted) return std::unexpected(subtracted.error());
  const program::AddressSet body = std::move(*subtracted);
  auto thunk = resolve_thunk(entry, &body, model, referring);
  if (!thunk) return std::unexpected(thunk.error());
  if (*thunk) return **thunk;
  for (const Address& at : referring) {
    if (body.contains(at)) return fail(Errc::InvalidArgument, "Failed to create function since its body contains referring thunk at " + program::ghidra_address_string(at));
  }
  // Named by what's there: a default name otherwise.
  std::string name;
  std::int64_t parent = 0;
  int source = default_source_;
  const program::Symbol* primary = model.primary_symbol(entry);
  if (primary != nullptr && primary->source != default_source_) {
    name = primary->stored_name;
    source = primary->source;
    const program::Symbol* outer = model.symbols().find(model.symbols().parent_namespace(*primary));
    if (outer == nullptr || outer->type != model.symbols().function_type) parent = model.symbols().parent_namespace(*primary);
  }
  Ranges ranges;
  for (const auto& r : body.ranges()) ranges.emplace_back(r.first, r.last);
  return create_function(entry, ranges, name, parent, source);
}

Result<std::optional<std::int64_t>> Editor::create_function_with_body(Address entry, const program::AddressSet& given, listing::ListingModel& model) {
  // CreateFunctionCmd.applyTo: an OverlappingFunctionException tries once more, from the body
  // given (origBody), with what the first try made still there.
  auto made = create_function_with_body_once(entry, given, model);
  if (!made && is_overlapping_function(made.error())) made = create_function_with_body_once(entry, given, model);
  return made;
}

Result<std::optional<std::int64_t>> Editor::create_function_with_body_once(Address entry, const program::AddressSet& given, listing::ListingModel& model) {
  // handleExistingFunction, as this step has it: one of more than an address stays as it is.
  auto existing = function_at(entry);
  if (!existing) return std::unexpected(existing.error());
  if (existing->has_value()) {
    auto held = body_of(**existing);
    if (!held) return std::unexpected(held.error());
    std::uint64_t size = 0;
    for (const auto& [first, last] : *held) size += last.offset - first.offset + 1;
    if (size > 1) return std::optional<std::int64_t>{};
    return fail(Errc::InvalidArgument, "Unable to create function at " + program::ghidra_address_string(entry));
  }
  program::AddressSet body = given;
  body.add(entry, entry);
  auto subtracted = subtract_body(entry, std::move(body), model);
  if (!subtracted) return std::unexpected(subtracted.error());
  body = std::move(*subtracted);
  // getCodeUnitAt: memory, and a unit that starts there.
  if (program_->block_at(entry) == nullptr) return fail(Errc::InvalidArgument, "Unable to create function at " + program::ghidra_address_string(entry));
  if (const auto unit = model.defined_unit(entry); unit && unit->first != entry) {
    return fail(Errc::InvalidArgument, "Unable to create function at " + program::ghidra_address_string(entry));
  }
  std::vector<Address> referring;
  auto thunk = resolve_thunk(entry, &body, model, referring);
  if (!thunk) return std::unexpected(thunk.error());
  if (*thunk) return std::optional<std::int64_t>{**thunk};
  // Named by what's there: a default name otherwise.
  std::string name;
  std::int64_t parent = 0;
  int source = default_source_;
  const program::Symbol* primary = model.primary_symbol(entry);
  if (primary != nullptr && primary->source != default_source_) {
    name = primary->stored_name;
    source = primary->source;
    const program::Symbol* outer = model.symbols().find(model.symbols().parent_namespace(*primary));
    if (outer == nullptr || outer->type != model.symbols().function_type) parent = model.symbols().parent_namespace(*primary);
  }
  Ranges ranges;
  for (const auto& r : body.ranges()) ranges.emplace_back(r.first, r.last);
  auto made = create_function(entry, ranges, name, parent, source);
  if (!made) return std::unexpected(made.error());
  return std::optional<std::int64_t>{*made};
}

Result<void> Editor::check_function_edit(const FunctionEdit& edit) {
  if (edit.name.empty()) return fail(Errc::InvalidArgument, "Missing function name");
  if (auto r = check_name(edit.name); !r) return fail(Errc::InvalidArgument, "Invalid function name: \"" + edit.name + "\"");
  if (!is_void(edit.result.type) && type_length(edit.result.type) <= 0) {
    return fail(Errc::InvalidArgument, "\"" + type_text(edit.result.type) + "\" is not allowed as a return type: Must be fixed size.");
  }
  const bool custom = edit.custom_storage;
  const auto fits = [&](const VariableStorage& storage, const TypeSpec& type) {
    return storage.kind == VariableStorage::Kind::Unassigned || (storage.size() > 0 && is_float(type)) || storage.size() >= type_length(type);
  };
  if (custom && !fits(edit.result.storage, edit.result.type)) {
    return fail(Errc::InvalidArgument, "Insufficient Return Storage (" + std::to_string(edit.result.storage.size()) + "-bytes) for datatype (" +
                                           std::to_string(type_length(edit.result.type)) + "-bytes)");
  }
  const auto name_of = [&](std::size_t i) { return edit.params[i].name.empty() ? "param_" + std::to_string(i + 1) : edit.params[i].name; };
  for (std::size_t i = 0; i < edit.params.size(); ++i) {
    const EditedVariable& p = edit.params[i];
    if (is_void(p.type)) return fail(Errc::InvalidArgument, "\"void\" is not allowed as a parameter datatype.");
    if (type_length(p.type) < 0) return fail(Errc::InvalidArgument, "\"" + type_text(p.type) + "\" is not allowed as a parameter datatype. Must be fixed size.");
    const std::string name = name_of(i);
    if (auto r = check_name(name); !r) return fail(Errc::InvalidArgument, "Invalid name for parameter " + std::to_string(i + 1) + ": " + name);
    for (std::size_t j = 0; j < edit.params.size(); ++j) {
      if (j != i && name_of(j) == name) return fail(Errc::InvalidArgument, "Duplicate parameter name: " + name);
    }
    if (custom && !fits(p.storage, p.type)) {
      return fail(Errc::InvalidArgument, "Insufficient storage (" + std::to_string(p.storage.size()) + "-bytes) for datatype (" + std::to_string(type_length(p.type)) +
                                             "-bytes) assigned to parameter " + std::to_string(i + 1));
    }
  }
  if (custom) {
    for (std::size_t i = 0; i < edit.params.size(); ++i) {
      for (std::size_t j = i + 1; j < edit.params.size(); ++j) {
        for (const program::Varnode& a : edit.params[i].storage.varnodes) {
          for (const program::Varnode& b : edit.params[j].storage.varnodes) {
            if (a.address.space == b.address.space && a.address.offset <= b.address.offset + static_cast<std::uint64_t>(b.size) - 1 &&
                b.address.offset <= a.address.offset + static_cast<std::uint64_t>(a.size) - 1) {
              return fail(Errc::InvalidArgument, "One or more parameter storage conflicts exist");
            }
          }
        }
      }
    }
  }
  return {};
}

Result<void> Editor::apply_function_edit(std::int64_t id, const FunctionEdit& edit) {
  if (auto r = check_function_edit(edit); !r) return r;
  auto now = function_edit(id);
  if (!now) return std::unexpected(now.error());
  if (edit.name != now->name) {
    if (auto r = rename_symbol(id, edit.name, user_source_); !r) return r;
  }
  std::int64_t parent = edit.parent;
  if (!edit.new_namespace.empty()) {
    parent = 0;
    for (const std::string& name : edit.new_namespace) {
      auto found = find_namespace(parent, name);
      if (!found) return std::unexpected(found.error());
      if (found->has_value()) {
        parent = **found;
      } else {
        auto made = create_namespace(parent, name, user_source_);
        if (!made) return std::unexpected(made.error());
        parent = *made;
      }
    }
  }
  if (parent != now->parent) {
    if (auto r = move_symbol(id, parent); !r) return r;
  }
  if (edit.is_inline != now->is_inline) {
    if (auto r = set_inline(id, edit.is_inline); !r) return r;
  }
  if (edit.noreturn != now->noreturn) {
    if (auto r = set_noreturn(id, edit.noreturn); !r) return r;
  }
  if (edit.call_fixup != now->call_fixup) {
    if (auto r = set_call_fixup(id, edit.call_fixup); !r) return r;
  }
  if (edit.varargs != now->varargs) {
    if (auto r = set_varargs(id, edit.varargs); !r) return r;
  }

  // hasParameterChanges says what the signature's source becomes.
  const auto same_type = [&](const TypeSpec& a, const TypeSpec& b) { return type_text(a) == type_text(b); };
  const auto same_storage = [](const VariableStorage& a, const VariableStorage& b) { return program::serialize_storage(a) == program::serialize_storage(b); };
  std::vector<const EditedVariable*> was, wanted;
  for (const EditedVariable& p : now->params) {
    if (!p.automatic) was.push_back(&p);
  }
  for (const EditedVariable& p : edit.params) {
    if (!p.automatic) wanted.push_back(&p);
  }
  const bool custom = edit.custom_storage;
  bool changed = !same_type(edit.result.type, now->result.type) || (custom && !same_storage(edit.result.storage, now->result.storage)) ||
                 was.size() != wanted.size();
  for (std::size_t i = 0; !changed && i < wanted.size(); ++i) {
    changed = !same_type(wanted[i]->type, was[i]->type) || (custom && !same_storage(wanted[i]->storage, was[i]->storage));
  }

  std::vector<NewVariable> params;
  for (std::size_t i = 0; i < wanted.size(); ++i) {
    const EditedVariable& p = *wanted[i];
    NewVariable v;
    v.name = p.name.empty() ? "param_" + std::to_string(i + 1) : p.name;
    v.type = p.type;
    if (custom) v.storage = p.storage;
    v.source = p.name.empty() ? default_source_ : user_source_;
    params.push_back(std::move(v));
  }
  NewVariable result;
  result.type = edit.result.type;
  if (custom) result.storage = edit.result.storage;
  result.source = default_source_;
  return update_function(id, edit.convention, result, std::move(params), custom ? FunctionUpdate::CustomStorage : FunctionUpdate::DynamicFormalParams, true,
                         changed ? user_source_ : analysis_source_);
}

}  // namespace geryon::edit
