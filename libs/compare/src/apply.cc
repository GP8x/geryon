#include "geryon/compare/apply.hh"

#include <array>
#include <map>
#include <set>
#include <string>
#include <utility>

#include "geryon/decomp/high.hh"
#include "geryon/decomp/markup.hh"
#include "geryon/decomp/specs.hh"
#include "geryon/edit/data_type.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/data.hh"
#include "geryon/program/data_types.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/symbols.hh"

namespace geryon::compare {

namespace {

using changeset::Item;
using changeset::Value;
using program::Address;

constexpr int kCall = 7;
constexpr std::array<std::string_view, 5> kCommentKinds{"EOL", "PRE", "POST", "PLATE", "REPEATABLE"};

Item item(std::string op, Value::Object fields, changeset::Source source, std::string rationale) {
  Item out;
  out.op = std::move(op);
  out.fields = std::move(fields);
  out.source = source;
  out.rationale = std::move(rationale);
  return out;
}

std::string function_name(const ApplySide& side) {
  if (side.function == nullptr || side.function->symbol == nullptr) return "the function";
  return side.model->symbols().name(*side.function->symbol);
}

std::string program_of(const ApplySide& side) { return side.name.empty() ? side.model->program().name() : side.name; }

void add_from(Value::Object& fields, const ApplySide& from) {
  if (!from.name.empty()) fields.emplace_back("from", Value::text(from.name));
}

const decomp::HighVariable* variable_of(const decomp::DecodedFunction& decoded, int varnode) {
  if (!decoded.tree || varnode < 0) return nullptr;
  const int high = decoded.tree->varnodes[static_cast<std::size_t>(varnode)].high;
  return high >= 0 ? &decoded.tree->variables[static_cast<std::size_t>(high)] : nullptr;
}

}  // namespace

Item apply_name(const ApplySide& to, const ApplySide& from) {
  Value::Object fields{{"entry", Value::text(to.function->entry.str())}, {"what", Value::text("name")}, {"other", Value::text(from.function->entry.str())}};
  add_from(fields, from);
  return item("function_apply", std::move(fields), changeset::Source::Imported, "Name of " + function_name(from) + " in " + program_of(from));
}

Item apply_signature(const ApplySide& to, const ApplySide& from, bool skeleton) {
  Value::Object fields{{"entry", Value::text(to.function->entry.str())},
                       {"what", Value::text(skeleton ? "signature" : "signature_types")},
                       {"other", Value::text(from.function->entry.str())}};
  add_from(fields, from);
  return item("function_apply", std::move(fields), changeset::Source::Imported,
              std::string(skeleton ? "Signature" : "Signature and data types") + " of " + function_name(from) + " in " + program_of(from));
}

std::optional<VariableRef> variable_at(const decomp::DecodedFunction& decoded, const decomp::CToken& token, const listing::ListingModel& model) {
  if (token.kind != decomp::CToken::Kind::Variable || !decoded.tree) return std::nullopt;
  constexpr int kPtrsub = 66;
  constexpr std::uint64_t kInternal = 0x40;  // HighSymbol.ID_BASE >> 56: an id the decompiler made
  const decomp::HighTree& tree = *decoded.tree;
  const auto global = [&](const decomp::HighVariable& v, Address at) {
    VariableRef out;
    out.global = at;
    out.type = v.type.get();
    // GlobalSymbolMap: populateSymbol of the program's symbol, else newSymbol's dynamic name.
    const program::SymbolTable& symbols = model.symbols();
    const program::Symbol* s = v.symbol == 0 || (v.symbol >> 56) == kInternal ? nullptr : symbols.find(static_cast<std::int64_t>(v.symbol));
    if (s != nullptr && s->type != symbols.label_type && s->type != symbols.function_type) s = nullptr;
    out.name = s != nullptr ? symbols.name(*s) : model.dynamic_name(at);
    out.function_shell = s != nullptr && s->type == symbols.function_type;
    if (s != nullptr) {
      // HighCodeSymbol(CodeSymbol): the type of CodeSymbol.getObject's data, the code unit there
      // (an instruction's none) or the primitive offcut into data; HighFunctionShellSymbol's none.
      std::int64_t type = 0;
      if (!out.function_shell && !model.is_instruction(at)) {
        const program::DefinedData* d = model.defined_data_containing(at);
        if (d != nullptr && d->address == at) {
          type = d->type;
        } else if (d != nullptr) {
          if (auto prim = model.primitive_path_at(at)) {
            if (auto unit = model.data_unit(prim->first, prim->second)) type = unit->type;
          }
        }
      }
      out.data_type = type == 0 ? "/undefined" : model.types().path(type);
    }
    return out;
  };
  // ClangVariableToken.getHighSymbol: the symbol of the use's variable, or what's declared.
  std::uint64_t id = token.symbol;
  if (token.varnode >= 0) {
    const int varnode = tree.varnode(token.varnode);
    const decomp::HighVariable* v = variable_of(decoded, varnode);
    if (v != nullptr && v->kind == decomp::HighVariable::Kind::Global) {
      const std::optional<Address> at = decomp::global_address(tree, *v);
      if (!at) return std::nullopt;
      return global(*v, *at);
    }
    if (v != nullptr && (v->kind == decomp::HighVariable::Kind::Local || v->kind == decomp::HighVariable::Kind::Param)) id = v->symbol;
  } else if (token.op >= 0) {
    // getSpacebaseReferenceAddress: a PTRSUB from the space's base, its offset the address; the
    // symbol the decompile maps there, if any (GlobalSymbolMap.getSymbol(addr)).
    const program::AddressSpace* data = model.program().default_data_space();
    if (const int i = tree.op(static_cast<std::uint32_t>(token.op)); i >= 0 && data != nullptr) {
      const decomp::HighOp& op = tree.ops[static_cast<std::size_t>(i)];
      if (op.code == kPtrsub && op.inputs.size() >= 2 && op.inputs[1] >= 0) {
        const decomp::HighVarnode& off = tree.varnodes[static_cast<std::size_t>(op.inputs[1])];
        if (off.space != nullptr && off.space->type == program::SpaceType::Constant) {
          const Address at{data, off.offset};
          if (const int v = decomp::global_variable_at(tree, at); v >= 0) return global(tree.variables[static_cast<std::size_t>(v)], at);
        }
      }
    }
    return std::nullopt;
  }
  if (id == 0) return std::nullopt;
  const decomp::HighSymbol* s = decoded.locals.find(id);
  if (s == nullptr) return std::nullopt;
  VariableRef out;
  out.symbol = id;
  out.name = s->name;
  out.type = &s->type;
  return out;
}

bool can_apply(const VariableRef& to, const VariableRef& from, VariableApply what) {
  if (what == VariableApply::Name) return to.is_global() == from.is_global();
  return from.type != nullptr || !from.data_type.empty();
}

Result<Item> apply_variable(const ApplySide& to, const ApplySide& from, const VariableRef& at, const VariableRef& other, VariableApply what) {
  if (!can_apply(at, other, what)) return fail(Errc::InvalidArgument, "a local's name goes to a local, a global's to a global");
  Value::Object fields{{"entry", Value::text(to.function->entry.str())}};
  if (at.is_global()) {
    fields.emplace_back("global", Value::text(at.global->str()));
  } else {
    fields.emplace_back("name", Value::text(at.name));
  }
  std::string rationale;
  if (what == VariableApply::Name) {
    fields.emplace_back("new_name", Value::text(other.name));
    rationale = at.name + " renamed " + other.name + ", as in " + function_name(from);
  } else {
    const program::Program& p = from.model->program();
    const std::string path = !other.data_type.empty() ? other.data_type : edit::high_type_path(p.profile(), from.model->types(), decomp::java_output(p), *other.type);
    fields.emplace_back("type", Value::text(path));
    add_from(fields, from);
    if (what == VariableApply::SkeletonType) fields.emplace_back("skeleton", Value::boolean(true));
    rationale = at.name + " typed " + path + (what == VariableApply::SkeletonType ? " (skeleton)" : "") + ", as in " + function_name(from);
  }
  return item("high_apply", std::move(fields), changeset::Source::Imported, std::move(rationale));
}

const program::Function* callee_at(const listing::ListingModel& model, const decomp::DecodedFunction& decoded, const decomp::CToken& token) {
  if (token.kind != decomp::CToken::Kind::FunctionName || token.op < 0 || !decoded.tree) return nullptr;
  const int op = decoded.tree->op(static_cast<std::uint32_t>(token.op));
  if (op < 0) return nullptr;
  const decomp::HighOp& call = decoded.tree->ops[static_cast<std::size_t>(op)];
  if (call.code != kCall || call.inputs.empty()) return nullptr;
  const decomp::HighVarnode& target = decoded.tree->varnodes[static_cast<std::size_t>(call.inputs.front())];
  const program::Function* f = model.function_at(Address{target.space, target.offset});
  if (f == nullptr || f->external) return nullptr;
  if (!f->thunked) return f;
  // getThunkedFunction(true): through every thunk.
  const program::Function& end = model.functions().resolved(*f);
  if (end.external) return nullptr;
  return &end;
}

std::vector<Item> apply_comments(const ApplySide& to, const ApplySide& from, const std::map<Address, Address>& from_to, const std::vector<int>& kinds, bool keep_existing) {
  std::vector<Item> out;
  for (const auto& [there, here] : from_to) {
    for (const int kind : kinds) {
      if (kind < 0 || kind >= static_cast<int>(kCommentKinds.size())) continue;
      const std::optional<std::string> theirs = from.model->comment_at(there, kind);
      if (!theirs || theirs->empty()) continue;
      const std::optional<std::string> ours = to.model->comment_at(here, kind);
      if (ours == theirs) continue;
      if (keep_existing && ours && !ours->empty()) continue;
      out.push_back(item("comment",
                         {{"address", Value::text(here.str())}, {"kind", Value::text(std::string(kCommentKinds[static_cast<std::size_t>(kind)]))}, {"text", Value::text(*theirs)}},
                         changeset::Source::Imported, std::string(kCommentKinds[static_cast<std::size_t>(kind)]) + " comment from " + there.str() + " in " + program_of(from)));
    }
  }
  return out;
}

std::vector<Item> apply_labels(const ApplySide& to, const ApplySide& from, const std::map<Address, Address>& from_to) {
  std::vector<Item> out;
  const program::SymbolTable& theirs = from.model->symbols();
  const program::SymbolTable& ours = to.model->symbols();
  const std::int64_t their_function = from.function->symbol != nullptr ? from.function->symbol->id : -1;
  const std::string our_path = to.function->symbol != nullptr ? ours.path(*to.function->symbol) : std::string();
  for (const auto& [there, here] : from_to) {
    std::set<std::string> present;
    for (const listing::ListingModel::StoredSymbol& s : to.model->symbols_at(here)) present.insert(s.name);
    for (const listing::ListingModel::StoredSymbol& s : from.model->symbols_at(there)) {
      if (s.function || s.name.empty()) continue;
      const program::Symbol* symbol = theirs.find(s.id);
      if (symbol == nullptr || symbol->source == theirs.default_source) continue;
      if (present.contains(s.name)) continue;
      // Its namespace: the function's, for one of the function's; else the same path here.
      const std::int64_t parent = theirs.parent_namespace(*symbol);
      std::string ns;
      if (parent == their_function) {
        ns = our_path;
      } else if (parent != 0) {
        if (const program::Symbol* p = theirs.find(parent)) ns = theirs.path(*p);
      }
      Value::Object fields{{"address", Value::text(here.str())}, {"name", Value::text(s.name)}};
      if (!ns.empty()) fields.emplace_back("namespace", Value::text(ns));
      out.push_back(item("create_label", std::move(fields), changeset::Source::Imported, "Label " + s.name + " from " + there.str() + " in " + program_of(from)));
      present.insert(s.name);
    }
  }
  return out;
}

std::vector<Item> apply_tags(const ApplySide& to, const ApplySide& from) {
  std::vector<Item> out;
  const std::set<std::string> ours(to.function->tags.begin(), to.function->tags.end());
  for (const std::string& tag : from.function->tags) {
    if (ours.contains(tag)) continue;
    out.push_back(item("function_tag", {{"entry", Value::text(to.function->entry.str())}, {"tag", Value::text(tag)}, {"on", Value::boolean(true)}},
                       changeset::Source::Imported, "Tag " + tag + " of " + function_name(from) + " in " + program_of(from)));
  }
  return out;
}

namespace {

/// A name Ghidra or the decompiler makes up for a variable: local_10, param_1, in_stack_8,
/// extraout_EAX, unaff_RBX, uVar1, puVar2 …
bool made_up_variable_name(std::string_view name) {
  for (const std::string_view prefix : {"local_", "param_", "in_", "extraout_", "unaff_", "stack0x", "Stack"}) {
    if (name.starts_with(prefix)) return true;
  }
  // A type's letters, "Var", a number.
  const auto at = name.find("Var");
  if (at == std::string_view::npos || at == 0 || at > 4 || at + 3 == name.size()) return false;
  for (const char c : name.substr(0, at)) {
    if (c < 'a' || c > 'z') return false;
  }
  for (const char c : name.substr(at + 3)) {
    if (c < '0' || c > '9') return false;
  }
  return true;
}

}  // namespace

std::vector<Item> apply_all_variables(const ApplySide& to, const ApplySide& from, const std::map<int, int>& from_to, bool skeleton, bool locked_only) {
  std::vector<Item> out;
  if (to.decoded == nullptr || from.decoded == nullptr || !to.decoded->tree || !from.decoded->tree) return out;
  // locked_only: each name given once, and none the function has already.
  std::set<std::string> named;
  if (locked_only) {
    for (const decomp::HighSymbol& h : to.decoded->locals.symbols) named.insert(h.name);
  }
  const program::Program& p = from.model->program();
  const bool java = decomp::java_output(p);
  std::set<std::uint64_t> done;
  for (const auto& [theirs, ours] : from_to) {
    const decomp::HighVariable* a = variable_of(*from.decoded, theirs);
    const decomp::HighVariable* b = variable_of(*to.decoded, ours);
    if (a == nullptr || b == nullptr || a->symbol == 0 || b->symbol == 0) continue;
    const bool local = [](const decomp::HighVariable& v) { return v.kind == decomp::HighVariable::Kind::Local || v.kind == decomp::HighVariable::Kind::Param; }(*a);
    if (!local || (b->kind != decomp::HighVariable::Kind::Local && b->kind != decomp::HighVariable::Kind::Param)) continue;
    if (!done.insert(b->symbol).second) continue;
    const decomp::HighSymbol* sa = from.decoded->locals.find(a->symbol);
    const decomp::HighSymbol* sb = to.decoded->locals.find(b->symbol);
    if (sa == nullptr || sb == nullptr) continue;
    const std::string their_type = edit::high_type_path(p.profile(), from.model->types(), java, sa->type);
    const std::string our_type = edit::high_type_path(to.model->program().profile(), to.model->types(), decomp::java_output(to.model->program()), sb->type);
    const bool rename = sa->name != sb->name && (!locked_only || (sa->name_lock && !made_up_variable_name(sa->name) && named.insert(sa->name).second));
    const bool retype = their_type != our_type && (!locked_only || sa->type_lock);
    if (!rename && !retype) continue;
    Value::Object fields{{"entry", Value::text(to.function->entry.str())}, {"name", Value::text(sb->name)}};
    // Where it's kept, as the database finds a local: what's applied before it may rename it.
    if (!sb->hash && sb->storage.kind == program::VariableStorage::Kind::Varnodes && !sb->storage.varnodes.empty()) {
      fields.emplace_back("storage", Value::text(program::serialize_storage(sb->storage)));
      if (sb->first_use) fields.emplace_back("first_use", Value::text(sb->first_use->str()));
    }
    if (rename) fields.emplace_back("new_name", Value::text(sa->name));
    if (retype) {
      fields.emplace_back("type", Value::text(their_type));
      add_from(fields, from);
      if (skeleton) fields.emplace_back("skeleton", Value::boolean(true));
    }
    out.push_back(item("high_apply", std::move(fields), changeset::Source::Imported, sb->name + " as " + sa->name + " " + their_type + ", as in " + function_name(from)));
  }
  return out;
}

}  // namespace geryon::compare
