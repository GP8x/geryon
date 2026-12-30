// Function headers and variables: FunctionSignatureFieldFactory, ThunkedFunctionFieldFactory,
// FunctionCallFixupFieldFactory, FunctionTagFieldFactory, FunctionRepeatableCommentFieldFactory,
// and the Variable* field factories.

#include <algorithm>
#include <cctype>
#include <climits>

#include "fields.hh"

#include <array>
#include <cstdio>
#include <limits>

namespace geryon::listing {

namespace {

using program::Address;
using program::Function;
using program::Variable;

/// Java int arithmetic for first-use offsets: negative offsets sort after the rest.
int shifted(int v) {
  if (v >= 0) return v;
  return static_cast<int>(static_cast<std::uint32_t>(INT_MAX) - static_cast<std::uint32_t>(v));
}

}  // namespace

// --- FunctionSignatureFieldFactory -----------------------------------------------------------

bool function_signature_field(Context& c, const Proxy& p, Field& f) {
  if (p.kind != Proxy::Kind::Function || p.function == nullptr) return false;
  const Function& fn = *p.function;
  const Function& g = c.functions->resolved(fn);
  Element e;
  const auto add = [&](std::string s, Style st) { e.runs.push_back({std::move(s), st}); };
  if (g.is_inline()) add("inline ", Style::FunctionModifier);
  if (fn.thunked) add("thunk ", Style::FunctionModifier);
  if (g.noreturn()) add("noreturn ", Style::FunctionModifier);
  const Variable ret = c.functions->return_value(fn);
  add(c.simplify(program::var_type_display(*c.types, ret.type)) + " ", Style::FunctionReturnType);
  // getCallingConventionName, with "default" as the default convention's own name.
  std::string cc = c.functions->convention_name(fn);
  if (cc == "default") cc = c.functions->default_convention_name();
  if (cc != "unknown" && !cc.empty()) add(cc + " ", Style::FunctionModifier);
  const bool scope = c.config.options.boolean("Function Signature Field.Display Namespace", false);
  add(c.simplify(scope ? c.symbols->shown_path(*fn.symbol) : c.symbols->shown_name(*fn.symbol)), Style::FunctionName);
  e.runs.back().mark = c.symbols->provenance(*fn.symbol);
  add("(", Style::Separator);
  const std::vector<Variable> params = c.functions->parameters(fn);
  for (std::size_t i = 0; i < params.size(); ++i) {
    const Style st = params[i].symbol == 0 ? Style::ParamAuto : Style::Variable;
    add(c.simplify(program::var_type_display(*c.types, params[i].type) + " "), st);
    add(params[i].name, st);
    if (i + 1 < params.size()) add(", ", Style::Separator);
  }
  if (g.varargs()) {
    if (!params.empty()) add(", ", Style::Separator);
    add("...", Style::Variable);
  } else if (params.empty() && g.signature_source() != c.symbols->default_source) {
    add("void", Style::Variable);
  }
  add(")", Style::Separator);
  f.elements.push_back(std::move(e));
  return true;
}

bool thunked_function_field(Context& c, const Proxy& p, Field& f) {
  if (p.kind != Proxy::Kind::Function || p.function == nullptr || !p.function->thunked) return false;
  const Function* target = c.functions->find(*p.function->thunked);
  if (target == nullptr || target->symbol == nullptr) return false;
  Element e;
  e.runs.push_back({"Thunked-Function: ", Style::Separator});
  e.runs.push_back({c.simplify(c.symbols->shown_path(*target->symbol)),
                    target->external ? Style::LabelExternal : Style::FunctionName});
  f.elements.push_back(std::move(e));
  return true;
}

bool call_fixup_field(Context& c, const Proxy& p, Field& f) {
  if (p.kind != Proxy::Kind::Function || p.function == nullptr) return false;
  const Function& g = c.functions->resolved(*p.function);
  if (!g.call_fixup) return false;
  Element e;
  e.runs.push_back({"Call-Fixup: ", Style::Separator});
  e.runs.push_back({*g.call_fixup, Style::FunctionCallFixup});
  f.elements.push_back(std::move(e));
  return true;
}

bool function_purge_field(Context& c, const Proxy& p, Field& f) {
  if (p.kind != Proxy::Kind::Function || p.function == nullptr) return false;
  // Function.UNKNOWN_STACK_DEPTH_CHANGE and INVALID_STACK_DEPTH_CHANGE.
  constexpr int kUnknown = std::numeric_limits<int>::max(), kInvalid = kUnknown - 1;
  const int depth = c.functions->resolved(*p.function).purge;
  std::string text = "UNK";
  if (depth == kInvalid) {
    text = "INV";
  } else if (depth != kUnknown) {
    char buf[16];
    std::snprintf(buf, sizeof buf, "%s%x", depth < 0 ? "-" : "", static_cast<unsigned>(depth < 0 ? -depth : depth));
    text = buf;
  }
  f.elements.emplace_back(std::move(text), Style::FunctionPurge);
  return true;
}

bool signature_source_field(Context& c, const Proxy& p, Field& f) {
  if (p.kind != Proxy::Kind::Function || p.function == nullptr) return false;
  // SourceType by its storage id.
  constexpr std::array<std::string_view, 5> kNames = {"ANALYSIS", "USER_DEFINED", "DEFAULT", "IMPORTED", "AI"};
  const int source = c.functions->resolved(*p.function).signature_source();
  const std::string name = static_cast<std::size_t>(source) < kNames.size() ? std::string(kNames[static_cast<std::size_t>(source)]) : std::string("DEFAULT");
  f.elements.emplace_back("<" + name + ">", Style::SignatureSource);
  return true;
}

bool assigned_variable_field(Context& c, const Proxy& p, Field& f) {
  if (p.kind != Proxy::Kind::CodeUnit && p.kind != Proxy::Kind::OpenData) return false;
  if (p.cu == nullptr) return false;
  const program::Function* fn = c.function_containing(p.cu->address);
  if (fn == nullptr) return false;
  const auto first = static_cast<std::int64_t>(p.cu->address.offset) - static_cast<std::int64_t>(fn->entry.offset);
  const std::int64_t last = first + p.cu->length - 1;
  for (const program::Variable& v : c.functions->local_variables(*fn)) {
    if (v.first_use == 0 || v.first_use < first || v.first_use > last) continue;
    f.elements.emplace_back("assign " + program::storage_string(v.storage, c.program->registers()) + " = " + v.name, Style::VariableAssigned);
  }
  f.flow = Field::Flow::Lines;
  return !f.elements.empty();
}

bool function_tags_field(Context&, const Proxy& p, Field& f) {
  if (p.kind != Proxy::Kind::Function || p.function == nullptr || p.function->tags.empty()) return false;
  // createFunctionTagElements: "Tags: " and the names, comma-separated.
  Element e;
  e.runs.push_back({"Tags: ", Style::Separator});
  for (std::size_t i = 0; i < p.function->tags.size(); ++i) {
    if (i) e.runs.push_back({", ", Style::Separator});
    e.runs.push_back({p.function->tags[i], Style::FunctionTag});
  }
  f.elements.push_back(std::move(e));
  return true;
}

bool function_repeatable_comment_field(Context& c, const Proxy& p, Field& f) {
  if (p.kind != Proxy::Kind::Function || p.function == nullptr) return false;
  for (const std::string& line : c.comment_lines(p.function->entry, Context::Repeatable)) {
    f.elements.push_back(comment_element(c, line, Style::CommentRepeatable));
  }
  if (f.elements.empty()) return false;
  f.flow = Field::Flow::Lines;
  return true;
}

// --- RegisterFieldFactory and RegisterTransitionFieldFactory ---------------------------------

namespace {

/// getValue(register, address, false): the value when every bit is set.
std::optional<std::string> register_value(const Context& c, const program::Register& r, Address a) {
  auto v = c.registers->value(r, a);
  if (!v || !v->has_value()) return std::nullopt;
  return v->unsigned_hex();
}

/// Drops registers whose parent register is listed too.
void drop_children(const Context& c, std::vector<const program::Register*>& regs) {
  if (regs.size() <= 1) return;
  const auto& all = c.program->registers().all();
  std::vector<const program::Register*> out;
  for (const program::Register* r : regs) {
    const program::Register* parent = r->parent >= 0 ? &all[static_cast<std::size_t>(r->parent)] : nullptr;
    if (parent == nullptr || std::ranges::find(regs, parent) == regs.end()) out.push_back(r);
  }
  regs = std::move(out);
}

}  // namespace

bool register_field(Context& c, const Proxy& p, Field& f) {
  if (p.kind != Proxy::Kind::Function || p.function == nullptr) return false;
  const Options& o = c.config.options;
  const bool hidden = o.boolean("Register Field.Display Hidden Registers", false);
  const bool defaults = o.boolean("Register Field.Display Default Register Values", false);
  const Address entry = p.function->entry;
  std::vector<const program::Register*> set;
  for (const program::Register* r : c.registers->with_values()) {
    if (r->hidden && !hidden) continue;
    auto v = defaults ? c.registers->value(*r, entry) : c.registers->stored(*r, entry);
    if (v && v->has_value()) set.push_back(r);
  }
  drop_children(c, set);
  if (set.empty()) return false;
  std::ranges::stable_sort(set, [](const program::Register* x, const program::Register* y) {
    // String.compareToIgnoreCase.
    const auto& a = x->name;
    const auto& b = y->name;
    for (std::size_t i = 0; i < std::min(a.size(), b.size()); ++i) {
      const int ca = std::tolower(static_cast<unsigned char>(std::toupper(static_cast<unsigned char>(a[i]))));
      const int cb = std::tolower(static_cast<unsigned char>(std::toupper(static_cast<unsigned char>(b[i]))));
      if (ca != cb) return ca < cb;
    }
    return a.size() < b.size();
  });
  for (const program::Register* r : set) {
    f.elements.emplace_back("assume " + r->name + " = 0x" + register_value(c, *r, entry).value_or("0"), Style::RegisterValue);
  }
  f.flow = Field::Flow::Lines;
  return true;
}

bool register_transition_field(Context& c, const Proxy& p, Field& f) {
  if (p.cu == nullptr || (p.kind != Proxy::Kind::CodeUnit && p.kind != Proxy::Kind::OpenData)) return false;
  const Address cur = p.cu->address;
  std::optional<std::string> depth;
  if (auto it = c.stack_depth_changes.find(cur); it != c.stack_depth_changes.end()) {
    const auto v = static_cast<std::int32_t>(it->second);
    depth = std::string("StackDepth = StackDepth ") + (v > 0 ? "+ " : "- ") + std::to_string(v < 0 ? -static_cast<std::int64_t>(v) : v);
  }
  std::vector<const program::Register*> changed;
  if (c.function_at_address(cur) == nullptr) {  // a function's header shows its registers
    const bool context_regs = c.config.options.boolean("Register Field.Display Hidden Registers", false);
    const std::optional<CodeUnit> prev = c.unit_before(cur);
    for (const program::Register* r : c.registers->with_values()) {
      const auto now = register_value(c, *r, cur);
      const auto before = prev ? register_value(c, *r, prev->address) : std::nullopt;
      if (now == before) continue;
      if (r->context && !context_regs) continue;
      changed.push_back(r);
    }
    drop_children(c, changed);
  }
  if (changed.empty() && !depth) return false;
  for (const program::Register* r : changed) {
    // getValueString: the value, marked when it's the default.
    std::string text = "assume " + r->name + " = ";
    if (auto v = register_value(c, *r, cur)) {
      text += "0x" + *v;
      auto d = c.registers->default_value(*r, cur);
      if (d && d->has_value() && d->unsigned_hex() == *v) text += "  (Default)";
    } else {
      text += "<UNKNOWN>";
    }
    f.elements.emplace_back(std::move(text), Style::RegisterValue);
  }
  if (depth) f.elements.emplace_back(*depth, Style::RegisterValue);
  f.flow = Field::Flow::Lines;
  return true;
}

// StackDepthFieldFactory.
bool stack_depth_field(Context& c, const Proxy& p, Field& f) {
  if (p.cu == nullptr || p.kind != Proxy::Kind::CodeUnit || !p.cu->is_instruction() || !c.stack_depths) return false;
  const program::Function* function = c.function_containing(p.cu->address);
  if (function == nullptr) return false;
  if (c.stack_depth_entry != function->entry) {
    c.stack_depth_values = c.stack_depths(*function);
    c.stack_depth_entry = function->entry;
  }
  // Hex, with a stack that's gone down shown bare and up with a minus, padded to three.
  std::string text = "- ? -";
  const auto in = c.instructions->get(*p.cu->stored);
  if (in && in->in_delay_slot) {
    text.clear();  // what it changes is on the instruction it's the slot of
  } else if (const auto it = c.stack_depth_values.find(p.cu->address); it != c.stack_depth_values.end()) {
    const int depth = it->second;
    char hex[16];
    std::snprintf(hex, sizeof hex, "%x", static_cast<unsigned>(depth > 0 ? depth : -depth));
    text = (depth > 0 ? "-" : "") + std::string(hex);
    if (text.size() < 3) text.insert(0, 3 - text.size(), depth < 0 ? '0' : ' ');
  }
  Style style = Style::RegisterValue;
  if (const auto change = c.stack_depth_changes.find(p.cu->address); change != c.stack_depth_changes.end()) {
    char hex[24];
    std::snprintf(hex, sizeof hex, "%llx", static_cast<unsigned long long>(change->second < 0 ? -change->second : change->second));
    text += (c.program->stack_grows_negative() ? " - " : " + ") + std::string(change->second < 0 ? "-" : "") + hex;
    style = Style::BadReference;
  }
  f.elements.emplace_back(std::move(text), style);
  return true;
}

// --- Variables -------------------------------------------------------------------------------

namespace {

bool is_variable(const Proxy& p) { return p.kind == Proxy::Kind::Variable && p.variable != nullptr; }

Style variable_style(const Proxy& p) {
  if (p.is_return) return Style::Variable;
  if (p.variable->symbol == 0) return Style::ParamAuto;
  return Style::Variable;
}

/// ReferenceDBManager.getReferencesTo(Variable): the function's data references (and
/// indirect flows) to the variable's storage, within the variable's scope. A thunk's
/// variables are its thunked function's, and so are their references.
std::vector<const program::Reference*> variable_refs(Context& c, const Function& thunk, const Variable& v) {
  const Function& fn = c.functions->resolved(thunk);
  std::vector<const program::Reference*> out;
  if (v.storage.kind != program::VariableStorage::Kind::Varnodes) return out;
  // VariableReferences: the references from the function's body by destination.
  std::map<Address, std::vector<const program::Reference*>> refs;
  for (const auto& [first, last] : fn.body) {
    for (auto it = c.refs->from().lower_bound(first); it != c.refs->from().end() && it->first.space == first.space &&
                                                     it->first.offset <= last.offset;
         ++it) {
      for (const program::Reference& r : it->second) {
        const RefKind k = c.kind(r.type);
        if (k.flow() && !k.indirect) continue;
        refs[r.to].push_back(&r);
      }
    }
  }
  // findVariableScope: from the (unshifted) first use on. Its search for the next variable
  // at the same storage never matches (symbols aren't Variables), so nothing ends a scope.
  const int first_use = v.first_use;
  const int out_of_scope = INT_MAX;
  for (const program::Varnode& vn : v.storage.varnodes) {
    const Address lo = vn.address;
    const Address hi{vn.address.space, vn.address.offset + static_cast<std::uint64_t>(std::max(vn.size, 1)) - 1};
    for (auto it = refs.lower_bound(lo); it != refs.end(); ++it) {
      if (hi < it->first) break;
      for (const program::Reference* r : it->second) {
        int at = static_cast<int>(r->from.offset - fn.entry.offset);
        at = shifted(at);
        if (at >= first_use && at < out_of_scope) out.push_back(r);
      }
    }
  }
  return out;
}

}  // namespace

bool variable_type_field(Context& c, const Proxy& p, Field& f) {
  if (!is_variable(p)) return false;
  // A parameter shows its formal type, a local its data type; both by name.
  f.elements.emplace_back(c.simplify(program::var_type_name(*c.types, p.variable->type)), variable_style(p));
  return true;
}

bool variable_location_field(Context& c, const Proxy& p, Field& f) {
  if (!is_variable(p)) return false;
  f.elements.emplace_back(program::storage_string(p.variable->storage, c.program->registers()), variable_style(p));
  return true;
}

bool variable_name_field(Context&, const Proxy& p, Field& f) {
  if (!is_variable(p)) return false;
  f.elements.emplace_back(p.is_return ? std::string("<RETURN>") : p.variable->name, variable_style(p));
  return true;
}

bool variable_comment_field(Context& c, const Proxy& p, Field& f) {
  if (!is_variable(p) || p.variable->symbol == 0) return false;
  const program::Symbol* s = c.symbols->find(p.variable->symbol);
  if (s == nullptr || !s->comment) return false;
  for (std::string& line : split_lines(*s->comment)) f.elements.emplace_back(std::move(line), variable_style(p));
  if (f.elements.empty()) return false;
  f.flow = Field::Flow::Lines;
  return true;
}

bool variable_xref_header_field(Context& c, const Proxy& p, Field& f) {
  if (!is_variable(p) || p.function == nullptr) return false;
  const Variable& v = *p.variable;
  if (v.storage.kind != program::VariableStorage::Kind::Varnodes || v.storage.varnodes.empty()) return false;
  const Address first = v.storage.varnodes.front().address;
  int direct = 0, offcut = 0;
  for (const program::Reference* r : variable_refs(c, *p.function, v)) ++(r->to == first ? direct : offcut);
  if (direct == 0 && offcut == 0) return false;
  f.elements.emplace_back(offcut > 0 ? "XREF[" + std::to_string(direct) + "," + std::to_string(offcut) + "]:"
                                     : "XREF[" + std::to_string(direct) + "]:",
                          Style::XrefHeader);
  return true;
}

bool variable_xref_field(Context& c, const Proxy& p, Field& f) {
  if (!is_variable(p) || p.function == nullptr) return false;
  const Variable& v = *p.variable;
  if (v.storage.kind != program::VariableStorage::Kind::Varnodes || v.storage.varnodes.empty()) return false;
  const Options& o = c.config.options;
  const int max = o.integer("XREFs Field.Maximum Number of XREFs to Display", 20);
  const std::string delim = o.text("XREFs Field.Delimiter", ", ");
  const bool show_type = o.boolean("XREFs Field.Display Reference Type", true);
  // getVariableRefs: those to the first storage address, then the rest.
  const Address first = v.storage.varnodes.front().address;
  const std::vector<const program::Reference*> all = variable_refs(c, *p.function, v);
  if (all.empty()) return false;
  std::vector<const program::Reference*> direct, offcut;
  int taken = 0;
  for (const program::Reference* r : all) {
    if (taken++ >= max) break;
    (r->to == first ? direct : offcut).push_back(r);
  }
  const int total = static_cast<int>(direct.size() + offcut.size());
  const bool too_many = static_cast<int>(all.size()) > max;
  const int n = too_many ? max : total;
  const auto element = [&](const program::Reference& r, bool is_offcut, bool last) {
    std::optional<std::uint32_t> seg;
    if (r.from.space->segmented) {
      if (const program::MemoryBlock* b = c.block_at(r.from)) seg = b->segment;
    }
    Element e;
    e.runs.push_back({program::ghidra_address_string(r.from, seg, true), is_offcut ? Style::XrefOffcut : Style::Xref, r.from});
    if (show_type) {
      const RefKind k = c.kind(r.type);
      if (k.read && k.write) {
        e.runs.push_back({"(R", Style::XrefRead});
        e.runs.push_back({"W)", Style::XrefWrite});
      } else {
        std::string t;
        if (k.data) {
          t = k.read || k.indirect ? "(R)" : k.write ? "(W)" : "(*)";
        } else if (k.call) {
          t = "(c)";
        } else if (k.jump) {
          t = "(j)";
        }
        const Style st = k.read || k.indirect ? Style::XrefRead : k.write ? Style::XrefWrite : Style::XrefOther;
        if (!t.empty()) e.runs.push_back({std::move(t), st});
      }
    }
    e.runs.push_back({last ? std::string(delim.size(), ' ') : delim, Style::Default});
    f.elements.push_back(std::move(e));
  };
  int count = 0;
  for (std::size_t i = 0; i < direct.size() && count < n; ++i, ++count) element(*direct[i], false, count == total - 1);
  for (std::size_t i = 0; i < offcut.size() && count < n; ++i, ++count) element(*offcut[i], true, count == total - 1);
  if (too_many && !f.elements.empty()) f.elements.back() = Element("[more]", Style::Xref);
  if (f.elements.empty()) return false;
  f.flow = Field::Flow::Packed;
  f.max_lines = max;
  return true;
}

}  // namespace geryon::listing
