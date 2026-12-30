// The evidence view's engine.

#include "geryon/edit/evidence.hh"

#include <algorithm>
#include <deque>
#include <functional>
#include <map>

#include "geryon/decomp/high.hh"
#include "geryon/decomp/markup.hh"
#include "geryon/edit/auto_structure.hh"
#include "geryon/edit/editor.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/data.hh"
#include "geryon/program/data_types.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/instructions.hh"
#include "geryon/program/references.hh"
#include "structure_trace.hh"

namespace geryon::edit {

using decomp::DecodedFunction;
using decomp::HighOp;
using decomp::HighTree;
using decomp::HighVarnode;
using program::DataTypeManager;
using program::DataTypeRecord;
using program::TypeKind;

namespace {

// PcodeOp's opcodes this reads besides the walk's.
constexpr int kBranchind = 6, kReturn = 10, kIntEqual = 11, kIntLessEqual = 16, kIntXor = 26, kIntAnd = 27, kIntOr = 28;

/// The types `id` names directly: what it's built on (getParents' other side).
void children(const DataTypeManager& types, const DataTypeRecord& t, const std::function<void(std::int64_t, bool)>& each) {
  switch (t.kind) {
    case TypeKind::Pointer: each(t.target, false); break;
    case TypeKind::Array:
    case TypeKind::Typedef: each(t.target, true); break;
    case TypeKind::Composite:
      for (const program::TypeComponent& c : t.components) {
        each(c.type, true);
        if (const auto bits = types.bitfield(c.type); bits && bits->base) each(*bits->base, true);
      }
      break;
    case TypeKind::FunctionDef:
      each(t.target, false);
      for (const program::TypeParameter& p : t.params) each(p.type, false);
      break;
    default: break;
  }
}

/// getBaseDataType: arrays and pointers taken off (not typedefs).
bool var_uses(const DataTypeManager& types, const program::VarType& v, const TypeLineage& lineage) {
  if (v.kind == program::VarType::Kind::Pointer) return v.target != nullptr && var_uses(types, *v.target, lineage);
  if (v.kind != program::VarType::Kind::Stored) return false;
  if (lineage.contains(v.id)) return true;
  std::int64_t id = v.id;
  for (int guard = 0; guard < 64; ++guard) {
    const DataTypeRecord* r = types.find(id);
    if (r == nullptr || (r->kind != TypeKind::Pointer && r->kind != TypeKind::Array) || r->target < 0) break;
    id = r->target;
  }
  return lineage.contains(id);
}

/// What a pointer type points to, through typedefs of it: the stored type, or none.
std::optional<std::int64_t> pointee(const DataTypeManager& types, const TypeSpec& t) {
  if (t.kind == TypeSpec::Kind::Pointer) {
    if (t.target == nullptr || t.target->kind != TypeSpec::Kind::Stored || t.target->id == 0) return std::nullopt;
    return t.target->id;
  }
  if (t.kind != TypeSpec::Kind::Stored || t.id == 0) return std::nullopt;
  const DataTypeRecord* r = types.find(types.typedef_base(t.id));
  if (r == nullptr || r->kind != TypeKind::Pointer || r->target <= 0) return std::nullopt;
  return r->target;
}

/// The coarse kind a conflict compares: integer, float or pointer (0 for any other).
enum class Coarse { None, Integer, Float, Pointer };
Coarse coarse(int metatype) {
  switch (metatype) {
    case program::kMetaInt:
    case program::kMetaUint:
    case program::kMetaBool: return Coarse::Integer;
    case program::kMetaFloat: return Coarse::Float;
    case program::kMetaPtr: return Coarse::Pointer;
    default: return Coarse::None;
  }
}
Coarse coarse(const DataTypeManager& types, const TypeSpec& t) {
  switch (t.kind) {
    case TypeSpec::Kind::Pointer: return Coarse::Pointer;
    case TypeSpec::Kind::Builtin: return t.builtin != nullptr ? coarse(t.builtin->metatype) : Coarse::None;
    case TypeSpec::Kind::Stored: return t.id == 0 ? Coarse::None : coarse(types.metatype(t.id));
    default: return Coarse::None;
  }
}

std::string type_name(Editor& ed, const TypeSpec& t) { return ed.type_text(t); }

/// Records what a function's decompile says of the type.
class Finder : public trace::WalkHooks {
 public:
  Finder(Editor& ed, const program::FunctionManager& functions, const DecodedFunction& high, program::Address entry, const TypeLineage& lineage,
         const EvidenceOptions& options, FunctionEvidence& out)
      : types_(ed), ed_(ed), functions_(functions), high_(high), tree_(*high.tree), entry_(entry), lineage_(lineage), options_(options), out_(out) {}

  /// From a variable pointing to `container`, `depth` calls down.
  void trace(int representative, const std::vector<int>& instances, std::int64_t container, int depth, std::string via) {
    container_ = container;
    depth_ = depth;
    via_ = std::move(via);
    limit_ = std::max(0, ed_.types().length(container)) + options_.cut_off;
    trace::walk(types_, tree_, representative, instances, 0, *this);
  }

  /// Every variable that's a pointer to a container of the type.
  void trace_pointers() {
    for (std::size_t i = 0; i < tree_.variables.size(); ++i) {
      const decomp::HighVariable& v = tree_.variables[i];
      if (v.type == nullptr || v.instances.empty()) continue;
      const auto target = pointee(ed_.types(), ed_.type_from_high(*v.type));
      if (!target || !lineage_.containers.contains(*target)) continue;
      std::string name;
      if (v.symbol != 0) {
        if (const decomp::HighSymbol* s = high_.locals.find(v.symbol)) name = s->name;
      }
      trace(v.representative, v.instances, *target, 0, std::move(name));
    }
  }

  /// The members of the type the decompiler printed (ClangFieldToken), where the trace didn't
  /// reach them: a variable of the type itself, or a pointer it doesn't follow.
  void read_tokens() {
    const DataTypeManager& types = ed_.types();
    const DataTypeRecord* type = types.find(lineage_.type);
    if (type == nullptr || type->kind != TypeKind::Composite) return;
    for (std::size_t li = 0; li < high_.lines.size(); ++li) {
      const std::vector<decomp::CToken>& tokens = high_.lines[li].tokens;
      for (std::size_t ti = 0; ti < tokens.size(); ++ti) {
        const decomp::CToken& t = tokens[ti];
        if (t.kind != decomp::CToken::Kind::Field) continue;
        // The member's holder as the decompiler names it: the type, or a typedef of it.
        const DataTypeRecord* holder = types.find(static_cast<std::int64_t>(t.type));
        if (holder == nullptr ? t.type_name != type->name : types.typedef_base(holder->id) != type->id) continue;
        const int at = tree_.op(static_cast<std::uint32_t>(t.op));
        if (at < 0) continue;
        const std::int64_t offset = type->is_union ? 0 : t.offset;
        const int member = type->is_union ? static_cast<int>(t.offset) : -1;
        const HighOp& op = tree_.ops[static_cast<std::size_t>(at)];
        if (op.code == trace::kPtrsub) {
          // Its address used: what reads or writes through it, if anything.
          int access = -1;
          TypeAccess::Kind kind = TypeAccess::Kind::Reference;
          std::deque<int> todo{op.output};
          std::set<int> seen;
          while (!todo.empty() && access < 0) {
            const int vn = todo.front();
            todo.pop_front();
            if (vn < 0 || !seen.insert(vn).second || seen.size() > 16) continue;
            for (const int r : tree_.varnodes[static_cast<std::size_t>(vn)].reads) {
              const HighOp& next = tree_.ops[static_cast<std::size_t>(r)];
              if (next.code == trace::kLoad && trace::slot(next, vn) == 1) {
                access = r;
                kind = TypeAccess::Kind::Read;
                break;
              }
              if (next.code == trace::kStore && trace::slot(next, vn) == 1) {
                access = r;
                kind = TypeAccess::Kind::Write;
                break;
              }
              if (next.code == trace::kCast || next.code == trace::kCopy || next.code == trace::kPtradd || next.code == trace::kPtrsub ||
                  next.code == trace::kIntAdd) {
                todo.push_back(next.output);
              }
            }
          }
          const HighOp& used = access >= 0 ? tree_.ops[static_cast<std::size_t>(access)] : op;
          if (seen_ops_.contains(used.uniq)) {
            if (member >= 0) {
              for (TypeAccess& a : out_.accesses) {
                if (a.op == used.uniq && a.function == entry_ && a.member < 0) a.member = member;
              }
            }
            // The same op printed again on another line (the decompiler repeats an expression):
            // that line is a place it's used too.
            bool here = false;
            for (const TypeAccess& a : out_.accesses) here = here || (a.op == used.uniq && a.line == static_cast<int>(li));
            if (here) continue;
            std::optional<TypeAccess> again;
            for (const TypeAccess& a : out_.accesses) {
              if (a.op == used.uniq) {
                again = a;
                break;
              }
            }
            if (again) {
              out_.accesses.push_back(std::move(*again));
              on_line(static_cast<int>(li));
            }
            continue;
          }
          std::optional<TypeSpec> dt;
          int size = 0;
          if (kind == TypeAccess::Kind::Read) {
            dt = trace::trace_forward(types_, tree_, used.output);
            size = tree_.varnodes[static_cast<std::size_t>(used.output)].size;
          } else if (kind == TypeAccess::Kind::Write && used.inputs.size() >= 3) {
            dt = trace::trace_backward(types_, tree_, used.inputs[2]);
            size = tree_.varnodes[static_cast<std::size_t>(used.inputs[2])].size;
          }
          keep(kind, offset, used, size, dt, member, true, via_of(tokens, ti));
          on_line(static_cast<int>(li));
          continue;
        }
        // A member of a variable of the type itself: written if the op writes the variable the
        // token is a member of (the token before it), else read.
        int variable = -1;
        int depth = 0;  // an index between them: `a[0].b`
        for (std::size_t back = ti; back-- > 0;) {
          const decomp::CToken& b = tokens[back];
          if (b.text == "]") ++depth;
          if (b.text == "[") --depth;
          if (depth > 0 || b.text == "[") continue;
          if (b.kind == decomp::CToken::Kind::Variable) {
            variable = tree_.varnode(b.varnode);
            break;
          }
          if (b.kind != decomp::CToken::Kind::Syntax && b.kind != decomp::CToken::Kind::Op) break;
        }
        // Where in the type the piece of the variable is, if it's a piece of one (`s.name[3]`).
        std::int64_t place = offset;
        if (variable >= 0 && !type->is_union) {
          const int h = tree_.varnodes[static_cast<std::size_t>(variable)].high;
          const decomp::HighVariable* hv = h >= 0 ? &tree_.variables[static_cast<std::size_t>(h)] : nullptr;
          const decomp::HighSymbol* symbol = hv != nullptr && hv->offset >= 0 ? high_.locals.find(hv->symbol) : nullptr;
          if (symbol != nullptr) {
            const TypeSpec declared = ed_.type_from_high(symbol->type);
            if (declared.kind == TypeSpec::Kind::Stored) {
              if (const auto in = offset_in_type(types, declared.id, type->id, hv->offset); in && *in >= offset) place = *in;
            }
          }
        }
        // One op can read several members of it (`b.a + b.d`): each is an access.
        if (seen_ops_.contains(op.uniq) || !seen_direct_.insert({op.uniq, (place * 1024 + member) * 65536 + static_cast<std::int64_t>(li)}).second) continue;
        const bool writes = variable >= 0 && op.output == variable;
        int size = 0;
        std::optional<TypeSpec> dt;
        if (variable >= 0) {
          size = tree_.varnodes[static_cast<std::size_t>(variable)].size;
          dt = writes ? trace::trace_backward(types_, tree_, variable) : trace::trace_forward(types_, tree_, variable);
        }
        keep(writes ? TypeAccess::Kind::Write : TypeAccess::Kind::Read, place, op, size, dt, member, true, via_of(tokens, ti), false);
        on_line(static_cast<int>(li));
      }
    }
  }

  /// An enum's constants: compared with, assigned (copied, stored, passed, returned) and the
  /// cases of a switch on a variable of it.
  void read_constants() {
    const DataTypeManager& types = ed_.types();
    for (std::size_t i = 0; i < tree_.varnodes.size(); ++i) {
      const HighVarnode& v = tree_.varnodes[i];
      if (!trace::is_constant(v) || v.high < 0) continue;
      const auto& high_type = tree_.variables[static_cast<std::size_t>(v.high)].type;
      if (high_type == nullptr) continue;
      const TypeSpec t = ed_.type_from_high(*high_type);
      if (t.kind != TypeSpec::Kind::Stored || !lineage_.containers.contains(t.id)) continue;
      const DataTypeRecord* r = types.find(types.typedef_base(t.id));
      if (r == nullptr || r->kind != TypeKind::Enum) continue;
      for (const int at : v.reads) {
        const HighOp& op = tree_.ops[static_cast<std::size_t>(at)];
        TypeAccess::Kind kind = TypeAccess::Kind::Assign;
        if ((op.code >= kIntEqual && op.code <= kIntLessEqual) || op.code == kIntAnd || op.code == kIntOr || op.code == kIntXor) {
          kind = TypeAccess::Kind::Compare;
        } else if (op.code != trace::kCopy && op.code != trace::kStore && op.code != trace::kCall && op.code != trace::kCallind && op.code != kReturn &&
                   op.code != trace::kMultiequal && op.code != trace::kCast) {
          continue;
        }
        TypeAccess a;
        a.kind = kind;
        a.size = v.size;
        a.value = signed_value(v.offset, v.size, *r);
        a.type = t;
        fill(a, op);
        out_.accesses.push_back(std::move(a));
      }
    }
    // A switch's cases, where the variable switched on is of the enum.
    for (std::size_t li = 0; li < high_.lines.size(); ++li) {
      for (const decomp::CToken& t : high_.lines[li].tokens) {
        if (t.kind != decomp::CToken::Kind::Case) continue;
        const int at = tree_.op(static_cast<std::uint32_t>(t.op));
        if (at < 0) continue;
        const HighOp& op = tree_.ops[static_cast<std::size_t>(at)];
        if (op.code != kBranchind) continue;
        const std::optional<std::int64_t> e = switch_enum(op.uniq);
        if (!e) continue;
        const DataTypeRecord* r = types.find(types.typedef_base(*e));
        TypeAccess a;
        a.kind = TypeAccess::Kind::Case;
        a.value = r != nullptr ? signed_value(static_cast<std::uint64_t>(t.offset), r->length, *r) : t.offset;
        a.type = TypeSpec::stored(*e);
        fill(a, op);
        a.line = static_cast<int>(li);
        a.text = line_text(high_, a.line);
        out_.accesses.push_back(std::move(a));
      }
    }
  }

  // --- the walk's hooks -------------------------------------------------------------------------

  bool sane(std::int64_t offset) override { return offset >= 0 && offset <= limit_; }
  void load(std::int64_t offset, const HighOp& op, const std::optional<TypeSpec>& dt) override {
    keep_mapped(TypeAccess::Kind::Read, offset, op, tree_.varnodes[static_cast<std::size_t>(op.output)].size, dt);
  }
  void store(std::int64_t offset, const HighOp& op, const std::optional<TypeSpec>& dt) override {
    keep_mapped(TypeAccess::Kind::Write, offset, op, tree_.varnodes[static_cast<std::size_t>(op.inputs[2])].size, dt);
  }
  void call_whole(const HighOp& op, int s) override {
    if (depth_ >= options_.call_depth) return;
    const HighVarnode* target = !op.inputs.empty() && op.inputs[0] >= 0 ? &tree_.varnodes[static_cast<std::size_t>(op.inputs[0])] : nullptr;
    if (target == nullptr || target->space == nullptr) return;
    const program::Address callee{target->space, target->offset};
    if (callee == entry_) return;
    // A parameter already of the lineage is found by the callee's own search.
    if (const auto f = functions_.entries().find(callee); f != functions_.entries().end() && f->second != nullptr) {
      const std::vector<program::Variable> params = functions_.parameters(*f->second);
      if (s - 1 < static_cast<int>(params.size()) && var_uses(ed_.types(), functions_.data_type(params[static_cast<std::size_t>(s - 1)]), lineage_)) return;
    }
    const auto storage = trace::param_address(types_, functions_, tree_, op, s, callee);
    if (!storage) return;
    for (const EvidenceFollow& f : out_.follows) {
      if (f.callee == callee && f.storage == *storage && f.container == container_) return;
    }
    out_.follows.push_back({callee, *storage, container_, depth_ + 1});
  }
  void reference(std::int64_t offset, const HighOp& op, const std::optional<TypeSpec>& dt) override {
    keep_mapped(TypeAccess::Kind::Reference, offset, op, 0, dt);
  }

 private:
  static std::int64_t signed_value(std::uint64_t raw, int size, const DataTypeRecord& e) {
    const int bytes = std::clamp(size, 1, 8);
    std::uint64_t value = bytes >= 8 ? raw : raw & ((std::uint64_t{1} << (8 * bytes)) - 1);
    // Negative where the enum has negative values.
    const bool signed_enum = std::ranges::any_of(e.values, [](const auto& v) { return v.second < 0; });
    if (signed_enum && bytes < 8 && (value & (std::uint64_t{1} << (8 * bytes - 1))) != 0) value |= ~((std::uint64_t{1} << (8 * bytes)) - 1);
    return static_cast<std::int64_t>(value);
  }

  /// The enum a switch is on: a variable on the line its `switch` is on.
  std::optional<std::int64_t> switch_enum(std::uint32_t branch) {
    for (const decomp::CLine& line : high_.lines) {
      bool here = false;
      for (const decomp::CToken& t : line.tokens) here = here || (t.op == static_cast<int>(branch) && t.kind != decomp::CToken::Kind::Case);
      if (!here) continue;
      for (const decomp::CToken& t : line.tokens) {
        if (t.kind != decomp::CToken::Kind::Variable) continue;
        const int vn = tree_.varnode(t.varnode);
        if (vn < 0) continue;
        const int h = tree_.varnodes[static_cast<std::size_t>(vn)].high;
        if (h < 0 || tree_.variables[static_cast<std::size_t>(h)].type == nullptr) continue;
        const TypeSpec spec = ed_.type_from_high(*tree_.variables[static_cast<std::size_t>(h)].type);
        if (spec.kind == TypeSpec::Kind::Stored && lineage_.containers.contains(spec.id)) return spec.id;
      }
      return std::nullopt;
    }
    return std::nullopt;
  }

  /// A member token's access is shown on the token's line (an op can span several).
  void on_line(int line) {
    out_.accesses.back().line = line;
    out_.accesses.back().text = line_text(high_, line);
  }

  std::string via_of(const std::vector<decomp::CToken>& tokens, std::size_t field) const {
    for (std::size_t back = field; back-- > 0;) {
      if (tokens[back].kind == decomp::CToken::Kind::Variable) return tokens[back].text;
    }
    return {};
  }

  void fill(TypeAccess& a, const HighOp& op) {
    a.function = entry_;
    a.op = op.uniq;
    a.address = op.address;
    a.line = line_of_op(high_, op.uniq);
    a.text = line_text(high_, a.line);
    a.depth = depth_;
  }

  void keep_mapped(TypeAccess::Kind kind, std::int64_t offset, const HighOp& op, int size, const std::optional<TypeSpec>& dt) {
    const auto in_type = offset_in_type(ed_.types(), container_, lineage_.type, offset);
    if (!in_type) return;
    if (seen_ops_.contains(op.uniq)) return;
    keep(kind, *in_type, op, size, dt, -1, false, via_);
  }

  void keep(TypeAccess::Kind kind, std::int64_t offset, const HighOp& op, int size, const std::optional<TypeSpec>& dt, int member, bool tokens,
            const std::string& via, bool whole_op = true) {
    if (whole_op) seen_ops_.insert(op.uniq);
    TypeAccess a;
    a.kind = kind;
    a.offset = offset;
    a.size = size;
    a.type = dt;
    a.member = member;
    a.from_tokens = tokens;
    a.via = via;
    fill(a, op);
    out_.accesses.push_back(std::move(a));
  }

  trace::Types types_;
  Editor& ed_;
  const program::FunctionManager& functions_;
  const DecodedFunction& high_;
  const HighTree& tree_;
  program::Address entry_;
  const TypeLineage& lineage_;
  const EvidenceOptions& options_;
  FunctionEvidence& out_;
  std::int64_t container_ = 0;
  int depth_ = 0;
  std::int64_t limit_ = 0;
  std::string via_;
  std::set<std::uint32_t> seen_ops_;
  std::set<std::pair<std::uint32_t, std::int64_t>> seen_direct_;
};

}  // namespace

// --- lineage and the functions ---------------------------------------------------------------------

TypeLineage type_lineage(const DataTypeManager& types, std::int64_t type) {
  TypeLineage out;
  out.type = type;
  // getParents, the other way: each type's parents, whether it holds the child.
  std::map<std::int64_t, std::vector<std::pair<std::int64_t, bool>>> parents;
  for (const DataTypeRecord& t : types.all()) {
    children(types, t, [&](std::int64_t child, bool holds) {
      if (child > 0 && child != t.id) parents[child].emplace_back(t.id, holds);
    });
  }
  std::deque<std::pair<std::int64_t, bool>> todo{{type, true}};
  while (!todo.empty()) {
    const auto [id, holds] = todo.front();
    todo.pop_front();
    const bool fresh = out.types.insert(id).second;
    const bool fresh_container = holds && out.containers.insert(id).second;
    if (!fresh && !fresh_container) continue;
    if (const auto p = parents.find(id); p != parents.end()) {
      for (const auto& [parent, holding] : p->second) todo.emplace_back(parent, holds && holding);
    }
  }
  return out;
}

std::vector<EvidenceFunction> evidence_functions(const listing::ListingModel& model, const TypeLineage& lineage) {
  const program::FunctionManager& functions = model.functions();
  const DataTypeManager& types = model.types();
  // Thunks are among them while callers are gathered (Ghidra leaves them out only once
  // decompiled, finding nothing in them).
  std::map<program::Address, EvidenceReason> found;
  std::set<program::Address> thunks;
  const auto add = [&](const program::Function* f, EvidenceReason why) {
    if (f == nullptr || f->external) return;
    if (f->thunked) thunks.insert(f->entry);
    auto [it, fresh] = found.try_emplace(f->entry, why);
    if (!fresh && static_cast<int>(why) < static_cast<int>(it->second)) it->second = why;
  };
  // usesAnyType: the return as it is; parameters and locals with arrays and pointers taken off.
  const auto uses = [&](const program::Function& f) -> std::optional<EvidenceReason> {
    const program::VarType ret = functions.data_type(functions.return_value(f), true);
    if (ret.kind == program::VarType::Kind::Stored && lineage.contains(ret.id)) return EvidenceReason::Signature;
    for (const program::Variable& v : functions.parameters(f)) {
      if (var_uses(types, functions.data_type(v), lineage)) return EvidenceReason::Signature;
    }
    for (const program::Variable& v : functions.local_variables(f)) {
      if (var_uses(types, functions.data_type(v), lineage)) return EvidenceReason::Variable;
    }
    return std::nullopt;
  };
  const program::ReferenceTable& refs = model.references();
  // accumulateFunctionCallsToDefinedData: data of the lineage (and the data in data, not an
  // array's elements), the functions referring to it or into it.
  const auto referrers = [&](program::Address at, int length) {
    if (const program::Function* f = functions.containing(at)) add(f, EvidenceReason::Data);
    const program::Address end{at.space, at.offset + static_cast<std::uint64_t>(std::max(1, length))};
    for (auto it = refs.to().lower_bound(at); it != refs.to().end() && it->first < end && it->first.space == at.space; ++it) {
      for (const program::ReferenceTable::Source& s : it->second) {
        if (s.from.valid()) add(functions.containing(s.from), EvidenceReason::Data);
      }
    }
  };
  std::function<void(program::Address, std::int64_t, int, int)> visit = [&](program::Address at, std::int64_t type, int length, int depth) {
    if (depth > 16) return;
    if (lineage.contains(type)) referrers(at, length);
    const DataTypeRecord* r = types.find(types.typedef_base(type));
    if (r == nullptr || r->kind != TypeKind::Composite) return;  // an array's elements aren't looked in
    for (const program::TypeComponent& c : r->components) {
      visit(program::Address{at.space, at.offset + static_cast<std::uint64_t>(c.offset)}, c.type, c.length, depth + 1);
    }
  };
  for (const auto& [at, data] : model.defined_data()) visit(at, data.type, data.length, 0);
  for (const program::Function& f : functions.all()) {
    if (f.external) continue;
    if (const auto why = uses(f)) add(&f, *why);
  }
  // The callers of all of them, and of external functions using it.
  const auto callers = [&](program::Address entry, EvidenceReason why) {
    const auto it = refs.to().find(entry);
    if (it == refs.to().end()) return;
    for (const program::ReferenceTable::Source& s : it->second) {
      if (!s.from.valid() || !program::flow_type_info(model.ref_type_name(s.type)).call) continue;
      add(functions.containing(s.from), why);
    }
  };
  std::vector<program::Address> firsts;
  for (const auto& [entry, why] : found) firsts.push_back(entry);
  for (const program::Address& entry : firsts) callers(entry, EvidenceReason::Caller);
  for (const auto& [at, f] : functions.external_entries()) {
    if (f != nullptr && uses(*f)) callers(at, EvidenceReason::ExternalCaller);
  }
  std::vector<EvidenceFunction> out;
  for (const auto& [entry, why] : found) {
    if (!thunks.contains(entry)) out.push_back({entry, why});
  }
  std::ranges::stable_sort(out, [](const EvidenceFunction& a, const EvidenceFunction& b) { return static_cast<int>(a.reason) < static_cast<int>(b.reason); });
  return out;
}

// --- a function's evidence --------------------------------------------------------------------------

namespace {

void keep_c(const DecodedFunction& high, const EvidenceOptions& options, FunctionEvidence& out) {
  if (!options.keep_c || out.accesses.empty()) return;
  out.c.reserve(high.lines.size());
  for (std::size_t i = 0; i < high.lines.size(); ++i) out.c.push_back(line_text(high, static_cast<int>(i)));
}

}  // namespace

FunctionEvidence find_evidence(Editor& ed, const program::FunctionManager& functions, program::Address entry, const DecodedFunction& high,
                               const TypeLineage& lineage, const EvidenceOptions& options) {
  FunctionEvidence out;
  if (!high.tree) return out;
  Finder finder(ed, functions, high, entry, lineage, options, out);
  const DataTypeRecord* type = ed.types().find(lineage.type);
  if (type != nullptr && type->kind == TypeKind::Enum) {
    finder.read_constants();
  } else {
    finder.trace_pointers();
    finder.read_tokens();
  }
  keep_c(high, options, out);
  return out;
}

FunctionEvidence follow_evidence(Editor& ed, const program::FunctionManager& functions, const DecodedFunction& high, const EvidenceFollow& follow,
                                 const TypeLineage& lineage, const EvidenceOptions& options) {
  FunctionEvidence out;
  if (!high.tree) return out;
  const auto var = variable_at_storage(high, follow.storage, follow.callee);
  if (!var) return out;
  Finder finder(ed, functions, high, follow.callee, lineage, options, out);
  std::string via;
  if (var->high >= 0) {
    const decomp::HighVariable& h = high.tree->variables[static_cast<std::size_t>(var->high)];
    if (const decomp::HighSymbol* s = high.locals.find(h.symbol)) via = s->name;
  }
  finder.trace(var->representative, var->instances, follow.container, follow.depth, std::move(via));
  keep_c(high, options, out);
  return out;
}

int line_of_op(const DecodedFunction& high, std::uint32_t uniq) {
  const auto find = [&](std::uint32_t u) -> int {
    for (std::size_t li = 0; li < high.lines.size(); ++li) {
      for (const decomp::CToken& t : high.lines[li].tokens) {
        if (t.op == static_cast<int>(u) && t.kind != decomp::CToken::Kind::Case) return static_cast<int>(li);
      }
    }
    return -1;
  };
  if (const int l = find(uniq); l >= 0) return l;
  if (!high.tree) return -1;
  const int at = high.tree->op(uniq);
  if (at < 0) return -1;
  const HighOp& op = high.tree->ops[static_cast<std::size_t>(at)];
  // An op feeding it: a LOAD's or STORE's address, its value.
  for (const int in : op.inputs) {
    if (in < 0) continue;
    const int def = high.tree->varnodes[static_cast<std::size_t>(in)].def;
    if (def < 0) continue;
    if (const int l = find(high.tree->ops[static_cast<std::size_t>(def)].uniq); l >= 0) return l;
  }
  // What reads its output.
  if (op.output >= 0) {
    for (const int r : high.tree->varnodes[static_cast<std::size_t>(op.output)].reads) {
      if (const int l = find(high.tree->ops[static_cast<std::size_t>(r)].uniq); l >= 0) return l;
    }
  }
  // An op of the same instruction.
  for (std::size_t li = 0; li < high.lines.size(); ++li) {
    for (const decomp::CToken& t : high.lines[li].tokens) {
      if (t.op < 0) continue;
      const int o = high.tree->op(static_cast<std::uint32_t>(t.op));
      if (o >= 0 && high.tree->ops[static_cast<std::size_t>(o)].address == op.address) return static_cast<int>(li);
    }
  }
  return -1;
}

std::string line_text(const DecodedFunction& high, int line) {
  if (line < 0 || line >= static_cast<int>(high.lines.size())) return {};
  std::string text;
  for (const decomp::CToken& t : high.lines[static_cast<std::size_t>(line)].tokens) text += t.text;
  const auto first = text.find_first_not_of(" \t");
  return first == std::string::npos ? std::string() : text.substr(first);
}

// --- read against a layout ----------------------------------------------------------------------------

std::optional<std::int64_t> offset_in_type(const DataTypeManager& types, std::int64_t container, std::int64_t type, std::int64_t offset) {
  for (int guard = 0; guard < 64; ++guard) {
    if (container == type) return offset;
    const DataTypeRecord* r = types.find(container);
    if (r == nullptr || offset < 0) return std::nullopt;
    switch (r->kind) {
      case TypeKind::Typedef: container = r->target; continue;
      case TypeKind::Array: {
        const int element = types.length(r->target);
        if (element <= 0) return std::nullopt;
        const std::int64_t index = offset / element;
        if (index >= std::max(1, r->count)) return std::nullopt;
        offset -= index * element;
        container = r->target;
        continue;
      }
      case TypeKind::Composite: {
        const program::TypeComponent* in = nullptr;
        for (const program::TypeComponent& c : r->components) {
          if (offset >= c.offset && offset < c.offset + std::max(1, c.length)) {
            in = &c;
            break;
          }
        }
        if (in == nullptr) return std::nullopt;
        offset -= in->offset;
        container = in->type;
        continue;
      }
      default: return std::nullopt;
    }
  }
  return std::nullopt;
}

EvidenceReading read_evidence(Editor& ed, const DataTypeManager& layout, std::int64_t type, const std::vector<TypeAccess>& accesses,
                              const ConflictOptions& conflicts) {
  EvidenceReading out;
  out.verdicts.resize(accesses.size());
  const DataTypeRecord* r = layout.find(type);
  if (r == nullptr) return out;
  if (r->kind == TypeKind::Enum) {
    std::vector<std::int64_t> values;
    for (const auto& [name, value] : r->values) values.push_back(value);
    out.enum_values = enum_values_seen(values, r->length, accesses);
    return out;
  }
  if (r->kind != TypeKind::Composite) return out;
  const int length = layout.length(type);
  const DataTypeManager& program = ed.types();
  // The member holding an offset, as deep as it goes: for the kinds compared.
  const auto innermost = [&](std::int64_t holder, std::int64_t offset) -> std::pair<std::int64_t, std::int64_t> {
    std::int64_t at = 0;
    for (int guard = 0; guard < 32; ++guard) {
      const DataTypeRecord* h = layout.find(layout.typedef_base(holder));
      if (h == nullptr) break;
      if (h->kind == TypeKind::Array) {
        const int element = layout.length(h->target);
        if (element <= 0) break;
        const std::int64_t index = (offset - at) / element;
        at += index * element;
        holder = h->target;
        continue;
      }
      if (h->kind != TypeKind::Composite || h->is_union) break;
      const program::TypeComponent* in = nullptr;
      for (const program::TypeComponent& c : h->components) {
        if (offset >= at + c.offset && offset < at + c.offset + std::max(1, c.length)) {
          in = &c;
          break;
        }
      }
      if (in == nullptr) break;
      at += in->offset;
      holder = in->type;
    }
    return {holder, at};
  };
  for (std::size_t i = 0; i < accesses.size(); ++i) {
    const TypeAccess& a = accesses[i];
    AccessVerdict& v = out.verdicts[i];
    const std::int64_t end = a.offset + std::max(1, a.size);
    if (r->is_union) {
      // The member the decompiler chose, else one of its size.
      for (std::size_t c = 0; c < r->components.size(); ++c) {
        if (a.member >= 0 ? r->components[c].ordinal == a.member : (a.size > 0 && r->components[c].length == a.size)) {
          v.component = static_cast<int>(c);
          break;
        }
      }
      v.no_member = v.component < 0 && a.size > 0 && a.member < 0 && a.kind != TypeAccess::Kind::Reference;
      v.past_end = conflicts.past_end && end > length;
      continue;
    }
    for (std::size_t c = 0; c < r->components.size(); ++c) {
      const program::TypeComponent& m = r->components[c];
      if (a.offset >= m.offset && a.offset < m.offset + std::max(1, m.length)) {
        v.component = static_cast<int>(c);
        break;
      }
    }
    v.past_end = conflicts.past_end && end > length;
    if (conflicts.straddling && a.size > 0) {
      if (v.component >= 0) {
        // Past the member's end, into what follows it in the type.
        const program::TypeComponent& m = r->components[static_cast<std::size_t>(v.component)];
        const std::int64_t member_end = m.offset + std::max(1, m.length);
        v.straddles = end > member_end && member_end < length;
      } else {
        for (const program::TypeComponent& m : r->components) {
          if (m.offset > a.offset && m.offset < end) v.straddles = true;
        }
      }
    }
    if (conflicts.kind && v.component >= 0 && !v.straddles && a.type) {
      const auto [inner, at] = innermost(type, a.offset);
      if (at == a.offset && layout.length(inner) == a.size) {
        const Coarse field = coarse(layout.metatype(inner));
        const Coarse used = coarse(program, *a.type);
        v.kind_differs = field != Coarse::None && used != Coarse::None && field != used;
      }
    }
  }
  if (r->is_union) return out;
  // Suggestions: the accesses wholly in the undefined bytes, settled as NoisyStructureBuilder
  // settles them.
  const auto in_gap = [&](std::int64_t offset, std::int64_t size) {
    if (offset < 0 || offset + size > length) return false;
    for (const program::TypeComponent& m : r->components) {
      if (offset < m.offset + std::max(1, m.length) && m.offset < offset + size) return false;
    }
    return true;
  };
  trace::Types types(ed);
  trace::Builder builder(types);
  std::map<std::int64_t, std::vector<const TypeAccess*>> at;
  for (const TypeAccess& a : accesses) {
    if (!in_gap(a.offset, std::max(1, a.size))) continue;
    if (a.kind == TypeAccess::Kind::Read || a.kind == TypeAccess::Kind::Write) {
      builder.add_data_type(a.offset, a.type);
    } else if (a.kind == TypeAccess::Kind::Reference) {
      builder.add_reference(a.offset, a.type);
    } else {
      continue;
    }
    at[a.offset].push_back(&a);
  }
  for (const auto& [offset, spec] : builder.map()) {
    const int len = std::max(1, types.length(spec));
    if (!in_gap(offset, len)) continue;
    EvidenceSuggestion s;
    s.offset = offset;
    s.type = spec;
    s.length = len;
    std::map<std::string, EvidenceSuggestion::Shape> shapes;
    for (auto it = at.lower_bound(offset); it != at.end() && it->first < offset + len; ++it) {
      for (const TypeAccess* a : it->second) {
        if (a->kind == TypeAccess::Kind::Read) ++s.reads;
        if (a->kind == TypeAccess::Kind::Write) ++s.writes;
        s.functions.insert(a->function);
        if (a->offset != offset || !a->type) continue;
        const std::string key = type_name(ed, *a->type) + "/" + std::to_string(a->size);
        auto& shape = shapes[key];
        shape.type = *a->type;
        shape.length = std::max(1, types.length(*a->type));
        ++shape.count;
      }
    }
    for (auto& [k, shape] : shapes) s.shapes.push_back(std::move(shape));
    std::ranges::stable_sort(s.shapes, [](const auto& a, const auto& b) { return a.count > b.count; });
    out.suggestions.push_back(std::move(s));
  }
  return out;
}

std::optional<TokenAccess> access_at_token(Editor& ed, const DecodedFunction& high, const decomp::CToken& token) {
  if (!high.tree || token.op < 0) return std::nullopt;
  const HighTree& tree = *high.tree;
  const int at = tree.op(static_cast<std::uint32_t>(token.op));
  if (at < 0) return std::nullopt;
  trace::Types types(ed);
  // The load or store an op leads to: itself, or what reads its output through the arithmetic.
  const auto access_from = [&](int start) -> std::optional<std::pair<int, TypeAccess::Kind>> {
    std::deque<int> todo{start};
    std::set<int> seen;
    while (!todo.empty()) {
      const int o = todo.front();
      todo.pop_front();
      if (o < 0 || !seen.insert(o).second || seen.size() > 32) continue;
      const HighOp& op = tree.ops[static_cast<std::size_t>(o)];
      if (op.code == trace::kLoad) return std::pair{o, TypeAccess::Kind::Read};
      if (op.code == trace::kStore) return std::pair{o, TypeAccess::Kind::Write};
      if (op.output < 0) continue;
      if (op.code != trace::kCast && op.code != trace::kCopy && op.code != trace::kPtradd && op.code != trace::kPtrsub && op.code != trace::kIntAdd &&
          op.code != trace::kIntSub && o != start) {
        continue;
      }
      for (const int r : tree.varnodes[static_cast<std::size_t>(op.output)].reads) {
        const HighOp& next = tree.ops[static_cast<std::size_t>(r)];
        // Only as the address of a load or store, not the value stored.
        if ((next.code == trace::kLoad || next.code == trace::kStore) && trace::slot(next, op.output) != 1) continue;
        todo.push_back(r);
      }
    }
    return std::nullopt;
  };
  const auto fill = [&](TokenAccess& out, int o, TypeAccess::Kind kind) {
    const HighOp& op = tree.ops[static_cast<std::size_t>(o)];
    out.access.kind = kind;
    out.access.op = op.uniq;
    out.access.address = op.address;
    if (kind == TypeAccess::Kind::Read && op.output >= 0) {
      out.access.size = tree.varnodes[static_cast<std::size_t>(op.output)].size;
      out.access.type = trace::trace_forward(types, tree, op.output);
    } else if (kind == TypeAccess::Kind::Write && op.inputs.size() >= 3) {
      out.access.size = tree.varnodes[static_cast<std::size_t>(op.inputs[2])].size;
      out.access.type = trace::trace_backward(types, tree, op.inputs[2]);
    }
  };
  TokenAccess out;
  const auto found = access_from(at);
  if (token.kind == decomp::CToken::Kind::Field) {
    // A member token: its structure, and the member's offset (a union's: 0).
    const DataTypeManager& t = ed.types();
    const DataTypeRecord* holder = t.find(static_cast<std::int64_t>(token.type));
    if (holder == nullptr) {
      for (const DataTypeRecord& r : t.all()) {
        if (r.kind == TypeKind::Composite && r.name == token.type_name) holder = &r;
      }
    }
    if (holder == nullptr) return std::nullopt;
    const DataTypeRecord* base = t.find(t.typedef_base(holder->id));
    if (base == nullptr || base->kind != TypeKind::Composite) return std::nullopt;
    out.holder = base->id;
    out.access.offset = base->is_union ? 0 : token.offset;
    out.access.member = base->is_union ? static_cast<int>(token.offset) : -1;
    if (found) {
      fill(out, found->first, found->second);
    } else {
      out.access.kind = TypeAccess::Kind::Reference;
    }
    return out;
  }
  if (!found) return std::nullopt;
  fill(out, found->first, found->second);
  // The pointer and the offset from it: the address's arithmetic, back to a variable.
  const HighOp& access = tree.ops[static_cast<std::size_t>(found->first)];
  if (access.inputs.size() < 2) return std::nullopt;
  int vn = access.inputs[1];
  std::int64_t offset = 0;
  for (int guard = 0; guard < 32 && vn >= 0; ++guard) {
    const int def = tree.varnodes[static_cast<std::size_t>(vn)].def;
    if (def < 0) break;
    const HighOp& op = tree.ops[static_cast<std::size_t>(def)];
    const auto in = [&](std::size_t i) -> const HighVarnode* {
      return i < op.inputs.size() && op.inputs[i] >= 0 ? &tree.varnodes[static_cast<std::size_t>(op.inputs[i])] : nullptr;
    };
    if ((op.code == trace::kIntAdd || op.code == trace::kIntSub || op.code == trace::kPtrsub) && in(1) != nullptr && trace::is_constant(*in(1))) {
      offset += op.code == trace::kIntSub ? -trace::java_signed(*in(1)) : trace::java_signed(*in(1));
      vn = op.inputs[0];
    } else if (op.code == trace::kIntAdd && in(0) != nullptr && trace::is_constant(*in(0))) {
      offset += trace::java_signed(*in(0));
      vn = op.inputs[1];
    } else if (op.code == trace::kPtradd && in(1) != nullptr && in(2) != nullptr && trace::is_constant(*in(1)) && trace::is_constant(*in(2))) {
      offset += trace::java_signed(*in(1)) * static_cast<std::int64_t>(in(2)->offset);
      vn = op.inputs[0];
    } else if (op.code == trace::kCast || op.code == trace::kCopy) {
      vn = op.inputs.empty() ? -1 : op.inputs[0];
    } else {
      break;
    }
  }
  if (vn < 0 || trace::is_constant(tree.varnodes[static_cast<std::size_t>(vn)]) || tree.varnodes[static_cast<std::size_t>(vn)].high < 0) return std::nullopt;
  out.base = vn;
  out.access.offset = offset;
  return out;
}

std::string type_path_text(Editor& ed, const TypeSpec& type) {
  switch (type.kind) {
    case TypeSpec::Kind::Stored: {
      const DataTypeRecord* r = ed.types().find(type.id);
      if (type.id == 0 || r == nullptr || r->kind == TypeKind::Builtin) return ed.type_text(type);
      return ed.types().path(type.id);
    }
    case TypeSpec::Kind::Pointer: {
      std::string out = type.target != nullptr ? type_path_text(ed, *type.target) + " *" : std::string("pointer");
      if (type.count != 0) out += std::to_string(type.count * 8);
      return out;
    }
    case TypeSpec::Kind::Array: return type_path_text(ed, *type.target) + "[" + std::to_string(type.count) + "]";
    default: return ed.type_text(type);
  }
}

std::vector<EnumSuggestion> enum_values_seen(const std::vector<std::int64_t>& values, int length, const std::vector<TypeAccess>& accesses) {
  // A value not among the enum's, seen.
  std::map<std::int64_t, EnumSuggestion> seen;
  const int bytes = std::clamp(length, 1, 8);
  const std::uint64_t mask = bytes >= 8 ? ~std::uint64_t{0} : (std::uint64_t{1} << (8 * bytes)) - 1;
  for (const TypeAccess& a : accesses) {
    if (a.kind != TypeAccess::Kind::Compare && a.kind != TypeAccess::Kind::Assign && a.kind != TypeAccess::Kind::Case) continue;
    const bool known = std::ranges::any_of(values, [&](std::int64_t v) { return (static_cast<std::uint64_t>(v) & mask) == (static_cast<std::uint64_t>(a.value) & mask); });
    if (known) continue;
    EnumSuggestion& s = seen[a.value];
    s.value = a.value;
    ++s.uses;
    s.functions.insert(a.function);
  }
  std::vector<EnumSuggestion> out;
  for (auto& [v, s] : seen) out.push_back(std::move(s));
  return out;
}

std::vector<program::Address> type_instances(const listing::ListingModel& model, const TypeLineage& lineage, int limit, int per_array) {
  const DataTypeManager& types = model.types();
  std::vector<program::Address> out;
  std::function<void(program::Address, std::int64_t, int)> place = [&](program::Address at, std::int64_t type, int depth) {
    if (depth > 16 || static_cast<int>(out.size()) >= limit || !lineage.containers.contains(type)) return;
    if (type == lineage.type) {
      out.push_back(at);
      return;
    }
    const DataTypeRecord* r = types.find(type);
    if (r == nullptr) return;
    switch (r->kind) {
      case TypeKind::Typedef: place(at, r->target, depth + 1); break;
      case TypeKind::Array: {
        const int element = types.length(r->target);
        for (int i = 0; i < std::min(r->count, std::max(1, per_array)); ++i) {
          place(program::Address{at.space, at.offset + static_cast<std::uint64_t>(i) * static_cast<std::uint64_t>(std::max(0, element))}, r->target, depth + 1);
        }
        break;
      }
      case TypeKind::Composite:
        for (const program::TypeComponent& c : r->components) place(program::Address{at.space, at.offset + static_cast<std::uint64_t>(c.offset)}, c.type, depth + 1);
        break;
      default: break;
    }
  };
  for (const auto& [at, data] : model.defined_data()) {
    if (static_cast<int>(out.size()) >= limit) break;
    place(at, data.type, 0);
  }
  return out;
}

}  // namespace geryon::edit
