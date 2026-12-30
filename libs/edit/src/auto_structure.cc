// Auto Create and Auto Fill Structure: FillOutStructureHelper,
// NoisyStructureBuilder, MetaDataType and FillOutStructureCmd, Ghidra 12.2.

#include "geryon/edit/auto_structure.hh"

#include <algorithm>
#include <deque>
#include <map>
#include <set>

#include "geryon/compat/compat.hh"
#include "geryon/decomp/high.hh"
#include "geryon/decomp/markup.hh"
#include "geryon/edit/editor.hh"
#include "geryon/program/data_types.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/prototype.hh"
#include "structure_trace.hh"

namespace geryon::edit {

namespace {

using decomp::DecodedFunction;
using decomp::HighOp;
using decomp::HighTree;
using decomp::HighVarnode;

using namespace trace;

/// fillOutStructureDef's hooks for processStructure: the fields into NoisyStructureBuilder, and
/// each access kept for the editor's evidence.
class Tracer : public WalkHooks {
 public:
  Tracer(Types& types, Builder& builder, const program::FunctionManager& functions, const AutoStructureOptions& options, StructurePlan& plan)
      : types_(types), builder_(builder), functions_(functions), options_(options), plan_(plan) {}

  bool sane(std::int64_t offset) override {
    // sanityCheck: within the structure as it is, or past it only so far.
    if (offset < 0) return false;
    if (offset < builder_.size()) return true;
    return offset <= options_.cut_off;
  }
  void moved(std::int64_t offset) override { builder_.set_minimum_size(offset); }
  void load(std::int64_t offset, const HighOp& op, const std::optional<TypeSpec>& dt) override {
    builder_.add_data_type(offset, dt);
    if (dt) plan_.loads.push_back({offset, op.uniq, root_});
    keep(TypeAccess::Kind::Read, offset, op, op.output, dt);
  }
  void store(std::int64_t offset, const HighOp& op, const std::optional<TypeSpec>& dt) override {
    builder_.add_data_type(offset, dt);
    if (dt) plan_.stores.push_back({offset, op.uniq, root_});
    keep(TypeAccess::Kind::Write, offset, op, op.inputs[2], dt);
  }
  void call_whole(const HighOp& op, int s) override {
    // The pointer passed whole: where the callee takes it, to follow.
    const HighVarnode* target = !op.inputs.empty() && op.inputs[0] >= 0 ? &tree_->varnodes[static_cast<std::size_t>(op.inputs[0])] : nullptr;
    if (target == nullptr || target->space == nullptr) return;
    const program::Address callee{target->space, target->offset};
    if (auto storage = param_address(types_, functions_, *tree_, op, s, callee)) {
      if (!calls_.contains(callee)) call_order_.push_back(callee);
      calls_[callee] = *storage;
    }
  }
  void reference(std::int64_t offset, const HighOp& op, const std::optional<TypeSpec>& dt) override {
    builder_.add_reference(offset, dt);
    keep(TypeAccess::Kind::Reference, offset, op, -1, dt);
  }

  /// fillOutStructureDef.
  void fill(const DecodedFunction& high, const TracedVariable& var, bool root, program::Address entry, int depth) {
    high_ = &high;
    tree_ = &*high.tree;
    root_ = root;
    entry_ = entry;
    depth_ = depth;
    walk(types_, *high.tree, var.representative, var.instances, 0, *this);
  }

  /// pushIntoCalls: each callee the pointer's passed to, a level at a time, in a HashMap's order.
  void push_into_calls(const DecompileFor& decompile) {
    std::set<program::Address> done;
    int depth = 0;
    while (!calls_.empty()) {
      if (++depth > options_.call_depth) return;
      const std::map<program::Address, program::Address> saved = std::move(calls_);
      const std::vector<program::Address> order = program::java_hash_order(std::move(call_order_));
      calls_.clear();
      call_order_.clear();
      for (const program::Address& at : order) {
        if (done.contains(at)) continue;
        done.insert(at);
        const auto f = functions_.entries().find(at);
        if (f == functions_.entries().end() || f->second == nullptr) continue;
        auto decoded = decompile(*f->second);
        ++plan_.decompiled;
        if (!decoded || !decoded->tree) continue;
        if (auto var = variable_at_storage(*decoded, saved.at(at), f->second->entry)) fill(*decoded, *var, false, f->second->entry, depth);
      }
    }
  }

 private:
  void keep(TypeAccess::Kind kind, std::int64_t offset, const HighOp& op, int value, const std::optional<TypeSpec>& dt) {
    TypeAccess a;
    a.kind = kind;
    a.function = entry_;
    a.offset = offset;
    a.size = value >= 0 ? tree_->varnodes[static_cast<std::size_t>(value)].size : 0;
    a.type = dt;
    a.op = op.uniq;
    a.address = op.address;
    a.line = line_of_op(*high_, op.uniq);
    a.text = line_text(*high_, a.line);
    a.depth = depth_;
    plan_.accesses.push_back(std::move(a));
  }

  Types& types_;
  Builder& builder_;
  const program::FunctionManager& functions_;
  const AutoStructureOptions& options_;
  StructurePlan& plan_;
  const DecodedFunction* high_ = nullptr;
  const HighTree* tree_ = nullptr;
  bool root_ = true;
  program::Address entry_;
  int depth_ = 0;
  std::map<program::Address, program::Address> calls_;  ///< addressToCallInputMap
  std::vector<program::Address> call_order_;            ///< its keys as first put
};

}  // namespace

// --- the variable ---------------------------------------------------------------------------------

Result<TracedVariable> variable_at_varnode(const HighTree& tree, int varnode) {
  if (varnode < 0 || varnode >= static_cast<int>(tree.varnodes.size())) return fail(Errc::InvalidArgument, "Unable to identify variable from decompiler token");
  const int high = tree.varnodes[static_cast<std::size_t>(varnode)].high;
  if (high < 0) return fail(Errc::InvalidArgument, "Unable to identify variable from decompiler token");
  const decomp::HighVariable& h = tree.variables[static_cast<std::size_t>(high)];
  TracedVariable out{high, h.representative, h.instances};
  // splitOutMergeGroup.
  const int group = tree.varnodes[static_cast<std::size_t>(varnode)].group;
  std::vector<int> same, other;
  for (const int vn : h.instances) (tree.varnodes[static_cast<std::size_t>(vn)].group == group ? same : other).push_back(vn);
  if (other.empty()) return out;  // all one group
  if (h.kind != decomp::HighVariable::Kind::Local && h.kind != decomp::HighVariable::Kind::Param) {
    return fail(Errc::InvalidArgument, "Unable to isolate variable from merged group");
  }
  const bool rep_here = h.representative >= 0 && tree.varnodes[static_cast<std::size_t>(h.representative)].group == group;
  if (rep_here && h.kind == decomp::HighVariable::Kind::Param) return out;
  out.instances = same;
  out.representative = rep_here ? h.representative : varnode;
  return out;
}

std::optional<TracedVariable> variable_at_storage(const DecodedFunction& high, program::Address storage, program::Address entry) {
  if (!high.tree) return std::nullopt;
  // getMappedSymbol and findLocal: LocalSymbolMap.addrMappedSymbols, the last put of a key.
  const auto find = [&](std::optional<program::Address> pc) -> const decomp::HighSymbol* {
    const decomp::HighSymbol* found = nullptr;
    for (const decomp::HighSymbol& s : high.locals.symbols) {
      if (s.hash || s.storage.varnodes.empty()) continue;  // a dynamic entry isn't mapped
      const program::Address at = s.storage.varnodes.front().address;
      if (at != storage) continue;
      // MappedVarKey: no first use for the stack.
      const bool stack = at.space != nullptr && at.space->type == program::SpaceType::Stack;
      const std::optional<program::Address> mine = stack ? std::nullopt : s.first_use;
      const std::optional<program::Address> theirs = stack ? std::nullopt : pc;
      if (mine == theirs) found = &s;
    }
    return found;
  };
  const program::Address before{entry.space, entry.offset - 1};
  const decomp::HighSymbol* symbol = find(before);
  if (symbol == nullptr) symbol = find(std::nullopt);
  if (symbol == nullptr) symbol = find(entry);
  if (symbol == nullptr) return std::nullopt;
  const int variable = decomp::symbol_variable(*high.tree, symbol->id);
  if (variable < 0) return std::nullopt;
  const decomp::HighVariable& h = high.tree->variables[static_cast<std::size_t>(variable)];
  return TracedVariable{variable, h.representative, h.instances};
}

bool is_this_parameter(const DecodedFunction& high, const TracedVariable& var) {
  if (!high.tree || var.high < 0) return false;
  const decomp::HighVariable& h = high.tree->variables[static_cast<std::size_t>(var.high)];
  if (h.kind != decomp::HighVariable::Kind::Param) return false;
  const decomp::HighSymbol* s = high.locals.find(h.symbol);
  return s != nullptr && s->is_this;
}

std::int64_t structure_for_extending(Editor& ed, const TypeSpec& type) {
  Types types(ed);
  Info i = types.info(type);
  if (i.typedef_base) i = types.info(*i.typedef_base);
  if (!i.pointer || !i.pointee) return 0;
  Info p = types.info(*i.pointee);
  if (p.typedef_base) p = types.info(*p.typedef_base);
  return p.structure ? p.stored : 0;
}

std::string auto_structure_title(Editor& ed, const TypeSpec& type, bool is_this) {
  if (structure_for_extending(ed, type) != 0) return is_this ? "Auto Fill in Class Structure" : "Auto Fill in Structure";
  return is_this ? "Auto Create Class Structure" : "Auto Create Structure";
}

// --- processStructure ------------------------------------------------------------------------------

Result<std::optional<StructurePlan>> plan_structure(Editor& ed, const program::FunctionManager& functions, const program::Function& function,
                                                    const DecodedFunction& high, const TracedVariable& var, const DecompileFor& decompile,
                                                    const AutoStructureOptions& options) {
  if (!high.tree || var.high < 0) return std::optional<StructurePlan>{};
  Types types(ed);
  Builder builder(types);
  StructurePlan plan;
  // An existing structure the variable points to is extended (createNewStructure false).
  const decomp::HighVariable& h = high.tree->variables[static_cast<std::size_t>(var.high)];
  if (h.type != nullptr) {
    plan.existing = structure_for_extending(ed, ed.type_from_high(*h.type));
    if (plan.existing != 0) builder.populate_original(plan.existing);
  }
  Tracer tracer(types, builder, functions, options, plan);
  tracer.fill(high, var, true, function.entry, 0);
  if (decompile) tracer.push_into_calls(decompile);
  const std::int64_t size = builder.size();
  if (size == 0) return std::optional<StructurePlan>{};
  if (size < 0 || size > 0x7fffffff) return fail(Errc::InvalidArgument, "Computed structure length out-of-range: " + std::to_string(size));
  plan.size = size;
  for (const auto& [offset, type] : builder.map()) plan.fields.push_back({offset, type});
  return std::optional<StructurePlan>{std::move(plan)};
}

Result<StructurePlan> trace_structure(Editor& ed, const program::FunctionManager& functions, const program::Function& function,
                                     const DecodedFunction& high, const TracedVariable& var, const DecompileFor& decompile,
                                     const AutoStructureOptions& options, bool create_new) {
  StructurePlan plan;
  if (!high.tree || var.high < 0) return plan;
  Types types(ed);
  Builder builder(types);
  const decomp::HighVariable& h = high.tree->variables[static_cast<std::size_t>(var.high)];
  if (!create_new && h.type != nullptr) {
    plan.existing = structure_for_extending(ed, ed.type_from_high(*h.type));
    if (plan.existing != 0) builder.populate_original(plan.existing);
  }
  Tracer tracer(types, builder, functions, options, plan);
  tracer.fill(high, var, true, function.entry, 0);
  if (decompile) tracer.push_into_calls(decompile);
  const std::int64_t size = builder.size();
  if (size <= 0 || size > 0x7fffffff) return plan;
  plan.size = size;
  for (const auto& [offset, type] : builder.map()) plan.fields.push_back({offset, type});
  return plan;
}

// --- FillOutStructureCmd ------------------------------------------------------------------------------

namespace {

std::vector<std::string> category_of(std::string_view path) {
  std::vector<std::string> out;
  std::string part;
  for (const char ch : path) {
    if (ch == '/') {
      if (!part.empty()) out.push_back(std::move(part));
      part.clear();
    } else {
      part += ch;
    }
  }
  if (!part.empty()) out.push_back(std::move(part));
  return out;
}

std::string unique_name(Editor& ed, const std::string& category, std::string base) { return ed.unique_type_name(category, std::move(base)); }

}  // namespace

Result<AppliedStructure> apply_structure(Editor& ed, const program::Function& function, const std::string& function_name, const DecodedFunction& high,
                                         const TracedVariable& var, int varnode, const StructurePlan& plan, const AutoStructureOptions& options) {
  AppliedStructure out;
  const bool this_param = is_this_parameter(high, var);
  std::int64_t structure = plan.existing;
  const int size = static_cast<int>(plan.size);
  if (structure == 0) {
    if (options.class_for_this && this_param) {
      // createUniqueClassNamespaceAndStructure: AutoClassN, the first no namespace in the global
      // one has and no structure is called.
      std::string name;
      for (int index = 1;; ++index) {
        name = "AutoClass" + std::to_string(index);
        auto ns = ed.find_namespace(0, name);
        if (!ns) return std::unexpected(ns.error());
        if (*ns) continue;
        bool taken = false;
        for (const program::DataTypeRecord* t : ed.types().listed()) {
          if (program::type_kind(t->id) == program::TypeKind::Composite && !t->is_union && program::without_conflict(t->name) == name) {
            taken = true;
            break;
          }
        }
        if (!taken) break;
      }
      auto cls = ed.create_class(0, name, ed.user_source());
      if (!cls) return std::unexpected(cls.error());
      // RenameLabelCmd: the function into the class, its name as it is, the user's.
      if (auto r = ed.rename_and_move_symbol(function.id, function_name, *cls, ed.user_source()); !r) return std::unexpected(r.error());
      // VariableUtilities.findOrCreateClassStruct, grown to the size.
      auto found = ed.class_structure(function.id);
      if (!found) return std::unexpected(found.error());
      if (!*found) return fail(Errc::Internal, "no class structure for " + name);
      if ((*found)->kind == program::VarType::Kind::Stored && (*found)->id != 0) {
        structure = (*found)->id;
        auto now = ed.view_now(structure);
        if (!now) return std::unexpected(now.error());
        if (((*now)->zero_length() ? 0 : (*now)->length) < size) {
          if (auto r = ed.set_struct_length(structure, size); !r) return std::unexpected(r.error());
        }
      } else {
        TypeDefinition def;
        def.category = category_of((*found)->category);
        def.name = (*found)->name;
        def.length = size;
        auto made = ed.define_type(def);
        if (!made) return std::unexpected(made.error());
        structure = *made;
      }
      out.made_class = true;
    } else {
      // createUniqueStructure: of the size, undefined throughout.
      TypeDefinition def;
      def.category = category_of(options.category);
      def.name = unique_name(ed, options.category.empty() ? std::string("/") : options.category, options.name);
      def.length = size;
      auto made = ed.define_type(def);
      if (!made) return std::unexpected(made.error());
      structure = *made;
    }
  } else {
    // expandStructureSizeIfNeeded.
    const program::DataTypeRecord* r = ed.types().find(structure);
    const int length = r != nullptr && r->num_components == 0 && r->packing < 0 && ed.types().length(structure) <= 1 ? 0 : ed.types().length(structure);
    if (size > length && r != nullptr && r->packing < 0) {
      if (auto g = ed.set_struct_length(structure, size); !g) return std::unexpected(g.error());
    }
  }
  // populateStructure: each field where it fits, a field's name and comment kept; the structure as
  // it is now, each replace having laid it out again (a packed one repacked).
  Types types(ed);
  for (const StructurePlan::Field& f : plan.fields) {
    if (f.offset < 0) continue;
    const int length = types.length(f.type);
    auto now = ed.view_now(structure);
    if (!now) return std::unexpected(now.error());
    const DataType& s = **now;
    if ((s.zero_length() ? 1 : s.length) < f.offset + length) continue;  // getLength
    std::optional<std::string> name, comment;
    // getComponentAt: the first with a length that starts there.
    for (const DataType::Component& c : s.components) {
      if (c.offset == f.offset && c.length > 0) {
        name = c.name;
        comment = c.comment;
        break;
      }
    }
    (void)ed.replace_struct_component(structure, static_cast<int>(f.offset), f.type, length, name, comment);  // Msg.debug on failure
  }
  out.structure = structure;
  auto pointer = ed.resolve_type(TypeSpec::pointer(TypeSpec::stored(structure)));
  if (!pointer) return std::unexpected(pointer.error());
  out.pointer = *pointer;
  if (!this_param) {
    // commitVariable: updateDBVariable(var.getSymbol(), null, pointer, USER_DEFINED).
    const decomp::HighVariable& h = high.tree->variables[static_cast<std::size_t>(var.high)];
    const decomp::HighSymbol* symbol = high.locals.find(h.symbol);
    if (symbol != nullptr) {
      // Its InvalidInputException (an auto-parameter, a bad storage) is logged and passed over.
      auto r = ed.commit_high_variable_type(function.id, high, *symbol, varnode, TypeSpec::stored(*pointer));
      out.retyped = r.has_value();
      if (!r) out.commit_error = r.error().message;
    }
  }
  return out;
}

}  // namespace geryon::edit
