// The decompiler's retyping commands: ForceUnionAction's Force Union Field and
// CreatePointerRelative's Adjust Pointer Offset.

#include <QFormLayout>
#include <QLineEdit>
#include <QPushButton>
#include <QStringList>
#include <QVBoxLayout>

#include <optional>
#include <set>

#include "geryon/changeset/changeset.hh"
#include "geryon/decomp/high.hh"
#include "geryon/decomp/markup.hh"
#include "geryon/edit/editor.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/data_types.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/symbols.hh"
#include "geryon/ui/edit_commands.hh"
#include "geryon/ui/drop_down.hh"
#include "geryon/ui/form_dialog.hh"
#include "geryon/ui/main_window.hh"
#include "geryon/ui/messages.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/words.hh"

namespace geryon::ui {

namespace {

using changeset::Value;

constexpr int kMultiequal = 60, kIndirect = 61, kSubpiece = 63, kPtrsub = 66;

const program::DataTypeRecord* past_typedefs(const program::DataTypeManager& types, const program::DataTypeRecord* r) {
  while (r != nullptr && r->kind == program::TypeKind::Typedef) r = types.find(r->target);
  return r;
}

/// A decompiler type's program type: by its id, else its name.
const program::DataTypeRecord* record_of(const program::DataTypeManager& types, const decomp::HighType& t) {
  if (t.kind != decomp::HighType::Kind::Base) return nullptr;
  if (const program::DataTypeRecord* r = types.find(static_cast<std::int64_t>(t.id))) return r;
  if (t.name.empty()) return nullptr;
  for (const program::DataTypeRecord& r : types.all()) {
    if (r.name == t.name) return &r;
  }
  return nullptr;
}

/// A component's field name as shown: its own, or getDefaultFieldName (a union's "field<n>").
QString field_name(const program::DataTypeRecord& holder, const program::TypeComponent& c) {
  if (c.name) return QString::fromStdString(*c.name);
  return holder.is_union ? QStringLiteral("field%1").arg(c.ordinal) : QStringLiteral("field%1_0x%2").arg(c.ordinal).arg(c.offset, 0, 16);
}

/// How a varnode's type is the union (typeIsUnionRelated): the union itself, a pointer to it, or a
/// part of it; with that type's length.
struct Related {
  enum class Kind { Union, Pointer, Partial };
  Kind kind = Kind::Union;
  int offset = 0;  ///< a part's, in the union
  int length = 0;
};

constexpr int kCopy = 1, kCast = 64, kPtradd = 65;

/// CreatePointerRelative.TreeSearch's data type: a pointer-relative typedef, or a structure a
/// pointer points to; by its record.
struct Valid {
  const program::DataTypeRecord* type = nullptr;
  bool typedef_relative = false;
  [[nodiscard]] bool operator==(const Valid& o) const { return type == o.type; }
};

/// TreeSearch: the walk back (or on) from a pointer through copies, casts, phi-nodes and field
/// offsets to one whose type is a structure's pointer, or a relative pointer's.
class TreeSearch {
 public:
  TreeSearch(const decomp::HighTree& tree, const program::DataTypeManager& types) : tree_(tree), types_(types) {}

  struct Found {
    const program::DataTypeRecord* type = nullptr;
    int offset = 0;
  };

  // getValidDataType.
  [[nodiscard]] Valid valid(int varnode) const {
    if (varnode < 0) return {};
    const int high = tree_.varnodes[static_cast<std::size_t>(varnode)].high;
    if (high < 0 || tree_.variables[static_cast<std::size_t>(high)].type == nullptr) return {};
    const decomp::HighType& t = *tree_.variables[static_cast<std::size_t>(high)].type;
    const program::DataTypeRecord* r = nullptr;
    if (t.kind == decomp::HighType::Kind::Pointer) {
      r = t.target != nullptr ? record_of(types_, *t.target) : nullptr;
    } else {
      r = record_of(types_, t);
      while (r != nullptr && r->kind == program::TypeKind::Typedef) {
        const program::DataTypeRecord* base = past_typedefs(types_, r);
        if (base != nullptr && base->kind == program::TypeKind::Pointer && r->component_offset != 0) return {r, true};
        r = types_.find(r->target);
      }
      if (r == nullptr || r->kind != program::TypeKind::Pointer) return {};
      r = types_.find(r->target);
    }
    if (r == nullptr || r->kind != program::TypeKind::Composite || r->is_union) return {};
    return {r, false};
  }

  // searchBackward.
  [[nodiscard]] std::optional<Found> backward(int varnode, std::size_t depth) const {
    struct Node {
      int op = -1, slot = 0, offset = 0;
      Valid type;
    };
    std::vector<Node> stack;
    std::set<int> marked;
    Node current;
    std::size_t at = 0;  // the node `current` is, on the stack (or none yet)
    bool on_stack = false;
    Valid original = valid(varnode);
    if (original.typedef_relative) original = {};
    for (;;) {
      if (varnode >= 0) {
        Node& node = on_stack ? stack[at] : current;
        node.type = valid(varnode);
        if (node.type.type != nullptr && !(node.type == original) && node.offset > 0) return strip(node.type, node.offset);
        const int def = tree_.varnodes[static_cast<std::size_t>(varnode)].def;
        if (def >= 0 && stack.size() < depth && marked.insert(def).second) {
          const decomp::HighOp& op = tree_.ops[static_cast<std::size_t>(def)];
          if (op.code == kIndirect || op.code == kCast || op.code == kCopy || op.code == kMultiequal) {
            stack.push_back({def, 0, node.offset, {}});
          } else if (op.code == kPtrsub) {
            stack.push_back({def, 0, node.offset + constant(op.inputs.size() > 1 ? op.inputs[1] : -1), {}});
          }
        }
      }
      if (stack.empty()) break;
      at = stack.size() - 1;
      on_stack = true;
      Node& top = stack[at];
      // nextVarnode: past the first input only for a phi-node.
      const decomp::HighOp& op = tree_.ops[static_cast<std::size_t>(top.op)];
      varnode = -1;
      if ((top.slot == 0 || op.code == kMultiequal) && top.slot < static_cast<int>(op.inputs.size())) varnode = op.inputs[static_cast<std::size_t>(top.slot++)];
      if (varnode < 0) {
        stack.pop_back();
        on_stack = false;
      }
    }
    return std::nullopt;
  }

  // searchForward.
  [[nodiscard]] std::optional<Found> forward(int varnode, std::size_t depth) const {
    struct Node {
      int varnode = -1;
      std::size_t next = 0;  // its next read
      int offset = 0;
    };
    std::vector<Node> stack{{varnode, 0, 0}};
    std::set<int> marked;
    Valid original = valid(varnode);
    if (original.typedef_relative) original = {};
    while (!stack.empty()) {
      Node& current = stack.back();
      const std::vector<int>& reads = tree_.varnodes[static_cast<std::size_t>(current.varnode)].reads;
      if (current.next >= reads.size()) {
        stack.pop_back();
        continue;
      }
      const int read = reads[current.next++];
      if (stack.size() >= depth || !marked.insert(read).second) continue;
      const decomp::HighOp& op = tree_.ops[static_cast<std::size_t>(read)];
      std::optional<Node> next;
      if (op.code == kMultiequal || op.code == kIndirect || op.code == kCopy || op.code == kCast) {
        next = Node{op.output, 0, current.offset};
      } else if (op.code == kPtrsub) {
        next = Node{op.output, 0, current.offset + constant(op.inputs.size() > 1 ? op.inputs[1] : -1)};
      } else if (op.code == kPtradd && op.inputs.size() > 2 && is_constant(op.inputs[1])) {
        const std::uint64_t product = tree_.varnodes[static_cast<std::size_t>(op.inputs[1])].offset * tree_.varnodes[static_cast<std::size_t>(op.inputs[2])].offset;
        next = Node{op.output, 0, current.offset + static_cast<std::int32_t>(static_cast<std::uint32_t>(product))};
      }
      if (!next || next->varnode < 0) continue;
      const Valid type = valid(next->varnode);
      if (type.type != nullptr && !(type == original) && next->offset < 0) return strip(type, next->offset);
      stack.push_back(*next);
    }
    return std::nullopt;
  }

 private:
  [[nodiscard]] bool is_constant(int v) const {
    const decomp::HighVarnode& n = tree_.varnodes[static_cast<std::size_t>(v)];
    return n.space != nullptr && n.space->type == program::SpaceType::Constant;
  }
  [[nodiscard]] int constant(int v) const {
    return v < 0 ? 0 : static_cast<std::int32_t>(static_cast<std::uint32_t>(tree_.varnodes[static_cast<std::size_t>(v)].offset));
  }
  // stripTypeDef: a relative pointer's structure, its offset added.
  [[nodiscard]] Found strip(const Valid& type, int offset) const {
    if (!type.typedef_relative) return {type.type, offset};
    offset += static_cast<int>(type.type->component_offset);
    const program::DataTypeRecord* pointer = types_.find(type.type->target);
    return {pointer != nullptr ? types_.find(pointer->target) : nullptr, offset};
  }

  const decomp::HighTree& tree_;
  const program::DataTypeManager& types_;
};

/// CreatePointerRelative.buildDefaultName: the type, its offset, and what's there
/// (PcodeDataTypeManager.findPointerRelativeInner).
std::string relative_name(const program::DataTypeManager& types, const program::DataTypeRecord& base, int offset) {
  std::string inner = "undefined1";
  const program::DataTypeRecord* at = past_typedefs(types, &base);
  int left = offset;
  while (at != nullptr && at->kind == program::TypeKind::Composite && !at->is_union) {
    const program::TypeComponent* holding = nullptr;
    for (const program::TypeComponent& c : at->components) {
      if (left >= c.offset && left < c.offset + std::max(1, c.length)) holding = &c;
    }
    if (holding == nullptr) {
      if (left >= 0 && left < at->length) inner = "undefined";  // a gap: getComponentContaining's undefined filler
      break;
    }
    left -= holding->offset;
    if (left == 0) {
      inner = types.name(holding->type);
      break;
    }
    at = types.find(holding->type);
  }
  return base.name + (offset < 0 ? "_ptrminus_" : "_ptr_") + std::to_string(offset < 0 ? -offset : offset) + "_" + inner;
}

}  // namespace

// findUnion: the union a field token is of, else the one the token's variable is, points to or is
// part of.
const program::DataTypeRecord* EditCommands::union_at(const Spot& s) {
  if (!s.high || !s.high->tree || !s.token || s.function == nullptr) return nullptr;
  const decomp::HighTree& tree = *s.high->tree;
  const decomp::CToken& token = *s.token;
  const program::DataTypeManager& types = s.document->listing().types();
  if (s.field_holder) {
    const program::DataTypeRecord* holder = past_typedefs(types, types.find(*s.field_holder));
    if (holder != nullptr && holder->kind == program::TypeKind::Composite && holder->is_union) return holder;
  }
  const int token_varnode = token.varnode >= 0 ? tree.varnode(token.varnode) : -1;
  if (token_varnode >= 0) {
    const int high = tree.varnodes[static_cast<std::size_t>(token_varnode)].high;
    const decomp::HighVariable* v = high >= 0 ? &tree.variables[static_cast<std::size_t>(high)] : nullptr;
    if (v != nullptr && v->type != nullptr) {
      const decomp::HighType& t = *v->type;
      const program::DataTypeRecord* r = nullptr;
      if (t.kind == decomp::HighType::Kind::Pointer && t.target != nullptr) {
        r = record_of(types, *t.target);
      } else if (t.container != nullptr) {
        r = record_of(types, *t.container);
      } else if (const program::DataTypeRecord* base = past_typedefs(types, record_of(types, t))) {
        r = base->kind == program::TypeKind::Pointer ? types.find(base->target) : base;
      }
      r = past_typedefs(types, r);
      if (r != nullptr && r->kind == program::TypeKind::Composite && r->is_union) return r;
    }
  }
  return nullptr;
}

// isEnabledForDecompilerContext (CreatePointerRelative): the variable's type, past a typedef, is a
// pointer.
int EditCommands::pointer_at(const Spot& s) {
  if (!s.high || !s.high->tree || !s.token || s.high_symbol == nullptr || s.function == nullptr || s.function->symbol == nullptr) return 0;
  const decomp::HighTree& tree = *s.high->tree;
  const program::DataTypeManager& types = s.document->listing().types();
  const int varnode = s.token->varnode >= 0 ? tree.varnode(s.token->varnode) : -1;
  const int high = varnode >= 0 ? tree.varnodes[static_cast<std::size_t>(varnode)].high : -1;
  const decomp::HighType* type = high >= 0 ? tree.variables[static_cast<std::size_t>(high)].type.get() : nullptr;
  if (type == nullptr) return 0;
  if (type->kind == decomp::HighType::Kind::Pointer) return type->size;
  const program::DataTypeRecord* r = past_typedefs(types, record_of(types, *type));
  return r != nullptr && r->kind == program::TypeKind::Pointer ? types.length(r->id) : 0;
}

namespace {

/// The structure or union a type is, or that a pointer to it or an array of it holds; 0 for none.
std::int64_t structure_in(const program::DataTypeManager& types, const program::DataTypeRecord* r) {
  r = past_typedefs(types, r);
  for (int depth = 0; r != nullptr && depth < 8 && (r->kind == program::TypeKind::Pointer || r->kind == program::TypeKind::Array); ++depth) {
    r = past_typedefs(types, types.find(r->target));
  }
  return r != nullptr && r->kind == program::TypeKind::Composite ? r->id : 0;
}

std::int64_t structure_in(const program::DataTypeManager& types, const decomp::HighType& type) {
  const decomp::HighType* t = &type;
  while ((t->kind == decomp::HighType::Kind::Pointer || t->kind == decomp::HighType::Kind::Array) && t->target != nullptr) t = t->target.get();
  return structure_in(types, record_of(types, *t));
}

}  // namespace

std::int64_t EditCommands::structure_at(const Spot& s) {
  listing::ListingModel& model = s.document->listing();
  const program::DataTypeManager& types = model.types();
  if (s.field_holder) return *s.field_holder;
  if (s.function != nullptr && (s.variable != 0 || s.on_return)) {
    std::optional<program::VarType> type;
    if (s.variable == 0) {
      type = model.functions().return_value(*s.function).type;
    } else {
      for (const auto* list : {&s.function->params, &s.function->locals}) {
        for (const program::Variable& v : *list) {
          if (v.symbol == s.variable) type = v.type;
        }
      }
    }
    if (type && type->kind == program::VarType::Kind::Pointer && type->target != nullptr) {
      const program::VarType pointed = *type->target;
      type = pointed;
    }
    return type && type->kind == program::VarType::Kind::Stored ? structure_in(types, types.find(type->id)) : 0;
  }
  // In the C: the variable's own type, or where it's a global, the data's.
  if (s.high == nullptr || !s.token) return 0;
  if (s.high_symbol != nullptr) return structure_in(types, s.high_symbol->type);
  if (s.token->varnode < 0 || !s.high->tree) return 0;
  const decomp::HighTree& tree = *s.high->tree;
  const int varnode = tree.varnode(s.token->varnode);
  const int high = varnode >= 0 ? tree.varnodes[static_cast<std::size_t>(varnode)].high : -1;
  const auto type = high >= 0 ? tree.variables[static_cast<std::size_t>(high)].type : nullptr;
  if (const std::int64_t found = type != nullptr ? structure_in(types, *type) : 0; found != 0) return found;
  const auto data = s.named ? model.data_type_id_at(*s.named) : std::nullopt;
  return data ? structure_in(types, types.find(*data)) : 0;
}

// ForceUnionAction: what the access at the cursor reads a union as, forced: a union facet,
// stored as Ghidra stores it (HighFunctionDBUtil.writeUnionFacet, by address).
void EditCommands::force_union_field(QString choice) {
  auto s = spot();
  if (!s) return;
  if (!s->high || !s->high->tree || !s->token || s->function == nullptr) return refuse(tr("Force Union Field works on a union's field or variable in the decompiler"));
  const decomp::HighTree& tree = *s->high->tree;
  const decomp::CToken& token = *s->token;
  listing::ListingModel& model = s->document->listing();
  const program::DataTypeManager& types = model.types();

  const program::DataTypeRecord* union_type = union_at(*s);
  if (union_type == nullptr) return refuse(tr("Force Union Field works on a union's field or variable in the decompiler"));

  // typeIsUnionRelated: how a varnode's type is the union, if it is.
  const auto related = [&](int varnode) -> std::optional<Related> {
    if (varnode < 0) return std::nullopt;
    const int high = tree.varnodes[static_cast<std::size_t>(varnode)].high;
    if (high < 0) return std::nullopt;
    const decomp::HighVariable& v = tree.variables[static_cast<std::size_t>(high)];
    if (v.type != nullptr) {
      const decomp::HighType& t = *v.type;
      if (t.kind == decomp::HighType::Kind::Pointer && t.target != nullptr) {
        const program::DataTypeRecord* inner = record_of(types, *t.target);
        if (inner != nullptr && inner->id == union_type->id) return Related{Related::Kind::Pointer, 0, t.size};
      } else if (t.container != nullptr) {
        const program::DataTypeRecord* inner = past_typedefs(types, record_of(types, *t.container));
        if (inner != nullptr && inner->id == union_type->id) return Related{Related::Kind::Partial, t.container_offset, t.size};
      } else if (const program::DataTypeRecord* base = past_typedefs(types, record_of(types, t))) {
        if (base->kind == program::TypeKind::Pointer) {
          const program::DataTypeRecord* inner = types.find(base->target);
          if (inner != nullptr && inner->id == union_type->id) return Related{Related::Kind::Pointer, 0, types.length(base->id)};
        } else if (base->id == union_type->id) {
          return Related{Related::Kind::Union, 0, types.length(base->id)};
        }
      }
    }
    // A truncated symbol: the symbol's type is the union.
    const decomp::HighSymbol* symbol = v.symbol != 0 ? s->high->locals.find(v.symbol) : nullptr;
    if (symbol == nullptr) return std::nullopt;
    const program::DataTypeRecord* r = past_typedefs(types, record_of(types, symbol->type));
    if (r == nullptr || r->id != union_type->id) return std::nullopt;
    return Related{Related::Kind::Union, 0, types.length(r->id)};
  };
  const auto lone_read = [&](int v) {
    const std::vector<int>& reads = tree.varnodes[static_cast<std::size_t>(v)].reads;
    return reads.size() == 1 ? reads.front() : -1;
  };
  const auto slot_of = [&](int op, int v) {
    const std::vector<int>& inputs = tree.ops[static_cast<std::size_t>(op)].inputs;
    return static_cast<int>(std::ranges::find(inputs, v) - inputs.begin());
  };

  // determineFacet: the op at the cursor and which of its varnodes is the union's.
  int op = token.op >= 0 ? tree.op(static_cast<std::uint32_t>(token.op)) : -1;
  if (op < 0) return refuse(tr("Couldn't force the union field: the decompiler says nothing of what's at the cursor"));
  int varnode = -1, slot = 0;
  std::optional<Related> parent;
  const auto code = [&](int o) { return tree.ops[static_cast<std::size_t>(o)].code; };
  const auto input = [&](int o, int i) {
    const std::vector<int>& inputs = tree.ops[static_cast<std::size_t>(o)].inputs;
    return i < static_cast<int>(inputs.size()) ? inputs[static_cast<std::size_t>(i)] : -1;
  };
  const auto output = [&](int o) { return tree.ops[static_cast<std::size_t>(o)].output; };
  const auto constant_zero = [&](int v) { return v >= 0 && tree.varnodes[static_cast<std::size_t>(v)].offset == 0; };
  if (code(op) == kPtrsub) {
    if ((parent = related(input(op, 0)))) {
      varnode = input(op, 0);
      slot = 0;
      if (constant_zero(input(op, 1))) {  // an artificial op
        do {
          const int next_varnode = output(op);
          const int next = next_varnode >= 0 ? lone_read(next_varnode) : -1;
          if (next < 0) break;
          op = next;
          varnode = next_varnode;
          slot = slot_of(op, varnode);
        } while (code(op) == kPtrsub && constant_zero(input(op, 1)));
      }
    } else if ((parent = related(output(op)))) {
      varnode = output(op);
      slot = -1;
      const int read = lone_read(varnode);
      if (read >= 0 && code(read) != kMultiequal && code(read) != kIndirect) {
        op = read;
        slot = slot_of(op, varnode);
      }
    } else {
      op = -1;
    }
  } else {
    const int inputs = static_cast<int>(tree.ops[static_cast<std::size_t>(op)].inputs.size());
    for (slot = 0; slot < inputs; ++slot) {
      varnode = input(op, slot);
      if ((parent = related(varnode))) break;
    }
    if (parent) {
      // SUBPIECE picks the field itself, by what it gives.
      if (code(op) == kSubpiece && slot == 0 && parent->kind != Related::Kind::Pointer) {
        slot = -1;
        varnode = output(op);
      }
    } else {
      slot = -1;
      varnode = output(op);
      if (varnode < 0 || !(parent = related(varnode))) op = -1;
    }
  }
  if (op < 0 || varnode < 0 || !parent) return refuse(tr("Couldn't force the union field: the decompiler says nothing of what's at the cursor"));

  // buildFieldOptions: the fields that fit the varnode, and every field.
  int size = tree.varnodes[static_cast<std::size_t>(varnode)].size;
  int start = 0;
  bool exact = true;
  if (parent->kind == Related::Kind::Pointer) size = 0;
  if (parent->kind == Related::Kind::Partial) {
    start = parent->offset;
    exact = false;
  }
  const int end = start + size;
  const QString none = QStringLiteral("(no field)");
  QStringList all{none}, fits;
  std::vector<const program::TypeComponent*> fit_fields;  // fits' components; none for "(no field)"
  if (size == 0 || !exact || size == parent->length) {
    fits << none;
    fit_fields.push_back(nullptr);
  }
  std::vector<program::TypeComponent> components = union_type->components;
  std::ranges::sort(components, {}, &program::TypeComponent::ordinal);
  for (const program::TypeComponent& c : components) {
    const QString name = field_name(*union_type, c);
    all << name;
    const int c_start = union_type->is_union ? 0 : c.offset, c_end = c_start + c.length;
    if (size == 0 || (exact && start == c_start && end == c_end) || (!exact && start >= c_start && end <= c_end)) {
      fits << name;
      fit_fields.push_back(&c);
    }
  }
  // selectFieldNumber.
  if (fits.size() < 2) return refuse(tr("Only one field fits the selected variable"));
  const int current = static_cast<int>(all.indexOf(QString::fromStdString(token.text)));
  const QString union_name = QString::fromStdString(union_type->name);
  if (choice.isEmpty()) {
    // A quick pick: no field first, then each field that fits with its type and size, the one it
    // reads as now lit.
    Pick k;
    k.title = tr("Read %1 as which field?").arg(union_name);
    k.placeholder = tr("Type a field's name or type");
    k.code = true;
    k.what = tr("field(s)");
    for (int i = 0; i < static_cast<int>(fits.size()); ++i) {
      const program::TypeComponent* c = fit_fields[static_cast<std::size_t>(i)];
      PickRow row;
      if (c == nullptr) {
        row.title = tr("No field");
        row.quiet = tr("the decompiler chooses");
      } else {
        row.title = fits[i];
        const int length = std::max(c->length, 0);
        row.quiet = QStringLiteral("%1, %2").arg(QString::fromStdString(types.display_name(c->type)), tr("%n byte(s)", nullptr, static_cast<int>(length)));
      }
      if (current >= 0 && fits[i] == all[current]) {
        row.trail = tr("now");
        k.current = i;
      }
      k.rows.push_back(std::move(row));
    }
    const std::optional<int> chosen = ui::pick(s->host, k);
    if (!chosen || *chosen < 0 || *chosen >= static_cast<int>(fits.size())) return;
    choice = fits[*chosen];
  }
  const int picked = static_cast<int>(all.indexOf(choice));
  if (picked < 0 || picked == current) return;  // the field it has already, or none of them

  const decomp::DynamicHash hash = decomp::op_hash(tree, op, slot);
  if (!hash.address) return refuse(tr("Couldn't force the union field: nothing tells this use from the others"));
  changeset::Item item;
  item.op = "union_facet";
  item.fields = {{"entry", Value::text(s->function->entry.str())},
                 {"type", Value::text(types.path(union_type->id))},
                 {"field", Value::integer(picked - 1)},
                 {"address", Value::text(hash.address->str())},
                 {"hash", Value::integer(static_cast<std::int64_t>(hash.hash))},
                 {"address_based", Value::boolean(true)}};
  changeset::ChangeSet cs;
  cs.label = "Force Union";
  cs.items.push_back(std::move(item));
  if (auto done = s->document->apply_changeset(cs); !done) return refuse(tr("force the union field"), done.error());
  Note note;
  note.undo = undo_last(&window_, s->document.get());
  notify(&window_, picked == 0 ? tr("The decompiler chooses how to read %1").arg(union_name) : tr("Reads %1 as %2").arg(union_name, all[picked]), Tone::Success,
         std::move(note));
}

// CreatePointerRelative (Create Relative Pointer, Ghidra's Adjust Pointer Offset): a typedef of
// a pointer to a structure that points `offset` bytes into it (the component_offset setting), the
// pointer variable at the cursor retyped as it.
void EditCommands::relative_pointer(QString type_text, std::optional<int> offset, QString name) {
  auto s = spot();
  if (!s) return;
  const decomp::HighSymbol* symbol = s->high_symbol;
  if (!s->high || !s->high->tree || !s->token || symbol == nullptr || s->function == nullptr || s->function->symbol == nullptr) {
    return refuse(tr("Adjust Pointer Offset works on a pointer variable in the decompiler"));
  }
  const decomp::HighTree& tree = *s->high->tree;
  listing::ListingModel& model = s->document->listing();
  const program::DataTypeManager& types = model.types();
  const int varnode = s->token->varnode >= 0 ? tree.varnode(s->token->varnode) : -1;
  const int pointer_size = pointer_at(*s);
  if (pointer_size <= 0) return refuse(tr("Adjust Pointer Offset works on a pointer variable in the decompiler"));

  // collectInitialInfo: what it's a pointer into, back along its flow, else on.
  const TreeSearch search(tree, types);
  std::optional<TreeSearch::Found> found = search.backward(varnode, 5);
  if (!found) {
    found = search.forward(varnode, 5);
    if (found) found->offset = -found->offset;
  }
  if (found && found->type == nullptr) found.reset();

  // The dialog (RelativePointerDialog), unless the values are given.
  std::optional<std::int64_t> base_id;
  QString error;
  // What the error is about.
  enum class Part { Type, Offset, Name };
  Part wrong = Part::Offset;
  // A typedef of that name already there with another offset: what changing it means, said while
  // it stands.
  QString clash;
  const auto check = [&](const QString& t, const QString& o, const QString& n) -> bool {
    clash.clear();
    error.clear();
    wrong = Part::Offset;
    bool ok = false;
    // Integer.decode: 0x, # or a leading 0 for octal.
    QString number = o.trimmed();
    const bool negative = number.startsWith('-');
    if (negative || number.startsWith('+')) number.remove(0, 1);
    int base = 10;
    if (number.startsWith(QLatin1String("0x"), Qt::CaseInsensitive)) {
      base = 16;
      number.remove(0, 2);
    } else if (number.startsWith('#')) {
      base = 16;
      number.remove(0, 1);
    } else if (number.size() > 1 && number.startsWith('0')) {
      base = 8;
      number.remove(0, 1);
    }
    const int value = number.toInt(&ok, base);
    if (!ok) {
      error = tr("The offset is a number of bytes, such as 8 or 0x10");
      return false;
    }
    offset = negative ? -value : value;
    wrong = Part::Name;
    if (n.isEmpty()) {
      error = tr("The pointer's type needs a name");
      return false;
    }
    name = n;
    wrong = Part::Type;
    // Only a type the program has (validateUserSelection), of a fixed length.
    const program::DataTypeRecord* chosen = types.listed_named(t.trimmed().toStdString());
    if (chosen == nullptr) {
      for (const program::DataTypeRecord& r : types.all()) {
        if (r.name == t.trimmed().toStdString()) chosen = &r;
      }
    }
    if (chosen == nullptr || types.length(chosen->id) <= 0) {
      error = t.trimmed().isEmpty() ? tr("Name the type it points into") : tr("There's no type %1 of a fixed size here").arg(t.trimmed());
      return false;
    }
    base_id = chosen->id;
    wrong = Part::Name;
    // findPreexistingTypeDef: a type of that name in the chosen type's category.
    const std::string category = types.type_category(chosen->id);
    const program::DataTypeRecord* there = types.listed_named((category == "/" ? "/" : category + "/") + name.toStdString());
    if (there != nullptr) {
      const program::DataTypeRecord* pointer = there->kind == program::TypeKind::Typedef ? types.find(there->target) : nullptr;
      const program::DataTypeRecord* pointed = pointer != nullptr && pointer->kind == program::TypeKind::Pointer ? types.find(pointer->target) : nullptr;
      if (there->kind != program::TypeKind::Typedef) {
        error = tr("A type named %1 already exists").arg(name);
      } else if (pointer == nullptr || pointer->kind != program::TypeKind::Pointer) {
        error = tr("%1 already exists and isn't a typedef of a pointer").arg(name);
      } else if (pointed == nullptr || pointed->name != chosen->name || types.type_category(pointed->id) != category) {
        error = tr("%1 already exists and points into another type").arg(name);
      }
      if (!error.isEmpty()) return false;
      if (there->component_offset != *offset) {
        const std::int64_t old = there->component_offset;
        clash = (old == 1 || old == -1 ? tr("%1 already points %2 byte into %3, and other variables may use it")
                                       : tr("%1 already points %2 bytes into %3, and other variables may use it"))
                    .arg(name)
                    .arg(old)
                    .arg(QString::fromStdString(chosen->name));
      }
    }
    return true;
  };
  if (type_text.isEmpty()) {
    FormDialog dialog(&window_, QStringLiteral("relative_pointer"), QSize(520, 0));
    dialog.set_title(tr("Create a relative pointer"));
    dialog.set_state(tr("The type of %1 becomes a pointer some bytes into a structure").arg(QString::fromStdString(symbol->name)));
    dialog.set_icon("corner-down-right");
    QFormLayout* form = form_rows(dialog.body());
    auto* type_field = new QLineEdit(found ? QString::fromStdString(found->type->name) : QString(), &dialog);
    QStringList names;
    for (const program::DataTypeRecord* t : types.listed()) names << QString::fromStdString(t->name);
    names.removeDuplicates();
    complete_types(type_field, names, &types);
    auto* offset_field = new QLineEdit(QString::number(found ? found->offset : 0), &dialog);
    auto* name_field = new QLineEdit(found ? QString::fromStdString(relative_name(types, *found->type, found->offset)) : QString(), &dialog);
    form->addRow(tr("Data type"), type_field);
    form->addRow(tr("Offset"), offset_field);
    form->addRow(tr("Name"), name_field);
    // A clash with a typedef there, in the foot as the name is typed: Create becomes a red Change
    // offset and Enter takes Cancel while it stands, as the change reaches variables not on screen.
    const auto judge = [&] {
      (void)check(type_field->text(), offset_field->text(), name_field->text());
      dialog.set_accept(clash.isEmpty() ? tr("Create") : tr("Change offset"), !clash.isEmpty());
      dialog.set_check(clash, false);
      for (QLineEdit* f : {type_field, offset_field, name_field}) set_field_problem(f, {});
    };
    for (QLineEdit* f : {type_field, offset_field, name_field}) QObject::connect(f, &QLineEdit::textChanged, &dialog, judge);
    judge();
    dialog.set_accept_check([&] {
      if (check(type_field->text(), offset_field->text(), name_field->text())) return true;
      set_field_problem(wrong == Part::Type ? type_field : wrong == Part::Name ? name_field : offset_field, error);
      return false;
    });
    if (dialog.exec() != QDialog::Accepted) return;
  } else if (!check(type_text, QString::number(offset.value_or(found ? found->offset : 0)), name.isEmpty() && found ? QString::fromStdString(relative_name(types, *found->type, found->offset)) : name)) {
    return refuse(error);
  }

  // createTypeDef, then retypeSymbol.
  const program::DataTypeRecord* chosen = types.find(*base_id);
  const std::string category = types.type_category(chosen->id);
  std::int64_t relative = 0;
  const QString made = [&] {
    auto done = s->document->edit(tr("Create Relative Pointer"), [&](edit::Editor& ed) -> Result<void> {
      const program::DataTypeRecord* there = ed.types().listed_named((category == "/" ? "/" : category + "/") + name.toStdString());
      if (there != nullptr) {
        relative = there->id;
      } else {
        edit::DefinedType typedef_type;
        typedef_type.what = edit::DefinedType::What::Typedef;
        for (const QString& part : QString::fromStdString(category).split('/', Qt::SkipEmptyParts)) typedef_type.category.push_back(part.toStdString());
        typedef_type.name = name.toStdString();
        typedef_type.target = edit::TypeSpec::pointer(edit::TypeSpec::stored(chosen->id), pointer_size);
        auto id = ed.resolve_type(edit::TypeSpec::of(std::move(typedef_type)));
        if (!id) return std::unexpected(id.error());
        relative = *id;
      }
      // ComponentOffsetSettingsDefinition.setValue: 0 clears it.
      return ed.set_default_setting(relative, std::nullopt, "component_offset", *offset == 0 ? std::nullopt : std::optional<std::variant<std::int64_t, std::string>>(std::int64_t{*offset}));
    });
    return done ? QString() : QString::fromStdString(done.error().message);
  }();
  if (!made.isEmpty()) return refuse(refusal_text(tr("make the relative pointer"), made));
  const std::int64_t function = s->function->symbol->id;
  const decomp::HighSymbol held = *symbol;
  auto retyped = s->document->edit(tr("Retype Variable"), [&](edit::Editor& ed) { return ed.retype_high_variable(function, *s->high, held, -1, edit::TypeSpec::stored(relative)); });
  if (!retyped) refuse(tr("retype the variable"), retyped.error());
}

// EditStructureAction: the structure or union of what's at the cursor, in its editor.
void EditCommands::edit_variable_structure() {
  const auto s = here();
  if (!s) return;
  const std::int64_t type = structure_at(*s);
  if (type == 0) return refuse(tr("Put the cursor on a structure's or a union's variable or field, or on a pointer to one"));
  window_.open_type_editor(s->document.get(), nullptr, type);
}

}  // namespace geryon::ui
