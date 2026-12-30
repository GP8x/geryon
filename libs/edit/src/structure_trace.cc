// FillOutStructureHelper's walk and what it reads types with (Ghidra 12.2), shared by Auto Create
// Structure and the evidence view.

#include "structure_trace.hh"

#include <algorithm>

#include "geryon/program/program.hh"
#include "geryon/program/prototype.hh"

namespace geryon::edit::trace {

std::optional<TypeSpec> high_type(Types& types, const HighTree& tree, int varnode) {
  if (varnode < 0) return std::nullopt;
  const HighVarnode& v = tree.varnodes[static_cast<std::size_t>(varnode)];
  if (v.high < 0) return std::nullopt;
  const auto& type = tree.variables[static_cast<std::size_t>(v.high)].type;
  if (type == nullptr) return std::nullopt;
  return types.ed().type_from_high(*type);
}

std::optional<TypeSpec> trace_forward(Types& types, const HighTree& tree, int varnode) {
  std::optional<TypeSpec> res = high_type(types, tree, varnode);
  const HighVarnode& v = tree.varnodes[static_cast<std::size_t>(varnode)];
  if (v.reads.size() == 1) {
    const HighOp& op = tree.ops[static_cast<std::size_t>(v.reads.front())];
    if (op.code == kCast) res = types.most_specific(res, high_type(types, tree, op.output));
  }
  return res;
}

std::optional<TypeSpec> trace_backward(Types& types, const HighTree& tree, int varnode) {
  std::optional<TypeSpec> res = high_type(types, tree, varnode);
  const HighVarnode& v = tree.varnodes[static_cast<std::size_t>(varnode)];
  if (v.def >= 0) {
    const HighOp& op = tree.ops[static_cast<std::size_t>(v.def)];
    if (op.code == kCast && !op.inputs.empty()) res = types.most_specific(res, high_type(types, tree, op.inputs[0]));
  }
  return res;
}

int slot(const HighOp& op, int vn) {
  for (std::size_t i = 0; i < op.inputs.size(); ++i) {
    if (op.inputs[i] == vn) return static_cast<int>(i);
  }
  return -1;
}

namespace {

program::VarType var_type(Types& types, const std::optional<TypeSpec>& t) {
  if (!t) return program::VarType::stored(0);
  switch (t->kind) {
    case TypeSpec::Kind::Stored: return program::VarType::stored(t->id);
    case TypeSpec::Kind::Pointer:
      return program::VarType::pointer(t->target != nullptr ? var_type(types, *t->target) : program::VarType::stored(0), t->count);
    case TypeSpec::Kind::Builtin: {
      program::VarType v = program::VarType::undefined(types.length(*t));
      if (t->builtin != nullptr) {
        v.metatype = t->builtin->metatype;
        v.aligned = types.ed().types().builtin_metrics(t->builtin->class_name).aligned_length;
      }
      return v;
    }
    default: return program::VarType::undefined(std::max(1, types.length(*t)));
  }
}

}  // namespace

std::optional<program::Address> param_address(Types& types, const program::FunctionManager& functions, const HighTree& tree, const HighOp& op, int s,
                                              program::Address callee) {
  const auto f = functions.entries().find(callee);
  if (f == functions.entries().end() || f->second == nullptr) return std::nullopt;
  const program::Function& function = *f->second;
  // Function.getParameters: the auto-parameters, then the rest.
  const std::vector<program::Variable> params = functions.parameters(function);
  const auto first = [](const program::VariableStorage& storage) -> std::optional<program::Address> {
    if (storage.varnodes.empty()) return std::nullopt;
    return storage.varnodes.front().address;
  };
  if (s - 1 < static_cast<int>(params.size())) return first(params[static_cast<std::size_t>(s - 1)].storage);
  const program::PrototypeModel* model = functions.conventions().find(functions.convention_name(function));
  if (model == nullptr) model = functions.conventions().default_model();
  if (model == nullptr) return std::nullopt;
  std::vector<program::VarType> list{program::VarType::stored(0)};  // DataType.DEFAULT's return
  for (int i = 1; i <= s; ++i) list.push_back(var_type(types, high_type(types, tree, op.inputs[static_cast<std::size_t>(i)])));
  const auto storage = model->storage_locations(list, function.varargs(), false);
  if (s >= static_cast<int>(storage.size())) return std::nullopt;
  return first(storage[static_cast<std::size_t>(s)]);
}

void walk(Types& types, const HighTree& tree, int representative, const std::vector<int>& instances, std::int64_t start, WalkHooks& hooks) {
  std::deque<std::pair<int, std::int64_t>> todo;
  std::set<int> done;
  todo.emplace_back(representative, start);
  for (const int vn : instances) {
    done.insert(vn);
    if (vn != representative) todo.emplace_back(vn, start);
  }
  const auto put = [&](int output, std::int64_t offset) {
    if (output < 0 || done.contains(output)) return;
    todo.emplace_back(output, offset);
    done.insert(output);
  };
  while (!todo.empty()) {
    const auto [vn, offset] = todo.front();
    todo.pop_front();
    if (vn < 0) continue;
    const std::vector<int> reads = tree.varnodes[static_cast<std::size_t>(vn)].reads;
    for (const int at : reads) {
      const HighOp& op = tree.ops[static_cast<std::size_t>(at)];
      const auto in = [&](std::size_t i) -> const HighVarnode* {
        return i < op.inputs.size() && op.inputs[i] >= 0 ? &tree.varnodes[static_cast<std::size_t>(op.inputs[i])] : nullptr;
      };
      switch (op.code) {
        case kIntSub:
        case kIntAdd: {
          const HighVarnode* c = in(1);
          if (c == nullptr || !is_constant(*c)) break;
          const std::int64_t value = java_signed(*c);
          const std::int64_t moved = offset + (op.code == kIntAdd ? value : -value);
          if (hooks.sane(moved)) {
            put(op.output, moved);
            hooks.moved(moved);
          }
          break;
        }
        case kPtradd: {
          const HighVarnode* index = in(1);
          const HighVarnode* size = in(2);
          if (index == nullptr || size == nullptr || !is_constant(*index) || !is_constant(*size)) break;
          const std::int64_t moved = offset + java_signed(*index) * static_cast<std::int64_t>(size->offset);
          if (hooks.sane(moved)) {
            put(op.output, moved);
            hooks.moved(moved);
          }
          break;
        }
        case kPtrsub: {
          const HighVarnode* c = in(1);
          if (c == nullptr || !is_constant(*c)) break;
          const std::int64_t moved = offset + java_signed(*c);
          if (hooks.sane(moved)) {
            put(op.output, moved);
            hooks.moved(moved);
          }
          break;
        }
        case kSegmentop:
          put(op.output, offset);
          hooks.moved(offset);
          break;
        case kLoad:
          if (op.output < 0) break;
          hooks.load(offset, op, trace_forward(types, tree, op.output));
          break;
        case kStore:
          if (slot(op, vn) != 1 || op.inputs.size() < 3) break;  // stored into, not the value stored
          hooks.store(offset, op, trace_backward(types, tree, op.inputs[2]));
          break;
        case kCast:
        case kMultiequal:
        case kCopy: put(op.output, offset); break;
        case kCall:
          if (offset == 0) {
            const int s = slot(op, vn);
            if (s > 0 && s < static_cast<int>(op.inputs.size())) hooks.call_whole(op, s);
          } else {
            hooks.reference(offset, op, trace_backward(types, tree, vn));
          }
          break;
        case kCallind: hooks.reference(offset, op, trace_backward(types, tree, vn)); break;
        default: break;
      }
    }
  }
}

}  // namespace geryon::edit::trace
