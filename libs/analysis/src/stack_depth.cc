#include "geryon/analysis/commands.hh"
#include "geryon/analysis/manager.hh"
#include "geryon/analysis/symbolic.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/registers.hh"

namespace geryon::analysis {

using program::Address;

namespace {

/// CallDepthChangeInfo's evaluator: where the stack pointer stands before each instruction.
class StackDepths final : public ContextEvaluator {
 public:
  StackDepths(const program::Register& reg, std::map<Address, int>& depths) : reg_(reg), depths_(depths) {}
  bool evaluate_context_before(VarnodeContext& context, const FlowInstruction& instruction) override {
    const OptVn value = context.value(context.register_varnode(reg_), true);
    if (value && context.is_stack_symbolic(*value)) {
      const int shift = 8 * (8 - value->size);
      depths_[instruction.address] = static_cast<int>(static_cast<std::int64_t>(value->offset << shift) >> shift);
    }
    return false;
  }
  bool evaluate_reference(VarnodeContext&, const FlowInstruction&, int, Address, int, const std::string&) override { return false; }
  Constant evaluate_constant(VarnodeContext&, const FlowInstruction&, int, std::uint64_t, int, const program::AddressSpace*, const std::string&) override { return {}; }

 private:
  const program::Register& reg_;
  std::map<Address, int>& depths_;
};

}  // namespace

std::map<Address, int> stack_depths(listing::ListingModel& model, const program::Function& function, const std::filesystem::path& install) {
  std::map<Address, int> out;
  if (function.thunked) return out;
  const program::Program& program = model.program();
  const std::string& name = program.compiler_spec().stack_pointer;
  const program::Register* stack = name.empty() ? nullptr : program.registers().find(name);
  if (stack == nullptr) return out;
  Manager manager(model, install);
  StackDepths evaluator(*stack, out);
  SymbolicPropagator propagator(manager, &evaluator);
  propagator.set_register(function.entry, *stack);
  out[function.entry] = 0;
  (void)propagator.flow_constants(function.entry, nullptr);
  return out;
}

}  // namespace geryon::analysis
