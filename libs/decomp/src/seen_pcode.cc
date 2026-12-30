#include "geryon/decomp/seen_pcode.hh"

#include "geryon/program/functions.hh"
#include "geryon/program/program.hh"
#include "geryon/decomp/inject.hh"

namespace geryon::decomp {

namespace {

constexpr int kCall = 7, kCallOther = 9;  // opcodes.hh

}  // namespace

SeenPcode::SeenPcode(listing::ListingModel& model) : model_(model) {}

SeenPcode::~SeenPcode() = default;

Result<std::unique_ptr<SeenPcode>> SeenPcode::open(listing::ListingModel& model) {
  std::unique_ptr<SeenPcode> out(new SeenPcode(model));
  auto library = InjectLibrary::load(model.program(), model.sleigh());
  if (!library) return std::unexpected(library.error());
  out->injects_ = std::make_unique<InjectLibrary>(std::move(*library));
  return out;
}

std::vector<lang::PcodeOpData> SeenPcode::of(program::Address a, std::vector<lang::PcodeOpData> ops) const {
  // FlowInfo.injectPcode: what's injected replaces the op that asked for it.
  std::vector<lang::PcodeOpData> out;
  const auto next = a.offset + static_cast<std::uint64_t>(model_.instruction_length(a));
  for (lang::PcodeOpData& op : ops) {
    const InjectLibrary::Payload* payload = nullptr;
    lang::SnippetSite site;
    site.space = a.space->name;
    site.base = a.offset;
    site.next = next;
    if (op.code == kCallOther && !op.inputs.empty()) {
      const auto names = model_.user_op_names();
      const auto index = static_cast<std::size_t>(op.inputs.front().offset);
      if (index < names.size()) payload = injects_->find(Queries::Inject::CallOtherFixup, names[index]);
      site.inputs.assign(op.inputs.begin() + 1, op.inputs.end());
      if (op.output) site.outputs.push_back(*op.output);
    } else if (op.code == kCall && !op.inputs.empty()) {
      const lang::PcodeVarnode& target = op.inputs.front();
      if (const program::AddressSpace* space = model_.program().addresses().find(target.space)) {
        const program::Function* called = model_.function_at({space, target.offset});
        if (called != nullptr) {
          const program::Function& resolved = model_.functions().resolved(*called);
          if (resolved.call_fixup) payload = injects_->find(Queries::Inject::CallFixup, *resolved.call_fixup);
        }
      }
      site.call = target.offset;
    }
    if (payload == nullptr || payload->snippet < 0) {
      out.push_back(std::move(op));
      continue;
    }
    auto injected = model_.sleigh().snippet_pcode(payload->snippet, site);
    if (!injected) {
      out.push_back(std::move(op));
      continue;
    }
    for (lang::PcodeOpData& made : *injected) out.push_back(std::move(made));
  }
  return out;
}

}  // namespace geryon::decomp
