// X86FunctionPurgeAnalyzer with FunctionPurgeAnalysisCmd, and SegmentedCallingConventionAnalyzer:
// what x86 code's returns say about how its functions are called.

#include <algorithm>
#include <array>

#include "analyzers.hh"
#include "geryon/analysis/commands.hh"
#include "geryon/edit/editor.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/instructions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/prototype.hh"
#include "geryon/program/symbols.hh"

namespace geryon::analysis {

namespace {

using program::Address;
using program::AddressSet;

constexpr int kMaximumInstructions = 2048;

std::string lower(std::string text) {
  std::ranges::transform(text, text.begin(), [](unsigned char c) { return std::tolower(c); });
  return text;
}

class X86FunctionPurge final : public Analyzer {
 public:
  X86FunctionPurge()
      : Analyzer("X86 Function Callee Purge", "Figures out the function Purge value for Callee cleaned up function call parameters (stdcall) on X86 platforms.",
                 AnalyzerType::Function) {
    set_priority(priority::kFunction);
    set_default_enabled(true);
  }

  [[nodiscard]] bool can_analyze(const program::Program& program) const override {
    return program.addresses().default_space()->bits <= 32 && program.language().processor == "x86";
  }

  [[nodiscard]] Result<bool> added(Manager& manager, const AddressSet& set) override {
    listing::ListingModel& model = manager.model();
    if (model.program().addresses().default_space()->segmented) set_up_near_far(manager);
    std::vector<Address> entries;
    for (const auto& [entry, function] : model.functions().entries()) {
      if (set.contains(entry)) entries.push_back(entry);
    }
    for (const Address entry : entries) {
      if (manager.monitor().canceled()) return false;
      if (auto r = analyze(manager, entry); !r) return std::unexpected(r.error());
    }
    return true;
  }

 private:
  // setupNearFarModels: stdcall far, cdecl far, stdcall near, cdecl near.
  void set_up_near_far(Manager& manager) {
    near_far_ = {};
    const program::CallingConventions& conventions = manager.model().functions().conventions();
    for (const std::string& name : conventions.names()) {
      const program::PrototypeModel* model = conventions.find(name);
      if (model == nullptr || model->is_merged()) continue;
      int at = -1;
      const bool unknown = model->extrapop() == program::PrototypeModel::kUnknownExtrapop;
      if (model->stackshift() == 4) {
        at = unknown ? 0 : model->extrapop() == 4 ? 1 : -1;
      } else if (model->stackshift() == 2) {
        at = unknown ? 2 : model->extrapop() == 2 ? 3 : -1;
      }
      if (at >= 0 && near_far_[static_cast<std::size_t>(at)].empty()) near_far_[static_cast<std::size_t>(at)] = name;
    }
  }

  // findPurgeInstruction: the first RET, or a terminal call for want of one.
  [[nodiscard]] static std::optional<Address> find_purge(listing::ListingModel& model, const AddressSet& body) {
    int count = kMaximumInstructions;
    std::optional<Address> backup;
    const auto& all = model.instruction_reader().all();
    for (const AddressSet::Range& range : body.ranges()) {
      for (auto it = all.lower_bound(range.first); it != all.end() && it->first <= range.last && count > 0; ++it, --count) {
        auto in = model.instruction_reader().view(it->second);
        if (!in) continue;
        const program::FlowTypeInfo flow = program::flow_type_info((*in)->flow_type());
        if (!flow.terminal) continue;
        const std::string mnemonic = lower((*in)->mnemonic);
        if (mnemonic == "ret" || mnemonic == "retf") return it->first;
        if (flow.call) backup = it->first;
      }
    }
    return backup;
  }

  // getPurgeValue.
  [[nodiscard]] static std::optional<int> purge_of(listing::ListingModel& model, Address at) {
    const program::InstructionReader::Stored* stored = model.instruction_reader().find(at);
    if (stored == nullptr) return std::nullopt;
    auto in = model.instruction_reader().view(*stored);
    if (!in) return std::nullopt;
    if (program::flow_type_info((*in)->flow_type()).call) {
      const auto refs = model.references().from().find(at);
      if (refs == model.references().from().end()) return std::nullopt;
      for (const program::Reference& reference : refs->second) {
        if (!program::is_flow_ref_type(model.ref_type_name(reference.type))) continue;
        const program::Function* f = model.function_at(reference.to);
        if (f != nullptr && !model.functions().resolved(*f).noreturn()) return model.functions().resolved(*f).purge;
      }
      return std::nullopt;
    }
    return !(*in)->op_scalar.empty() && (*in)->op_scalar[0] ? static_cast<int>((*in)->op_scalar[0]->signed_value()) : 0;
  }

  Result<void> analyze(Manager& manager, Address entry) {
    listing::ListingModel& model = manager.model();
    const program::Function* f = model.function_at(entry);
    if (f == nullptr) return {};
    const program::Function& function = model.functions().resolved(*f);
    if (function.purge != -1 && function.purge <= 128 && function.purge >= -128) return {};
    AddressSet body;
    for (const auto& [first, last] : f->body) body.add(first, last);
    std::optional<Address> at = find_purge(model, body);
    if (!at) at = find_purge(model, function_body(manager, entry));
    if (!at) return {};
    const std::int64_t id = f->symbol->id;
    if (const auto purge = purge_of(model, *at); purge && *purge != -1) {
      if (auto r = manager.step("Set Purge", [&] { return manager.editor().set_stack_purge(id, *purge); }); !r) return r;
    }
    return set_prototype_model(manager, id, entry, *at);
  }

  // setPrototypeModel.
  Result<void> set_prototype_model(Manager& manager, std::int64_t id, Address entry, Address at) {
    listing::ListingModel& model = manager.model();
    if (near_far_[0].empty() && near_far_[1].empty() && near_far_[2].empty() && near_far_[3].empty()) return {};
    if (program::flow_type_info(model.flow_type_at(at).value_or("")).call) return {};
    const program::Function* f = model.function_at(entry);
    // getSignatureSource: a thunk's is its thunked function's.
    if (f == nullptr || model.functions().signature_source(*f) != model.symbols().default_source) return {};
    const auto byte = model.bytes(at, 1);
    if (byte.empty()) return {};
    const std::string* convention = nullptr;
    switch (byte[0]) {
      case 0xc3: convention = &near_far_[3]; break;
      case 0xcb: convention = &near_far_[1]; break;
      case 0xc2: convention = &near_far_[2]; break;
      case 0xca: convention = &near_far_[0]; break;
      default: break;
    }
    if (convention == nullptr || convention->empty()) return {};
    const std::string name = *convention;
    (void)manager.step("Set Convention", [&] { return manager.editor().set_calling_convention(id, name); });  // if it can't change, it stays
    return {};
  }

  std::array<std::string, 4> near_far_;
};

class SegmentedCallingConvention final : public Analyzer {
 public:
  SegmentedCallingConvention()
      : Analyzer("Segmented X86 Calling Conventions", "Analyzes X86 programs with segmented address spaces to identify a calling convention for each function.",
                 AnalyzerType::Function) {
    set_default_enabled(true);
    set_one_time();
  }

  [[nodiscard]] bool can_analyze(const program::Program& program) const override { return program.addresses().default_space()->segmented; }

  [[nodiscard]] Result<bool> added(Manager& manager, const AddressSet& set) override {
    listing::ListingModel& model = manager.model();
    std::vector<Address> returns;
    const auto& all = model.instruction_reader().all();
    for (const AddressSet::Range& range : set.ranges()) {
      for (auto it = all.lower_bound(range.first); it != all.end() && it->first <= range.last; ++it) {
        auto in = model.instruction_reader().view(it->second);
        if (in && lower((*in)->mnemonic).starts_with("ret")) returns.push_back(it->first);
      }
    }
    for (const Address at : returns) {
      const auto byte = model.bytes(at, 1);
      if (byte.empty()) continue;
      std::string_view convention;
      switch (byte[0]) {
        case 0xca: convention = "__stdcall16far"; break;
        case 0xcb: convention = "__cdecl16far"; break;
        case 0xc3: convention = "__cdecl16near"; break;
        case 0xc2: convention = "__stdcall16near"; break;
        default: continue;
      }
      const program::Function* f = model.function_containing(at);
      if (f == nullptr) continue;
      const std::int64_t id = f->symbol->id;
      if (auto r = manager.step("Set Convention", [&] { return manager.editor().set_calling_convention(id, convention); }); !r) manager.log(name(), r.error().message);
    }
    return true;
  }
};

}  // namespace

void add_x86_function_analyzers(std::vector<std::unique_ptr<Analyzer>>& out) {
  out.push_back(std::make_unique<X86FunctionPurge>());
  out.push_back(std::make_unique<SegmentedCallingConvention>());
}

Result<void> function_purge_command(Manager& manager, const AddressSet& entries) {
  X86FunctionPurge command;
  // "Unsupported operation for language …", to the application log only.
  if (!command.can_analyze(manager.program())) return {};
  auto r = command.added(manager, entries);
  if (!r) return std::unexpected(r.error());
  return {};
}

}  // namespace geryon::analysis
