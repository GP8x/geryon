// RttiAnalyzer of Ghidra 12.2 (Windows x86 PE RTTI Analyzer): MSVC's run-time type
// information found from the type_info vftable its type descriptors point at, each descriptor
// laid down, then the complete object locators that point at them, with what they lead to: class
// hierarchy and base class descriptors, base class arrays and vftables, whose functions are made.
// The models and commands are msvc/'s, which the PE exception handling analyzer shares.

#include <set>
#include <string>
#include <vector>

#include "analyzers.hh"
#include "byte_patterns.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/program.hh"
#include "msvc/rtti.hh"

namespace geryon::analysis {

namespace {

using program::Address;
using program::AddressSet;

constexpr std::string_view kName = "Windows x86 PE RTTI Analyzer";
constexpr std::string_view kRttiFound = "RTTI Found";

/// ProgramMemoryUtil.getMemoryBlocksStartingWithName over all of memory: the initialized blocks
/// whose names start so, in memory's order.
std::vector<const program::MemoryBlock*> blocks_starting(const program::Program& p, std::string_view prefix) {
  std::vector<const program::MemoryBlock*> out;
  for (const program::MemoryBlock& b : p.blocks()) {
    if (b.initialized() && b.name.starts_with(prefix)) out.push_back(&b);
  }
  return out;
}

/// ProgramMemoryUtil.findDirectReferences(program, blocks, alignment, to): where the blocks hold
/// `to` as a pointer, at aligned addresses, in address order. A match may run past its block's end
/// into memory that follows on.
std::set<Address> direct_references(msvc::Context& ctx, const std::vector<const program::MemoryBlock*>& blocks, int alignment, Address to) {
  const std::vector<std::uint8_t> pattern = msvc::direct_address_bytes(to, ctx.program().big_endian());
  std::set<Address> found;
  for (const program::MemoryBlock* b : blocks) {
    const auto wanted = static_cast<int>(std::min<std::uint64_t>(b->length + pattern.size() - 1, INT32_MAX));
    const std::vector<std::uint8_t> bytes = ctx.bytes(b->start, wanted);
    for (std::size_t at = 0; at < b->length && at + pattern.size() <= bytes.size(); ++at) {
      ctx.check_canceled();
      const auto it = std::search(bytes.begin() + static_cast<std::ptrdiff_t>(at), bytes.end(), pattern.begin(), pattern.end());
      if (it == bytes.end()) break;
      at = static_cast<std::size_t>(it - bytes.begin());
      if (at >= b->length) break;
      const Address a{b->start.space, b->start.offset + at};
      if (a.offset % static_cast<std::uint64_t>(alignment) == 0) found.insert(a);
    }
  }
  return found;
}

/// One run of the analyzer.
class Run {
 public:
  explicit Run(Manager& manager) : ctx_(manager, std::string(kName)) {}

  void analyze() {
    const std::optional<Address> common = msvc::type_info_vftable(ctx_);
    if (!common) {
      ctx_.set_program_boolean(std::string(kRttiFound), false);
      return;
    }
    msvc::create_type_info_vftable_symbol(ctx_, *common);
    // locatePotentialRTTI0Entries: whatever the analyzer was given, the .data blocks' pointers to
    // the type_info vftable.
    const std::set<Address> possible = direct_references(ctx_, blocks_starting(ctx_.program(), ".data"), ctx_.pointer_size(), *common);
    process_rtti0(possible);
    ctx_.set_program_boolean(std::string(kRttiFound), true);
  }

 private:
  /// processRtti0: each type descriptor, then the locators of those that were laid down.
  void process_rtti0(const std::set<Address>& possible) {
    std::vector<Address> located;
    for (const Address a : possible) {
      ctx_.check_canceled();
      if (msvc::CreateTypeDescriptorCommand(ctx_, a, validation_, apply_).apply()) located.push_back(a);
    }
    process_rtti4s(located);
  }

  /// processRtti4sForRtti0: the .rdata, .data and .text blocks searched for the locators, all of
  /// them laid down by one command.
  void process_rtti4s(const std::vector<Address>& rtti0s) {
    AddressSet blocks;
    for (const std::string_view prefix : {".rdata", ".data", ".text"}) {
      for (const program::MemoryBlock* b : blocks_starting(ctx_.program(), prefix)) blocks.add(b->start, b->end());
    }
    ctx_.check_canceled();
    const std::vector<Address> rtti4s = refs_to_rtti0(blocks, rtti0s);
    if (!rtti4s.empty()) (void)msvc::CreateRtti4Command(ctx_, rtti4s, blocks, validation_, apply_).apply();
  }

  /// getRefsToRtti0: each place that refers to a type descriptor as a locator's would (an image base
  /// offset on 64 bits, an address on 32) where a valid locator refers to it directly and through
  /// its class hierarchy.
  std::vector<Address> refs_to_rtti0(const AddressSet& blocks, const std::vector<Address>& rtti0s) {
    std::vector<BytePattern> patterns;
    for (const Address a : rtti0s) {
      BytePattern p;
      p.bits = ctx_.is_64bit() ? msvc::image_base_offset_bytes(a, ctx_.image_base()) : msvc::direct_address_bytes(a, ctx_.program().big_endian());
      p.mask.assign(p.bits.size(), 0xff);
      patterns.push_back(std::move(p));
    }
    std::vector<Address> found;
    if (patterns.empty()) return found;
    const PatternSearcher searcher(std::move(patterns));
    searcher.search(ctx_.program(), blocks, [&](const BytePattern& pattern, Address at) {
      if (at.offset < msvc::Rtti4Model::kRtti0PointerOffset) return true;  // subtractNoWrap overflows
      const Address possible{at.space, at.offset - msvc::Rtti4Model::kRtti0PointerOffset};
      msvc::Rtti4Model model(ctx_, possible, validation_);
      try {
        model.validate();
      } catch (const msvc::InvalidDataType&) {
        return true;
      }
      if (model.refers_to_rtti0(rtti0s[static_cast<std::size_t>(pattern.index)])) found.push_back(possible);
      return true;
    });
    return found;
  }

  msvc::Context ctx_;
  msvc::ValidationOptions validation_;
  msvc::ApplyOptions apply_;
};

class RttiAnalyzer final : public Analyzer {
 public:
  RttiAnalyzer() : Analyzer(std::string(kName), "Finds and creates RTTI metadata structures and associated vf tables.", AnalyzerType::Byte) {
    set_one_time();
    // After the demangler, so its labels and comments are there first.
    set_priority(priority::kReference - 1);  // REFERENCE_ANALYSIS.before()
    set_default_enabled(true);
  }

  [[nodiscard]] bool can_analyze(const program::Program& p) const override { return msvc::visual_studio_or_clang_pe(p); }

  [[nodiscard]] Result<bool> added(Manager& manager, const program::AddressSet&) override {
    // hasRun: the option is there once it's run (since 10.3), found or not.
    if (manager.program().option("Program Information", kRttiFound)) return true;
    try {
      Run run(manager);
      run.analyze();
    } catch (const msvc::Canceled&) {
      return true;
    } catch (const msvc::EditFailure& e) {
      return std::unexpected(e.error);
    } catch (const msvc::JavaError& e) {
      return fail(Errc::InvalidArgument, e.type + ": " + e.what());
    } catch (const msvc::AddressOutOfBounds& e) {
      return fail(Errc::InvalidArgument, std::string("ghidra.program.model.address.AddressOutOfBoundsException: ") + e.what());
    } catch (const msvc::InvalidDataType& e) {
      return fail(Errc::InvalidArgument, std::string("ghidra.program.model.data.InvalidDataTypeException: ") + e.what());
    }
    return true;
  }
};

}  // namespace

void add_rtti_analyzers(std::vector<std::unique_ptr<Analyzer>>& out) { out.push_back(std::make_unique<RttiAnalyzer>()); }

}  // namespace geryon::analysis
