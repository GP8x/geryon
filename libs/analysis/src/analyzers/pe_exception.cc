// PEExceptionAnalyzer of Ghidra 12.2 (Windows x86 PE Exception Handling): the FuncInfo structures
// MSVC's C++ frame handler reads, found by their magic number in the .rdata blocks (the .text ones
// where there's no .rdata), each one that looks valid laid down with the tables it points at: the
// unwind map, the try block map and its catch handlers, the IP to state map and the ES type list.
// The unwind actions and catch handlers are labeled and made functions, and the type descriptors
// the handlers catch laid down as RTTI's are. The models and commands are msvc/'s.

#include <algorithm>
#include <string>
#include <vector>

#include "analyzers.hh"
#include "geryon/program/program.hh"
#include "msvc/eh.hh"

namespace geryon::analysis {

namespace {

using program::Address;
using program::AddressSet;

constexpr std::string_view kName = "Windows x86 PE Exception Handling";
// The most entries a FuncInfo's maps are expected to have (MAX_MAP_ENTRY_COUNT).
constexpr int kMaxMapEntryCount = 16000;
constexpr int kAlignment = 4;
constexpr int kChunk = 1 << 20;

/// ProgramMemoryUtil.getMemoryBlocksStartingWithName: the initialized blocks that meet the set and
/// whose names start so, as one set.
AddressSet blocks_starting(const program::Program& p, const AddressSet& set, std::string_view prefix) {
  AddressSet out;
  for (const program::MemoryBlock& b : p.blocks()) {
    if (b.initialized() && b.name.starts_with(prefix) && set.intersects(b.start, b.end())) out.add(b.start, b.end());
  }
  return out;
}

/// One run of the analyzer.
class Run {
 public:
  explicit Run(Manager& manager) : manager_(manager), ctx_(manager, std::string(kName)) {}

  /// added: false where it's canceled.
  bool analyze(const AddressSet& set) {
    AddressSet eh_blocks = blocks_starting(ctx_.program(), set, ".rdata");
    if (eh_blocks.empty()) eh_blocks = blocks_starting(ctx_.program(), set, ".text");
    // Only the exception handling blocks, where they're loaded and initialized and in the set.
    const AddressSet loaded = ctx_.program().loaded_and_initialized();
    const std::vector<Address> matches = search(loaded.intersection(set).intersection(eh_blocks));
    std::uint64_t done = 0;
    for (const Address a : matches) {
      manager_.monitor().set_progress(done++, matches.size());
      if (manager_.monitor().canceled()) return false;
      if (a.offset % kAlignment != 0) continue;
      // Each FuncInfo that looks valid is made by a command of its own, which makes its own model.
      msvc::EHFunctionInfoModel model(ctx_, a, validation_);
      try {
        model.validate();
        model.validate_counts(kMaxMapEntryCount);
        model.validate_locations_in_same_block();
        (void)msvc::CreateEHFuncInfoCommand(ctx_, a, validation_, apply_).apply();
      } catch (const msvc::InvalidDataType&) {
        // Not a FuncInfo: nothing's said, as the analyzer's only looking.
      }
    }
    return true;
  }

 private:
  /// MemorySearcher.findAll of the magic number pattern over each range of the set: a match lies
  /// within its range. Java's matcher takes the matches one after another, never overlapping, but
  /// one that could be a FuncInfo can't overlap the one before it, so every four bytes are looked at
  /// where they start; the analyzer skips the unaligned ones.
  std::vector<Address> search(const AddressSet& where) {
    std::vector<Address> out;
    const bool big_endian = ctx_.program().big_endian();
    for (const AddressSet::Range& r : where.ranges()) {
      std::uint64_t at = r.first.offset;
      while (at + 3 <= r.last.offset && at + 3 >= at) {
        ctx_.check_canceled();
        const std::uint64_t left = r.last.offset - at + 1;
        const int wanted = static_cast<int>(std::min<std::uint64_t>(left, kChunk + 3));
        const std::vector<std::uint8_t> bytes = ctx_.bytes({r.first.space, at}, wanted);
        if (bytes.size() < 4) break;
        const std::size_t starts = std::min<std::size_t>(bytes.size() - 3, kChunk);
        for (std::size_t i = 0; i < starts; ++i) {
          if (msvc::matches_func_info_magic(bytes.data() + i, big_endian)) out.push_back({r.first.space, at + i});
        }
        at += starts;
      }
    }
    return out;
  }

  Manager& manager_;
  msvc::Context ctx_;
  msvc::ValidationOptions validation_;
  msvc::ApplyOptions apply_;
};

class PeExceptionAnalyzer final : public Analyzer {
 public:
  PeExceptionAnalyzer() : Analyzer(std::string(kName), "Marks up exception handling data structures within a Visual Studio windows PE program.", AnalyzerType::Byte) {
    set_priority(priority::kFormat + 2);  // FORMAT_ANALYSIS.after().after()
    set_default_enabled(true);
  }

  [[nodiscard]] bool can_analyze(const program::Program& p) const override { return msvc::visual_studio_or_clang_pe(p); }

  [[nodiscard]] Result<bool> added(Manager& manager, const program::AddressSet& set) override {
    try {
      Run run(manager);
      return run.analyze(set);
    } catch (const msvc::Canceled&) {
      return false;
    } catch (const msvc::EditFailure& e) {
      return std::unexpected(e.error);
    } catch (const msvc::JavaError& e) {
      return fail(Errc::InvalidArgument, e.type + ": " + e.what());
    } catch (const msvc::AddressOutOfBounds& e) {
      return fail(Errc::InvalidArgument, std::string("ghidra.program.model.address.AddressOutOfBoundsException: ") + e.what());
    } catch (const msvc::UndefinedValue& e) {
      return fail(Errc::InvalidArgument, std::string("ghidra.util.exception.UndefinedValueException: ") + e.what());
    }
  }
};

}  // namespace

void add_pe_exception_analyzers(std::vector<std::unique_ptr<Analyzer>>& out) { out.push_back(std::make_unique<PeExceptionAnalyzer>()); }

}  // namespace geryon::analysis
