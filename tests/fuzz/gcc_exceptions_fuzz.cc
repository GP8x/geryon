// libFuzzer harness for the GCC Exception Handlers analyzer (libs/analysis/src/analyzers/
// gcc_exceptions.cc): the .eh_frame_hdr and its FDE table, the .eh_frame's and each
// .debug_frame's CIEs and FDEs, their augmentation data, the LSDAs' call site, action and type
// tables, and every DwarfDecoderFactory decoder on the way, marked up as Java marks them up, over
// a small x86-64 ELF kept in memory (tests/minimal_elf.hh, its code at 0x7fff0000). The input's
// sections are made blocks of it, the analyzer run over them, and each input's steps undone. What
// Java's classes throw (MemoryAccessException, ExceptionHandlerFrameException, a RuntimeException
// the analysis manager reports) is an answer, not a failure; the disassembly the analyzer
// schedules is left undone.
//
// The input is blocks, each started by the marker "\x7f" "EH", a byte for its name (modulo 5:
// .eh_frame_hdr, .eh_frame, .gcc_except_table, .debug_frame, .text) and its address's low 32 bits
// (little-endian); its bytes run to the next marker. A .text block is instead as many RETs as the
// first four of its bytes say (up to 64 KiB), executable, for the FDEs and call sites to land in.
// A block that overlaps another isn't made. The first byte before the first marker, where there
// is one, turns off Create Try Catch Comments with its low bit. tools/fuzz/seed-debug.py makes
// seeds of the corpus programs' sections.

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "../minimal_elf.hh"
#include "geryon/analysis/manager.hh"
#include "geryon/edit/editor.hh"
#include "trial_program.hh"

using namespace geryon;

namespace {

constexpr char kMarker[] = "\x7f" "EH";
constexpr std::size_t kMarkerSize = 3;
constexpr std::array<std::string_view, 5> kNames = {".eh_frame_hdr", ".eh_frame", ".gcc_except_table", ".debug_frame", ".text"};
constexpr std::size_t kText = 4;
constexpr std::uint64_t kMaxText = 0x10000;
constexpr std::uint8_t kRead = 4, kExecute = 1;  // MemoryBlockDB's flags

struct Block {
  std::size_t name = 0;
  std::uint64_t start = 0;
  std::vector<std::byte> bytes;
};

test::TrialProgram* trial() {
  static const std::unique_ptr<test::TrialProgram> p =
      test::TrialProgram::load(test::minimal_elf_x86_64(0x7fff0000, 0x1000), "gcc-exceptions-fuzz", "Executable and Linking Format (ELF)");
  return p.get();
}

std::unique_ptr<analysis::Analyzer> analyzer() {
  for (std::unique_ptr<analysis::Analyzer>& a : analysis::native_analyzers()) {
    if (a->name() == "GCC Exception Handlers") return std::move(a);
  }
  return nullptr;
}

std::uint32_t le32(std::span<const std::uint8_t> b) {
  std::uint32_t v = 0;
  for (std::size_t i = std::min<std::size_t>(4, b.size()); i-- > 0;) v = (v << 8) | b[i];
  return v;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  test::TrialProgram* p = trial();
  if (p == nullptr) return 0;
  static const std::unique_ptr<analysis::Analyzer> gcc = analyzer();
  if (gcc == nullptr) return 0;
  const std::string_view in(reinterpret_cast<const char*>(data), size);
  std::size_t at = in.find(std::string_view(kMarker, kMarkerSize));
  const bool comments = !(at != 0 && size != 0 && (data[0] & 1) != 0);
  std::vector<Block> blocks;
  while (at != std::string_view::npos && at + kMarkerSize + 5 <= size) {
    Block b;
    b.name = data[at + kMarkerSize] % kNames.size();
    b.start = le32({data + at + kMarkerSize + 1, 4});
    const std::size_t from = at + kMarkerSize + 5;
    at = in.find(std::string_view(kMarker, kMarkerSize), from);
    const std::size_t to = at == std::string_view::npos ? size : at;
    if (b.name == kText) {
      const std::uint64_t length = std::min<std::uint64_t>(le32({data + from, to - from}), kMaxText);
      b.bytes.assign(length, std::byte{0xc3});
    } else {
      const auto* first = reinterpret_cast<const std::byte*>(data + from);
      b.bytes.assign(first, first + (to - from));
    }
    if (!b.bytes.empty()) blocks.push_back(std::move(b));
  }
  if (std::ranges::none_of(blocks, [](const Block& b) { return b.name != kText; })) return 0;  // canAnalyze: none of its blocks
  gcc->set_option("Create Try Catch Comments", comments);
  p->analyze([&](analysis::Manager& manager) {
    const program::AddressSpace* space = manager.program().addresses().default_space();
    for (const Block& b : blocks) {
      (void)manager.step("Fuzz Blocks", [&]() -> Result<void> {
        const program::Address start{space, b.start};
        auto made = manager.editor().create_block_from_bytes(kNames[b.name], start, b.bytes, false);
        if (!made) return std::unexpected(made.error());
        return manager.editor().set_block_flags(*made, b.name == kText ? kRead | kExecute : kRead);
      });
    }
    if (!gcc->can_analyze(manager.program())) return;
    const auto row = manager.use_row(gcc.get());
    (void)gcc->added(manager, manager.model().memory());
    manager.restore_row(row);
    gcc->analysis_ended(manager);
  });
  return 0;
}
