// libFuzzer harness for the assembler: a line as Patch Instruction's box, a
// script or the command line hands it over, parsed, resolved and assembled for one of four
// languages under its default context, and the box's completions of it.
//
// The first byte picks the language (x86-64, ARM, MIPS, AArch64) and, by its third bit, the
// wildcard assembler (the Search panel's Assembly with wildcards: resolve_wild, stopped after five
// seconds as Cancel would, since a whole table's wildcard can take minutes); the rest is the line.
// The languages come from the Ghidra install the app would find; with none, every input is let
// through.

#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <thread>

#include "geryon/asm/assembler.hh"
#include "geryon/ghidra_env/ghidra_env.hh"
#include "geryon/lang/language.hh"
#include "geryon/settings/builtin.hh"
#include "geryon/settings/store.hh"

using namespace geryon;

namespace {

constexpr std::array<const char*, 4> kLanguages = {"x86:LE:64:default", "ARM:LE:32:v8", "MIPS:BE:32:default", "AARCH64:LE:64:v8A"};

const lang::LanguageRegistry* registry() {
  static const std::unique_ptr<lang::LanguageRegistry> found = []() -> std::unique_ptr<lang::LanguageRegistry> {
    settings::Registry reg;
    (void)settings::register_builtin_settings(reg);
    (void)ghidra_env::register_settings(reg);
    const settings::Store store(reg);
    const auto discovery = ghidra_env::discover(store);
    if (!discovery.selected) return nullptr;
    auto languages = lang::LanguageRegistry::scan(discovery.selected->root / "Ghidra" / "Processors");
    if (!languages) return nullptr;
    return std::make_unique<lang::LanguageRegistry>(std::move(*languages));
  }();
  return found.get();
}

/// Each language's assembler, plain or wild, built once (a few seconds each).
const assembler::Assembler* assembler_for(std::size_t index, bool wild) {
  static std::array<std::shared_ptr<const assembler::Assembler>, 2 * kLanguages.size()> built;
  static std::array<bool, 2 * kLanguages.size()> tried{};
  const std::size_t slot = index * 2 + (wild ? 1 : 0);
  if (!tried[slot]) {
    tried[slot] = true;
    if (const lang::LanguageRegistry* r = registry()) {
      if (const lang::LanguageDescription* d = r->find(kLanguages[index])) {
        if (auto a = assembler::Assembler::for_language(*d, wild)) built[slot] = *a;
      }
    }
  }
  return built[slot].get();
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  if (size == 0 || size > 256) return 0;
  const bool wild = (data[0] & 4) != 0;
  const assembler::Assembler* a = assembler_for(data[0] % kLanguages.size(), wild);
  if (a == nullptr) return 0;
  const std::string line(reinterpret_cast<const char*>(data) + 1, size - 1);
  const std::uint64_t at = 0x401000;
  if (wild) {
    const assembler::NumericSymbols symbols;
    std::atomic<bool> stop{false};
    std::jthread watch([&stop](std::stop_token done) {
      for (int i = 0; i < 100 && !done.stop_requested(); ++i) std::this_thread::sleep_for(std::chrono::milliseconds(50));
      stop = true;
    });
    (void)a->resolve_wild(at, line, std::nullopt, symbols, &stop);
    return 0;
  }
  const std::optional<assembler::PatternBlock> context = a->default_context(at);
  if (!context) return 0;
  const assembler::NumericSymbols symbols;
  (void)a->assemble(at, line, *context, symbols);
  (void)a->suggestions(line, symbols);
  return 0;
}
