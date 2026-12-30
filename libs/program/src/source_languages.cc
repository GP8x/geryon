#include "geryon/program/source_languages.hh"

#include <algorithm>
#include <array>
#include <optional>
#include <span>

namespace geryon::program {

std::set<std::string> find_source_languages(const Program& program) {
  const std::string format = program.option("Program Information", "Executable Format").value_or("");
  const auto& blocks = program.blocks();
  // Memory.getBlock: the first of the name.
  const auto block_named = [&](std::string_view name) -> const MemoryBlock* {
    const auto it = std::ranges::find(blocks, name, &MemoryBlock::name);
    return it == blocks.end() ? nullptr : &*it;
  };
  const auto any_named = [&](std::string_view prefix) {
    return std::ranges::any_of(blocks, [&](const MemoryBlock& b) { return b.name.starts_with(prefix); });
  };
  // A block's bytes, as MemoryByteProvider reads them: none of one not initialized.
  const auto bytes = [&](const MemoryBlock& b) -> std::optional<std::string> {
    std::string out(static_cast<std::size_t>(b.length), '\0');
    if (!b.initialized() || !program.read_block(b, 0, std::as_writable_bytes(std::span(out)))) return std::nullopt;
    return out;
  };
  // RustSourceLanguage.isRust: any of RustConstants.RUST_SIGNATURES in the block.
  const auto rust_in = [&](const MemoryBlock& b) {
    const auto text = bytes(b);
    return text && std::ranges::any_of(std::array<std::string_view, 3>{"RUST_BACKTRACE", "RUST_MIN_STACK", "/rustc/"},
                                       [&](std::string_view sig) { return text->find(sig) != std::string::npos; });
  };
  std::set<std::string> found;
  if (format == "Executable and Linking Format (ELF)") {
    // ElfComment.fromProgram: .comment's UTF-8 strings, each to its NUL (an unterminated one
    // reads none), one of them "rustc version .*" with no line terminator in it.
    bool rustc = false;
    if (const MemoryBlock* comment = block_named(".comment")) {
      if (const auto text = bytes(*comment); text && (text->empty() || text->back() == '\0')) {
        for (std::size_t at = 0; at < text->size();) {
          const std::size_t end = text->find('\0', at);
          const std::string_view line = std::string_view(*text).substr(at, end - at);
          const bool terminator = std::ranges::any_of(std::array<std::string_view, 5>{"\n", "\r", "\xC2\x85", "\xE2\x80\xA8", "\xE2\x80\xA9"},
                                                      [&](std::string_view t) { return line.find(t) != std::string_view::npos; });
          rustc = rustc || (line.starts_with("rustc version ") && !terminator);
          at = end + 1;
        }
      }
    }
    if (rustc || std::ranges::any_of(blocks, [&](const MemoryBlock& b) { return b.name == ".rodata" && rust_in(b); })) found.insert("Rust");
    if (any_named("swift")) found.insert("Swift");
  } else if (format == "Mac OS X Mach-O") {
    if (std::ranges::any_of(blocks, [&](const MemoryBlock& b) { return b.name == "__const" && b.comment == "__TEXT" && rust_in(b); })) found.insert("Rust");
    if (any_named("__swift")) found.insert("Swift");
    if (any_named("__objc_")) found.insert("Objective-C");
  } else if (format == "Portable Executable (PE)") {
    if (std::ranges::any_of(blocks, [&](const MemoryBlock& b) { return b.name == ".rdata" && rust_in(b); })) found.insert("Rust");
    if (any_named(".sw5")) found.insert("Swift");
  }
  return found;
}

}  // namespace geryon::program
