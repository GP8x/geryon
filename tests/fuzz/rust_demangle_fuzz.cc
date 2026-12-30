// libFuzzer harness for the Rust demangler (libs/demangle/src/rust.cc): a symbol name comes
// straight from the binary. The first input byte picks the format and options; the rest is
// the name, which goes through the legacy and v0 demanglers (both forms) and RustDemangler.demangle.
// What Java throws is ParseError; the limits (depth, output) keep each run small.

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

#include "geryon/demangle/demangled.hh"
#include "geryon/demangle/rust.hh"

using namespace geryon::demangle;

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  if (size == 0) return 0;
  const std::uint8_t choice = data[0];
  const std::string name(reinterpret_cast<const char*>(data) + 1, size - 1);
  static constexpr RustFormat kFormats[] = {RustFormat::Auto, RustFormat::Legacy, RustFormat::V0, RustFormat::Auto};
  RustOptions options;
  options.format = kFormats[choice & 3];
  options.only_known_patterns = (choice & 4) != 0;
  options.apply_calling_convention = (choice & 8) != 0;
  try {
    if (const auto text = rust_legacy(name)) (void)java_utf8(*text);
  } catch (const ParseError&) {
  }
  try {
    if (const auto text = rust_v0(name, (choice & 16) != 0)) (void)java_utf8(*text);
  } catch (const ParseError&) {
  }
  try {
    if (NodePtr node = demangle_rust(name, options)) {
      (void)node->name();
      (void)node->namespace_string();
      (void)node->signature((choice & 32) != 0);
      (void)node->plate_comment();
    }
  } catch (const ParseError&) {
    // What AbstractDemanglerAnalyzer logs as a name it couldn't demangle.
  }
  return 0;
}
