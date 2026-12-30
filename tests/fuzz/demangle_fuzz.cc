// libFuzzer harness for the demanglers: a symbol name comes straight from the binary.
//
// The first input byte picks the demangler and its options, and the rest is the name, or for the
// GNU parser the text a demangler gave back. What parses is printed in full: the name, the
// signature and the plate comment all walk what the parser built.

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

#include "geryon/demangle/demangled.hh"
#include "geryon/demangle/gnu.hh"
#include "geryon/demangle/microsoft.hh"

using namespace geryon::demangle;

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  if (size == 0) return 0;
  const std::uint8_t choice = data[0];
  const std::string text(reinterpret_cast<const char*>(data) + 1, size - 1);
  try {
    NodePtr node;
    if ((choice & 1) != 0) {
      MicrosoftOptions options;
      options.only_known_patterns = (choice & 2) != 0;
      options.error_on_remaining_chars = (choice & 4) != 0;
      options.use_encoded_anonymous_namespace = (choice & 8) != 0;
      options.apply_udt_argument_type_tag = (choice & 16) != 0;
      options.architecture_size = (choice & 32) != 0 ? 64 : 32;
      options.interpret_as_function = (choice & 64) != 0;
      node = parse_microsoft(text, options);
    } else {
      static const Replacements none;
      node = parse_gnu("_Z1fv", text, (choice & 2) != 0, none);
    }
    if (node != nullptr) {
      (void)node->name();
      (void)node->namespace_string();
      (void)node->signature((choice & 128) != 0);
      (void)node->plate_comment();
    }
  } catch (const ParseError&) {
    // What Ghidra logs as a name it couldn't demangle.
  }
  return 0;
}
