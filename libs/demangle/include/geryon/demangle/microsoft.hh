#pragma once

#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "geryon/demangle/demangled.hh"

namespace geryon::demangle {

/// MicrosoftDemanglerOptions, with what MicrosoftMangledContext works out for one symbol.
struct MicrosoftOptions {
  bool only_known_patterns = true;
  bool error_on_remaining_chars = true;
  bool use_encoded_anonymous_namespace = true;
  bool apply_udt_argument_type_tag = false;
  int architecture_size = 32;
  bool interpret_as_function = false;
};

/// MicrosoftDemangler.demangle: null for a name that isn't one, or that has nothing to add
/// (a plain C symbol), and ParseError where Ghidra would log why it couldn't demangle it.
[[nodiscard]] NodePtr parse_microsoft(std::string_view mangled, const MicrosoftOptions& options);

/// What MicrosoftDemangler.demangle and demangleType come to: what they return (none where Java
/// returns null), or `failed` where they throw a DemangledException.
struct MicrosoftResult {
  NodePtr node;
  bool failed = false;
};
/// MicrosoftDemangler.demangle, telling a name it leaves alone from one it fails on.
[[nodiscard]] MicrosoftResult demangle_microsoft(std::string_view mangled, const MicrosoftOptions& options);
/// MicrosoftDemangler.demangleType: a DemangledDataType (Kind::DataType), whose `original` is the
/// text under the underlying output options.
[[nodiscard]] MicrosoftResult demangle_microsoft_type(std::string_view mangled, const MicrosoftOptions& options);

/// MicrosoftDemangler.demangleType of a type's mangled name, then MDMangUtils.consolidateSymbolPath
/// (simple) with its regular name: the namespaces and name, outermost first. None where it doesn't
/// demangle, or yields no parts.
[[nodiscard]] std::optional<std::vector<std::string>> microsoft_type_symbol_path(std::string_view mangled, const std::optional<std::string>& regular);

}  // namespace geryon::demangle
