#pragma once

// Ghidra 12.2's Rust demangler (Features/Rust: RustDemangler, RustDemanglerLegacy,
// RustDemanglerV0 and RustDemanglerParser), ported natively. The demanglers work on Java's UTF-16
// strings, as their indexes, lengths and exception messages are Java's.

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

#include "geryon/demangle/demangled.hh"

namespace geryon::demangle {

/// RustDemanglerFormat.
enum class RustFormat : std::uint8_t { Auto, Legacy, V0 };

/// RustDemanglerOptions, with the DemanglerOptions the analyzer sets.
struct RustOptions {
  RustFormat format = RustFormat::Auto;
  bool only_known_patterns = true;
  bool apply_calling_convention = true;
};

/// RustSourceLanguageSpecExtension.RUSTCALL.
inline constexpr std::string_view kRustCall = "__rustcall";

/// RustDemanglerFormat.isAvailable(isDeprecated): V0 isn't the deprecated demangler's.
[[nodiscard]] bool rust_format_available(RustFormat format, bool deprecated);
/// The enum's name, and the format of a name; none for one that isn't.
[[nodiscard]] std::string_view rust_format_name(RustFormat format);
[[nodiscard]] std::optional<RustFormat> rust_format(std::string_view name);

/// RustDemangler.isRustMangled: _ZN, __ZN, _R or __R first.
[[nodiscard]] bool is_rust_mangled(std::string_view name);

/// RustDemanglerLegacy.demangle, as the Java String it returns; none where it returns null.
/// ParseError where Java throws, with the exception's message.
[[nodiscard]] std::optional<std::u16string> rust_legacy(std::string_view symbol);
/// RustDemanglerV0.demangle, or demangleAlternate (no hashes or type suffixes). A symbol that
/// recurses too deep in printing gives "{recursion limit reached}", as Java's does.
[[nodiscard]] std::optional<std::u16string> rust_v0(std::string_view symbol, bool alternate = false);

/// RustDemangler.demangle: a DemangledFunction (Kind::Function) named and placed by
/// RustDemanglerParser, its signature DEFAULT, with __rustcall where the options apply calling
/// conventions; null where neither demangler takes the name. ParseError where Java throws.
[[nodiscard]] NodePtr demangle_rust(std::string_view mangled, const RustOptions& options);

/// A Java String's bytes in UTF-8, as String.getBytes(UTF_8) gives them: a lone surrogate is '?'.
[[nodiscard]] std::string java_utf8(std::u16string_view s);

}  // namespace geryon::demangle
