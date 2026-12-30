#pragma once

// AbstractPeDebugLoader.demangle: what DemanglerUtil.demangle makes of a debug symbol's name with
// the demanglers Ghidra finds, as the plate comment the PE loader gives the symbol's address.
// ClassSearcher orders them by priority and then class name: GNU, then Microsoft (Rust's and
// Swift's want source language ids, which a program being loaded hasn't got).

#include <filesystem>
#include <memory>
#include <string>
#include <string_view>

#include "geryon/demangle/gnu.hh"

namespace geryon::loaders::pe {

class SymbolDemangler {
 public:
  /// For a program in a language whose default space is `space_bits` wide, with the compiler spec
  /// `compiler_spec`, and the install at `install` (empty, and GNU's process won't start, as when
  /// Java's can't).
  SymbolDemangler(std::filesystem::path install, std::string_view compiler_spec, int space_bits);

  /// Each demangler's getSignature(true), joined by tabs; empty for none, and for an unchecked
  /// exception, which ends Java's loop. `function_exists` is whether a function starts at the
  /// symbol's address (MicrosoftMangledContext's FUNCTION_IF_EXISTS).
  [[nodiscard]] std::string plate(const std::string& name, bool function_exists);

 private:
  [[nodiscard]] demangle::NodePtr gnu(const std::string& name);

  std::filesystem::path install_;
  int space_bits_;
  bool gnu_applies_;
  demangle::GnuOptions gnu_options_;
  std::unique_ptr<demangle::GnuProcess> process_;  ///< started when a name needs it
  demangle::Replacements replacements_;
};

}  // namespace geryon::loaders::pe
