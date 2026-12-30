#pragma once

#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/demangle/demangled.hh"

namespace geryon::demangle {

/// Text to find and what to put there, in order (GnuDemanglerReplacement).
using Replacements = std::vector<std::pair<std::string, std::string>>;

/// The analyzer's choices (GnuDemanglerOptions). `format` is empty for automatic.
struct GnuOptions {
  bool only_known_patterns = false, standard_replacements = true, deprecated = false;
  std::string format;
  int timeout_seconds = 3;
};

/// Every *.gnu.demangler.replacements.txt of the install, sorted by file name, with the
/// variants GnuDemanglerParser adds for std::__cxx11:: and __gnu_cxx::.
[[nodiscard]] Replacements load_replacements(const std::filesystem::path& install);

/// GnuDemanglerParser.parse. Throws ParseError where Java throws.
[[nodiscard]] NodePtr parse_gnu(std::string_view mangled, const std::string& demangled, bool simplify, const Replacements& replacements);

/// What GnuDemangler sends to the process for a symbol's name; empty if the name isn't sent.
[[nodiscard]] std::string gnu_request(std::string_view mangled, const GnuOptions& options);

/// GnuDemangler.demangle: what the process said about gnu_request(mangled), made into an object.
/// None if it isn't mangled. Throws ParseError where Java throws.
[[nodiscard]] NodePtr finish_gnu(std::string_view mangled, std::string output, const GnuOptions& options, const Replacements& replacements);

/// demangler_gnu running beside us (GnuDemanglerNativeProcess). A line goes in and a line comes
/// out, so a batch needs no more trips than the pipes do.
class GnuProcess {
 public:
  GnuProcess(std::filesystem::path install, GnuOptions options);
  ~GnuProcess();
  GnuProcess(const GnuProcess&) = delete;
  GnuProcess& operator=(const GnuProcess&) = delete;

  /// A result per name, in order; a name it can't answer in the timeout, which kills the
  /// process as it does Ghidra's, gets nullopt, and the rest go to a new one.
  [[nodiscard]] Result<std::vector<std::optional<std::string>>> demangle(const std::vector<std::string>& names);

 private:
  Result<void> start();
  void stop();
  [[nodiscard]] Result<std::filesystem::path> executable() const;

  std::filesystem::path install_;
  GnuOptions options_;
  int pid_ = -1, in_ = -1, out_ = -1;
};

}  // namespace geryon::demangle
