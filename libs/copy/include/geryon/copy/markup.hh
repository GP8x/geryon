#pragma once

// Copy Special's Labels and Comments (CodeBrowserClipboardProvider.getCodeUnitInfo and
// CodeUnitInfo): what a range's code units carry, by their offset from its start, as JSON under
// Geryon's own MIME type, so it pastes into another program (CodeUnitInfoPasteCmd, the
// changeset's markup_paste) where Ghidra's stays inside one JVM.

#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/program/address_set.hh"

namespace geryon::listing {
class ListingModel;
}

namespace geryon::copy {

/// The clipboard's MIME type for it.
inline constexpr std::string_view kMarkupMime = "application/x-geryon-markup+json";

struct MarkupSymbol {
  std::string name;
  std::string source;  ///< SourceType's name: USER_DEFINED, ANALYSIS, IMPORTED, DEFAULT, AI
};

struct MarkupVariable {
  std::string name, source;
  std::int64_t stack_offset = 0;  ///< a stack variable's
  std::string storage;            ///< another's first varnode, "space:offset" in hex
  int first_use = 0;
  std::optional<std::string> comment;
};

/// CodeUnitInfo.
struct MarkupInfo {
  std::int64_t index = 0;  ///< bytes from the start of what was copied
  bool dynamic = false;
  std::optional<MarkupSymbol> primary;
  bool primary_function = false;
  std::vector<MarkupSymbol> function_scope, others;
  /// Comment lines by CommentType ordinal: EOL, PRE, POST, PLATE, REPEATABLE.
  std::array<std::vector<std::string>, 5> comments;
  std::optional<std::string> function_name;
  std::vector<std::string> function_comments;
  std::vector<MarkupVariable> stack, vars;

  /// hasSymbols.
  [[nodiscard]] bool has_symbols() const { return primary.has_value() || !function_scope.empty() || !others.empty(); }
};

/// getCodeUnitInfo over a selection: the functions starting in it (labels), its primary
/// symbols' addresses with every symbol there (labels), its code units with comments (comments),
/// in that order, each code unit once.
[[nodiscard]] std::vector<MarkupInfo> markup_infos(const listing::ListingModel& model, const program::AddressSet& set, bool labels, bool comments);

/// As JSON, and back.
[[nodiscard]] std::string markup_json(const std::vector<MarkupInfo>& infos, bool labels, bool comments);
struct Markup {
  std::vector<MarkupInfo> infos;
  bool labels = true, comments = true;  ///< what was copied
};
[[nodiscard]] Result<Markup> parse_markup(std::string_view json);

}  // namespace geryon::copy
