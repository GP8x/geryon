#pragma once

#include <array>
#include <cstdint>
#include <filesystem>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/program/address.hh"

namespace geryon::program {
class Program;
}

namespace geryon::edit {

/// What's already there, for whoever wants to replace it. A default item is always
/// replaceable, so it isn't one of these.
enum class ItemState : std::uint8_t { Analysis, Imported, AiUnreviewed, AiReviewed, Human };
inline constexpr std::size_t kItemStates = 5;

/// A row of the overwrite matrix: which states one writer may replace.
struct OverwriteRow {
  std::array<bool, kItemStates> may{};
  [[nodiscard]] bool allows(ItemState state) const { return may[static_cast<std::size_t>(state)]; }
};

/// The writers that run without anyone watching: analysis, debug information, and the AI's
/// changes applied without review (review turned off, an auto-apply session, an MCP client
/// allowed to auto-apply). A proposal sent to review may propose anything, but one the AI row
/// wouldn't allow arrives unchecked.
enum class OverwriteWriter : std::uint8_t { Analysis, DebugInfo, Ai };

/// The matrix as it stands: the three rows, and the analyzers that have a row of their own.
struct OverwritePolicy {
  OverwriteRow analysis = {{true, false, false, false, false}};
  OverwriteRow debug_info = {{true, true, true, false, false}};
  OverwriteRow ai = {{true, false, true, false, false}};
  std::map<std::string, OverwriteRow, std::less<>> analyzers;

  [[nodiscard]] const OverwriteRow& row(OverwriteWriter writer, std::string_view analyzer) const;
};

/// Reads a state's name in settings: analysis, imported, ai_unreviewed, ai_reviewed, human.
[[nodiscard]] std::optional<ItemState> item_state_named(std::string_view name);
[[nodiscard]] std::string_view item_state_name(ItemState state);
/// A per-analyzer row as settings hold it: "Name: analysis, imported". False if it isn't one.
[[nodiscard]] bool parse_analyzer_row(std::string_view text, OverwritePolicy& policy);

/// A value something replaced, kept so it can be put back.
struct Overwritten {
  std::string kind;      ///< "name" or "signature"
  program::Address address;
  std::string address_text;
  std::string before, after;
  int before_source = 0;  ///< SourceType storage id
  std::string by;         ///< the analyzer, or "Ghidra"
  std::string state;      ///< what it was, by item_state_name; "kept" and "restored" say what became of it
};

/// What a sidecar keeps of these, a JSON object to a line, oldest first.
[[nodiscard]] Result<void> append_overwritten(const std::filesystem::path& file, const std::vector<Overwritten>& values);
[[nodiscard]] Result<std::vector<Overwritten>> read_overwritten(const std::filesystem::path& file);

/// What a program keeps of them: the "Geryon Overwritten" string property map, a JSON list
/// of them at each address, oldest first.
inline constexpr std::string_view kOverwrittenMap = "Geryon Overwritten";
inline constexpr std::string_view kOverwrittenTable = "Property Map - Geryon Overwritten";
class Editor;
/// Keeps values in the program at their addresses, the newest `kept` at each.
[[nodiscard]] Result<void> keep_overwritten(Editor& e, const std::vector<Overwritten>& values, int kept);
/// Every value the program keeps, by address, each address's oldest first.
[[nodiscard]] std::vector<Overwritten> program_overwritten(const program::Program& program);

}  // namespace geryon::edit
