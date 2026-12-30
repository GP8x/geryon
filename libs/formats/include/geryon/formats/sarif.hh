#pragma once

// SARIF 2.1.0 logs: the results of static analyzers (GCC's -fanalyzer, clang's,
// CodeQL, Ghidra's own SARIF), read as SarifPlugin reads them, for a Results panel and overlay
// layers. Only what results need is kept: each run's tool, rules, artifacts, addresses and logical
// locations, and each result's rule, level, kind, message, locations, code flows and properties.
// It reads untrusted input: nesting deeper than kMaxDepth is refused, and nothing it reads is
// applied anywhere. Turning locations into a program's addresses is analysis::sarif's.

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "geryon/base/error.hh"

namespace geryon::formats::sarif {

/// How deep a log's JSON may nest.
inline constexpr int kMaxDepth = 64;

/// SARIF's address object: an absolute address (or one relative to another of the run's) in a
/// space or module its fully qualified name names ("ram", "EXTERNAL", "NO ADDRESS").
struct Address {
  std::optional<std::int64_t> absolute, relative, offset_from_parent, length;
  std::optional<std::int64_t> index, parent_index;  ///< into the run's addresses
  std::optional<std::string> name, fully_qualified_name, kind;
};

struct Region {
  std::optional<std::int64_t> start_line, start_column, end_line, end_column;
  std::optional<std::int64_t> byte_offset, byte_length;
  std::optional<std::string> snippet;
};

struct ArtifactLocation {
  std::optional<std::string> uri, uri_base_id;
  std::optional<std::int64_t> index;  ///< into the run's artifacts
};

struct LogicalLocation {
  std::optional<std::string> name, fully_qualified_name, decorated_name, kind;
  std::optional<std::int64_t> index, parent_index;  ///< into the run's logical locations
};

struct Location {
  std::optional<ArtifactLocation> artifact;
  std::optional<Region> region;
  std::optional<Address> address;
  std::vector<LogicalLocation> logical;
  std::optional<std::string> message;
};

/// A step of a code flow's thread flow.
struct FlowStep {
  Location location;
  std::optional<std::int64_t> nesting_level, execution_order;
  std::vector<std::string> kinds;
};

struct CodeFlow {
  std::optional<std::string> message;
  /// Each thread flow's steps.
  std::vector<std::vector<FlowStep>> threads;
};

struct Rule {
  std::string id;
  std::optional<std::string> name, short_description, full_description, help, help_uri;
  /// messageStrings: an id and its text ("{0}" for an argument).
  std::vector<std::pair<std::string, std::string>> messages;
  std::optional<std::string> default_level;
};

/// A property of a result's property bag: its name and its value as JSON text (a string's
/// unquoted).
struct Property {
  std::string name, value;
};

struct Result {
  std::optional<std::string> rule_id;
  std::optional<std::int64_t> rule_index;
  /// As the log gives them; none where it says nothing (SarifLevelResultHandler shows "none").
  std::optional<std::string> level, kind;
  /// message.text, else the rule's message string of message.id with its arguments in.
  std::string message;
  std::vector<Location> locations;
  std::vector<Location> related;
  std::vector<CodeFlow> code_flows;
  std::vector<Property> properties;
  std::optional<std::string> fingerprint;  ///< the first of its fingerprints, as text
};

struct Artifact {
  std::optional<std::string> uri, source_language;
};

struct Run {
  std::string tool;  ///< tool.driver.name
  std::optional<std::string> tool_version;
  std::vector<Rule> rules;
  std::vector<Artifact> artifacts;
  std::vector<Address> addresses;
  std::vector<LogicalLocation> logical_locations;
  std::vector<Result> results;

  /// A result's rule: by its index, else by its id.
  [[nodiscard]] const Rule* rule_of(const Result& r) const;
};

struct Log {
  std::string version;
  std::vector<Run> runs;
  std::vector<std::string> warnings;  ///< what was read past
};

/// Reads a log. A document that isn't JSON, nests past kMaxDepth, or isn't a SARIF log (no runs)
/// is an error that says why; what a result has that doesn't fit is a warning, the rest kept.
[[nodiscard]] geryon::Result<Log> read(std::string_view text);

/// What a level is shown as: the result's, else its rule's default, else "warning" as SARIF's
/// default (Ghidra's table shows "none" for a result without one).
[[nodiscard]] std::string level_of(const Run& run, const Result& result);

}  // namespace geryon::formats::sarif
