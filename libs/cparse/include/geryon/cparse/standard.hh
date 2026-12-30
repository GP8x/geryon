#pragma once

// The standards mode: C17 with the GNU and MSVC extensions, its
// preprocessor's macros expanded as tokens, its layouts the compiler's.

#include <map>
#include <string>

#include "geryon/base/error.hh"
#include "geryon/cparse/monitor.hh"
#include "geryon/cparse/parse_job.hh"

namespace geryon::edit {
class Editor;
}

namespace geryon::cparse {

/// What the standards mode is told besides the job.
struct StandardOptions {
  /// The predefined macro set: a set's id, "none", or empty for the architecture's.
  std::string predefined;
  /// The architecture the set's chosen for where `predefined` is empty (the job's profile's
  /// otherwise): a language id and a compiler spec id.
  std::string language;
  std::string compiler;
  /// Errors before the parse stops; 0 for no limit.
  int error_limit = 100;
  /// Write the preprocessed output with line markers.
  bool keep_output = true;
  /// Headers looked for case-insensitively: "msvc" (under MSVC's sets), "always" or "never".
  std::string includes_case = "msvc";
};

/// What the standards mode's preprocessor alone makes of a job.
struct StandardPreprocessed {
  std::string output;     ///< with line markers
  std::string messages;   ///< a compiler's, each with its include chain
  int errors = 0;
  int warnings = 0;
  std::string predefined;  ///< the set it took ("none" for none)
};

/// The job's files preprocessed in the standards mode.
[[nodiscard]] Result<StandardPreprocessed> standard_preprocess(const ParseJob& job, const StandardOptions& options,
                                                               const ParseMonitor* monitor = nullptr);

/// What the standards mode's parser alone makes of a job (GCC's -fsyntax-only): its messages and
/// what the files declared, no types made.
struct StandardChecked {
  std::string messages;
  int errors = 0;
  int warnings = 0;
  int skipped = 0;       ///< declarations an error skipped
  int objc_skipped = 0;  ///< Objective-C @-blocks skipped
  /// What was declared at file scope, by kind: "structure", "union", "enum", "typedef",
  /// "function", "object"; each structure, union and enum counted once.
  std::map<std::string, std::size_t> declared;
  std::string predefined;
};
[[nodiscard]] Result<StandardChecked> standard_check(const ParseJob& job, const StandardOptions& options, const ParseMonitor* monitor = nullptr);

/// The standards mode's parse into the types `editor` edits, inside the caller's step: preprocessed,
/// parsed and its types made, the macros that are integer constants as /defines,
/// the job's standard settings followed. The predefined set is the target's architecture's unless
/// the settings name one. What parse_in_step gives.
[[nodiscard]] Result<ParseOutcome> standard_parse_in_step(edit::Editor& editor, const ParseJob& job, const ParseMonitor* monitor = nullptr);

}  // namespace geryon::cparse
