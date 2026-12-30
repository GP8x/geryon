#pragma once

// The front end both parser modes share: Ghidra's parser profiles as its Parse C Source
// dialog reads them, its option splitting, and CParserUtils.parseHeaderFiles' run of the
// preprocessor over the files, which the C parser then reads.

#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/cparse/ghidra_preprocessor.hh"
#include "geryon/cparse/monitor.hh"

namespace geryon::edit {
class TypeMaker;
}

namespace geryon::cparse {

/// A parser profile (.prf): ParseDialog.loadProfile's sections.
struct ParserProfile {
  std::vector<std::string> files;          ///< each line, trimmed
  std::string options;                     ///< the options text: each line trimmed and ended by "\n"
  std::vector<std::string> include_paths;  ///< each line, trimmed
  std::optional<std::string> language;     ///< the program architecture's language id
  std::optional<std::string> compiler;     ///< its compiler spec id
};

/// ParseDialog.loadProfile on a profile's text.
[[nodiscard]] ParserProfile read_profile(std::string_view text);
[[nodiscard]] Result<ParserProfile> load_profile(const std::filesystem::path& file);

/// CParserPlugin.parseOptions: the options text split into the preprocessor's arguments, a '-'
/// outside quotes starting another (the one before it kept too, as Java keeps it), quotes
/// dropped.
[[nodiscard]] std::vector<std::string> parse_options(std::string_view options);

/// What preprocessing a set of files leaves.
struct Preprocessed {
  /// The preprocessor's output and the newline println(bos) ends it with: what
  /// <archive>_CParser.out holds and what the C parser reads.
  std::string output;
  /// getParseMessages().
  std::string messages;
  /// False where a file's preprocessing threw (the C parse then doesn't run).
  bool succeeded = false;
  /// The failure's message where it threw.
  std::string failure;
  /// The defines' equates, as populateDefineEquates makes them (when it succeeded).
  std::vector<DefineEquate> equates;
};

/// CParserUtils.parseHeaderFiles' preprocessing: setArgs, the include paths, then each file in
/// turn (a line starting "#" skipped, a directory's .h files in its listing's order). Fails only
/// where Java throws out of parseHeaderFiles (setArgs, populateDefineEquates), or `monitor`
/// cancels (Errc::Canceled).
[[nodiscard]] Result<Preprocessed> preprocess_files(const std::vector<std::string>& files,
                                                   const std::vector<std::string>& include_paths,
                                                   const std::vector<std::string>& args,
                                                   const std::filesystem::path& working_dir,
                                                   const ParseMonitor* monitor = nullptr);

/// What CParserUtils.parseHeaderFiles(null, files, includes, args, dtMgr, monitor) leaves.
struct HeaderParse {
  Preprocessed cpp;
  /// The C parser's getParseMessages() and didParseSucceed() (CParseResults.successful()).
  std::string c_messages;
  bool c_succeeded = false;
  /// What it threw, as Throwable.toString writes it: the C parser's ParseException (or an Error
  /// it let through). None where it returned.
  std::optional<std::string> thrown;
};

/// parseHeaderFiles into an archive (the caller's step on it): the preprocessing, and where that
/// ran through, the defines' equates and the C parse of its output. `archive_name` is the
/// archive's (dtMgr.getName(), the .gdt's name without it), which the C parser's messages name.
/// An error is the archive's store failing, or `monitor` canceling (Errc::Canceled), after
/// which the caller undoes its step.
[[nodiscard]] Result<HeaderParse> parse_header_files(edit::TypeMaker& maker, const std::vector<std::string>& files,
                                                    const std::vector<std::string>& include_paths, const std::vector<std::string>& args,
                                                    const std::filesystem::path& working_dir, std::string_view archive_name,
                                                    const ParseMonitor* monitor = nullptr);

}  // namespace geryon::cparse
