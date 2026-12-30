#pragma once

#include <QString>
#include <QWidget>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "geryon/lang/language.hh"
#include "geryon/program/language_change.hh"

namespace geryon::program {
class Program;
}

namespace geryon::ui {

/// What changing `program` to a language and compiler spec does and loses: the preview Set
/// Language shows beside its button.
struct LanguageJudgment {
  std::optional<program::LanguageChange> change;  ///< the preview, once worked out
  QString note;         ///< what it does, rich
  bool can = false;     ///< it can be made: not the pair the program has, nor one Ghidra's translator refuses
  bool lossy = false;   ///< something stored goes: register values, storage that becomes BAD, extensions
};

[[nodiscard]] LanguageJudgment judge_language(const program::Program& program, const lang::LanguageRegistry& languages, const std::string& language,
                                               const std::string& compiler);

struct Picker;

/// A compiler spec's compiler as every list names it: "Visual Studio", "clang", "Go", "gcc"; its
/// id where `language` has none by it.
[[nodiscard]] QString compiler_name(const lang::LanguageDescription* language, std::string_view id);

/// The languages in a picker's rows, in their order, and each row's chips as indexes into its
/// language's compiler specs.
struct LanguageRows {
  std::vector<const lang::LanguageDescription*> languages;
  std::vector<std::vector<std::size_t>> specs;
  /// The language and compiler spec ids a row and its chip stand for.
  [[nodiscard]] std::pair<std::string, std::string> at(int row, int chip) const;
};

/// The installed languages as a picker's rows (processor, variant, bits, endian, their compiler
/// specs as chips): `now`'s row first and lit, then `processor`'s; in each row the compiler in
/// use first, marked, then Ghidra's order.
[[nodiscard]] LanguageRows language_rows(Picker& picker, const lang::LanguageRegistry& languages, const std::string& processor,
                                         const std::optional<std::pair<std::string, std::string>>& now);

/// Set Language and Compiler: a picker of the installed languages, their compiler specs as
/// chips, and the change's consequence worked out for the one chosen. The language and the
/// compiler spec chosen, or none.
[[nodiscard]] std::optional<std::pair<std::string, std::string>> choose_language(QWidget* parent, const program::Program& program,
                                                                                 const lang::LanguageRegistry& languages);

}  // namespace geryon::ui
