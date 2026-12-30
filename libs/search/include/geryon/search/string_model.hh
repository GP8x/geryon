#pragma once

// NGramUtils' word model: a .sng file of character trigram counts, which says whether a string is
// likely text (Is Word in Ghidra's String Search, and the ASCII Strings analyzer's test).

#include <array>
#include <filesystem>
#include <map>
#include <string_view>
#include <utility>
#include <vector>

#include "geryon/base/error.hh"

namespace geryon::search {

class StringModel {
 public:
  /// NGramUtils.startNewSession: a model file (its "# Model Type:" line and tab-separated
  /// trigram counts), smoothed so what was never seen counts once.
  [[nodiscard]] static Result<StringModel> load(const std::filesystem::path& path);

  /// A "lowercase" model scores strings lowercased.
  [[nodiscard]] bool lower_case() const { return lower_case_; }
  /// StringAndScores: the string's codes as they're scored: lowercased for a lowercase model,
  /// anything past ASCII a space, trimmed (String.trim), and runs of spaces and of tabs one each.
  [[nodiscard]] std::vector<int> codes(std::u32string_view text) const;
  /// NGramUtils.scoreString, then isScoreAboveThreshold: the codes' mean log likelihood above the
  /// threshold for their length (never for fewer than 4).
  [[nodiscard]] bool accepts(const std::vector<int>& codes) const;
  /// Both: Ghidra's isHighConfidenceWord.
  [[nodiscard]] bool is_word(std::u32string_view text) const { return accepts(codes(text)); }

 private:
  [[nodiscard]] double score(const std::vector<int>& codes) const;
  std::vector<double> begin_, end_, trigrams_;
  bool lower_case_ = false;
};

/// TrigramStringValidator: the same .sng file read as Encoded Strings reads it, a trigram of code
/// points at a time, with the file's own thresholds ("# Thresholds:"), to tell a valid string
/// from noise (Exclude invalid strings).
class TrigramModel {
 public:
  [[nodiscard]] static Result<TrigramModel> load(const std::filesystem::path& path);
  /// getStringValidityScore(...).isScoreAboveThreshold().
  [[nodiscard]] bool valid(std::u32string_view text) const;
  /// The score and the threshold it's held to, as StringValidityScore has them.
  [[nodiscard]] std::pair<double, double> score(std::u32string_view text) const;

 private:
  std::map<std::array<char32_t, 3>, double> logs_;
  double missing_ = 0;  ///< log10(1 / every trigram counted)
  bool lower_case_ = false;
  std::vector<double> thresholds_;  ///< for 4 trigrams and more
};

}  // namespace geryon::search
