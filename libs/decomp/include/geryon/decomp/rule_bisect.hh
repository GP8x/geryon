#pragma once

#include <cstddef>
#include <string>
#include <vector>

namespace geryon::decomp {

/// "Which rule did this?": halves the active rules, turns each half off, and sees which
/// changes a piece of the output, about eight rounds for 161 rules. It's a heuristic, since rules
/// interact: what it names is a rule whose removal changes the piece, not the only one involved.
/// With enough rules off the decompiler can fail to finish at all, which says nothing about the
/// piece: such a half is searched only if the other doesn't change it.
class RuleBisect {
 public:
  /// How the piece came out with a set of rules off.
  enum class Outcome { Unchanged, Changed, Failed };

  explicit RuleBisect(std::vector<std::string> rules);

  /// What to turn off for the next round: two sets, to try side by side.
  [[nodiscard]] std::vector<std::vector<std::string>> next() const;
  /// How the round went, with each set off.
  void report(Outcome first, Outcome second);
  [[nodiscard]] bool done() const;
  /// The rule found, or empty if no one rule did it, or neither half could be finished.
  [[nodiscard]] const std::vector<std::string>& found() const { return found_; }
  /// Without what's found the decompile didn't finish, rather than reading differently.
  [[nodiscard]] bool only_failed() const { return only_failed_; }
  [[nodiscard]] int rounds() const { return rounds_; }

 private:
  std::vector<std::string> candidates_, found_;
  int rounds_ = 0;
  bool finished_ = false, only_failed_ = false;
};

}  // namespace geryon::decomp
