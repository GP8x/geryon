#include "geryon/decomp/rule_bisect.hh"

namespace geryon::decomp {

RuleBisect::RuleBisect(std::vector<std::string> rules) : candidates_(std::move(rules)) {
  if (candidates_.size() <= 1) {
    found_ = candidates_;
    finished_ = true;
  }
}

std::vector<std::vector<std::string>> RuleBisect::next() const {
  const auto middle = candidates_.begin() + static_cast<std::ptrdiff_t>(candidates_.size() / 2);
  return {{candidates_.begin(), middle}, {middle, candidates_.end()}};
}

void RuleBisect::report(Outcome first, Outcome second) {
  ++rounds_;
  // A half that changed it, ahead of one that may have: what didn't finish says nothing.
  std::size_t half = 0;
  if (first == Outcome::Changed) {
    half = 0;
  } else if (second == Outcome::Changed) {
    half = 1;
  } else if (first == Outcome::Failed && second == Outcome::Failed) {
    finished_ = true;
    return;
  } else if (first == Outcome::Failed) {
    half = 0;
  } else if (second == Outcome::Failed) {
    half = 1;
  } else {
    finished_ = true;
    return;
  }
  const Outcome chosen = half == 0 ? first : second;
  std::vector<std::vector<std::string>> halves = next();
  candidates_ = std::move(halves[half]);
  if (candidates_.size() == 1) {
    found_ = candidates_;
    only_failed_ = chosen == Outcome::Failed;
    finished_ = true;
  }
}

bool RuleBisect::done() const { return finished_; }

}  // namespace geryon::decomp
