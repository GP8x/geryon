#pragma once

#include <filesystem>
#include <memory>
#include <set>
#include <string>
#include <string_view>
#include <vector>

#include "geryon/base/error.hh"

namespace geryon::program {
class Program;
}

namespace geryon::analysis {

/// ProgramDecisionTree: which files suit a program, by the constraints files say that in.
class DecisionTree {
 public:
  DecisionTree();
  ~DecisionTree();
  DecisionTree(DecisionTree&&) noexcept;
  DecisionTree& operator=(DecisionTree&&) noexcept;
  /// loadConstraints: another file of them, whose leaf elements in `properties` are the decisions.
  [[nodiscard]] Result<void> load(const std::filesystem::path& file, const std::set<std::string, std::less<>>& properties);
  /// getDecisionsSet(...).getValues(): the deepest that apply, in the order they were read.
  [[nodiscard]] std::vector<std::string> decisions(const program::Program& program, std::string_view property) const;

 private:
  struct Node;
  std::unique_ptr<Node> root_;
};

/// Application.findModuleSubDirectories("data"): each module's data directory under an install.
[[nodiscard]] std::vector<std::filesystem::path> module_data_dirs(const std::filesystem::path& install);
/// The first of `dirs` holding `file`.
[[nodiscard]] std::filesystem::path find_data_file(const std::vector<std::filesystem::path>& dirs, const std::filesystem::path& file);

}  // namespace geryon::analysis
