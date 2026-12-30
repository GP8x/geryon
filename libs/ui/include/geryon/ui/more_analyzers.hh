#pragma once

#include <functional>
#include <memory>
#include <vector>

namespace geryon::analysis {
class Analyzer;
}
namespace geryon::program {
class Program;
}

namespace geryon::ui {

/// Analyzers besides the native ones (an extension's): made for a run's own view of the
/// program, on its thread; with none, for a list of them (Analysis Options), never run.
using MoreAnalyzers = std::function<std::vector<std::unique_ptr<analysis::Analyzer>>(std::shared_ptr<program::Program> program)>;

}  // namespace geryon::ui
