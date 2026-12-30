#include "geryon/ui/python_analyzer.hh"

#include <atomic>
#include <chrono>
#include <cstdint>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <thread>
#include <tuple>
#include <utility>

#include "geryon/analysis/analyzer.hh"
#include "geryon/analysis/manager.hh"
#include "geryon/program/program.hh"
#include "geryon/script/runtime.hh"
#include "geryon/ui/script_host.hh"

namespace geryon::ui {

namespace {

[[nodiscard]] analysis::AnalyzerType type_of(const QString& kind) {
  if (kind == QLatin1String("bytes")) return analysis::AnalyzerType::Byte;
  if (kind == QLatin1String("instructions")) return analysis::AnalyzerType::Instruction;
  if (kind == QLatin1String("function_modifiers")) return analysis::AnalyzerType::FunctionModifiers;
  if (kind == QLatin1String("function_signatures")) return analysis::AnalyzerType::FunctionSignatures;
  if (kind == QLatin1String("data")) return analysis::AnalyzerType::Data;
  return analysis::AnalyzerType::Function;
}

/// An extension's analyzer: its Python, called on the analysis's thread.
class PythonAnalyzer final : public analysis::Analyzer {
 public:
  PythonAnalyzer(const ExtensionAnalyzer& about, std::shared_ptr<program::Program> program, std::string path, settings::Context settings)
      : Analyzer(about.title.toStdString(), about.description.toStdString(), type_of(about.kind)),
        id_(about.id.toStdString()),
        program_(std::move(program)),
        path_(std::move(path)),
        settings_(std::move(settings)) {
    set_priority(about.priority);
    set_default_enabled(about.default_enabled);
  }

  [[nodiscard]] Result<bool> added(analysis::Manager& manager, const program::AddressSet& set) override {
    if (program_ == nullptr) return false;  // listed (Analysis Options), not run
    script::Runtime* runtime = ScriptHost::runtime();
    if (runtime == nullptr) {
      manager.log(name(), "Python isn't running: this analyzer was left out");
      return false;
    }
    std::vector<std::tuple<std::string, std::uint64_t, std::uint64_t>> ranges;
    for (const program::AddressSet::Range& r : set.ranges()) ranges.emplace_back(r.first.space->name, r.first.offset, r.last.offset);
    script::AnalysisView view;
    view.program = program_;
    view.model = &manager.model();
    view.editor = &manager.editor();
    view.path = path_;
    view.settings = settings_;
    view.step = [&manager](const std::string& step, const std::function<Result<void>()>& body) { return manager.step(step, body); };
    script::RunContext context;
    context.label = "Python: " + name();
    // It can't ask anything: the analysis would wait on the user. What it shows is left unshown.
    context.ui = [](std::string_view, std::string_view) -> std::optional<std::string> { return std::nullopt; };
    script::RunControl control;
    // The analysis is canceled: so is the analyzer, in Python as gy.Canceled.
    std::atomic<bool> over{false};
    std::thread watch([&] {
      while (!over.load()) {
        if (manager.monitor().canceled()) {
          runtime->cancel(control);
          return;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
      }
    });
    const script::Outcome outcome = runtime->run_analyzer(id_, view, ranges, context, control);
    over.store(true);
    watch.join();
    // An analyzer's mistake is in the analysis's log; the analysis goes on.
    if (!outcome.error.empty()) manager.log(name(), outcome.error);
    return !outcome.canceled;
  }

 private:
  std::string id_;
  std::shared_ptr<program::Program> program_;
  std::string path_;
  settings::Context settings_;
};

}  // namespace

MoreAnalyzers python_analyzers(std::vector<ExtensionAnalyzer> declared, std::string path, settings::Context settings) {
  if (declared.empty()) return {};
  return [declared = std::move(declared), path = std::move(path), settings = std::move(settings)](std::shared_ptr<program::Program> program) {
    std::set<std::string> native;
    for (const auto& analyzer : analysis::native_analyzers()) native.insert(analyzer->name());
    std::vector<std::unique_ptr<analysis::Analyzer>> out;
    for (const ExtensionAnalyzer& about : declared) {
      if (native.contains(about.title.toStdString())) continue;  // the native one keeps its name
      out.push_back(std::make_unique<PythonAnalyzer>(about, program, path, settings));
    }
    return out;
  };
}

}  // namespace geryon::ui
