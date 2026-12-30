#pragma once

#include <atomic>
#include <cstdint>
#include <functional>
#include <map>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/edit/overwrite.hh"
#include "geryon/program/address_set.hh"

namespace geryon::program {
class Program;
}

namespace geryon::analysis {

class Manager;

/// AnalyzerType: what wakes an analyzer.
enum class AnalyzerType { Byte, Instruction, Function, FunctionModifiers, FunctionSignatures, Data };

/// AnalysisPriority's values. Lower runs first; before() and after() are one less and one more.
namespace priority {
inline constexpr int kHighest = 1;
inline constexpr int kFormat = 100;
inline constexpr int kBlock = 200;
inline constexpr int kDisassembly = 300;
inline constexpr int kCode = 400;
inline constexpr int kFunction = 500;
inline constexpr int kReference = 600;
inline constexpr int kData = 700;
inline constexpr int kFunctionId = 800;
inline constexpr int kDataTypePropagation = 900;
inline constexpr int kLow = 10000;
}  // namespace priority

/// Asked in the course of a long job whether to go on, and told how it's getting on.
class Monitor {
 public:
  struct Progress {
    std::string_view message;
    std::uint64_t value = 0, maximum = 0;
  };
  using Listener = std::function<void(const Progress&)>;

  Monitor() = default;
  explicit Monitor(Listener listener) : listener_(std::move(listener)) {}
  void set_listener(Listener listener) { listener_ = std::move(listener); }

  void cancel() { canceled_.store(true, std::memory_order_relaxed); }
  [[nodiscard]] bool canceled() const { return canceled_.load(std::memory_order_relaxed); }
  void set_message(std::string_view message);
  void set_progress(std::uint64_t value, std::uint64_t maximum);

 private:
  std::atomic<bool> canceled_{false};
  Listener listener_;
  std::string message_;
};

/// One setting of an analyzer, under the analyzer's name in the program's "Analyzers" options.
struct OptionSpec {
  using Value = std::variant<bool, std::int64_t, double, std::string>;
  std::string name;
  Value default_value;
  std::string description;
  std::vector<std::string> choices = {};  ///< an enum's names; empty otherwise
  std::string enum_class = {};            ///< the Java enum, as the option's stored with it
  bool file = false;                      ///< a File option (FILE_TYPE): its absolute path, empty for none
  bool floating = false;                  ///< a double that Java registers as a float (FLOAT_TYPE)
};

/// Analyzer: something that works over part of a program when told it's new or gone.
class Analyzer {
 public:
  Analyzer(std::string name, std::string description, AnalyzerType type) : name_(std::move(name)), description_(std::move(description)), type_(type) {}
  virtual ~Analyzer() = default;
  Analyzer(const Analyzer&) = delete;
  Analyzer& operator=(const Analyzer&) = delete;

  [[nodiscard]] const std::string& name() const { return name_; }
  [[nodiscard]] const std::string& description() const { return description_; }
  [[nodiscard]] AnalyzerType type() const { return type_; }
  [[nodiscard]] int priority() const { return priority_; }
  [[nodiscard]] bool supports_one_time() const { return one_time_; }
  [[nodiscard]] bool prototype() const { return prototype_; }
  [[nodiscard]] const std::vector<OptionSpec>& options() const { return options_; }

  /// Whether it's for this program at all.
  [[nodiscard]] virtual bool can_analyze(const program::Program&) const { return true; }
  /// What canAnalyze works out on the way: option defaults that depend on the program.
  virtual void prepare(Manager&) {}
  /// On unless the options say otherwise.
  [[nodiscard]] virtual bool default_enabled(const program::Program&) const { return default_enabled_; }
  /// `set` is new to the program. True if it did anything.
  [[nodiscard]] virtual Result<bool> added(Manager& manager, const program::AddressSet& set) = 0;
  [[nodiscard]] virtual Result<bool> removed(Manager&, const program::AddressSet&) { return false; }
  /// Which row of the overwrite policy it writes by.
  [[nodiscard]] virtual edit::OverwriteWriter writer() const { return edit::OverwriteWriter::Analysis; }
  /// The options were read; `option_*` give their values.
  virtual void options_changed(const program::Program&) {}
  /// Analysis is over for now.
  virtual void analysis_ended(Manager&) {}

  /// The options Ghidra registers only in a development mode, which show_developer_options
  /// adds to the rest where the developer options setting is on.
  [[nodiscard]] virtual std::vector<OptionSpec> developer_options() const { return {}; }
  void show_developer_options() {
    for (OptionSpec& spec : developer_options()) {
      if (!has_option(spec.name)) add_option(std::move(spec));
    }
  }
  [[nodiscard]] bool has_option(std::string_view name) const { return values_.find(name) != values_.end(); }

  void set_option(const std::string& name, OptionSpec::Value value) { values_.insert_or_assign(name, std::move(value)); }
  [[nodiscard]] const OptionSpec::Value& option_value(std::string_view name) const { return value_of(name); }

 protected:
  void set_priority(int priority) { priority_ = priority; }
  void set_default_enabled(bool on) { default_enabled_ = on; }
  void set_one_time() { one_time_ = true; }
  void set_prototype() { prototype_ = true; }
  void add_option(OptionSpec spec);
  [[nodiscard]] bool option_bool(std::string_view name) const;
  [[nodiscard]] std::int64_t option_int(std::string_view name) const;
  [[nodiscard]] const std::string& option_text(std::string_view name) const;

 private:
  const OptionSpec::Value& value_of(std::string_view name) const;

  std::string name_, description_;
  AnalyzerType type_;
  int priority_ = priority::kLow;
  bool default_enabled_ = false, one_time_ = false, prototype_ = false;
  std::vector<OptionSpec> options_;
  std::map<std::string, OptionSpec::Value, std::less<>> values_;
};

}  // namespace geryon::analysis
