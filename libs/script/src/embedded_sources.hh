#pragma once

#include <cstddef>
#include <functional>
#include <optional>
#include <string>
#include <string_view>

#include "geryon/script/runtime.hh"

namespace geryon::script::detail {

/// A Python source file of the `geryon` package, as the build embedded it.
struct EmbeddedSource {
  const char* module;    ///< "geryon", "geryon._host"
  const char* filename;  ///< "geryon/__init__.py", for tracebacks
  bool package;
  const char* text;
};

extern const EmbeddedSource kEmbeddedSources[];
extern const std::size_t kEmbeddedSourceCount;

/// Where sys.stdout and sys.stderr go, when the runtime was given somewhere: `_geryon._write`. A
/// run with an output of its own has it go there.
void write_output(const char* text, std::size_t size, bool error);
/// Whether the runtime was given somewhere for output.
[[nodiscard]] bool has_output();
/// The runtime's: where output goes, or nowhere of its own.
void set_output(std::function<void(std::string_view, bool)> output);

/// Whether what gy.ui shows on this thread goes to the application: the run's handler,
/// or the runtime's. Without one gy.ui prints.
[[nodiscard]] bool has_ui();
/// Hands what gy.ui shows to the handler, and gives back its answer: `_geryon._ui`. Without
/// Python's lock.
[[nodiscard]] std::optional<std::string> show_ui(std::string_view kind, std::string_view payload);
/// The runtime's handler, for runs without one of their own.
void set_ui(UiHandler ui);

}  // namespace geryon::script::detail
