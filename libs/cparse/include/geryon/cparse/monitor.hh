#pragma once

// How a header parse says how far it has got, and how it's stopped: what a task's
// progress and Cancel use.

#include <atomic>
#include <cstdint>
#include <functional>
#include <string>

namespace geryon::cparse {

/// Where a parse is.
struct ParseProgress {
  enum class Stage : std::uint8_t { Preprocessing, Parsing };
  Stage stage = Stage::Preprocessing;
  /// The file being read and its line: the header the preprocessor is in, or (parsing) the line
  /// of the preprocessed text the C parser has reached.
  std::string file;
  int line = 0;
  /// Parsing: the preprocessed text's lines, so line / total is how far it is.
  int total = 0;
};

/// What a parse is watched with. Both are optional; the parse looks at them every so often (a
/// few thousand lines apart), on its own thread.
struct ParseMonitor {
  /// Told where the parse is.
  std::function<void(const ParseProgress&)> progress;
  /// Set from any thread to stop the parse at its next look: it fails with Errc::Canceled, and
  /// the caller's step is undone.
  const std::atomic<bool>* cancel = nullptr;
};

}  // namespace geryon::cparse
