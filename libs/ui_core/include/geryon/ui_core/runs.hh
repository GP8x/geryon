#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace geryon::ui {

/// Where a finished run goes in Runs: under the day it ended, for a week; Older isn't shown.
enum class RunDay : std::uint8_t { Today, Yesterday, Earlier, Older };

/// By local calendar days (Julian day numbers): the day a run ended and today. A day ahead of
/// today (a clock set back) counts as today.
[[nodiscard]] RunDay run_day(std::int64_t ended, std::int64_t today);

/// One function of a batch as its grid shows it. Listed from the one that shows over the others
/// in a cell standing for several: a failure, then work under way, then work waiting, then done.
enum class CellState : std::uint8_t { Failed, InFlight, Waiting, Done };

/// A cell of a batch's grid: its state, and the functions it stands for (`count` of them from
/// `first`, in the batch's order).
struct GridCell {
  CellState state = CellState::Waiting;
  std::size_t first = 0;
  std::size_t count = 1;
};

/// A cell per function, up to `most`; past that each cell stands for as many functions in a row as
/// it takes to fit, showing the state that shows over the others among them.
[[nodiscard]] std::vector<GridCell> grid_cells(const std::vector<CellState>& functions, std::size_t most = 1024);

/// How fast a batch goes: functions a minute, and how long the rest would take at that pace.
struct BatchPace {
  double per_minute = 0;
  std::optional<std::chrono::seconds> left;  ///< none until there is a pace to go by
};

/// `done` functions finished over `elapsed` of running, `left` still to do. No pace before two
/// are done or a few seconds have passed: the first answers say little about the rest.
[[nodiscard]] BatchPace batch_pace(std::int64_t done, std::chrono::seconds elapsed, std::int64_t left);

/// How an agent's step went: under way, done, or failed; for a tool that changes the program,
/// what it proposed staged for review, or nothing to change; for a move of the view, one it
/// suggested rather than made.
enum class StepState : std::uint8_t { Running, Done, Failed, Staged, Nothing, Suggested };

/// An agent's step as the chat and Runs word it: "Decompiling" while it runs, "Decompiled" once
/// it's done, then what it's about (shown as a chip), then any words after that.
struct StepWords {
  std::string doing, done;
  std::string subject;    ///< a function, an address, a type or a name; "" for none
  std::string about;      ///< the argument it came from: "function", "address" …
  std::string after;      ///< " as int"
  std::string staged;     ///< a tool's that changes the program: "Staged a comment at", what it proposed
  std::string suggested;  ///< a move's: "Suggested going to"
  std::string was, now;   ///< a rename's names, after the rest: chips of their own

  /// What it says for how it went, before what it's about.
  [[nodiscard]] std::string said(StepState state) const;
  /// The whole of it in a line: "Renaming FUN_00101190 to parse_record".
  [[nodiscard]] std::string line(StepState state) const;
};

/// A step from its tool's name and its arguments, as text (`argument("function")`; "" for none).
/// The built-in tools have words of their own; another tool is "Ran <tool>", about its function or
/// address if it names one. How many a list has is asked for as "ranges#".
[[nodiscard]] StepWords step_words(std::string_view tool, const std::function<std::string(std::string_view)>& argument);

/// A view a tool may open, as a sentence names it: "function_graph" is "the function graph".
[[nodiscard]] std::string view_words(std::string_view view);

}  // namespace geryon::ui
