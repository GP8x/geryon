#pragma once

#include <QString>

#include <cstdint>
#include <functional>
#include <optional>
#include <vector>

#include "geryon/program/address.hh"
#include "geryon/ui/function_strip.hh"

class QWidget;

namespace geryon::ai {
struct Proposal;
}
namespace geryon::listing {
class ListingModel;
}

namespace geryon::ui {

/// What the AI knows of a function, where the function is shown: its kept summary, its AI
/// changes, the proposals waiting in it, the threads filed under it.
struct FunctionAiFacts {
  QString summary;        ///< the newest Explain or Summarize answer's first sentence
  QString summary_model;  ///< and who said it
  int unreviewed = 0, reviewed = 0;  ///< AI changes in it as the AI left them
  int waiting = 0;                   ///< proposals waiting in it
  int threads = 0;                   ///< threads filed under it
};
using AiFactsSource = std::function<std::optional<FunctionAiFacts>(const listing::ListingModel& model, program::Address entry)>;

/// The AI's host says what it knows here; empty (as while the AI is off) says nothing.
void set_ai_facts_source(AiFactsSource source);
/// What the AI knows of the function at `entry`; none while the AI is off.
[[nodiscard]] std::optional<FunctionAiFacts> ai_facts(const listing::ListingModel& model, program::Address entry);

/// The id of the chip that counts the proposals waiting.
inline constexpr int kWaitingChip = 2;
/// The sticky strip's AI chips for `facts`, each with its tip: its summary, then what's unreviewed
/// (1), waiting (2) and the threads about it (3); none for what's nothing.
[[nodiscard]] std::vector<FunctionStrip::Chip> ai_chips(const FunctionAiFacts& facts);
/// A strip's AI chip clicked, from `from`'s window: the next unreviewed change, Review's waiting
/// list, the function's threads; following the run, or not (5).
void open_ai_chip(QWidget* from, int id);

/// The AI layout's code and the run in front: following it, stopped (going elsewhere yourself),
/// or no run to follow. Its chip (id 5) at a strip's end, or none.
enum class RunFollow : std::uint8_t { None, Following, Paused };
[[nodiscard]] std::optional<FunctionStrip::Chip> run_chip(RunFollow follow);

/// A proposal as a change in a few words: "flags" and "options", "uint uVar3" and "char *uVar3",
/// "int classify()" and "uint classify()". A comment's words are what it says; nothing for what
/// there wasn't before.
struct ChangeWords {
  QString was, becomes;
};
[[nodiscard]] ChangeWords change_words(const ai::Proposal& proposal);

}  // namespace geryon::ui
