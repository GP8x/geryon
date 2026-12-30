#pragma once

// What the conversation's cards share with an answer's own blocks: C in its frame, and how Copy
// says it copied.

#include <QFont>

#include <vector>

#include "geryon/ui/answer_blocks.hh"

class QFrame;
class QToolButton;
class QWidget;

namespace geryon::ui {

struct ChatCodeLine;

/// C in a code block's frame, without its head: colored as the decompiler colors it, the text to
/// come in the AI's color, scrolled sideways inside itself where it's wider than its card.
/// `resolve` tells the program's names.
[[nodiscard]] QFrame* code_card(const std::vector<ChatCodeLine>& lines, const QFont& code, const answer::Resolve& resolve, QWidget* parent);

/// Words without the backticks a model puts round a name, for where they're shown as they are: a
/// button, a message, a thread's title.
[[nodiscard]] QString without_ticks(const QString& words);

/// A Copy button's tick, for a moment, in its own place.
void show_copied(QToolButton* copy);

}  // namespace geryon::ui
