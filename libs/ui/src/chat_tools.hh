// A conversation's tool calls: a line that says how many and what came of them, and under it a
// card for each, in words, that opens to what it was asked and what it gave.
#pragma once

#include <QFont>
#include <QPoint>
#include <QString>
#include <QStringList>
#include <QUrl>
#include <QWidget>

#include <functional>
#include <set>
#include <vector>

#include "geryon/ui/answer_blocks.hh"
#include "geryon/ui/chat_transcript.hh"
#include "geryon/ui/runs_view.hh"

class QAbstractButton;
class QFrame;
class QLabel;
class QVBoxLayout;

namespace geryon::ui {

class GivingRow;

/// A fold: its line (a mark, words, a quieter part at the right) and under it what it holds, set
/// in behind a rule while it's open.
class FoldBox : public QWidget {
 public:
  /// `opened` is told when a person opens or closes it.
  FoldBox(std::function<void(bool)> opened, QWidget* parent);
  void set_line(const QString& icon, const QString& token, const QString& words, const QString& right);
  /// What it holds goes in here.
  [[nodiscard]] QVBoxLayout* content() const { return content_; }
  void set_open(bool open);
  [[nodiscard]] bool is_open() const;

 private:
  RowButton* line_ = nullptr;
  QLabel* chevron_ = nullptr;
  QLabel* mark_ = nullptr;
  QLabel* words_ = nullptr;
  QLabel* right_ = nullptr;
  QWidget* body_ = nullptr;
  QVBoxLayout* content_ = nullptr;
  QString drawn_;  ///< the mark drawn now
};

/// What the cards draw with, and where their links go.
struct ToolLook {
  QFont code;
  answer::Resolve resolve;
  std::function<void(const QUrl&)> link;
  std::function<void(const QUrl&, QPoint)> peek;
};

/// How long a call took: "12 ms", "0.4 s", "48 s", "1:12".
[[nodiscard]] QString took_text(qint64 ms);

/// A step in words with its chips, in `row`: the words named `name`, each chip in the color of
/// what it names (`resolve` tells; else the argument it came from). Gives the whole as a line.
QString say_step(GivingRow& row, const StepLine& step, const QFont& code, const answer::Resolve& resolve, const char* name);

/// What a tool gave, as its card shows it.
struct ToolGave {
  enum class Kind {
    Words,   ///< a sentence
    Names,   ///< a list of places
    Fields,  ///< an object's, a row each
    Code,    ///< text or C, in a frame
  };
  Kind kind = Kind::Words;
  QString text;         ///< its words, its code or its JSON, set out
  QString language;     ///< of its code
  QStringList names;    ///< what names something, up to kMostNames of them
  int total = 0;        ///< how many it listed
  struct Field {
    QString name, value;
    bool chips = false;  ///< its value is names, as Markdown; else words
  };
  std::vector<Field> fields;
  bool whole = true;    ///< nothing of it is left out
};
inline constexpr int kMostNames = 24;
[[nodiscard]] ToolGave tool_gave(const QString& result, const answer::Resolve& resolve);

/// A tool's error as a sentence: what it's told the model starts with its kind ("NotFound: ").
[[nodiscard]] QString error_words(const QString& error, const QString& tool);

/// "Looked at 12 things, staged 2 changes": what a run of calls came to; where neither, how many
/// were `tried`.
[[nodiscard]] QString calls_line(int looked, int staged, int tried = 0);

/// A run of tool calls. Set again, its cards stay as they are but for what changed; which of
/// them are open is in `open`, by their place, which outlives it.
class ToolCalls : public FoldBox {
 public:
  ToolCalls(ToolLook look, std::function<void(bool)> opened, std::set<std::size_t>& open, QWidget* parent);
  void set(const std::vector<ChatPiece>& pieces, std::size_t from, std::size_t to);

 private:
  class Card;
  ToolLook look_;
  std::set<std::size_t>& open_;
  std::vector<Card*> cards_;
  RowButton* more_ = nullptr;  ///< "8 more steps": the cards left out, shown
  QLabel* more_text_ = nullptr;
  bool all_ = false;
  void show_some();
};

}  // namespace geryon::ui
