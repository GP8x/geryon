#pragma once

#include <QFont>
#include <QHash>
#include <QUrl>
#include <QWidget>

#include <vector>

#include "geryon/ui/answer_blocks.hh"

class QVBoxLayout;

namespace geryon::ui {

/// An answer drawn as its blocks: paragraphs, headings, lists and task lists, quotes and
/// call-outs, code (highlighted, its lines numbered, with Copy), tables and rules. Each is a
/// widget of its own; inline code is a box in the code font. Set again as the answer streams,
/// only the blocks that changed are laid out again, so nothing above them moves. Text can be
/// selected and copied a block at a time. Links are told as `link`.
class AnswerView : public QWidget {
  Q_OBJECT

 public:
  explicit AnswerView(QWidget* parent = nullptr);

  void set_code_font(const QFont& font);
  /// What names in it name in the program: its chips. Set before the answer.
  void set_resolver(answer::Resolve resolve);
  /// Where its code blocks' lines are from, when they're the program's. Set before the answer.
  void set_locator(answer::Locate locate) { locate_ = std::move(locate); }
  void set_markdown(const QString& markdown);
  [[nodiscard]] const QString& markdown() const { return markdown_; }
  [[nodiscard]] const std::vector<answer::Block>& blocks() const { return blocks_; }
  /// The widgets drawn, in order: one per block, a quote's paragraphs together in one (for tests).
  [[nodiscard]] std::vector<QWidget*> unit_widgets() const;

 Q_SIGNALS:
  void link(const QUrl& url);
  /// The mouse onto a chip: where it names, and where the mouse is (on the screen); an empty URL
  /// when it leaves it. Whoever peeks waits the hover's delay.
  void peek(const QUrl& url, QPoint global);

 private:
  struct Unit {
    std::size_t first = 0, count = 0;
    QWidget* widget = nullptr;
  };
  [[nodiscard]] QWidget* make(std::size_t first, std::size_t count);
  /// Sets a unit's widget to blocks of the same shape in place (a paragraph as it streams); false
  /// where it has to be made again.
  bool refresh_unit(const Unit& unit, std::size_t first, std::size_t count);
  void lay_out();
  [[nodiscard]] std::optional<answer::CodeFrom> located(const answer::Block& b) const;
  /// What words name, asked once while the answer streams.
  answer::Named named(const QString& words, bool quoted);

  QVBoxLayout* layout_ = nullptr;
  std::vector<answer::Block> blocks_;
  std::vector<Unit> units_;
  QFont code_;
  QString markdown_;
  answer::Resolve resolve_;
  answer::Locate locate_;
  QHash<QString, answer::Named> named_;  ///< what was asked of resolve_, by the words
};

}  // namespace geryon::ui
