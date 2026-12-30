#pragma once

#include <QString>
#include <QWidget>

class QHBoxLayout;
class QLabel;
class QToolButton;

namespace geryon::ui {

class ProgressMark;

/// How many a list holds, in words: "138 functions", "1 function"; "12 of 138 functions" with some
/// of them filtered away.
[[nodiscard]] QString count_words(qint64 shown, qint64 all, const QString& many, const QString& one);

/// The foot of every table, tree and graph: how many it holds at the left, and at the right what's
/// chosen in it or what else is to be said, quietly. With nothing to say it isn't there.
class TableFooter final : public QWidget {
  Q_OBJECT
 public:
  explicit TableFooter(QWidget* parent);
  void set_count(qint64 shown, qint64 all, const QString& many, const QString& one) { set_text(count_words(shown, all, many, one)); }
  void set_text(const QString& text);
  [[nodiscard]] QString text() const;
  /// At the right.
  void set_note(const QString& text);
  [[nodiscard]] QString note() const;
  /// Work under way, with a mark before the words.
  void set_working(bool on);
  void clear();
  /// A control at the far right (a filter of the rows above).
  void add(QWidget* control);
  /// A quiet button at the far right, hidden until it's wanted (what can be done with the rows
  /// chosen).
  [[nodiscard]] QToolButton* add_button();

 private:
  void show_if_any();
  QHBoxLayout* row_ = nullptr;
  ProgressMark* working_ = nullptr;
  QLabel* text_ = nullptr;
  QLabel* note_ = nullptr;
};

}  // namespace geryon::ui
