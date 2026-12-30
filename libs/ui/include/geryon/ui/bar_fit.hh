#pragma once

#include <QObject>
#include <QPointer>

#include <vector>

class QAbstractButton;
class QHBoxLayout;
class QMenu;
class QToolButton;
class QWidget;

namespace geryon::ui {

/// How a bar's buttons give way as it gets narrow, one thing at a time: their words go and their
/// icons stay, then the buttons go under a ··· at the bar's end, the last first. What cuts itself
/// short (a count, a name) gives way before them, down to its least width; anything else in the bar
/// keeps its own.
class BarFit final : public QObject {
  Q_OBJECT

 public:
  /// `row` is `bar`'s layout; the ··· goes after what's in it now.
  BarFit(QWidget* bar, QHBoxLayout* row);

  /// A button of the bar's that gives way: a tool button with an icon and words, or an icon alone
  /// with its name as its tooltip; a push button keeps its words till it goes. The first is the last
  /// to go; `place`: where among them (-1: after the others).
  void add(QAbstractButton* button, int place = -1);
  /// Whether the button is in the bar at all now (its view is in front, what it's for is on). It's
  /// shown and hidden here, not by its owner.
  void set_wanted(QAbstractButton* button, bool wanted);
  /// The ··· button, whose menu has what there's no room for.
  [[nodiscard]] QToolButton* more() const { return more_; }

 protected:
  bool eventFilter(QObject* watched, QEvent* event) override;

 private:
  struct Part {
    QPointer<QAbstractButton> button;
    bool wanted = true;
    int words = -1, icon = -1;  ///< its width with its words and without; -1: not measured yet
  };
  void fit();
  void measure(Part& part);
  static void show_words(QAbstractButton* button, bool words);
  void fill_more();

  QWidget* bar_;
  QHBoxLayout* row_;
  QToolButton* more_ = nullptr;
  QMenu* menu_ = nullptr;
  std::vector<Part> parts_;
  bool fitting_ = false;
};

}  // namespace geryon::ui
