#pragma once

#include <QObject>
#include <QPointer>

#include <functional>
#include <vector>

class QAction;
class QToolBar;
class QToolButton;

namespace geryon::ui {

/// The rail in a window too short for all its buttons: from the last panel up, those there's no
/// room for are in the menu of a "···" after the others, and the tools stay at the foot. (A
/// toolbar's own arrow makes it wider, over the panels beside it.)
class RailFold final : public QObject {
  Q_OBJECT
 public:
  /// `dress` is called for each button made again, `done` once they all are.
  RailFold(QToolBar& rail, std::function<void(QToolButton&)> dress, std::function<void()> done);
  /// The rail has been filled: what it has now is all there is.
  void refilled();
  /// The panels behind "···", in the rail's order.
  [[nodiscard]] std::vector<QAction*> folded() const;

 protected:
  bool eventFilter(QObject* watched, QEvent* event) override;

 private:
  void fit();
  void open_menu();

  QToolBar& rail_;
  std::function<void(QToolButton&)> dress_;
  std::function<void()> done_;
  std::vector<QPointer<QAction>> all_;
  QAction* more_ = nullptr;
  bool fitting_ = false;
};

}  // namespace geryon::ui
