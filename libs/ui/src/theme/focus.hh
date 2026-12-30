#pragma once

#include <QMetaObject>
#include <QObject>
#include <QPointer>

#include <map>
#include <vector>

class QDialog;
class QWidget;

namespace geryon::ui {

/// Focus you can see: one accent ring, 2 px wide with a 2 px gap, around the control that has
/// the keyboard's focus. It is drawn only while a key was the last thing pressed (as a browser's
/// :focus-visible), never after a click, however the focus came there. Lists, trees and code
/// views don't get it: the panel holding them shows the focus instead. A widget opts in or out
/// with the bool property "focusRing". One per application, on the application's events.
class FocusRing : public QObject {
 public:
  static FocusRing* install();
  [[nodiscard]] static FocusRing* instance();

  /// The control the ring is round, or null while none is drawn.
  [[nodiscard]] QWidget* target() const;
  /// The ring itself while drawn (a child of the target's window), else null.
  [[nodiscard]] QWidget* ring() const;
  /// Whether a widget gets the ring when it has the keyboard's focus.
  [[nodiscard]] static bool wants_ring(const QWidget* w);

 protected:
  bool eventFilter(QObject* watched, QEvent* event) override;

 private:
  explicit FocusRing(QObject* parent);
  void focus_moved(QWidget* now);
  void follow(QWidget* w);
  void place();
  void drop();

  QPointer<QWidget> target_;
  QPointer<QWidget> ring_;
  std::vector<QPointer<QWidget>> watched_;  // the target and its parents, for moves and resizes
  QMetaObject::Connection gone_;
  bool keyboard_ = false;
};

/// A dialog dims what can't be clicked while it waits: a scrim in ui.scrim covers the window it's
/// over and, where that one is itself over another (Settings over the main window), the ones behind
/// it. Each has one scrim, however many dialogs wait. One per application, on the application's
/// events.
class DialogScrim : public QObject {
 public:
  static DialogScrim* install();
  [[nodiscard]] static DialogScrim* instance();

  /// The scrim over `window`, or null when no dialog dims it.
  [[nodiscard]] QWidget* over(const QWidget* window) const;

 protected:
  bool eventFilter(QObject* watched, QEvent* event) override;

 private:
  explicit DialogScrim(QObject* parent);
  void open(QDialog* dialog);
  void close(QDialog* dialog);
  /// Dims the windows the open dialogs wait over, and no others.
  void update();

  std::map<QDialog*, std::vector<QPointer<QWidget>>> behind_;  // an open dialog → the windows it waits over
  std::vector<QPointer<QWidget>> scrims_;                      // each a child of the window it covers
};

}  // namespace geryon::ui
