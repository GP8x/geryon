#pragma once

// What the settings' lists share: a list made again in place, with its page and the keyboard
// where they were, and the order Tab goes in.

#include <QPointer>
#include <QString>
#include <QVariant>

#include <vector>

class QScrollArea;
class QWidget;

namespace geryon::ui::settings_window {

/// Stands while a list's rows are made again: the page stays where it was scrolled to, and the
/// keyboard on the same row's same control (the next row's, when its row went). Qt hands the
/// keyboard of a widget that goes to the one after it, row by row, and scrolls there; so the list
/// itself holds it meanwhile. Make one before the old rows go; it's done at its end, once the new
/// ones are there.
class InPlace final {
 public:
  /// `row_key`: the property each row has, which says which one it is.
  InPlace(QWidget* list, const char* row_key);
  ~InPlace();
  InPlace(const InPlace&) = delete;
  InPlace& operator=(const InPlace&) = delete;

  /// Where the keyboard goes instead, wherever it was: a row (one that isn't there: none), and
  /// the control in it by its object name (empty: the row, or the first in it). It comes into view.
  void go_to(QVariant row, const QString& control = {});

 private:
  /// The rows there now, in order; not those on their way out.
  [[nodiscard]] std::vector<QWidget*> rows() const;
  [[nodiscard]] QWidget* target() const;

  QPointer<QWidget> list_;
  const char* key_;
  QPointer<QScrollArea> area_;
  int place_ = 0;       ///< where the page was scrolled to
  bool holding_ = false;  ///< the keyboard was in the list
  bool seen_ = false;     ///< and what had it was in view
  bool sent_ = false;     ///< go_to() was asked for
  QVariant row_;
  int at_ = -1;  ///< the row's place among them
  QString control_;
};

/// Scrolls the page `w` is on until it shows, once what's new there is laid out.
void bring_into_view(QWidget* w);

/// Has the style read a widget's properties again.
void repolish(QWidget* w);

/// Makes Tab go through `page` the way it's read: down its layouts, along each line.
void order_tabs(QWidget* page);

}  // namespace geryon::ui::settings_window
