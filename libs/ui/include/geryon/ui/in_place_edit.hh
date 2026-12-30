#pragma once

#include <QColor>
#include <QFont>
#include <QLineEdit>
#include <QPointer>
#include <QRect>
#include <QString>

#include <functional>
#include <optional>

class QFocusEvent;
class QKeyEvent;

namespace geryon::ui {

/// Where a name is drawn, for editing it there.
struct InPlace {
  QWidget* host = nullptr;  ///< what it's drawn on: a view's viewport
  QRect box;                ///< its text: the left edge where the text starts, its line's top and height
  int baseline = 0;         ///< where the text sits, in the host's coordinates
  QFont font;               ///< as it's drawn
  QColor ink, background;   ///< its color and the view's under it; invalid: the host's palette
  QString text;             ///< as it's drawn
};

class InPlaceStrip;

/// A name edited where it's drawn: a field over it, in its font and on its baseline, framed in
/// the accent, and a strip under it (over it where there's no room below) saying what the edit
/// reaches or why the name won't do. Enter applies, but not while the name won't do; Esc
/// cancels, and so does a click anywhere else or the focus going elsewhere. The field grows with
/// the text, and keeps to its name as the view scrolls.
class InPlaceEdit : public QLineEdit {
  Q_OBJECT

 public:
  /// What the strip says of a name as it's typed: what renaming to it reaches, or why it won't
  /// do (then Enter does nothing). Rich text, the counts and names in bold.
  struct Verdict {
    QString text;
    bool refused = false;
  };
  using Check = std::function<Verdict(const QString&)>;
  /// Applies what's been typed: an error to show, or nothing if it's done with.
  using Apply = std::function<QString()>;
  /// Where the name is now, after a scroll or a new layout; none closes the field.
  using Follow = std::function<std::optional<InPlace>()>;

  /// Over the name `where` says, with `name` to edit (which may be the drawn name with more,
  /// a guess's mark say).
  InPlaceEdit(const InPlace& where, const QString& name);
  ~InPlaceEdit() override;

  void set_check(Check check);
  void set_apply(Apply apply) { apply_ = std::move(apply); }
  /// What Shift+Enter does, for names that can be guesses.
  void set_apply_guess(Apply apply);
  void set_follow(Follow follow) { follow_ = std::move(follow); }
  /// What Enter does, as the strip names it: "rename" unless told.
  void set_act(const QString& act);

  /// Shows it over its name with the text selected, and closes any other open over the host.
  void open();
  void accept();
  void accept_guess();
  /// Closes it, the name as it was, the focus back on the view.
  void cancel();

  /// What the strip says now, as plain text, and whether it's why the name won't do (or why
  /// applying it failed).
  [[nodiscard]] QString message() const;
  [[nodiscard]] bool refused() const;
  [[nodiscard]] QWidget* strip() const;

  /// The field open over `host`, if any.
  [[nodiscard]] static InPlaceEdit* over(const QWidget* host);
  /// `host` drew anew (its layout or its scrolling changed): the field open over it goes where
  /// its name now is, once the events in hand are done.
  static void moved(const QWidget* host);

 protected:
  bool event(QEvent* event) override;
  void keyPressEvent(QKeyEvent* event) override;
  void focusOutEvent(QFocusEvent* event) override;
  bool eventFilter(QObject* watched, QEvent* event) override;

 private:
  void judge();
  void restyle();
  void place();
  void follow();
  void follow_later();
  void show_keys();
  void run(const Apply& apply);
  void finish();

  QPointer<QWidget> host_;
  InPlace place_;
  QPointer<InPlaceStrip> strip_;
  Check check_;
  Apply apply_;
  Apply apply_guess_;
  Follow follow_;
  QString act_;
  bool refused_ = false;
  bool styled_refused_ = false;
  bool styled_ = false;
  bool following_ = false;
  bool finishing_ = false;
};

}  // namespace geryon::ui
