#pragma once

#include <QFrame>

class QKeyEvent;
class QTimer;

namespace geryon::ui {

/// A card that opens where the pointer rests: rounded, with a shadow, as large as what it holds
/// each time it's shown. It goes a moment after the pointer has left both it and what it's
/// about, and at once at a press elsewhere, a scroll, a key, or a box, a menu or another card
/// opening. Pinned (Ctrl, or its pin), it stays until Escape or a press elsewhere. A press
/// outside it always goes where it was meant to.
class FloatingCard : public QFrame {
  Q_OBJECT

 public:
  /// For a card about something in `owner`.
  explicit FloatingCard(QWidget* owner);

  /// Keeps it open.
  void pin();
  [[nodiscard]] bool pinned() const { return pinned_; }
  /// Takes it away, pinned or not.
  void dismiss();
  /// The pointer has left what it's about: it goes in a moment, unless the pointer comes onto
  /// it, or back (hold()), or it's pinned.
  void hide_soon();
  void hold();
  /// Whether it shows and the pointer is on it.
  [[nodiscard]] bool holding() const;
  /// The card on the screen, without its shadow.
  [[nodiscard]] QRect card_rect() const;

  /// Whether a card may open over `view` now: not while an edit is open in it, or a menu or a
  /// box over it.
  [[nodiscard]] static bool may_open(const QWidget* view);

 protected:
  /// Shows it, the card itself `size`, below and right of the pointer at `global`: never under
  /// it, kept in the owner's window where it fits, else on its screen.
  void show_by(QPoint global, QSize size);
  /// Shows it under `anchor`, their right edges in line.
  void show_under(const QWidget* anchor, QSize size);
  /// What it holds is another size now: as large as that, where it is.
  void refit(QSize size);
  /// Whether `key` is one the card shows; with `act`, does what it's for.
  virtual bool take_key(const QKeyEvent& key, bool act);
  /// Whether a key pressed now is for the view the card is about: it has the keyboard, and it's
  /// no field that's typed in.
  [[nodiscard]] bool owner_has_keys() const;

  bool eventFilter(QObject* watched, QEvent* event) override;
  void enterEvent(QEnterEvent* event) override;
  void leaveEvent(QEvent* event) override;
  void hideEvent(QHideEvent* event) override;
  void mousePressEvent(QMouseEvent* event) override;
  void paintEvent(QPaintEvent* event) override;

 private:
  void show_at(QRect card);
  /// Whether `w` is in the card, or in a menu or box opened from it.
  [[nodiscard]] bool own(const QWidget* w) const;
  void watch(bool on);

  QTimer* hide_timer_ = nullptr;
  bool pinned_ = false;
  bool by_ctrl_ = false;   ///< pinned by Ctrl, which is still down: it may be the start of a shortcut
  bool over_ = false;      ///< the pointer is on it
  bool watching_ = false;  ///< the application's events, while it shows
};

}  // namespace geryon::ui
