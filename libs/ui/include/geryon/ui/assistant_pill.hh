#pragma once

#include <QAbstractButton>
#include <QPointer>

#include <cstdint>

#include "geryon/ui_core/tasks.hh"

class QTimer;

namespace geryon::ui {

class FloatingCard;
class MainWindow;
class PillCard;
class ProgressMark;

/// The Assistant's pill in the top bar: what the AI is doing (resting, proposals waiting, work
/// running, a tool asking to run, a request that failed), and the chat profile's host when it's
/// remote. A click shows or hides the Assistant. Its card, with the work running, what waits for
/// review, the profile and today's usage, opens where the pointer rests on it and goes as any
/// hover card does; a right-click opens it to stay.
class AssistantPill : public QAbstractButton {
  Q_OBJECT

 public:
  enum class Look : std::uint8_t { Idle, Waiting, Working, NeedsYou, Failed, Paused };

  explicit AssistantPill(MainWindow& window, QWidget* parent = nullptr);

  [[nodiscard]] Look look() const { return look_; }
  [[nodiscard]] QString label() const;
  /// The proposals waiting, as its count says.
  [[nodiscard]] int waiting() const { return waiting_; }
  /// Opens its card: as a hover's, or to stay until Escape or a press elsewhere.
  void open_card(bool stays);
  /// The card, while it shows.
  [[nodiscard]] FloatingCard* card() const;
  [[nodiscard]] QSize sizeHint() const override;
  /// Its mark (and the count of what waits) without its words, where the top bar has no room for them.
  void set_short(bool on);
  [[nodiscard]] bool is_short() const { return short_; }
  /// How wide those words are now: nothing while it isn't shown.
  [[nodiscard]] int spare() const;

 protected:
  void paintEvent(QPaintEvent* event) override;
  void enterEvent(QEnterEvent* event) override;
  void leaveEvent(QEvent* event) override;
  void mousePressEvent(QMouseEvent* event) override;

 private:
  /// The failure it tells of has been looked at.
  void seen();
  QString failure_;  ///< the thread in front's last failure, by its place in it
  QString seen_;
  void update_look();
  void close_card();
  /// What the card holds, as things are now.
  [[nodiscard]] QWidget* card_content();
  [[nodiscard]] const char* glyph() const;
  [[nodiscard]] const char* tone() const;

  MainWindow& window_;
  TaskRegistry::Subscription subscription_;
  Look look_ = Look::Idle;
  int running_ = 0;
  int paused_ = 0;  ///< batches paused, each by itself
  int waiting_ = 0;
  double fraction_ = -1;
  QString host_;  ///< the chat profile's host, when it's remote
  QString asking_;  ///< the host a message waits on, asked about in the thread
  bool hover_ = false;
  bool short_ = false;
  ProgressMark* mark_ = nullptr;
  QTimer* coalesce_ = nullptr;
  QTimer* hover_open_ = nullptr;
  QPointer<PillCard> card_;
};

}  // namespace geryon::ui
