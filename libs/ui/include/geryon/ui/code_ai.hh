#pragma once

#include <QFrame>
#include <QWidget>

#include <memory>
#include <utility>
#include <vector>

#include "geryon/program/address.hh"

class QLabel;
class QLineEdit;
class QTimer;
class QToolButton;

namespace geryon::ui {

class AiTrustCard;
class AnswerView;
class KeyCaps;
class ProgramDocument;
class Workspace;

/// The lens line above a function: "3 waiting" while proposals wait in it, the names suggested,
/// then the AI's actions as words (Explain · Name · Retype · Comment · Vulnerabilities · Ask…). A
/// click says which. As high as it's made, its words as small as that needs.
class LensLine final : public QWidget {
  Q_OBJECT

 public:
  explicit LensLine(QWidget* parent);
  void set_waiting(int n);
  /// How many names the AI suggests in the function, and Take all.
  void set_suggestions(int n);
  [[nodiscard]] QString text() const;

 Q_SIGNALS:
  /// An action's command ("ai.action.explain" …).
  void command(const QString& id);
  /// "3 waiting": the first of them.
  void waiting_clicked();

 protected:
  /// Its words at their own width: those that don't fit go under its ···, the counts last.
  void resizeEvent(QResizeEvent* event) override;

 private:
  QWidget* inner_ = nullptr;
  QLabel* mark_ = nullptr;
  QToolButton* waiting_ = nullptr;
  QLabel* suggestions_ = nullptr;
  QLabel* take_dot_ = nullptr;
  QToolButton* take_all_ = nullptr;
  int waits_ = 0, suggested_ = 0;
  void fit();
  std::vector<std::pair<QLabel*, QToolButton*>> actions_;  ///< each with the dot before it
  QToolButton* more_ = nullptr;
};

/// The ask box under a line of code (Ctrl+I): what it's about, a one-line prompt; once sent, the
/// answer's start with the way to the rest in the Assistant, in a thread of its own filed under
/// the function. Where the answer would come from a host that isn't trusted, the box asks first.
/// Enter sends, Ctrl+Enter sends to the Assistant instead, Esc closes.
class AskBox final : public QFrame {
  Q_OBJECT

 public:
  /// Asks about the function at `entry`, called `name`.
  AskBox(Workspace& workspace, std::shared_ptr<ProgramDocument> document, program::Address entry, const QString& name, QWidget* parent);
  /// Asks `text`, as Enter does; on `profile`, where one was chosen instead of the chat's.
  void send(const QString& text, bool to_assistant, const QString& profile = {});
  void focus_prompt();
  [[nodiscard]] QString answer() const { return markdown_; }
  [[nodiscard]] QString prompt_text() const;
  void set_prompt_text(const QString& text);
  /// As tall as what's in it takes at its width: the zone holding it has no layout to ask.
  [[nodiscard]] QSize sizeHint() const override;
  [[nodiscard]] QSize minimumSizeHint() const override;

 Q_SIGNALS:
  /// The Assistant, with the box's thread in front.
  void assistant_wanted();
  void closed();
  /// Its height changed (the answer came): the zone holding it is laid out again.
  void resized();

 protected:
  bool eventFilter(QObject* watched, QEvent* event) override;
  void resizeEvent(QResizeEvent* event) override;

 private:
  void show_answer();
  void say(const QString& text, bool error);
  void fit();

  Workspace& workspace_;
  std::shared_ptr<ProgramDocument> document_;
  program::Address entry_;
  QString thread_;
  QLineEdit* prompt_ = nullptr;
  AiTrustCard* trust_ = nullptr;
  std::pair<QString, bool> held_;  ///< what waits on the trust card's question
  QLabel* state_ = nullptr;        ///< that it's thinking, or why it couldn't be asked
  AnswerView* answer_ = nullptr;
  QToolButton* continue_ = nullptr;
  QString markdown_;
  bool running_ = false;
  int tall_ = 0;
};

/// The toolbar over a selection: Explain, Name, Comment, Add to chat, Ask here, with the keys of
/// the last two; in a narrow view their icons alone. It goes on the next key, a click elsewhere or
/// a scroll.
class SelectionToolbar final : public QFrame {
  Q_OBJECT

 public:
  /// Over `view` (a code view's viewport).
  explicit SelectionToolbar(QWidget* view);
  /// Over the first of the `lines` selected (their rectangle in the view), or under the last, after
  /// the mouse has rested `delay_ms`; again calls it off.
  void offer(QRect lines, int delay_ms);
  void withdraw();

 Q_SIGNALS:
  void command(const QString& id);
  /// It comes up: a hover card there gives way to it.
  void shown();

 protected:
  bool eventFilter(QObject* watched, QEvent* event) override;

 private:
  void place();
  std::vector<std::pair<QToolButton*, KeyCaps*>> actions_;  ///< each with its key, where it's shown
  QTimer* timer_ = nullptr;
  QRect lines_;
};

}  // namespace geryon::ui
