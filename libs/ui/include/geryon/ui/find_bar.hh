#pragma once

#include <QFrame>

#include <functional>
#include <string_view>

class QLabel;
class QLineEdit;
class QTimer;
class QToolButton;

namespace geryon::ui {

/// The find bar, over a code view's top-right corner: it finds the view's text as
/// shown, highlighting the matches in view. Typing goes to the first match from the cursor;
/// Enter and Shift+Enter (or F3 and Shift+F3) go to the next and previous ones; Esc closes it.
/// A click on it leaves the keys in its field. The rows it covers don't count as in view: the
/// view keeps what it goes to clear of them, and can scroll its first rows out from under it.
/// Where the text can be changed it has a second line, which Replace opens it with.
class FindBar : public QFrame {
  Q_OBJECT

 public:
  /// What it searches. `parent` is that view, which gets the focus back.
  struct Target {
    /// Takes what to look for, and says what's wrong with it, if anything is. `reading`: whether
    /// the switch beside Match Case is on.
    std::function<QString(const QString& text, bool case_sensitive, bool reading)> set;
    std::function<void(bool forward, bool from_cursor_line)> next;
    std::function<void()> cancel;
    QString placeholder;
    /// How the text is read when the second switch is on: as a regular expression, unless said.
    std::string_view reading_icon = "regex";
    QString reading_tip = {};
    bool reading = false;  ///< on to start with
    /// Puts `with` in the place of the match gone to, and goes on to the next, or in that of all of
    /// them: how many. None where the text isn't edited.
    std::function<int(const QString& with, bool all)> replace = {};
  };
  FindBar(Target target, QWidget* parent);

  /// How the search is going, from the view.
  void progress(int percent);
  /// `which`: the match gone to, of how many, where the view knows (which_of).
  void finished(bool found, bool wrapped, const QString& which = {});
  /// "3 of 14".
  [[nodiscard]] static QString which_of(qint64 n, qint64 all);

  /// Shows the bar with `text` (if any) selected in its field, and focuses it; with `replace` its
  /// second line too.
  void open(const QString& text = {}, bool replace = false);
  void close_bar();
  void next(bool forward);
  [[nodiscard]] QLineEdit* field() const { return text_; }
  [[nodiscard]] QLineEdit* replace_field() const { return with_; }  ///< null where there's none
  [[nodiscard]] QString status() const;
  /// How many rows of `row_height` it covers from the top of `page` (its view's, in its parent);
  /// none while it's closed.
  [[nodiscard]] int rows_covered(const QRect& page, double row_height) const;
  [[nodiscard]] QSize sizeHint() const override;

 Q_SIGNALS:
  /// It came or went, and with it the room it takes.
  void opened(bool open);

 protected:
  bool eventFilter(QObject* watched, QEvent* event) override;

 private:
  void changed();
  /// Hands the view what to look for. False if it can't be read, which the bar then says.
  bool hand_over();
  void say(const QString& text, const QString& wrong = {});
  void replace(bool all);

  Target target_;
  QLineEdit* text_ = nullptr;
  QLineEdit* with_ = nullptr;
  QWidget* second_ = nullptr;  ///< the line that replaces
  QToolButton* case_ = nullptr;
  QToolButton* reading_ = nullptr;
  QLabel* status_ = nullptr;
  QTimer* typing_ = nullptr;
};

}  // namespace geryon::ui
