#pragma once

#include <QString>
#include <QStringList>
#include <QWidget>

#include <vector>

#include "geryon/settings/store.hh"

class QLabel;
class QPlainTextEdit;
class QToolButton;

class QLineEdit;

namespace geryon::ui {

class DropList;
class PanelAbout;
class ScriptHost;

/// The Python console: what Python's own prompt is, in a panel. An input runs on Enter; a
/// block goes on over lines until a blank one ends it, and Shift+Enter starts a line without
/// running. Up and Down go through what was entered before, Tab completes a name from the live
/// objects, Ctrl+C interrupts what's running, Ctrl+L clears what's shown. `gy` is there already:
/// `gy.program` is the program in front, `gy.here` the cursor.
class PythonPanel : public QWidget {
  Q_OBJECT

 public:
  PythonPanel(settings::Store& store, ScriptHost& host, QWidget* parent = nullptr);

  /// Enters `source` as if it had been typed and Enter pressed.
  void run(const QString& source);
  /// Presses Enter on what's in the input.
  void enter();
  /// Find: the next place the output has `text` from the cursor there, round to the start
  /// again; selected and scrolled to. False where it has none.
  bool find_next(const QString& text);
  /// The find field, shown and given the keyboard.
  void focus_find();
  /// Scroll Lock: on, the output stays where it is as more comes; off, it follows the end
  /// (as it does unless scrolled away from it).
  void set_scroll_lock(bool on);
  [[nodiscard]] bool scroll_lock() const { return locked_; }
  /// Asks for completions at the cursor, as Tab does.
  void complete();
  void clear();
  void focus_input();

  [[nodiscard]] QString output_text() const;
  [[nodiscard]] QString input_text() const;
  void set_input_text(const QString& text);
  /// The prompt beside the input: ">>>" or, in the middle of a block, "...".
  [[nodiscard]] QString prompt() const;
  /// The completions on offer, if any are.
  [[nodiscard]] QStringList candidates() const;
  /// An input was given and hasn't finished.
  [[nodiscard]] bool waiting() const { return waiting_; }
  /// The links in what's shown, in order: what reads as an address, and what gy.ui showed with one.
  [[nodiscard]] QStringList links() const;
  /// Follows a link, as a click on it does.
  void follow(const QString& link);

 Q_SIGNALS:
  /// A link was followed: "space:offset", or "text:<token>" for what reads as an address.
  void link_followed(const QString& link);
  /// An input was dealt with: it ran, or it wants more lines.
  void finished();
  /// Completions came back (and were put in, or are on offer).
  void completed();

 protected:
  bool eventFilter(QObject* watched, QEvent* event) override;
  void showEvent(QShowEvent* event) override;

 private:
  enum class Kind { Out, Error, Echo, Prompt };
  void append(const QString& text, Kind kind);
  /// What a console input showed through gy.ui, inline, as text with its addresses as links.
  void show(const QString& kind, const QString& payload);
  void apply_settings();
  void update_state();
  void resize_input();
  void history_step(int by);
  void take_completions(int ticket, int replaces, const QStringList& candidates);
  void accept_candidate(const QString& candidate);
  void hide_candidates();

  settings::Store& store_;
  ScriptHost& host_;
  QPlainTextEdit* output_ = nullptr;
  QPlainTextEdit* input_ = nullptr;
  QLabel* prompt_ = nullptr;
  PanelAbout* status_ = nullptr;
  QToolButton* interrupt_ = nullptr;
  DropList* names_ = nullptr;  ///< the completions on offer
  settings::Store::Subscription subscription_;

  QString submitted_;      ///< what's with the interpreter
  bool waiting_ = false;
  bool follow_ = true;       ///< what's shown stays at its end
  bool locked_ = false;      ///< Scroll Lock
  QLineEdit* find_ = nullptr;
  QToolButton* lock_ = nullptr;
  bool continuing_ = false;  ///< the input is the middle of a block
  std::vector<QString> history_;
  int history_at_ = -1;      ///< -1: the line being typed
  QString typed_;            ///< it, while going through the history
  int completing_ = 0;       ///< the ticket asked with, or 0
  int replaces_ = 0;         ///< how much before the cursor a candidate replaces
};

}  // namespace geryon::ui
