#pragma once

#include <QString>

#include <filesystem>

#include "geryon/ai/brief.hh"
#include "geryon/base/error.hh"
#include "geryon/ui/editor_tab.hh"

class QLabel;
class QScrollArea;
class QVBoxLayout;

class QStackedWidget;
class QPlainTextEdit;
class QPushButton;
namespace geryon::ui {

class DocumentChanges;
class MainWindow;
class ProposedEdit;

/// A program's brief as a tab: its triage, kept with the program. What it does, its traits, where
/// to start (each function as it's named now), what it talks to and what's still open; beside them
/// the page's outline, what it was written from and how stale it is, with Refresh. Edited, it's the
/// same page: a section changed since has who wrote it at its foot. Export Markdown and Ask about
/// this above.
class BriefTab : public EditorTab {
  Q_OBJECT

 public:
  BriefTab(MainWindow& window, QString program, QWidget* parent = nullptr);

  [[nodiscard]] QString title() const override;
  [[nodiscard]] QString short_title() const override;
  [[nodiscard]] QString kind_word() const override;
  [[nodiscard]] QString tip() const override;
  [[nodiscard]] std::string_view glyph() const override { return "notebook-text"; }
  /// {"kind": "brief", "program"}.
  [[nodiscard]] QJsonObject save() const override;
  /// Being edited, with something changed.
  [[nodiscard]] bool unsaved() const override;
  /// Out of the editor, what was typed in it gone.
  void cancel_editing();
  /// Has the program triaged: its brief, or a new one in its place. On `instead`, where that
  /// profile was chosen over the actions'.
  void triage(const QString& instead = {});
  [[nodiscard]] const QString& program() const { return program_; }
  /// Read again: written again, or its program's names changed.
  void refresh();
  /// How many functions are named otherwise than when it was written; -1 while the program
  /// isn't open.
  [[nodiscard]] int renamed() const { return renamed_; }
  /// It as Markdown, to `file`: Export Markdown's, once a file is chosen.
  [[nodiscard]] Result<void> export_markdown(const std::filesystem::path& file) const;
  /// Edit: the brief's Markdown to change; again, Done: kept as the brief.
  void set_editing(bool on);
  [[nodiscard]] bool editing() const;
  /// Back to the brief as the AI wrote it.
  void revert_edits();
  /// Ask about this: the brief goes with the thread's next message.
  void ask_about();
  /// Ask for changes: `wanted` and the brief go to a thread of their own; its new brief comes
  /// back as a proposal, what it changes marked, and is kept as the model's once accepted.
  void ask_for_changes(const QString& wanted);
  [[nodiscard]] bool has_proposal() const;
  void accept_proposal();

 protected:
  void resizeEvent(QResizeEvent* event) override;

 private:
  bool eventFilter(QObject* watched, QEvent* event) override;
  [[nodiscard]] bool triaging() const;
  void triage_changed(int answer);
  /// The bar's buttons, as there's a brief, it's edited, or a change to it waits.
  void update_bar();
  QString opened_;  ///< the text the editor was opened with
  QPushButton* cancel_ = nullptr;
  int triage_ = 0;  ///< the triage under way, by its answer; 0 for none
  /// Narrow: the buttons show their icons alone, one by one, until the bar fits.
  void fit_bar();
  QWidget* bar_ = nullptr;
  QPushButton* export_ = nullptr;
  QPushButton* change_ = nullptr;
  QPushButton* ask_ = nullptr;

  MainWindow& window_;
  QString program_;
  QWidget* read_ = nullptr;        ///< the brief to read: its text, and what's beside it
  QScrollArea* scroll_ = nullptr;  ///< its text
  QWidget* side_ = nullptr;        ///< beside the text, and staying as it scrolls: the outline, the sources, how stale
  bool narrow_ = false;            ///< no room for that: the sources and Refresh are a line under the title
  QStackedWidget* pages_ = nullptr;  ///< the brief, or its Markdown being edited
  QPlainTextEdit* editor_ = nullptr;
  QPushButton* edit_ = nullptr;
  QWidget* page_ = nullptr;
  ProposedEdit* changes_ = nullptr;
  DocumentChanges* proposed_ = nullptr;
  /// The brief's Markdown as it reads now: as it was edited, else as the AI wrote it.
  [[nodiscard]] QString markdown() const;
  /// Keeps it as `text`, what that changes `by`'s.
  [[nodiscard]] Result<void> keep(const QString& text, const ai::SectionAuthor& by);
  int renamed_ = -1;
};

}  // namespace geryon::ui
