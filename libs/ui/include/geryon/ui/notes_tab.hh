#pragma once

#include <QString>

#include <string_view>
#include <vector>

#include "geryon/ai/brief.hh"
#include "geryon/ui/answer_blocks.hh"
#include "geryon/ui/editor_tab.hh"

class QCheckBox;
class QHBoxLayout;
class QLabel;
class QPlainTextEdit;
class QPushButton;
class QStackedWidget;
class QUrl;

namespace geryon::ui {

class AnswerView;
class DocumentChanges;
class MainWindow;
class ProposedEdit;
class Workspace;

/// A program's project notes as a tab: rendered as answers are (chips that go to the program),
/// Edit to change the Markdown and Done to keep it, Export, Pin to chats.
class NotesTab final : public EditorTab {
  Q_OBJECT

 public:
  NotesTab(MainWindow& window, QString program, QWidget* parent = nullptr);

  [[nodiscard]] QString title() const override;
  [[nodiscard]] QString short_title() const override;
  [[nodiscard]] QString kind_word() const override;
  [[nodiscard]] QString tip() const override;
  [[nodiscard]] std::string_view glyph() const override { return "notebook-text"; }
  /// {"kind": "notes", "program"}.
  [[nodiscard]] QJsonObject save() const override;
  /// Being edited, with something changed.
  [[nodiscard]] bool unsaved() const override;
  /// Out of the editor, what was typed in it gone.
  void cancel_editing();
  [[nodiscard]] const QString& program() const { return program_; }
  /// The notes again, from where they're kept (not while they're being edited).
  void refresh();
  /// Edit: the Markdown to change; again, Done: kept.
  void set_editing(bool on);
  [[nodiscard]] bool editing() const;
  [[nodiscard]] QString text() const;
  [[nodiscard]] bool export_markdown(const QString& file) const;
  /// Ask the Assistant to change them: `wanted` and the notes go to a thread of their own; the
  /// answer comes back as a proposal, shown until it's accepted or rejected.
  void ask_assistant(const QString& wanted);
  [[nodiscard]] bool has_proposal() const;
  void accept_proposal();
  void reject_proposal();

 protected:
  void resizeEvent(QResizeEvent* event) override;

 private:
  bool eventFilter(QObject* watched, QEvent* event) override;
  QString opened_;  ///< the text the editor was opened with
  QPushButton* cancel_ = nullptr;
  /// Narrow: the title goes, then the buttons show their icons alone, until the bar fits.
  void fit_bar();
  MainWindow& window_;
  QString program_;
  AnswerView* view_ = nullptr;
  QPlainTextEdit* editor_ = nullptr;
  QStackedWidget* pages_ = nullptr;
  QPushButton* edit_ = nullptr;
  QCheckBox* pin_ = nullptr;
  QString text_;
  ProposedEdit* changes_ = nullptr;  ///< the Assistant's, asked for
  QHBoxLayout* bar_ = nullptr;
  QLabel* about_ = nullptr;
  QPushButton* ask_ = nullptr;
  QPushButton* export_ = nullptr;
  DocumentChanges* proposed_ = nullptr;  ///< them, marked in the notes while they wait
};

/// What a document's words name in its program, for its chips: a function, a label, an address, a
/// string in quotes. None while the program isn't open.
[[nodiscard]] answer::Resolve names_in(const Workspace& workspace, const QString& program);
/// Goes where one of those chips says, in the program's listing.
void go_to_named(Workspace& workspace, const QString& program, const QUrl& link);
/// Who wrote a section, and when: "AI · model · date", "You · date"; empty where that isn't known.
[[nodiscard]] QString author_text(const ai::SectionAuthor& author);
/// A document's Markdown with who wrote each section at its foot, as the notes show it.
[[nodiscard]] QString with_authors(std::string_view text, const std::vector<ai::SectionAuthor>& authors);

}  // namespace geryon::ui
