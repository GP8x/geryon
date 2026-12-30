#pragma once

#include <initializer_list>
#include <QFont>
#include <QScrollArea>
#include <QString>
#include <QUrl>
#include <QWidget>

#include "geryon/ui/answer_blocks.hh"

class QLabel;
class QPushButton;

namespace geryon::ui {

class MainWindow;

/// Asking the Assistant to change one of the project's documents (the notes, a brief): what's
/// wanted and the document go to a thread of their own, answering behind the one in front, asking
/// for the whole of it in one Markdown block. The answer comes back as a proposal, said here (how
/// many lines it adds and takes out) with Reject and Accept; nothing changes until Accept. Hidden
/// while nothing is asked.
class ProposedEdit final : public QWidget {
  Q_OBJECT

 public:
  explicit ProposedEdit(MainWindow& window, QWidget* parent = nullptr);

  /// Asks for `wanted` of `program`'s `what` ("project notes", "brief"), `text` as it is now;
  /// false, said, if it can't (the program isn't open, the AI won't send).
  bool ask(const QString& program, const QString& what, const QString& wanted, const QString& text);
  /// Asks what's wanted first.
  void ask_with_prompt(const QString& program, const QString& what, const QString& text);
  /// The thread asked in, while it answers.
  [[nodiscard]] const QString& thread() const { return thread_; }
  [[nodiscard]] bool waiting() const { return !proposal_.isEmpty(); }
  /// Asked and not answered yet, or a proposal not decided: the document isn't to change meanwhile.
  [[nodiscard]] bool busy() const { return !thread_.isEmpty() || waiting(); }
  [[nodiscard]] const QString& proposal() const { return proposal_; }
  /// The model that wrote it, as its thread says.
  [[nodiscard]] const QString& model() const { return model_; }
  void accept();
  void reject();

 Q_SIGNALS:
  /// The proposal is in: show it.
  void proposed(const QString& text);
  /// Accepted: keep it.
  void accepted(const QString& text);
  /// Accepted or rejected: the document as it is again.
  void closed();
  /// busy() changed: asked, answered, or decided.
  void busy_changed();

 private:
  void answered();
  /// These buttons and no other; `working` with the mark of work under way.
  void offer(std::initializer_list<QPushButton*> buttons, bool working = false);

  MainWindow& window_;
  QLabel* said_ = nullptr;
  QPushButton* reject_ = nullptr;
  QPushButton* accept_ = nullptr;
  QPushButton* cancel_ = nullptr;
  QPushButton* open_ = nullptr;
  QPushButton* retry_ = nullptr;
  QPushButton* dismiss_ = nullptr;
  class ProgressMark* mark_ = nullptr;
  QString program_, wanted_;  ///< as asked, to ask again
  QString asked_in_;          ///< its thread, kept once it has answered
  QString what_;
  QString before_;
  QString thread_;
  QString proposal_;
  QString model_;
};

/// What a proposal changes in a document, over the document itself: what it takes out in red, what
/// it puts in its place in green, a paragraph or a list's item at a time, the rest as it is.
class DocumentChanges final : public QScrollArea {
  Q_OBJECT

 public:
  explicit DocumentChanges(QFont code, QWidget* parent = nullptr);

  /// `before` and `after` as Markdown, their names chips where `names` knows them.
  void show_changes(const QString& before, const QString& after, const answer::Resolve& names);

  /// A run of the document's blocks: as they are, taken out, or new.
  struct Piece {
    enum class Kind : std::uint8_t { Same, Gone, New } kind = Kind::Same;
    QString text;
    bool operator==(const Piece&) const = default;
  };
  /// The document from top to bottom, what's taken out before what's new in its place.
  [[nodiscard]] static std::vector<Piece> pieces(const QString& before, const QString& after);

 Q_SIGNALS:
  void link(const QUrl& url);

 private:
  QFont code_;
};

}  // namespace geryon::ui
