#pragma once

// Program Diff in the window: a diff of the program against another (another program, a .gzf, the
// last save, a Save backup or a local version), its differences in the Differences panel by
// function with their kinds as chips, the two programs' listings side by side scrolled together in
// the Diff tab, the differences an overlay over every view, by kind; Apply writes the other's
// within what's chosen as one step (diff_apply), or sends it to the Review panel
// (diff.apply.review); Ignore takes differences out of view, and can be undone. The diff is done
// again as either program changes. Every diff runs in the background over copies of the two
// programs, the window going on meanwhile.

#include <QColor>
#include <QDialog>
#include <QPointer>
#include <QString>
#include <QWidget>

#include <array>
#include <cstdint>
#include <memory>
#include <optional>
#include <vector>

#include "geryon/diff/program_diff.hh"
#include "geryon/program/address_set.hh"
#include "geryon/ui/background_copy.hh"
#include "geryon/ui/editor_tab.hh"
#include "geryon/ui/program_document.hh"

class QAction;
class QCheckBox;
class QComboBox;
class QLabel;
class QLineEdit;
class QPushButton;
class QRadioButton;
class QTimer;
class QToolButton;
class QTreeWidget;
class QTreeWidgetItem;

namespace geryon::settings {
class Store;
}

namespace geryon::ui {

class AiWork;
class ChoiceChip;
class DiffCounts;
class EmptyStack;
class ListingView;
class TableFooter;
class Workspace;

/// One program diffed against another, kept up to date. A diff asked for (compute(), new options)
/// has a row in the task list with Stop; after an edit of either program, once the edits settle,
/// the diff is done again quietly, what was found before staying in view, out of date, until the
/// new one lands. What a run finds lands only if no later run has been started meanwhile.
class DiffSession : public QObject {
  Q_OBJECT

 public:
  struct Options {
    diff::DiffAlign align = diff::DiffAlign::Same;
    std::vector<diff::DiffKind> kinds;  ///< none: every kind
  };
  DiffSession(settings::Store& store, Workspace& workspace, AiWork* work, std::shared_ptr<ProgramDocument> a, std::shared_ptr<ProgramDocument> b, Options options,
              QObject* parent = nullptr);
  ~DiffSession() override;

  [[nodiscard]] const std::shared_ptr<ProgramDocument>& a() const { return a_; }
  [[nodiscard]] const std::shared_ptr<ProgramDocument>& b() const { return b_; }
  [[nodiscard]] const Options& options() const { return options_; }
  /// What the last diff found; none before the first, or where it failed (`error` says why).
  [[nodiscard]] const std::optional<diff::ProgramDiff>& result() const { return result_; }
  [[nodiscard]] const QString& error() const { return error_; }

  /// Diffs again, in the background over copies of both programs, with a row in the task list
  /// (Stop there, or stop()); what's found lands on the window's thread. A diff under way, or one
  /// due after an edit, makes way for it.
  void compute();
  /// Another alignment or other kinds: diffed again with them.
  void set_options(Options options);
  /// Stops the diff asked for: what was shown goes, and the views say it was stopped.
  void stop();

  /// A diff asked for is under way (or waits its turn): its row in the task list has Stop.
  [[nodiscard]] bool diffing() const { return asked_.id != 0; }
  /// A diff is under way, or due once the edits settle.
  [[nodiscard]] bool updating() const;
  /// Either program has changed since what's shown was found: a diff again is due or under way.
  [[nodiscard]] bool out_of_date() const { return out_of_date_; }
  /// The task diffing now, the one asked for before one after an edit; 0 when none.
  [[nodiscard]] CopyTaskId running_task() const { return asked_.id != 0 ? asked_.id : after_edit_.id; }
  /// What's under way, as the views say it ("Diffing heap_lists with heap_lists_v2…"); empty when
  /// nothing is.
  [[nodiscard]] QString working() const;

  /// A run of differing addresses and its kinds, under its function.
  struct Row {
    program::Address first, last;
    std::vector<diff::DiffKind> kinds;
  };
  struct Group {
    QString name;            ///< the function's, or "outside functions"
    program::Address entry;  ///< the function's; invalid for outside functions
    std::vector<Row> rows;
  };
  [[nodiscard]] const std::vector<Group>& groups() const { return groups_; }
  /// The differences not ignored, of a kind, and of every kind.
  [[nodiscard]] program::AddressSet shown(diff::DiffKind kind) const;
  [[nodiscard]] program::AddressSet shown() const;

  /// Ignore: the addresses' differences out of view until undone, or until the diff finds
  /// them again after it's done again.
  void ignore(const program::AddressSet& addresses);
  bool undo_ignore();
  [[nodiscard]] bool can_undo_ignore() const { return !ignored_.empty(); }

  /// Apply: what B has where they differ within `within` (A's addresses), as the diff.apply.*
  /// settings say, as one step; to the Review panel where diff.apply.review is on.
  [[nodiscard]] Result<QString> apply(const program::AddressSet& within);

  /// A's and B's lines of a row as the −/+ preview shows them: each code unit with its labels and
  /// comments, at most `most` lines a side.
  [[nodiscard]] QStringList preview(const Row& row, int most = 24) const;
  [[nodiscard]] std::optional<program::Address> to_b(program::Address in_a) const;
  [[nodiscard]] std::optional<program::Address> to_a(program::Address in_b) const;
  [[nodiscard]] QString title() const;
  /// A kind's color: its overlay layer's, for its chips.
  [[nodiscard]] QColor color(diff::DiffKind kind) const;

 Q_SIGNALS:
  /// The differences or what's ignored changed.
  void changed();
  /// What's under way changed: working() says what it is now.
  void working_changed();
  /// A diff asked for failed, and why (its row in the task list says so too).
  void failed(const QString& error);

 private:
  /// A diff in the background: its task, and which of the diffs started it is.
  struct Run {
    CopyTaskId id = 0;
    std::uint64_t generation = 0;
  };
  /// Starts a diff over copies of both programs: `asked` with a row in the task list, else quietly.
  void start(bool asked);
  /// Stops a run and forgets it: what it finds never lands.
  void drop(Run& run);
  void edited_since();
  void land(std::uint64_t generation, bool asked, diff::DiffAlign align, CopyDone<diff::ProgramDiff>& done);
  void regroup();
  void mark();

  settings::Store& store_;
  Workspace& workspace_;
  QPointer<AiWork> work_;
  std::shared_ptr<ProgramDocument> a_, b_;
  Options options_;
  std::optional<diff::ProgramDiff> result_;
  std::optional<diff::AddressMap> map_;
  QString error_;
  std::vector<program::AddressSet> ignored_;  ///< each Ignore's, in order
  std::vector<Group> groups_;
  QTimer* redo_ = nullptr;
  Run asked_, after_edit_;
  std::uint64_t started_ = 0;  ///< the generation of the last diff started
  std::uint64_t landed_ = 0;   ///< of the one whose result or error is shown
  bool out_of_date_ = false;
};

/// What Diff Against offers to diff a program with, as its quick pick lists it.
struct DiffSource {
  enum class Kind { Program, LastSave, Backup, Version, Gzf } kind = Kind::Program;
  QString path;  ///< a program's project path
  int number = -1;
  QString file;  ///< a .gzf's (chosen once the row is)
  QString title, quiet, trail;
};

/// The open programs, then the project's, by name with their folder; `a` as last saved, its
/// backups and versions, newest first; a .gzf file last.
[[nodiscard]] std::vector<DiffSource> diff_sources(Workspace& workspace, const std::shared_ptr<ProgramDocument>& a);
/// The alignment and kinds compare.diff_align and compare.diff_kinds say.
[[nodiscard]] DiffSession::Options diff_options(const settings::Store& store);

/// The Differences panel: the session's rows under their functions, kinds as chips, a
/// kind filter; a row expands to its −/+ preview; Apply and Ignore on the selection.
class DifferencesPanel : public QWidget {
  Q_OBJECT

 public:
  explicit DifferencesPanel(settings::Store& store, QWidget* parent = nullptr);
  /// Diff Against…: the button of what the panel shows while there's no diff.
  void set_diff_action(QAction* diff_against);
  /// Whether there's a program to diff: with none, the panel says so instead of offering a diff.
  void set_program_open(bool open);
  void set_session(DiffSession* session);
  [[nodiscard]] DiffSession* session() const { return session_; }
  void apply_selected();
  void ignore_selected();
  /// The addresses of the rows selected (a function's: all its rows).
  [[nodiscard]] program::AddressSet selected() const;
  [[nodiscard]] QTreeWidget* tree() const { return tree_; }
  void set_kind(std::optional<diff::DiffKind> kind);

 Q_SIGNALS:
  /// A row was chosen: where it starts in A.
  void go_to(geryon::program::Address a);
  void message(const QString& text);

 private:
  /// The rows, made again where the list was; the filter runs it (filtering_->run()).
  void fill();
  /// Says in Apply's tooltip which program it writes into.
  void name_apply();
  /// The status line: the differences shown, and what's under way.
  void say();
  /// The empty state in the tree's place: no program, or no diff and Diff Against… to make one.
  void show_no_diff();

  QPointer<DiffSession> session_;
  bool program_open_ = false;
  QPointer<QAction> diff_against_;
  int rows_ = 0;  ///< shown, as fill() last made them
  bool moving_on_ = false;  ///< Ignore or Apply took the current row away: the next one is gone to
  std::optional<diff::DiffKind> kind_;
  ChoiceChip* kinds_ = nullptr;
  QLineEdit* filter_ = nullptr;
  class RowsFilter* filtering_ = nullptr;
  QTreeWidget* tree_ = nullptr;
  EmptyStack* stack_ = nullptr;  ///< the rows, or with no diff the empty state
  QPushButton* apply_ = nullptr;
  QToolButton* ignore_ = nullptr;
  QToolButton* undo_ = nullptr;
  TableFooter* status_ = nullptr;
};

/// The Diff tab: A's and B's listings side by side, each under its name, scrolled together by the
/// alignment and tinted by the diff's overlay layers, whose colors the bar explains; Apply and
/// Ignore from the context menu.
class ProgramDiffTab : public EditorTab {
  Q_OBJECT

 public:
  ProgramDiffTab(Workspace& workspace, std::shared_ptr<DiffSession> session, QWidget* parent = nullptr);
  ~ProgramDiffTab() override;

  [[nodiscard]] QString title() const override;
  [[nodiscard]] QString short_title() const override;
  [[nodiscard]] QString kind_word() const override;
  [[nodiscard]] Kind kind() const override { return Kind::Other; }
  [[nodiscard]] std::string_view glyph() const override { return "diff"; }
  [[nodiscard]] QString tip() const override;
  [[nodiscard]] QJsonObject save() const override { return {}; }
  [[nodiscard]] const std::shared_ptr<DiffSession>& session() const { return session_; }
  /// Both listings to `a` (A's address) and B's counterpart.
  void go_to(program::Address a);
  [[nodiscard]] ListingView* view(int side) const { return side == 0 ? view_a_ : view_b_; }

 private:
  void menu(int side, QPoint global);
  /// The legend in the bar, and the line under the listings: what's under way, with its Stop.
  void summarize();
  /// Says it in that line, which is gone while there's nothing to say.
  void tell(const QString& text);

  Workspace& workspace_;
  std::shared_ptr<DiffSession> session_;
  std::unique_ptr<listing::ListingModel> listing_a_, listing_b_;
  ListingView* view_a_ = nullptr;
  ListingView* view_b_ = nullptr;
  DiffCounts* legend_ = nullptr;
  QWidget* foot_ = nullptr;
  QLabel* summary_ = nullptr;
  QPushButton* stop_ = nullptr;
  bool following_ = false;
  bool placed_ = false;  ///< the listings went to the first difference found
};

}  // namespace geryon::ui
