#pragma once

#include <QJsonObject>
#include <QElapsedTimer>
#include <QPointer>
#include <QString>

#include <cstdint>
#include <memory>
#include <optional>
#include <utility>

#include "geryon/ui/ai_facts.hh"
#include "geryon/changeset/changeset.hh"
#include "geryon/settings/store.hh"
#include "geryon/decomp/markup.hh"
#include "geryon/program/address.hh"
#include "geryon/program/provenance.hh"
#include "geryon/ui/editor_tab.hh"

class QToolButton;

class QTimer;

class QLabel;
class QAction;

namespace geryon::listing {
class ListingModel;
}
namespace geryon::program {
struct Function;
}

namespace geryon::ui {

class DecompilerView;
class HoverPopup;
struct CardPart;
struct ProvenanceFacts;
class ListingView;
struct DecompiledResult;
class ProgramDocument;
class ProgramTab;
class Workspace;
struct DecompilerContext;

/// The decompiler beside the listing: it shows the function at the cursor of whichever
/// listing is in front. Pinned, it stays on its function. Decompiling goes on in the program's
/// pool, so it never holds up the window; what was shown stays until the new one is ready.
class DecompilerTab : public EditorTab {
  Q_OBJECT

 public:
  /// Proposed: the function as it would be with its waiting proposals applied, read-only; off, as it is.
  void set_proposed(bool on);
  /// Whether it shows a copy (Proposed or Without), not the program.
  [[nodiscard]] bool proposed() const { return proposed_ || without_; }
  /// Without: the function as it was before its unreviewed AI changes, read-only; off, as it is.
  void set_without(bool on);
  /// The run's chip at its strip's end: following the run, stopped, or none.
  void set_run_follow(RunFollow follow);
  /// The ask box under the cursor's line (Ctrl+I): about the function shown.
  void open_ask();
  explicit DecompilerTab(Workspace& workspace, QWidget* parent = nullptr);
  ~DecompilerTab() override;

  [[nodiscard]] QString title() const override;
  [[nodiscard]] QString short_title() const override;
  [[nodiscard]] bool working() const override { return wanted_ != nullptr; }
  [[nodiscard]] Kind kind() const override { return Kind::Decompiler; }
  [[nodiscard]] std::string_view options_view() const override { return "decompiler"; }
  [[nodiscard]] QString tip() const override;
  [[nodiscard]] QJsonObject save() const override;
  [[nodiscard]] DecompilerView* view() const { return view_; }
  void focus_view() override;
  [[nodiscard]] FindBar* find_bar() override;
  /// The listing to follow: the one in front, or none.
  void follow(ProgramTab* tab);
  /// Refresh: the function on show decompiled again, what was kept of it dropped.
  void refresh();
  [[nodiscard]] const std::shared_ptr<ProgramDocument>& document() const { return document_; }
  [[nodiscard]] const program::Function* function() const { return shown_; }
  /// The function on show, and what it's called.
  [[nodiscard]] std::optional<program::Address> function_entry() const;
  /// What's showing, if the decompile of it is done.
  [[nodiscard]] std::shared_ptr<const DecompiledResult> result() const { return result_; }
  [[nodiscard]] const QString& function_name() const { return function_name_; }
  /// A type token's type, or a field token's structure.
  [[nodiscard]] std::optional<std::int64_t> type_of(const decomp::CToken& token) const;

 Q_SIGNALS:
  void context_requested(QPoint global, const geryon::ui::DecompilerContext& context);
  /// Wants Options for This Function.
  void options_requested();

 private:
  void cursor_moved(program::Address a);
  /// The AI's proposals for the function shown, as a diff.
  void update_chips();
  void update_review();
  void show_function_at(program::Address a);
  void decompile(const program::Function& function, program::Address a);
  /// "⚙ custom options" while something other than the defaults shaped what's on show.
  void update_custom_options();
  /// The extensions' annotations of the function shown, once they're computed.
  void update_annotations();
  /// The card of what a token is: where it goes, its value's forms, its variable or its type; over
  /// that who made it, where an AI did.
  void show_hover(const decomp::CToken& token, std::optional<program::Address> target, QPoint global);
  HoverPopup& hover_card();
  /// A variable's part of it: as C declares it, where it's kept and how large it is.
  [[nodiscard]] std::optional<CardPart> variable_part(const decomp::CToken& token) const;
  [[nodiscard]] program::Provenance provenance_of(const decomp::CToken& token) const;
  /// The AI change a token shows, if it shows one.
  [[nodiscard]] std::optional<ProvenanceFacts> change_of(const decomp::CToken& token) const;
  /// Which comment at its address a comment's token is, by its record's key.
  [[nodiscard]] std::optional<std::string> comment_of(const decomp::CToken& token) const;
  /// A type in the Data Types panel.
  void show_type(std::int64_t type);
  Workspace& workspace_;
  std::shared_ptr<const DecompiledResult> result_;
  DecompilerView* view_ = nullptr;
  HoverPopup* hover_ = nullptr;  ///< for document_, once wanted
  class ReviewBar* bar_ = nullptr;  ///< the function's proposals, at the view's foot
  class LensLine* lens_ = nullptr;  ///< the AI's actions above the function, while shown
  int lens_zone_ = -1;
  class SelectionToolbar* toolbar_ = nullptr;
  /// What can be done about a function that can't be decompiled.
  [[nodiscard]] QList<QAction*> failed_actions();
  /// And where there's no function: to make one of what's there.
  [[nodiscard]] QList<QAction*> none_actions();
  QList<QAction*> none_;
  QAction* again_ = nullptr;
  QAction* details_ = nullptr;
  std::pair<QString, QString> failed_;  ///< the function that couldn't be, and what was said
  std::optional<std::pair<QString, program::Address>> last_shown_;  ///< the function whose C is on show: its program, its entry
  QTimer* ghost_timer_ = nullptr;
  QToolButton* proposed_button_ = nullptr;  ///< With AI | Proposed
  QLabel* proposed_band_ = nullptr;
  bool proposed_ = false;
  bool without_ = false;
  RunFollow run_follow_ = RunFollow::None;
  QToolButton* without_button_ = nullptr;
  /// Shows the function decompiled on a copy with `set` applied, the band saying `what`.
  void show_copy(const changeset::ChangeSet& set, const QString& what);  ///< two seconds in front: its ghost names asked for
  class AskBox* ask_ = nullptr;  ///< the ask box under a line, while it's open
  int ask_zone_ = -1;
  settings::Store::Subscription lens_subscription_;
  /// The lens above the function shown: there while the AI and its setting are on.
  void update_lens(int waiting);
  /// A command of the window's, with the view in focus.
  void run_command(const QString& id);
  QPoint hover_point_;           ///< where the hovered token is, on the screen
  QToolButton* custom_options_ = nullptr;
  QPointer<ProgramTab> source_;
  std::shared_ptr<ProgramDocument> document_;
  const program::Function* shown_ = nullptr;
  const program::Function* wanted_ = nullptr;
  std::uint64_t request_ = 0;  ///< which answer is awaited
  std::uint64_t ticket_ = 0;   ///< its place in the pool
  QString function_name_;
  QString wanted_name_;    ///< the function being decompiled, for the tab once it's slow
  QElapsedTimer waited_;   ///< since it was asked for
  std::optional<program::Address> pending_mark_;
  bool following_ = false;  ///< the listing is moving because of us
};

}  // namespace geryon::ui
