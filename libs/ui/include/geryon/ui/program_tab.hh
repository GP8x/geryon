#pragma once

#include <QJsonObject>
#include <QString>
#include <QPointer>
#include <QWidget>

#include <memory>
#include <optional>

#include "geryon/program/address.hh"
#include "geryon/settings/store.hh"
#include "geryon/ui/editor_tab.hh"

class QLabel;

class QTimer;

namespace geryon::listing {
class ListingModel;
}

class QPushButton;

namespace geryon::ui {

class Wordmark;

class ListingView;
class NoticeBar;
class ProgramDocument;
class Workspace;

/// A view of a program in a tab. It reads nothing until it's first shown or load() is
/// called, so a restored session costs nothing for the tabs left in the background. Its listing
/// shares the program with the other views of it; folds, history and selection are its own, and
/// its cursor is linked to theirs until it's pinned.
class ProgramTab : public EditorTab {
  Q_OBJECT

 public:
  /// The ask box under the cursor's code unit (Ctrl+I): about the function it's in.
  void open_ask();
  ProgramTab(Workspace& workspace, QString path, QWidget* parent = nullptr);
  ~ProgramTab() override;

  [[nodiscard]] const QString& path() const { return path_; }
  /// The program's name, for the tab.
  [[nodiscard]] QString name() const;
  /// None until it's loaded.
  [[nodiscard]] ListingView* view() const { return view_; }
  /// The listing, or this till it's loaded, which then hands it on.
  void focus_view() override;
  [[nodiscard]] FindBar* find_bar() override;
  [[nodiscard]] QString title() const override;
  [[nodiscard]] bool unsaved() const override;
  [[nodiscard]] bool working() const override;
  [[nodiscard]] Kind kind() const override { return Kind::Listing; }
  [[nodiscard]] std::string_view options_view() const override { return "listing"; }
  [[nodiscard]] QString plain_title() const { return name(); }
  [[nodiscard]] QString tip() const override { return path_; }
  [[nodiscard]] QJsonObject save() const override;
  /// The program, once it's asked for.
  [[nodiscard]] const std::shared_ptr<ProgramDocument>& document() const { return document_; }
  /// Starts loading, if it hasn't.
  void load();
  /// Starts from what `other` shows: its folds and place.
  void start_from(const ProgramTab& other);
  /// Where it is, and where to be once it's loaded: {cursor, line, x, top, top_line}.
  [[nodiscard]] QJsonObject place() const;
  void set_place(QJsonObject place) { place_ = std::move(place); }
  /// Go to Program Start: the start symbol, else the lowest code, else the lowest address.
  void go_to_start();
  /// Keeps where it is in the program's window state, for opening there next time.
  void keep_place();

  /// A bar over the listing (the program not analyzed yet), replacing any before; null for none.
  /// It goes when it's closed.
  void set_banner(QWidget* banner);
  [[nodiscard]] QWidget* banner() const { return banner_; }
  /// The bar at the very top saying a crash's unsaved work was recovered (Show, Keep, Discard…),
  /// while the workspace has that to say; null otherwise.
  [[nodiscard]] NoticeBar* recovery_banner() const;

 Q_SIGNALS:
  /// view() is there now.
  void loaded();
  /// Something for the status bar (the scope left behind).
  void message(const QString& text);
  /// After the first analysis, with navigation.start.after_analysis = ask: the start symbol is
  /// offered to go to.
  void start_offered(geryon::program::Address a);
  /// Cancel, while it's being read: the tab is to close.
  void cancel_wanted();
  void load_failed(const QString& why);

 protected:
  void showEvent(QShowEvent* event) override;

 private:
  class ReviewBar* bar_ = nullptr;  ///< the function's proposals, at the listing's foot
  std::vector<std::pair<QString, int>> bar_items_;  ///< (run, index) in the bar's order
  program::Address bar_function_;
  int bar_pick_ = -1;  ///< the one stepped to, while the cursor is where it is
  class SelectionToolbar* toolbar_ = nullptr;  ///< the AI's actions over a selection
  class AskBox* ask_ = nullptr;
  class LensLine* lens_ = nullptr;  ///< above the function the cursor is in
  int lens_after_ = -1;  ///< the row its AI line goes after
  int lens_zone_ = -1;
  program::Address lens_entry_;
  /// The lens above the function at the cursor: there while the AI and its setting are on.
  void update_lens();
  int ask_zone_ = -1;
  /// The bar for the function at the cursor.
  void update_bar();
  QPointer<QWidget> banner_;
  QPointer<QWidget> recovery_;  ///< recovery_banner()'s
  /// Puts up, words again or takes away the recovery banner, as the workspace says now.
  void update_recovery();
  void finish_loading();
  /// The listing shows the program's scope alone, or all of it.
  void apply_scope();
  /// Where a tab opened afresh starts (navigation.start.*), and the start symbol, if any.
  [[nodiscard]] QJsonObject start_place() const;
  [[nodiscard]] std::optional<program::Address> start_symbol() const;
  bool moved_after_open_ = false;
  bool scope_left_ = false;  ///< the scope was left behind in this tab: everything shows
  bool failed_ = false;      ///< the program couldn't be read
  settings::Store::Subscription scope_subscription_;
  QTimer* ghost_timer_ = nullptr;  ///< the function at the cursor two seconds: its ghost names asked for
  /// The AI's proposals for the program, as a diff in the listing.
  void update_review();
  std::vector<std::pair<QString, int>> review_rows_;  ///< the diff's proposals: each one's run and place in it

  Workspace& workspace_;
  QString path_;
  std::shared_ptr<ProgramDocument> document_;
  std::unique_ptr<listing::ListingModel> listing_;
  ListingView* view_ = nullptr;
  QWidget* opening_ = nullptr;  ///< while it's read: the wordmark at work and status_
  Wordmark* mark_ = nullptr;
  QLabel* status_ = nullptr;
  QPushButton* give_up_ = nullptr;
  QJsonObject place_;
};

}  // namespace geryon::ui
