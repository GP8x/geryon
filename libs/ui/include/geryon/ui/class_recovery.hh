#pragma once

#include <QObject>
#include <QString>
#include <map>
#include <memory>
#include <optional>
#include <vector>

#include "geryon/analysis/classes.hh"
#include "geryon/settings/store.hh"

class QAction;
class QFrame;
class QLabel;
class QPushButton;

namespace geryon::db {
struct Changes;
}

namespace geryon::ui {

class ClassesPanel;
class CommandRegistry;
class MainWindow;
class ProgramDocument;

/// Recover Classes: its options asked, the recovery run as one step of undo called
/// "Recover Classes", then undone and shown in the Classes panel for review. Apply redoes it; an
/// edit made meanwhile has taken the redo away, so Apply runs it again (applied as it comes).
/// Discard forgets it. With analysis.classes.review off, a run stays applied.
class ClassRecovery : public QObject {
  Q_OBJECT

 public:
  ClassRecovery(settings::Store& store, MainWindow& window, ClassesPanel& panel, QObject* parent = nullptr);
  ~ClassRecovery() override;

  void add_commands(CommandRegistry& commands);
  /// The program in front: its review, if one waits, shown.
  void set_document(const std::shared_ptr<ProgramDocument>& document);

  /// Asks the options (unless `ask` is off: the settings' choices) and starts a run over the
  /// whole program (0) or the class namespace's hierarchy. What went wrong, or "".
  QString recover(std::int64_t ns, bool ask = true);
  /// Runs with these options; `review` as analysis.classes.review says, unless it's given.
  QString run(const std::shared_ptr<ProgramDocument>& document, const analysis::ClassRecoveryOptions& options, std::optional<bool> review = std::nullopt);
  QString apply();
  QString discard();
  /// The hierarchy as a graph in the graph view: every recovered class (the run's under review
  /// too), parent to child, virtual inheritance marked; `ns` the vertex in front.
  void graph(std::int64_t ns);
  [[nodiscard]] bool reviewing(const ProgramDocument* document) const { return reviews_.contains(document); }
  /// What waits for review in the document, if anything: its addresses are the document's.
  [[nodiscard]] const analysis::ClassRecoveryResult* review(const ProgramDocument* document) const {
    const auto it = reviews_.find(document);
    return it != reviews_.end() ? &it->second.result : nullptr;
  }

  /// Live vtable sync: what an edit of the user's asks of the classes' vftables, offered
  /// on a bar above the editors (analysis.classes.vtable_sync: ask, always, never).
  void edited(const std::shared_ptr<ProgramDocument>& document, const db::Changes& changes);
  /// The bar's text, empty while it's hidden; and its buttons, for tests.
  [[nodiscard]] QString sync_offer() const;
  QString sync(bool overrides);
  void dismiss_sync();

 Q_SIGNALS:
  void message(const QString& text);
  /// A run is waiting for review; the Classes panel has it if its program is the one in front.
  void review_waiting(const QString& text);

 private:
  struct Run {
    analysis::ClassRecoveryOptions options;
    bool review = true;
    std::shared_ptr<analysis::ClassRecoveryResult> result;
    std::uint64_t commits_before = 0;
    std::vector<std::string> undo_before;
  };
  struct Review {
    analysis::ClassRecoveryOptions options;
    analysis::ClassRecoveryResult result;
    std::uint64_t commits = 0;  ///< the program's commits once the run was undone
  };
  void finished(const std::shared_ptr<ProgramDocument>& document, const QString& error, bool canceled);
  void watch(const std::shared_ptr<ProgramDocument>& document);
  struct Offer {
    std::weak_ptr<ProgramDocument> document;
    std::optional<analysis::SlotSync> slots;           ///< a function's new signature, for its slots
    std::int64_t definition = 0;                         ///< or a slot's definition changed,
    std::vector<program::Address> functions;             ///< for these functions
  };
  void show(const ProgramDocument* document);
  [[nodiscard]] std::shared_ptr<ProgramDocument> current() const;

  settings::Store& store_;
  MainWindow& window_;
  ClassesPanel& panel_;
  QAction* command_ = nullptr;
  std::map<const ProgramDocument*, Run> runs_;
  std::map<const ProgramDocument*, Review> reviews_;
  std::weak_ptr<ProgramDocument> document_;
  QFrame* sync_bar_ = nullptr;
  QLabel* sync_text_ = nullptr;
  QPushButton* sync_all_ = nullptr;
  QPushButton* sync_definition_ = nullptr;
  std::optional<Offer> offer_;
  bool syncing_ = false;  ///< the sync's own edit isn't offered again
};

}  // namespace geryon::ui
