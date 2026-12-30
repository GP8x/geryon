#pragma once

#include <QObject>
#include <atomic>
#include <condition_variable>
#include <deque>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <vector>

#include "geryon/analysis/analyzer.hh"
#include "geryon/analysis/manager.hh"
#include "geryon/base/error.hh"
#include "geryon/db/writer.hh"
#include "geryon/decomp/pool.hh"
#include "geryon/program/address_set.hh"
#include "geryon/ui/more_analyzers.hh"

namespace geryon::analysis {
class Manager;
}
namespace geryon::compat {
struct Profile;
}
namespace geryon::edit {
class Editor;
}
namespace geryon::lang {
class LanguageRegistry;
}
namespace geryon::listing {
class ListingModel;
}
namespace geryon::program {
class Program;
}

namespace geryon::ui {

/// A run of the native analyzers, on a thread with its own view of the program. What it
/// changes comes back in batches, for the document to take in when it suits: the views stay
/// live. An edit goes ahead of it: pause(), edit, resume().
class AnalysisRun : public QObject {
  Q_OBJECT

 public:
  struct Request {
    std::string name;  ///< the program's
    const lang::LanguageRegistry* languages = nullptr;
    const compat::Profile* profile = nullptr;
    std::filesystem::path install;
    decomp::DecompilerPool::Options decompiler;
    edit::OverwritePolicy policy;
    std::map<std::string, bool> enabled;  ///< what's been asked of analyzers, over the program's options
    std::optional<std::vector<std::pair<std::uint64_t, std::uint64_t>>> restrict_to;  ///< default-space ranges
    std::optional<db::Changes> changes;  ///< just what these brought, not the whole program
    std::string one_shot;  ///< run just this analyzer, over restrict_to or all of memory
    /// AutoAnalysisManager.scheduleWorker: run on the analysis thread first, then whatever it
    /// scheduled (Load PDB's); the program isn't marked analyzed after.
    std::function<Result<void>(analysis::Manager&)> worker;
    std::vector<std::string> debug_file_search;  ///< analysis.debug_files.search
    std::string debug_file_storage;              ///< analysis.debug_files.storage
    std::string pdb_symbol_storage;              ///< analysis.pdb.symbol_storage
    std::vector<std::string> pdb_symbol_search;  ///< analysis.pdb.symbol_search
    std::vector<std::string> function_id_added, function_id_inactive;  ///< analysis.function_id.added and .inactive
    bool developer_options = false;               ///< analysis.developer_options
    std::vector<std::string> default_off;          ///< analysis.default_off
    analysis::Manager::FileLoader file_loader;   ///< loads an external debug file as the program was
    std::optional<analysis::Manager::ProjectFiles> project_files;  ///< the project's other programs
    MoreAnalyzers more_analyzers;  ///< the extensions', run as the native ones are
  };

  /// `editor` is this run's until it's finished, or between pause() and resume().
  AnalysisRun(edit::Editor& editor, Request request, QObject* parent = nullptr);
  /// Stops it, and waits.
  ~AnalysisRun() override;

  void start();
  void cancel();

  /// What's come back since the last time, up to about `budget` record changes.
  [[nodiscard]] db::Changes take(std::size_t budget);
  /// The commit that holds all that's been published.
  [[nodiscard]] std::shared_ptr<const db::Database> snapshot();

  /// Waits for the run to get between two steps, and holds it there. False if it's not going to.
  [[nodiscard]] bool pause();
  /// Asks for the same without waiting: paused() says when it's held. A hold that a pause() and
  /// resume() used in between has to be asked for again.
  void ask_pause();
  /// Whether it's held between two steps now. It stays so until resume().
  [[nodiscard]] bool held();
  /// Lets it go on, with `changes`, if any, made in the meantime.
  void resume(const db::Changes* changes);
  /// The user's pause: held at the next point between two steps until let go, whatever edits and
  /// scripts do with it meanwhile. holding() says when it takes effect, and when it ends.
  void hold(bool on);
  /// Its view of the program, for the editor to go back to on resuming.
  [[nodiscard]] program::Program& view() { return *view_; }
  [[nodiscard]] listing::ListingModel& view_model() { return *model_; }

  /// How long each analyzer took, once it's over.
  [[nodiscard]] const std::map<std::string, double>& times() const { return times_; }
  [[nodiscard]] const std::vector<std::string>& messages() const { return messages_; }
  /// What the overwrite policy replaced and kept.
  [[nodiscard]] const std::vector<edit::Overwritten>& overwritten() const { return overwritten_; }

 Q_SIGNALS:
  void progress(const QString& message, quint64 value, quint64 maximum);
  /// Batches are waiting.
  void published();
  /// It's held between two steps, as ask_pause() asked.
  void paused();
  /// It's held between two steps for the user's pause, or going on after it.
  void holding(bool held);
  /// It's over, and joined: `error` says why if it failed. The editor is free again.
  void finished(const QString& error, bool canceled);

 private:
  void main();
  [[nodiscard]] Result<void> work();
  void checkpoint();
  void publish(const db::Changes& changes);

  edit::Editor& editor_;
  Request request_;
  std::shared_ptr<program::Program> view_;  ///< shared: a Python analyzer's view holds it while Python does
  std::unique_ptr<listing::ListingModel> model_;
  analysis::Manager* manager_ = nullptr;
  analysis::Monitor monitor_;
  std::thread thread_;

  std::mutex mutex_;
  std::condition_variable changed_;
  std::deque<db::Changes> outbox_;
  std::shared_ptr<const db::Database> snapshot_;
  bool pause_wanted_ = false, paused_ = false, over_ = false;
  bool tell_paused_ = false;  ///< ask_pause() is waiting to hear
  bool user_hold_ = false;    ///< hold(true)
  bool told_held_ = false;    ///< holding(true) was said, and holding(false) not yet
  std::optional<db::Changes> from_outside_;
  std::atomic<bool> told_ = false;

  std::map<std::string, double> times_;
  std::vector<std::string> messages_;
  std::vector<edit::Overwritten> overwritten_;
};

}  // namespace geryon::ui
