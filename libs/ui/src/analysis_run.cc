#include "geryon/ui/analysis_run.hh"

#include <chrono>
#include <utility>

#include "geryon/analysis/manager.hh"
#include "geryon/compat/compat.hh"
#include "geryon/db/database.hh"
#include "geryon/edit/editor.hh"
#include "geryon/lang/language.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/program.hh"

namespace geryon::ui {

AnalysisRun::AnalysisRun(edit::Editor& editor, Request request, QObject* parent) : QObject(parent), editor_(editor), request_(std::move(request)) {}

AnalysisRun::~AnalysisRun() {
  cancel();
  if (thread_.joinable()) thread_.join();
}

void AnalysisRun::start() {
  thread_ = std::thread([this] { main(); });
}

void AnalysisRun::cancel() {
  monitor_.cancel();
  const std::lock_guard<std::mutex> lock(mutex_);
  pause_wanted_ = false;
  user_hold_ = false;
  changed_.notify_all();
}

void AnalysisRun::hold(bool on) {
  bool now = false;
  {
    const std::lock_guard<std::mutex> lock(mutex_);
    if (over_ || user_hold_ == on) return;
    user_hold_ = on;
    // Already between two steps for an edit or a script: held from here.
    now = on && paused_;
    if (now) told_held_ = true;
    changed_.notify_all();
  }
  if (now) Q_EMIT holding(true);
}

db::Changes AnalysisRun::take(std::size_t budget) {
  db::Changes out;
  const std::lock_guard<std::mutex> lock(mutex_);
  told_.store(false);
  while (!outbox_.empty() && out.records.size() < budget) {
    out.merge(std::move(outbox_.front()));
    outbox_.pop_front();
  }
  return out;
}

std::shared_ptr<const db::Database> AnalysisRun::snapshot() {
  const std::lock_guard<std::mutex> lock(mutex_);
  return snapshot_;
}

bool AnalysisRun::pause() {
  std::unique_lock<std::mutex> lock(mutex_);
  if (over_) return false;
  pause_wanted_ = true;
  changed_.notify_all();
  // It's between steps often enough, but for what the decompiler holds up.
  const bool stopped = changed_.wait_for(lock, std::chrono::seconds(30), [this] { return paused_ || over_; });
  if (!stopped || over_) {
    pause_wanted_ = false;
    changed_.notify_all();
    return false;
  }
  return true;
}

void AnalysisRun::ask_pause() {
  bool now = false;
  {
    const std::lock_guard<std::mutex> lock(mutex_);
    if (over_) return;
    pause_wanted_ = true;
    // Let go a moment ago and not yet moving, it's held again where it is.
    if (paused_) {
      now = true;
    } else {
      tell_paused_ = true;
    }
    changed_.notify_all();
  }
  if (now) Q_EMIT paused();
}

bool AnalysisRun::held() {
  const std::lock_guard<std::mutex> lock(mutex_);
  return paused_ && pause_wanted_ && !over_;
}

void AnalysisRun::resume(const db::Changes* changes) {
  const std::lock_guard<std::mutex> lock(mutex_);
  if (changes != nullptr) {
    // It may not have taken the last ones yet, if it was held again before it moved.
    if (from_outside_) {
      from_outside_->merge(*changes);
    } else {
      from_outside_ = *changes;
    }
  }
  pause_wanted_ = false;
  tell_paused_ = false;
  changed_.notify_all();
}

void AnalysisRun::checkpoint() {
  std::unique_lock<std::mutex> lock(mutex_);
  if (!pause_wanted_ && !user_hold_) return;
  paused_ = true;
  changed_.notify_all();
  if (std::exchange(tell_paused_, false)) Q_EMIT paused();  // queued: its thread takes the turn
  // The user's pause outlasts the edits and scripts that come and go while it holds.
  if (user_hold_ && !std::exchange(told_held_, true)) Q_EMIT holding(true);
  changed_.wait(lock, [this] { return !pause_wanted_ && !user_hold_; });
  paused_ = false;
  if (std::exchange(told_held_, false)) Q_EMIT holding(false);
  if (from_outside_) {
    const db::Changes changes = std::move(*from_outside_);
    from_outside_.reset();
    lock.unlock();
    auto latest = editor_.snapshot();
    if (latest) edit::Editor::follow(*view_, *latest, changes);
    manager_->changed_outside(changes);
  }
}

void AnalysisRun::publish(const db::Changes& changes) {
  auto latest = editor_.snapshot();
  {
    const std::lock_guard<std::mutex> lock(mutex_);
    outbox_.push_back(changes);
    if (latest) snapshot_ = *latest;
  }
  if (!told_.exchange(true)) Q_EMIT published();
}

Result<void> AnalysisRun::work() {
  auto database = db::Database::open(editor_.writer().shared_store());
  if (!database) return std::unexpected(database.error());
  auto view = program::Program::open(std::move(*database), request_.name, *request_.languages, *request_.profile);
  if (!view) return std::unexpected(view.error());
  view_ = std::move(*view);
  auto model = listing::ListingModel::open(*view_, listing::ListingModel::default_config(*view_));
  if (!model) return std::unexpected(model.error());
  model_ = std::move(*model);
  editor_.use_program(*view_);
  editor_.use_model(model_.get());

  analysis::Manager manager(editor_, *model_, request_.install);
  for (auto& analyzer : analysis::native_analyzers()) {
    if (request_.developer_options) analyzer->show_developer_options();
    manager.add(std::move(analyzer));
  }
  if (request_.more_analyzers) {
    for (auto& analyzer : request_.more_analyzers(view_)) manager.add(std::move(analyzer));
  }
  manager.set_default_off(request_.default_off);
  manager.read_options();
  for (const auto& [name, on] : request_.enabled) manager.set_enabled(name, on);
  manager.set_decompiler(std::move(request_.decompiler));
  manager.set_overwrite_policy(std::move(request_.policy));
  manager.set_debug_file_search(std::move(request_.debug_file_search), std::move(request_.debug_file_storage));
  manager.set_pdb_symbol_search(std::move(request_.pdb_symbol_storage), std::move(request_.pdb_symbol_search));
  manager.set_function_id_files(std::move(request_.function_id_added), std::move(request_.function_id_inactive));
  manager.set_file_loader(std::move(request_.file_loader));
  manager.set_project_files(std::move(request_.project_files));
  manager.set_checkpoint([this] { checkpoint(); });
  manager.set_published([this](const db::Changes& changes) { publish(changes); });
  manager_ = &manager;
  monitor_.set_listener([this](const analysis::Monitor::Progress& p) {
    Q_EMIT progress(QString::fromUtf8(p.message.data(), static_cast<qsizetype>(p.message.size())), p.value, p.maximum);
  });
  Result<void> worked;
  if (request_.worker) {
    worked = request_.worker(manager);
  } else if (!request_.one_shot.empty()) {
    // AnalysisManager.scheduleOneTimeAnalysis.
    program::AddressSet set;
    const program::AddressSpace* space = view_->addresses().default_space();
    if (request_.restrict_to) {
      for (const auto& [first, last] : *request_.restrict_to) set.add(program::Address{space, first}, program::Address{space, last});
    } else {
      set = model_->memory();
    }
    if (const analysis::Analyzer* analyzer = manager.analyzer(request_.one_shot)) manager.schedule_one_time(analyzer, set);
  } else if (request_.changes) {
    manager.notice(*request_.changes);
  } else if (request_.restrict_to) {
    program::AddressSet set;
    const program::AddressSpace* space = view_->addresses().default_space();
    for (const auto& [first, last] : *request_.restrict_to) set.add(program::Address{space, first}, program::Address{space, last});
    manager.re_analyze_all(&set);
  } else {
    manager.re_analyze_all();
  }
  // A worker's run is one step of undo with what it did, as the run of everything is one, and what
  // comes of an edit is one with the edit.
  auto r = worked ? manager.run(monitor_, request_.worker != nullptr || request_.changes) : Result<void>(std::unexpected(worked.error()));
  // GhidraProgramUtilities.markProgramAnalyzed: an analysis's, not a worker's or an edit's.
  if (r && !monitor_.canceled() && !request_.worker && !request_.changes && view_->option("Program Information", "Analyzed") != "true") {
    constexpr int kBoolean = 4;
    r = manager.step("Mark Analyzed", [&]() -> Result<void> { return editor_.set_option("Program Information", "Analyzed", kBoolean, "true"); });
  }
  overwritten_ = manager.take_overwritten();
  times_ = manager.times();
  messages_ = manager.messages();
  manager_ = nullptr;
  return r;
}

void AnalysisRun::main() {
  const Result<void> r = work();
  {
    const std::lock_guard<std::mutex> lock(mutex_);
    over_ = true;
    changed_.notify_all();
  }
  const QString error = r ? QString() : QString::fromStdString(r.error().message);
  const bool canceled = monitor_.canceled();
  QMetaObject::invokeMethod(
      this,
      [this, error, canceled] {
        if (thread_.joinable()) thread_.join();
        Q_EMIT finished(error, canceled);
      },
      Qt::QueuedConnection);
}

}  // namespace geryon::ui
