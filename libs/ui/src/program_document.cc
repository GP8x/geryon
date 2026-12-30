#ifdef GERYON_SCRIPTING
#include <QCoreApplication>

#include "geryon/script/shared_program.hh"
#endif
#include "geryon/ui/program_document.hh"

#include "geryon/db/writer.hh"

#include <QApplication>
#include <QEventLoop>
#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QMetaObject>
#include <QPointer>
#include <QSaveFile>
#include <QTimer>
#include <algorithm>
#include <future>
#include <limits>
#include <map>
#include <set>
#include <mutex>
#include <random>
#include <string>
#include <thread>

#include "geryon/changeset/changeset.hh"
#include "geryon/compat/compat.hh"
#include "geryon/db/buffer_file.hh"
#include "geryon/changeset/apply.hh"
#include "geryon/db/database.hh"
#include "geryon/db/versions.hh"
#include "geryon/db/db_settings.hh"
#include "geryon/base/log.hh"
#include "geryon/db/layout.hh"
#include "geryon/decomp/decomp_settings.hh"
#include "geryon/edit/editor.hh"
#include "geryon/decomp/pool.hh"
#include "geryon/analysis/commands.hh"
#include "geryon/analysis/settings.hh"
#include "geryon/importer/importer.hh"
#include "geryon/ui/native_import_dialog.hh"
#include "geryon/ui/analysis_run.hh"
#include "geryon/ui/background_copy.hh"
#include "geryon/ui/messages.hh"
#include "geryon/ui/program_settings.hh"
#include "geryon/ghidra_env/ghidra_env.hh"
#include "geryon/program/provenance_records.hh"
#include "geryon/project/project_settings.hh"
#include "geryon/lang/language.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/data.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/registers.hh"
#include "geryon/program/symbols.hh"
#include "geryon/project/project.hh"
#include "geryon/ui_core/listing_options.hh"
#include "geryon/ui_core/ui_settings.hh"

namespace geryon::ui {

namespace {

/// Whether the folder a project is in is still there to hold a file of its .geryon: a project
/// moved or deleted while open gets no folders made for it again. A program outside a project
/// (no folder) always is.
bool project_still_there(const std::filesystem::path& project_dir) {
  std::error_code ec;
  return project_dir.empty() || std::filesystem::is_directory(project_dir, ec);
}

/// The installed languages and GUID names, read once per install and shared by every
/// open program.
struct InstallData {
  lang::LanguageRegistry languages;
  program::GuidNames guids;
};

Result<std::shared_ptr<const InstallData>> install_data(const std::filesystem::path& root) {
  // Never destroyed: prefetch's detached thread may still be filling it as the process ends,
  // when a static's destructor would free it under that thread.
  static std::mutex* const lock = new std::mutex;
  static auto* const cache = new std::map<std::filesystem::path, std::shared_ptr<const InstallData>>;
  std::lock_guard guard(*lock);
  if (auto it = cache->find(root); it != cache->end()) return it->second;
  auto languages = lang::LanguageRegistry::scan(root / "Ghidra" / "Processors");
  if (!languages) return std::unexpected(languages.error());
  auto guids = program::GuidNames::load(root);
  if (!guids) return std::unexpected(guids.error());
  auto data = std::make_shared<const InstallData>(InstallData{std::move(*languages), std::move(*guids)});
  cache->emplace(root, data);
  return data;
}

}  // namespace

struct ProgramDocument::Loaded {
  std::shared_ptr<const InstallData> install;
  std::unique_ptr<program::Program> program;
  std::unique_ptr<listing::ListingModel> listing;
  std::optional<Error> error;
  std::string read_only;  ///< why it can't be changed, from what's in it
  bool needs_upgrade = false;
};

/// An edit on a thread of its own: the view of the program its editor reads meanwhile (the
/// document's own goes on showing the program as it was), and what its body returned.
struct ProgramDocument::Background {
  std::thread thread;
  std::atomic<bool> cancel{false};
  std::unique_ptr<program::Program> view;
  Result<void> result;
  std::function<void(Result<void>)> done;
};

ProgramDocument::ProgramDocument(QString path, QObject* parent) : QObject(parent), path_(std::move(path)) {
  std::random_device random;
  session_ = (static_cast<std::uint64_t>(random()) << 32) | random();
}
ProgramDocument::~ProgramDocument() {
  // Work over copies of it stops first, and is waited for: nothing of it hears from them again.
  stop_copy_tasks(*this);
  if (background_ != nullptr) {
    // Closed while an edit runs on its thread: it's asked to stop, and waited for.
    background_->cancel = true;
    background_->thread.join();
    background_.reset();
    if (editor_ != nullptr) {
      editor_->use_program(*program_);
      editor_->use_model(listing_.get());
    }
  }
#ifdef GERYON_SCRIPTING
  if (script_program_ != nullptr) script_program_->close();  // what scripts hold of it says so
  if (script_guard_ != nullptr) script_guard_->document = nullptr;
  script_applier_.reset();
  script_target_.reset();
  for (ScriptWaiting& waiting : std::exchange(script_waiting_, {})) {
    int untaken = 0;
    if (waiting.request.claim->compare_exchange_strong(untaken, 1)) waiting.done(fail(Errc::Unsupported, "the program was closed"));
  }
  for (script::SharedProgram::Done& done : std::exchange(script_analyses_, {})) done(fail(Errc::Unsupported, "the program was closed"));
#endif
  if (run_ != nullptr) {
    run_.reset();
    editor_->use_program(*program_);
    editor_->use_model(listing_.get());
  }
  // A clean close leaves nothing to recover; only a crash does.
  if (editor_ != nullptr) discard_recovery();
  // Nor anything kept of a state that wasn't saved.
  if (pool_ != nullptr && cache_unsaved_) {
    const std::filesystem::path unsaved_results = pool_->cache_directory();
    pool_.reset();
    std::error_code ec;
    if (!unsaved_results.empty() && unsaved_results.filename() == cache_key_) std::filesystem::remove_all(unsaved_results, ec);
  }
}

Result<decomp::DecompilerPool::Options> ProgramDocument::decompiler_options() {
  const auto discovery = ghidra_env::discover(*store_);
  if (!discovery.selected) return std::unexpected(discovery.error.value_or(Error{Errc::NotFound, "no Ghidra install"}));
  decomp::DecompilerPool::Options options = decomp::pool_options(*store_, settings_context_);
  for (const ghidra_env::NativeTool& tool : ghidra_env::native_tools()) {
    if (tool.name == "decompile") options.binary = ghidra_env::find_native(*discovery.selected, tool).path.value_or(std::filesystem::path());
  }
  if (options.binary.empty()) return fail(Errc::NotFound, "the Ghidra install has no decompile");
  return options;
}

std::shared_ptr<const decomp::DecompileSetup> ProgramDocument::function_setup(const program::Function& f) const {
  const auto own = function_setups_.find(ProgramSettings::address_key(f.entry));
  return own != function_setups_.end() ? own->second : nullptr;
}

namespace {

/// A file's or directory's modification time and path, for a cache key.
std::string stamp(const std::filesystem::path& path) {
  std::error_code ec;
  return std::to_string(std::filesystem::last_write_time(path, ec).time_since_epoch().count()) + ":" + path.string();
}

}  // namespace

std::string ProgramDocument::saved_cache_key() const {
  // The program as it's stored, the decompiler as installed, and what's asked of it.
  return decomp::cache_key({stamp(data_dir_), cache_binary_, cache_asked_});
}

std::string ProgramDocument::cache_key_now() const {
  // What's being changed on another thread isn't kept.
  if (run_ != nullptr || background_ != nullptr) return {};
  if (!unsaved()) return saved_cache_key();
  // A state no file holds has its own, this document's, gone when it changes or is saved.
  return decomp::cache_key({stamp(data_dir_), cache_binary_, cache_asked_, "unsaved", std::to_string(session_), std::to_string(cache_generation_)});
}

void ProgramDocument::use_cache_key(const std::string& key) {
  if (pool_ == nullptr || key == cache_key_) return;
  if (cache_unsaved_) {
    // A state that's gone: nothing will ask for its results again.
    const std::filesystem::path gone = pool_->cache_directory();
    std::error_code ec;
    if (!gone.empty() && gone.filename() == cache_key_) std::filesystem::remove_all(gone, ec);
  }
  pool_->use_cache(key);
  cache_key_ = key;
  cache_unsaved_ = !key.empty() && unsaved();
}

Result<decomp::DecompilerPool*> ProgramDocument::pool() {
  // While a Save writes the program, nothing reads it: the views ask again when it's done.
  if (saving_) {
    tell_changed_ = true;
    return fail(Errc::InvalidArgument, "the program is being saved");
  }
  if (pool_ != nullptr) {
    // What the program changed by since: the processes take it in, and are kept.
    if (!unfollowed_.empty()) {
      pool_->follow(unfollowed_);
      unfollowed_.clear();
      unfollowed_records_ = 0;
    }
    use_cache_key(cache_key_now());
    return pool_.get();
  }
  auto wanted = decompiler_options();
  if (!wanted) return std::unexpected(wanted.error());
  decomp::DecompilerPool::Options options = std::move(*wanted);
  cache_binary_ = stamp(options.binary);
  cache_asked_ = decomp::DecompileSetup{options.options, options.syntax_tree, {}, false}.fingerprint();
  options.cache_key = cache_key_now();
  options.keep_one_free = true;  // for what the views ask for next
  standing_options_ = options.options;
  auto made = decomp::DecompilerPool::open(*listing_, std::move(options));
  if (!made) return std::unexpected(made.error());
  pool_ = std::move(*made);
  cache_key_ = pool_->options().cache_key;
  cache_unsaved_ = !cache_key_.empty() && unsaved();
  unfollowed_.clear();  // it reads the program when its first work needs it
  unfollowed_records_ = 0;
  ++pool_generation_;  // tickets of the pool before it mean nothing to this one
  ids_.emplace(program_->profile());
  // A document can outlive its window, by an event loop's turn: this is its last look at them.
  memory_limit_ = static_cast<std::size_t>(std::max<std::int64_t>(store_->get(decomp::keys::cached_functions), 1));
  read_ahead_limit_ = static_cast<std::size_t>(store_->get(decomp::keys::prefetch));
  return pool_.get();
}

std::uint64_t ProgramDocument::decompile(const program::Function& function, std::function<void(std::shared_ptr<const DecompiledResult>)> done) {
  // What's re-warmed after an edit.
  std::erase(recent_, function.entry);
  recent_.push_front(function.entry);
  if (recent_.size() > kRewarmed) recent_.pop_back();
  const auto respond = [this, done](std::shared_ptr<const DecompiledResult> result) {
    QMetaObject::invokeMethod(this, [done, result] { done(result); }, Qt::QueuedConnection);
  };
  if (auto it = decompiled_.find(&function); it != decompiled_.end()) {
    respond(it->second);
    return 0;
  }
  auto where = pool();
  if (!where) {
    auto result = std::make_shared<DecompiledResult>();
    result->error = QString::fromStdString(where.error().message);
    respond(std::move(result));
    return 0;
  }
  // Read-ahead that hasn't started gives way, and starts again from here once this is shown;
  // what's running goes on into what's kept.
  drop_queued_ahead();
  auto it = wanted_.find(&function);
  if (it == wanted_.end()) {
    request(**where, function, decomp::DecompilerPool::Priority::Interactive);
    it = wanted_.find(&function);
  } else if (it->second.priority != decomp::DecompilerPool::Priority::Interactive) {
    // Already being read ahead: joined, and it goes first now.
    (*where)->reprioritize(it->second.ticket, decomp::DecompilerPool::Priority::Interactive);
    it->second.priority = decomp::DecompilerPool::Priority::Interactive;
  }
  const std::uint64_t ticket = kWaiting | ++next_waiting_;
  it->second.waiting.emplace_back(ticket, std::move(done));
  return ticket;
}

void ProgramDocument::request(decomp::DecompilerPool& pool, const program::Function& function, decomp::DecompilerPool::Priority priority) {
  Wanted& wanted = wanted_[&function];
  wanted.priority = priority;
  wanted.entry = function.entry;
  // Its answer comes on this thread, after the ticket is known.
  auto ticket = std::make_shared<std::uint64_t>(0);
  wanted.ticket = submit(pool, function, priority, [self = QPointer<ProgramDocument>(this), f = &function, ticket](std::shared_ptr<const DecompiledResult> result) {
    if (self != nullptr) self->settled(f, *ticket, std::move(result));
  }, false, nullptr, true);
  *ticket = wanted.ticket;
}

void ProgramDocument::settled(const program::Function* function, std::uint64_t ticket, std::shared_ptr<const DecompiledResult> result) {
  // One stopped for a change, or given up, isn't the function's request any more.
  const auto it = wanted_.find(function);
  if (it == wanted_.end() || it->second.ticket != ticket) return;
  Wanted wanted = std::move(it->second);
  wanted_.erase(it);
  if (result == nullptr) return;  // read-ahead that gave way: nobody waited
  if (result->function != nullptr) remember(function, result);
  for (auto& [waiting, done] : wanted.waiting) done(result);
  if (!wanted.waiting.empty() && result->function != nullptr) read_ahead(*function, *result->function);
}

void ProgramDocument::drop_queued_ahead() {
  if (pool_ == nullptr) return;
  for (auto it = wanted_.begin(); it != wanted_.end();) {
    if (it->second.priority == decomp::DecompilerPool::Priority::Prefetch && it->second.waiting.empty() && pool_->cancel_queued(it->second.ticket)) {
      it = wanted_.erase(it);
    } else {
      ++it;
    }
  }
}

void ProgramDocument::forget_decompile(const program::Function& function) {
  decompiled_.erase(&function);
  decompiled_order_.remove(&function);
  std::erase_if(styled_, [&](const auto& kept) { return kept.first.first == &function; });
  styled_order_.remove_if([&](const auto& kept) { return kept.first == &function; });
}

std::uint64_t ProgramDocument::decompile_in_background(const program::Function& function, std::function<void(std::shared_ptr<const DecompiledResult>)> done) {
  if (auto it = decompiled_.find(&function); it != decompiled_.end()) {
    QMetaObject::invokeMethod(this, [done = std::move(done), result = it->second] { done(result); }, Qt::QueuedConnection);
    return 0;
  }
  auto where = pool();
  if (!where) {
    auto result = std::make_shared<DecompiledResult>();
    result->error = QString::fromStdString(where.error().message);
    QMetaObject::invokeMethod(this, [done = std::move(done), result] { done(result); }, Qt::QueuedConnection);
    return 0;
  }
  return ticket_of(submit(**where, function, decomp::DecompilerPool::Priority::Batch, std::move(done), false));
}

struct ProgramDocument::AllFunctions {
  EachDecompiled each;
  std::function<void(bool)> finished;
  std::vector<std::uint64_t> tickets;
  std::size_t done = 0, total = 0;
};

void ProgramDocument::decompile_all(EachDecompiled each, std::function<void(bool)> finished) {
  cancel_decompile_all();
  std::vector<const program::Function*> functions;
  for (const program::Function& f : listing_->functions().all()) {
    if (!f.external && !f.body.empty()) functions.push_back(&f);
  }
  auto where = pool();
  if (!where || functions.empty()) {
    QMetaObject::invokeMethod(this, [finished = std::move(finished), failed = !where] { finished(!failed); }, Qt::QueuedConnection);
    return;
  }
  auto all = std::make_shared<AllFunctions>();
  all->each = std::move(each);
  all->finished = std::move(finished);
  all->total = functions.size();
  all_ = all;
  for (const program::Function* f : functions) {
    all->tickets.push_back(submit(**where, *f, decomp::DecompilerPool::Priority::Batch, [self = QPointer<ProgramDocument>(this), all, f](std::shared_ptr<const DecompiledResult> result) {
      if (self == nullptr || self->all_ != all) return;
      all->each(*f, *result, ++all->done, all->total);
      if (self->all_ == all && all->done == all->total) {
        self->all_.reset();
        all->finished(true);
      }
    }, false));
  }
}

void ProgramDocument::cancel_decompile_all() {
  if (all_ == nullptr) return;
  const std::shared_ptr<AllFunctions> all = std::move(all_);
  all_.reset();
  if (pool_ != nullptr) {
    for (const std::uint64_t ticket : all->tickets) pool_->cancel(ticket);
  }
  all->finished(false);
}

std::uint64_t ProgramDocument::decompile_style(const program::Function& function, const std::string& style, std::function<void(std::shared_ptr<const DecompiledResult>)> done) {
  if (style == "decompile") return decompile(function, std::move(done));
  const std::pair key{&function, style};
  if (auto it = styled_.find(key); it != styled_.end()) {
    QMetaObject::invokeMethod(this, [done = std::move(done), result = it->second] { done(result); }, Qt::QueuedConnection);
    return 0;
  }
  auto where = pool();
  auto setup = std::make_shared<decomp::DecompileSetup>();
  if (where) {
    setup->options = standing_options_;
    setup->options.insert(setup->options.end() - 1, {"setaction", style, "", ""});
  }
  return decompile_with(function, std::move(setup), [self = QPointer<ProgramDocument>(this), key, done = std::move(done)](std::shared_ptr<const DecompiledResult> result) {
    if (self != nullptr && result->function != nullptr) self->keep_styled(key, result);
    done(result);
  });
}

void ProgramDocument::keep_styled(const std::pair<const program::Function*, std::string>& key, std::shared_ptr<const DecompiledResult> result) {
  if (auto [it, added] = styled_.insert_or_assign(key, std::move(result)); !added) return;
  styled_order_.push_back(key);
  const auto limit = static_cast<std::size_t>(std::max<std::int64_t>(store_ != nullptr ? store_->get(decomp::keys::cached_styles) : 64, 1));
  while (styled_order_.size() > limit) {
    styled_.erase(styled_order_.front());
    styled_order_.pop_front();
  }
}

void ProgramDocument::debug_dump(const program::Function& function, std::function<void(Result<std::string>)> done) {
  auto where = pool();
  if (!where) {
    QMetaObject::invokeMethod(this, [done = std::move(done), error = where.error()] { done(std::unexpected(error)); }, Qt::QueuedConnection);
    return;
  }
  auto setup = std::make_shared<decomp::DecompileSetup>();
  setup->options = standing_options_;
  setup->debug_dump = true;
  const std::uint64_t id = ++last_dump_;
  dumps_.emplace(id, std::move(done));
  (*where)->submit(function, decomp::DecompilerPool::Priority::Interactive, [self = QPointer<ProgramDocument>(this), id](const program::Function&, Result<decomp::Decompiled> outcome) {
    Result<std::string> text = outcome ? Result<std::string>(std::move(outcome->output)) : std::unexpected(outcome.error());
    QMetaObject::invokeMethod(qApp, [self, id, text = std::move(text)] {
      if (self == nullptr) return;
      auto it = self->dumps_.find(id);
      if (it == self->dumps_.end()) return;
      const auto waiting = std::move(it->second);
      self->dumps_.erase(it);
      waiting(text);
    }, Qt::QueuedConnection);
  }, std::move(setup));
}

std::uint64_t ProgramDocument::decompile_with(const program::Function& function, std::shared_ptr<const decomp::DecompileSetup> setup, std::function<void(std::shared_ptr<const DecompiledResult>)> done) {
  auto where = pool();
  if (!where) {
    auto result = std::make_shared<DecompiledResult>();
    result->error = QString::fromStdString(where.error().message);
    QMetaObject::invokeMethod(this, [done = std::move(done), result] { done(result); }, Qt::QueuedConnection);
    return 0;
  }
  return ticket_of(submit(**where, function, decomp::DecompilerPool::Priority::Interactive, std::move(done), false, std::move(setup)));
}

std::uint64_t ProgramDocument::submit(decomp::DecompilerPool& pool, const program::Function& function, decomp::DecompilerPool::Priority priority,
                                      std::function<void(std::shared_ptr<const DecompiledResult>)> done, bool remember, std::shared_ptr<const decomp::DecompileSetup> setup,
                                      bool stopped) {
  const QPointer<ProgramDocument> self(this);
  const decomp::Ids* ids = &*ids_;
  const program::AddressFactory* spaces = &program_->addresses();
  if (setup == nullptr) {
    if (auto own = function_setups_.find(ProgramSettings::address_key(function.entry)); own != function_setups_.end()) setup = own->second;
  }
  return pool.submit(function, priority, [self, ids, spaces, remember, stopped, done = std::move(done)](const program::Function& f, Result<decomp::Decompiled> outcome) {
    // Reading it can take as long as a large function's tree does: not on the GUI thread.
    auto result = std::make_shared<DecompiledResult>();
    bool keep = false;
    if (!outcome) {
      result->error = QString::fromStdString(outcome.error().message);
    } else if (outcome->status == decomp::Decompiled::Status::Stopped) {
      if (stopped) QMetaObject::invokeMethod(qApp, [self, done] { if (self != nullptr) done(nullptr); }, Qt::QueuedConnection);
      return;
    } else if (outcome->status != decomp::Decompiled::Status::Ok) {
      result->error = QString::fromStdString(outcome->error);
    } else if (auto decoded = decomp::decode_function(*ids, *spaces, outcome->output)) {
      result->function = std::make_shared<decomp::DecodedFunction>(std::move(*decoded));
      result->error = QString::fromStdString(outcome->error);
      keep = remember;
    } else {
      result->error = QString::fromStdString(decoded.error().message);
    }
    QMetaObject::invokeMethod(
        qApp, [self, f = &f, done, result, keep] {
          if (self == nullptr) return;
          if (keep) self->remember(f, result);
          done(result);
        },
        Qt::QueuedConnection);
  }, std::move(setup));
}

std::uint64_t ProgramDocument::structure(const program::Function& function, std::size_t blocks, decomp::StructureEdges edges,
                                         std::function<void(std::shared_ptr<const graph::Structure>, QString)> done) {
  const auto respond = [this, done](std::shared_ptr<const graph::Structure> structure, QString error) {
    QMetaObject::invokeMethod(this, [done, structure, error] { done(structure, error); }, Qt::QueuedConnection);
  };
  auto where = pool();
  if (!where) {
    respond(nullptr, QString::fromStdString(where.error().message));
    return 0;
  }
  std::string encoded = decomp::encode_structure_graph(*ids_, blocks, edges);
  if (auto it = structures_.find(encoded); it != structures_.end()) {
    respond(it->second, {});
    return 0;
  }
  const QPointer<ProgramDocument> self(this);
  const decomp::Ids* ids = &*ids_;
  auto task = [encoded](decomp::Decompiler& decompiler, std::chrono::milliseconds timeout) { return decompiler.structure_graph(encoded, timeout); };
  return ticket_of((*where)->submit_task(function, decomp::DecompilerPool::Priority::Interactive, std::move(task),
                                         [self, ids, encoded, done](const program::Function&, Result<decomp::Decompiled> outcome) {
    std::shared_ptr<const graph::Structure> structure;
    QString error;
    if (!outcome) {
      error = QString::fromStdString(outcome.error().message);
    } else if (outcome->status == decomp::Decompiled::Status::Stopped) {
      return;
    } else if (outcome->status != decomp::Decompiled::Status::Ok) {
      error = QString::fromStdString(outcome->error.empty() ? std::string("the decompiler gave no structure") : outcome->error);
    } else if (auto decoded = decomp::decode_structure(*ids, outcome->output)) {
      structure = std::make_shared<const graph::Structure>(std::move(*decoded));
    } else {
      error = QString::fromStdString(decoded.error().message);
    }
    QMetaObject::invokeMethod(
        qApp, [self, encoded, done, structure, error] {
          if (self == nullptr) return;
          if (structure != nullptr && self->structures_.emplace(encoded, structure).second) {
            self->structures_order_.push_back(encoded);
            // A few functions' worth: each is quick to make again.
            while (self->structures_order_.size() > 32) {
              self->structures_.erase(self->structures_order_.front());
              self->structures_order_.pop_front();
            }
          }
          done(structure, error);
        },
        Qt::QueuedConnection);
  }));
}

void ProgramDocument::read_ahead(const program::Function& function, const decomp::DecodedFunction& decoded) {
  // What it calls, then its neighbors.
  constexpr int kCall = 7;  // CPUI_CALL
  const std::size_t limit = read_ahead_limit_;
  if (limit == 0 || pool_ == nullptr || !decoded.tree) return;
  std::vector<const program::Function*> wanted;
  const auto want = [&](const program::Function* f) {
    if (f == nullptr || f->external || f == &function || wanted.size() >= limit || decompiled_.contains(f) || wanted_.contains(f) ||
        std::ranges::find(wanted, f) != wanted.end()) {
      return;
    }
    wanted.push_back(f);
  };
  for (const decomp::HighOp& op : decoded.tree->ops) {
    if (op.code != kCall || op.inputs.empty() || op.inputs.front() < 0) continue;
    const decomp::HighVarnode& target = decoded.tree->varnodes[static_cast<std::size_t>(op.inputs.front())];
    if (target.space != nullptr) want(listing_->function_at(program::Address{target.space, target.offset}));
  }
  const auto [before, after] = listing_->functions().neighbors(function);
  want(after);
  want(before);
  auto where = pool();
  if (!where) return;
  for (const program::Function* f : wanted) request(**where, *f, decomp::DecompilerPool::Priority::Prefetch);
}

void ProgramDocument::rewarm() {
  auto where = pool();
  if (!where) return;
  for (const program::Address entry : recent_) {
    const program::Function* f = listing_->function_at(entry);
    if (f == nullptr || f->external || decompiled_.contains(f) || wanted_.contains(f)) continue;
    request(**where, *f, decomp::DecompilerPool::Priority::Batch);
  }
}

void ProgramDocument::reset_decompiler() {
  stop_decompiler();
  Q_EMIT decompiler_changed();
}

void ProgramDocument::stop_decompiler() {
  cancel_decompile_all();
  // What the pool had under way goes with it, and won't answer.
  auto dumps = std::move(dumps_);
  dumps_.clear();
  for (auto& [id, waiting] : dumps) waiting(fail(Errc::Internal, "the decompiler's settings changed, so this stopped"));
  const std::filesystem::path unsaved_results = pool_ != nullptr && cache_unsaved_ ? pool_->cache_directory() : std::filesystem::path();
  if (pool_ != nullptr) processes_ended_pools_ += pool_->processes_started();
  pool_.reset();
  if (!unsaved_results.empty() && unsaved_results.filename() == cache_key_) {
    std::error_code ec;
    std::filesystem::remove_all(unsaved_results, ec);
  }
  cache_key_.clear();
  cache_unsaved_ = false;
  wanted_.clear();
  held_.clear();
  unfollowed_.clear();
  unfollowed_records_ = 0;
  styled_.clear();
  styled_order_.clear();
  decompiled_.clear();
  decompiled_order_.clear();
}

void ProgramDocument::quiet_decompiler(bool clear) {
  // A decompile of every function hears it was cut short; nothing else of it needs telling.
  const std::vector<std::uint64_t> every = all_ != nullptr ? all_->tickets : std::vector<std::uint64_t>();
  cancel_decompile_all();
  auto dumps = std::move(dumps_);
  dumps_.clear();
  for (auto& [id, waiting] : dumps) waiting(fail(Errc::Internal, "the program changed, so this stopped"));
  if (pool_ != nullptr) {
    std::vector<std::uint64_t> stopped = pool_->quiesce();
    std::erase_if(stopped, [&](std::uint64_t t) { return std::ranges::find(every, t) != every.end(); });
    // What someone waits for is asked for again after the change; read-ahead isn't.
    for (auto& [function, wanted] : wanted_) {
      std::erase(stopped, wanted.ticket);
      if (!wanted.waiting.empty()) held_.emplace_back(function, std::move(wanted));
    }
    wanted_.clear();
    // Other work stopped: whoever asked for it hears that the decompiler starts over.
    tell_changed_ = tell_changed_ || !stopped.empty();
    if (!after_quiet_due_) {
      after_quiet_due_ = true;
      QMetaObject::invokeMethod(this, [this] {
        if (after_quiet_due_) after_quiet();
      }, Qt::QueuedConnection);
    }
  }
  if (clear) {
    styled_.clear();
    styled_order_.clear();
    decompiled_.clear();
    decompiled_order_.clear();
    rewarm_due_ = true;
  }
}

void ProgramDocument::after_quiet() {
  // A save or a background edit calls again when it's done.
  if (saving_ || background_ != nullptr) return;
  after_quiet_due_ = false;
  std::vector<std::pair<const program::Function*, Wanted>> held = std::move(held_);
  held_.clear();
  bool gone = false;
  if (!held.empty()) {
    auto where = pool();
    for (auto& [function, wanted] : held) {
      // The same function where it was, else the views start over.
      if (!where || listing_->function_at(wanted.entry) != function) {
        gone = true;
        continue;
      }
      if (const auto kept = decompiled_.find(function); kept != decompiled_.end()) {
        for (auto& [waiting, done] : wanted.waiting) done(kept->second);
        continue;
      }
      auto it = wanted_.find(function);
      if (it == wanted_.end()) {
        request(**where, *function, wanted.priority);
        it = wanted_.find(function);
      }
      for (auto& w : wanted.waiting) it->second.waiting.push_back(std::move(w));
    }
  }
  if (tell_changed_ || gone) {
    tell_changed_ = false;
    Q_EMIT decompiler_changed();
  }
  // What was asked for lately, made again behind everything else once the program is still,
  // unless analysis is still changing it (its end clears what's kept again).
  if (rewarm_due_ && run_ == nullptr && pool_ != nullptr) {
    if (rewarm_timer_ == nullptr) {
      rewarm_timer_ = new QTimer(this);
      rewarm_timer_->setSingleShot(true);
      rewarm_timer_->setInterval(kRewarmAfterMs);
      connect(rewarm_timer_, &QTimer::timeout, this, [this] {
        if (!rewarm_due_ || run_ != nullptr || pool_ == nullptr || saving_ || background_ != nullptr || after_quiet_due_) return;
        rewarm_due_ = false;
        rewarm();
      });
    }
    rewarm_timer_->start();  // again from now, after each change
  }
}

Result<void> ProgramDocument::ensure_editor() {
  if (!read_only_reason_.isEmpty()) return fail(Errc::PermissionDenied, read_only_reason_.toStdString());
  if (editor_ != nullptr) return {};
  auto opened = edit::Editor::open(*program_, data_dir_, db::store_options(*store_));
  if (!opened) return std::unexpected(opened.error());
  editor_ = std::move(*opened);
  editor_->use_model(listing_.get());
  // Each snapshot is of the latest commit, off this thread, so editing never waits for one.
  const std::int64_t minutes = store_->get(db::keys::recovery_minutes);
  if (minutes > 0) {
    snapshot_timer_ = new QTimer(this);
    connect(snapshot_timer_, &QTimer::timeout, this, &ProgramDocument::take_recovery_snapshot);
    snapshot_timer_->start(static_cast<int>(minutes) * 60000);
  }
  return {};
}

bool ProgramDocument::snapshot_running() const {
  return snapshot_.valid() && snapshot_.wait_for(std::chrono::seconds(0)) != std::future_status::ready;
}

void ProgramDocument::take_recovery_snapshot() {
  if (run_ != nullptr || background_ != nullptr) return;
  if (editor_ == nullptr || saving_ || !snapshot_due_ || !editor_->changed() || snapshot_running()) return;
  if (write_gate_ && !write_gate_().isEmpty()) return;  // the project's files are held: next turn
  snapshot_due_ = false;
  snapshot_ = std::async(std::launch::async, [store = editor_->writer().shared_store(), dir = data_dir_] {
    (void)store->write_recovery(store->snapshot(), dir);
  });
}

void ProgramDocument::follow_change(int direction) { follow_changes(editor_->changes(), direction); }

#ifdef GERYON_SCRIPTING
std::shared_ptr<script::SharedProgram> ProgramDocument::script_program() {
  if (!loaded()) return nullptr;
  if (script_program_ == nullptr) {
    script_guard_ = std::make_shared<ScriptGuard>();
    script_guard_->document = this;
    // From the commit this view reads: what's been edited and not saved is in it.
    script::SharedProgram::Source source{program_->name(), path_.toStdString(), data_dir_, program_->database(), read_only_reason_.toStdString(), settings_context_, {}};
    source.ui_state_file = ui_state_file_;
    if (user_data_) source.ghidra_user_data = std::make_shared<const project::UserData>(*user_data_);
    // Asked on Python's thread, done on this one. A request the script gave up isn't done; one
    // that arrives after the document has gone says so.
    source.act = [guard = script_guard_](script::SharedProgram::Request request, script::SharedProgram::Done done) {
      QMetaObject::invokeMethod(
          QCoreApplication::instance(),
          [guard, request = std::move(request), done = std::move(done)]() mutable {
            if (guard->document != nullptr) return guard->document->script_request(std::move(request), std::move(done));
            int untaken = 0;
            if (request.claim->compare_exchange_strong(untaken, 1)) done(fail(Errc::Unsupported, "the program was closed"));
          },
          Qt::QueuedConnection);
    };
    script_program_ = script::SharedProgram::make(std::move(source));
  }
  return script_program_;
}

void ProgramDocument::end_script_step() {
  script_applier_.reset();
  script_target_.reset();
  script_run_ = 0;
}

void ProgramDocument::script_request(script::SharedProgram::Request request, script::SharedProgram::Done done) {
  if (saving_ && request.kind != script::SharedProgram::Request::Kind::State) {
    // A Save is writing the program: the script waits for it to be written, then is answered.
    script_waiting_.push_back({std::move(request), std::move(done)});
    return;
  }
  if (request.kind == script::SharedProgram::Request::Kind::Apply && run_ != nullptr) {
    // Analysis has the editor. The changes go ahead of it between two of its steps, as an edit
    // of the user's does, and it's the script that waits for that, not this thread.
    script_waiting_.push_back({std::move(request), std::move(done)});
    run_->ask_pause();
    return;
  }
  int untaken = 0;
  if (!request.claim->compare_exchange_strong(untaken, 1)) return;  // the script gave it up
  if (request.kind == script::SharedProgram::Request::Kind::Analyze) {
    // As the window's own Analyze, with its progress and its Cancel: the script hears when it's over.
    if (!read_only_reason_.isEmpty()) return done(fail(Errc::PermissionDenied, read_only_reason_.toStdString()));
    if (auto started = start_analysis(std::move(request.analyzers), std::nullopt, std::nullopt, {}, std::move(request.worker)); !started) {
      return done(std::unexpected(started.error()));
    }
    script_analyses_.push_back(std::move(done));
    return;
  }
  done(script_answer(request));
}

void ProgramDocument::script_turn() {
  if (run_ == nullptr) return;  // it's over, and they were answered then
  if (!run_->held()) {
    // An edit of the user's used the hold: the next one is theirs.
    if (!script_waiting_.empty()) run_->ask_pause();
    return;
  }
  take_analysis(true);
  editor_->use_program(*program_);
  editor_->use_model(listing_.get());
  db::Changes made;
  std::vector<std::pair<script::SharedProgram::Done, Result<changeset::Value>>> answers;
  for (ScriptWaiting& waiting : std::exchange(script_waiting_, {})) {
    int untaken = 0;
    if (!waiting.request.claim->compare_exchange_strong(untaken, 1)) continue;  // the script gave it up
    answers.emplace_back(std::move(waiting.done), script_answer(waiting.request, &made));
  }
  // What analysis does next is a step of its own, and so is what the script writes after it.
  end_script_step();
  const bool changed = !made.empty();
  if (changed) run_stepped_ = false;
  editor_->use_program(run_->view());
  editor_->use_model(&run_->view_model());
  run_->resume(changed ? &made : nullptr);
  for (auto& [done, answer] : answers) done(std::move(answer));
}

Result<changeset::Value> ProgramDocument::script_answer(const script::SharedProgram::Request& request, db::Changes* made) {
  using Kind = script::SharedProgram::Request::Kind;
  switch (request.kind) {
    case Kind::State:
      return changeset::Value::object({{"can_undo", changeset::Value::boolean(can_undo())},
                                       {"can_redo", changeset::Value::boolean(can_redo())},
                                       {"modified", changeset::Value::boolean(unsaved())},
                                       {"analyzing", changeset::Value::boolean(run_ != nullptr)}});
    case Kind::Save:
      if (auto r = save(); !r) return std::unexpected(r.error());
      return changeset::Value();
    case Kind::Undo:
    case Kind::Redo: {
      const bool can = request.kind == Kind::Undo ? can_undo() : can_redo();
      if (auto r = request.kind == Kind::Undo ? undo() : redo(); !r) return std::unexpected(r.error());
      return changeset::Value::boolean(can);
    }
    case Kind::Analyze: return fail(Errc::Internal, "analysis is started, not answered");  // script_request's
    case Kind::Apply: break;
  }
  if (!read_only_reason_.isEmpty()) return fail(Errc::PermissionDenied, read_only_reason_.toStdString());
  if (auto r = idle_for_edits(); !r) return std::unexpected(r.error());
  // Worked out against a commit this program has moved on from (a decompile the script made of
  // it): the script makes it again.
  if (request.basis != nullptr && request.basis.get() != static_cast<const void*>(program_->database().get())) {
    return fail(Errc::Locked, std::string(script::kMovedOn));
  }
  if (auto r = ensure_editor(); !r) return std::unexpected(r.error());
  quiet_decompiler(true);
  // A run's items join the run's step, unless something else has changed the program since its
  // last one; a block's are a step of their own.
  const bool joins = !request.atomic && script_applier_ != nullptr && script_run_ == request.run && editor_->commits() == script_commits_;
  if (!joins) {
    script_applier_.reset();
    script_target_ = std::make_unique<changeset::Target>(changeset::Target{*editor_, *program_, listing_.get(), {}, {}, {}, {}, {}});
    changeset::ApplyOptions options;
    options.steps = changeset::ApplyOptions::Steps::One;
    options.name = request.name;
    options.collect_changes = true;
    options.program_sources = program_sources_;
    script_applier_ = std::make_unique<changeset::Applier>(*script_target_, std::move(options));
    script_run_ = request.run;
    script_stepped_ = false;
  }
  changeset::Value result;
  std::optional<Error> failed;
  db::Changes changes;  // of every item: the applier gives each one's as it applies
  for (const changeset::Item& item : request.changes.items) {
    auto one = script_applier_->apply(item);
    changes.merge(script_applier_->take_changes());
    if (!one) {
      failed = one.error();
      break;
    }
    result = std::move(*one);
  }
  const auto add = [&](const db::Changes& more) {
    if (made == nullptr) return;
    made->merge(more);
  };
  // The applier kept the model up to date as it went: the views and the scripts' view follow.
  if (!changes.empty()) {
    add(changes);
    follow_changes(changes, script_stepped_ ? 0 : 1, true);
    script_stepped_ = true;
  }
  script_commits_ = editor_->commits();
  if (request.atomic) {
    const bool stepped = script_stepped_;
    end_script_step();
    // All or nothing: what the block's earlier items did goes back, and can't be redone.
    if (failed && stepped) {
      if (auto undone = editor_->undo(); undone && *undone) {
        add(editor_->changes());
        follow_change(-1);
        editor_->discard_undone();
        Q_EMIT save_state_changed();
      }
    }
  }
  if (failed) {
    Q_EMIT decompiler_changed();
    return std::unexpected(*failed);
  }
  return result;
}
#endif

void ProgramDocument::follow_changes(const db::Changes& changes, int direction, bool model_current) {
  if (!model_current) listing_->apply(changes);
  // A new state of the program: the decompiler's processes take it in before their next work.
  ++cache_generation_;
  if (pool_ != nullptr) {
    // Past so many records, reading everything again is cheaper than keeping them.
    constexpr std::size_t kFollowed = 200000;
    unfollowed_records_ += changes.records.size();
    if (changes.everything || unfollowed_records_ > kFollowed) {
      auto everything = std::make_shared<db::Changes>();
      everything->everything = true;
      unfollowed_ = {std::move(everything)};
    } else if (unfollowed_.empty() || !unfollowed_.back()->everything) {
      unfollowed_.push_back(std::make_shared<const db::Changes>(changes));
    }
  }
  if (changes.everything || std::ranges::any_of(changes.records, [](const db::RecordChange& c) { return c.table == decomp::kFunctionOptionsTable; })) {
    QMetaObject::invokeMethod(this, &ProgramDocument::function_options_changed, Qt::QueuedConnection);
  }
#ifdef GERYON_SCRIPTING
  // Scripts' own view of the program follows: the commit this view is at now, and what it took.
  if (script_program_ != nullptr) script_program_->changed(program_->database(), changes);
#endif
  // The markers say what differs from the file: a step away from it adds, one back takes off.
  const bool away = direction >= 0 ? steps_from_saved_ >= 0 : steps_from_saved_ <= 0;
  steps_from_saved_ += direction;
  const program::Program& program = *program_;
  // An address changed in several ways is still one change: undo finds the same set.
  std::set<program::Address> changed;
  const auto mark = [&](std::int64_t key) {
    const program::Address a = program.decode(key);
    if (a.valid() && program.block_at(a) != nullptr) changed.insert(a);
  };
  const auto mark_function = [&](std::int64_t id) {
    if (const program::Function* f = listing_->functions().find(id); f != nullptr && !f->external) changed.insert(f->entry);
  };
  const auto all = changes.everything;
  Touched touched{all, all, all, all, all, all, all, all, all, all, all, all, all, all};
  const auto tree_table = [](const std::string& t) {
    return t == "Trees" || t.starts_with("Module Table") || t.starts_with("Fragment Table") || t.starts_with("Parent/Child Relationships") ||
           t.starts_with("Range Map - Fragment Addresses");
  };
  touched.types = all || std::ranges::any_of(changes.unlisted, [](const std::string& t) { return program::is_type_table(t); });
  for (const std::string& t : changes.unlisted) {
    if (t == "Instructions" || t == "Data") touched.code = true;
    if (t == "Memory Blocks" || t == db::kChainedBytes) touched.memory = true;
    if (t == "Range Map - IntMap - LISTING_COLOR") touched.colors = true;
    if (tree_table(t)) touched.trees = true;
    if (t == "SourceFiles" || t == "SourceMap") touched.sources = true;
    if (t == "Properties" || t.starts_with("Property Map - ")) touched.properties = true;
  }
  for (const db::RecordChange& change : changes.records) {
    if (change.table == db::kChainedBytes) touched.memory = true;  // a buffer's bytes: no records
    const db::Record* record = change.after ? &*change.after : (change.before ? &*change.before : nullptr);
    if (tree_table(change.table)) touched.trees = true;
    if (change.table == "SourceFiles" || change.table == "SourceMap") touched.sources = true;
    if (change.table == "Properties" || change.table.starts_with("Property Map - ")) touched.properties = true;
    if (record == nullptr) continue;
    if (change.table == "Symbols") {
      mark(record->values[1].integer);
      mark_function(record->values[2].integer);
      touched.symbols = true;
    } else if (change.table == "Comments") {
      mark(change.key.integer);
      touched.comments = true;
    } else if (change.table.starts_with("Bookmarks")) {
      mark(record->values[0].integer);
      touched.bookmarks = true;
    } else if (change.table == "Function Data" || change.table == "Thunk Functions") {
      mark_function(change.key.integer);
      touched.functions = true;
    } else if (change.table == "Range Map - SCOPE ADDRESSES") {
      mark_function(record->values[1].integer);
      touched.functions = true;
    } else if (change.table == "Function Tag Map") {
      mark_function(record->values[0].integer);
      touched.functions = true;
    } else if (change.table == "Equate References") {
      mark(record->values[1].integer);
      touched.equates = true;
    } else if (change.table == "Equates") {
      touched.equates = true;
    } else if (change.table == "FROM REFS") {
      mark(change.key.integer);
      touched.references = true;
    } else if (change.table == "TO REFS" || change.table.starts_with("FromBigRefList_") || change.table.starts_with("BigRefList_")) {
      touched.references = true;
    } else if (program::is_type_table(change.table)) {
      touched.types = true;
    } else if (change.table == "Instructions" || change.table == "Data") {
      touched.code = true;
    } else if (change.table == "Memory Blocks") {
      touched.memory = true;
    } else if (change.table == "Range Map - IntMap - LISTING_COLOR") {
      touched.colors = true;
    } else if (change.table == program::kProvenanceTable) {
      touched.provenance = true;
    }
  }
  for (const program::Address& a : changed) listing_->mark_unsaved(a, away ? 1 : -1);
  if (!unsaved()) listing_->clear_unsaved();
  snapshot_due_ = true;
  Q_EMIT edited(touched);
  // A run goes on changing it: what's been decompiled is looked at again when it's over. A type's
  // change is one too (a member renamed, a structure laid out again), and the edit stopped the
  // decompiles under way, which their views would otherwise wait on.
  if (run_ == nullptr && (touched.symbols || touched.comments || touched.functions || touched.references || touched.equates || touched.types)) {
    Q_EMIT decompiler_changed();
  }
  Q_EMIT save_state_changed();
}

const db::Changes& ProgramDocument::last_changes() const { return editor_->changes(); }

Result<void> ProgramDocument::analyze_changes(const db::Changes& changes) {
  if (run_ != nullptr || !store_->get(keys::analysis_after_edits)) return {};
  return start_analysis({}, std::nullopt, changes);
}

Result<void> ProgramDocument::start_analysis(std::map<std::string, bool> enabled, std::optional<std::vector<std::pair<std::uint64_t, std::uint64_t>>> restrict_to, std::optional<db::Changes> changes, std::string one_shot,
                                             std::function<Result<void>(analysis::Manager&)> worker) {
  if (run_ != nullptr) return fail(Errc::InvalidArgument, "analysis is already running");
  if (auto r = idle_for_edits(); !r) return r;
  if (saving_) return fail(Errc::InvalidArgument, "the program is being saved");
  if (auto r = ensure_editor(); !r) return r;
#ifdef GERYON_SCRIPTING
  end_script_step();  // the editor is the run's from here
#endif
  quiet_decompiler(true);
  AnalysisRun::Request request;
  request.name = name().toStdString();
  request.languages = &std::static_pointer_cast<const InstallData>(keep_)->languages;
  request.profile = &program_->profile();
  request.install = install_root_;
  request.policy = analysis::overwrite_policy(*store_, settings_context_);
  request.debug_file_search = store_->get(analysis::keys::debug_file_search, settings_context_);
  request.debug_file_storage = store_->get(analysis::keys::debug_file_storage, settings_context_);
  request.pdb_symbol_storage = store_->get(analysis::keys::pdb_symbol_storage, settings_context_);
  request.pdb_symbol_search = store_->get(analysis::keys::pdb_symbol_search, settings_context_);
  request.function_id_added = store_->get(analysis::keys::fid_added, settings_context_);
  request.function_id_inactive = store_->get(analysis::keys::fid_inactive, settings_context_);
  request.developer_options = store_->get(analysis::keys::developer_options, settings_context_);
  request.default_off = store_->get(analysis::keys::default_off, settings_context_);
  if (auto services = import_services(install_root_, &program_->profile())) {
    // An external debug file, loaded natively as the program was (DWARF's analyzer asks).
    request.file_loader = [services = *services, store = db::store_options(*store_)](const program::Program& like,
                                                                                     const std::filesystem::path& file) -> Result<analysis::Manager::LoadedFile> {
      const importer::Importer importer(services->languages, services->opinions, *services->profile, store, services->root);
      auto loaded = importer.load_like(like, file, std::filesystem::temp_directory_path() / "geryon-external-debug");
      if (!loaded) return std::unexpected(loaded.error());
      return analysis::Manager::LoadedFile{*loaded, &importer::Importer::model_of(**loaded)};
    };
  }
  if (project_lookup_) {
    // The project's files the program's libraries name, found now on this thread: the run opens
    // them on its own (External Symbol Resolver).
    std::map<std::string, std::optional<project::FileEntry>> files;
    const program::SymbolTable& symbols = listing_->symbols();
    for (const program::Symbol& s : symbols.all()) {
      if (s.library_path && symbols.type_name(s) == "Library") files.emplace(*s.library_path, project_lookup_(*s.library_path));
    }
    const lang::LanguageRegistry* languages = request.languages;
    const compat::Profile* profile = request.profile;
    request.project_files = analysis::Manager::ProjectFiles{
        path_.toStdString(), [files = std::move(files), keep = keep_, languages, profile](const std::string& path) -> Result<std::set<std::string>> {
          const auto found = files.find(path);
          auto library = importer::open_library_program(found != files.end() ? found->second : std::nullopt, path, *languages, *profile);
          if (!library) return std::unexpected(library.error());
          return importer::exported_names(**library);
        }};
  }
  request.more_analyzers = more_analyzers();
  auto decompiler = decompiler_options();
  if (decompiler) request.decompiler = std::move(*decompiler);  // without one, the analyzers that need it pass
  request.enabled = std::move(enabled);
  request.restrict_to = std::move(restrict_to);
  request.changes = std::move(changes);
  request.one_shot = std::move(one_shot);
  request.worker = std::move(worker);
  run_ = std::make_unique<AnalysisRun>(*editor_, std::move(request));
  run_stepped_ = false;
  connect(run_.get(), &AnalysisRun::progress, this, &ProgramDocument::analysis_progress, Qt::QueuedConnection);
  connect(run_.get(), &AnalysisRun::finished, this, &ProgramDocument::analysis_over);
  analysis_held_ = false;
  connect(
      run_.get(), &AnalysisRun::holding, this,
      [this](bool held) {
        if (run_ == nullptr || analysis_held_ == held) return;
        analysis_held_ = held;
        Q_EMIT analysis_hold_changed(held);
      },
      Qt::QueuedConnection);
#ifdef GERYON_SCRIPTING
  connect(run_.get(), &AnalysisRun::paused, this, &ProgramDocument::script_turn, Qt::QueuedConnection);
#endif
  if (run_timer_ == nullptr) {
    run_timer_ = new QTimer(this);
    connect(run_timer_, &QTimer::timeout, this, [this] { take_analysis(false); });
  }
  run_timer_->start(200);
  run_->start();
  Q_EMIT save_state_changed();
  Q_EMIT analysis_started();
  return {};
}

Result<void> ProgramDocument::restore_analyzers(const std::vector<program::StoredOption>& before, const std::vector<std::string>& names) {
  return edit(tr("Analysis Options"), [&](edit::Editor& e) -> Result<void> {
    for (const std::string& name : names) {
      const auto was = std::ranges::find_if(before, [&](const program::StoredOption& o) { return o.list == "Analyzers" && o.name == name; });
      if (was != before.end()) {
        if (auto r = e.set_option("Analyzers", name, was->type, was->value); !r) return r;
      } else if (program_->option("Analyzers", name)) {
        if (auto r = e.remove_option("Analyzers", name); !r) return r;
      }
    }
    return {};
  });
}

void ProgramDocument::cancel_analysis() {
  if (run_ != nullptr) run_->cancel();
}

void ProgramDocument::hold_analysis(bool on) {
  if (run_ != nullptr) run_->hold(on);
}

void ProgramDocument::take_analysis(bool all) {
  if (run_ == nullptr) return;
  constexpr std::size_t kBudget = 20000;
  if (all) {
    quiet_decompiler(true);
  } else if (pool_ != nullptr && !pool_->idle()) {
    return;  // it's reading the model
  }
  do {
    const db::Changes changes = run_->take(all ? std::numeric_limits<std::size_t>::max() : kBudget);
    if (changes.empty()) return;
    edit::Editor::follow(*program_, run_->snapshot(), changes);
    follow_changes(changes, run_stepped_ ? 0 : 1);
    run_stepped_ = true;
  } while (all);
}

void ProgramDocument::analysis_over(const QString& error, bool canceled) {
  run_timer_->stop();
  take_analysis(true);
  editor_->use_program(*program_);
  editor_->use_model(listing_.get());
  const std::vector<edit::Overwritten> replaced = run_->overwritten();
#ifdef GERYON_SCRIPTING
  // What a script that started it hears: how it went, what analyzers said and how long each took.
  Result<changeset::Value> went = fail(Errc::Internal, error.toStdString());
  if (error.isEmpty()) {
    changeset::Value::List messages;
    for (const std::string& message : run_->messages()) messages.push_back(changeset::Value::text(message));
    changeset::Value::Object times;
    for (const auto& [task, ms] : run_->times()) times.emplace_back(task, changeset::Value::real(ms));
    went = changeset::Value::object({{"completed", changeset::Value::boolean(!canceled)},
                                     {"messages", changeset::Value::list(std::move(messages))},
                                     {"times", changeset::Value::object(std::move(times))}});
  }
#endif
  // The run's views go on the event loop's next turn: it's what's calling.
  run_.release()->deleteLater();
  analysis_held_ = false;
  // With the run gone, what it replaced joins its last step in the program.
  keep_overwritten(replaced);
#ifdef GERYON_SCRIPTING
  for (script::SharedProgram::Done& done : std::exchange(script_analyses_, {})) done(went);
  // What scripts waited to change has the program to itself now.
  for (ScriptWaiting& waiting : std::exchange(script_waiting_, {})) script_request(std::move(waiting.request), std::move(waiting.done));
#endif
  Q_EMIT decompiler_changed();
  Q_EMIT save_state_changed();
  Q_EMIT analysis_finished(error, canceled);
}

void ProgramDocument::apply_listing_options() {
  if (listing_ == nullptr) return;
  for (const ListingOption& o : listing_options()) {
    const std::string value = listing_option_value(o, *store_, settings_context_);
    if (const std::size_t slash = o.ghidra.find('/'); slash != std::string_view::npos) {
      (void)listing_->set_option_state(o.ghidra.substr(0, slash), o.ghidra.substr(slash + 1), value);
    } else {
      listing_->set_option(o.ghidra, value);
    }
  }
}

ProgramDocument::ViewSetup ProgramDocument::view_setup() const {
  // As finish(), apply_listing_options() and apply_processor_options() set this one up.
  ViewSetup setup;
  const auto install = std::static_pointer_cast<const InstallData>(keep_);
  setup.install = install;
  if (install != nullptr) {
    setup.languages = &install->languages;
    setup.guids = &install->guids;
  }
  setup.install_root = install_root_;
  for (const ListingOption& o : listing_options()) {
    ViewSetup::Option option;
    const std::size_t slash = o.ghidra.find('/');
    option.name = std::string(o.ghidra.substr(0, slash));
    if (slash != std::string_view::npos) option.entry = std::string(o.ghidra.substr(slash + 1));
    option.value = listing_option_value(o, *store_, settings_context_);
    setup.listing_options.push_back(std::move(option));
  }
  setup.processor_options = store_->get(keys::processor_options, settings_context_);
  setup.show_guesses = guesses_shown_;
  setup.plain_names = plain_names_;
  return setup;
}

void ProgramDocument::ViewSetup::apply(program::Program& program, listing::ListingModel& listing) const {
  for (const Option& o : listing_options) {
    if (!o.entry.empty()) {
      (void)listing.set_option_state(o.name, o.entry, o.value);
    } else {
      listing.set_option(o.name, o.value);
    }
  }
  program.set_disassembly_context(program::processor_options_context(program.registers(), processor_options));
  listing.set_stack_depths([model = &listing, install = install_root](const program::Function& f) { return analysis::stack_depths(*model, f, install); });
  listing.set_show_guesses(show_guesses);
  listing.set_plain_names(plain_names);
}

void ProgramDocument::apply_processor_options() {
  if (program_ == nullptr) return;
  program_->set_disassembly_context(program::processor_options_context(program_->registers(), store_->get(keys::processor_options, settings_context_)));
}

void ProgramDocument::show_guesses(bool on) {
  if (listing_ == nullptr || on == guesses_shown_) return;
  guesses_shown_ = on;
  listing_->set_show_guesses(on);
  Q_EMIT edited(Touched{.symbols = true});
}

void ProgramDocument::read_plain_names() {
  QFile file(QString::fromStdString(provenance_file_.string()));
  if (provenance_file_.empty() || !file.open(QIODevice::ReadOnly)) return;
  const QJsonObject names = QJsonDocument::fromJson(file.readAll()).object()[QStringLiteral("plain_names")].toObject();
  plain_names_.clear();
  for (auto it = names.begin(); it != names.end(); ++it) plain_names_[it.key().toLongLong()] = it.value().toString().toStdString();
  listing_->set_plain_names(plain_names_);
}

void ProgramDocument::write_plain_names() {
  listing_->set_plain_names(plain_names_);
  Q_EMIT edited(Touched{.symbols = true});
  if (provenance_file_.empty()) return;
  QJsonObject names;
  for (const auto& [symbol, name] : plain_names_) names[QString::number(symbol)] = QString::fromStdString(name);
  QJsonObject out;
  out[QStringLiteral("plain_names")] = names;
  if (!project_still_there(project_dir_)) {
    log_warn("edit", "can't keep notes on {}: its project's folder is gone", path_.toStdString());
    return;
  }
  std::error_code ec;
  std::filesystem::create_directories(provenance_file_.parent_path(), ec);
  QSaveFile file(QString::fromStdString(provenance_file_.string()));
  if (!file.open(QIODevice::WriteOnly) || file.write(QJsonDocument(out).toJson()) < 0 || !file.commit()) {
    log_warn("edit", "can't keep notes on {}", path_.toStdString());
  }
}

std::vector<edit::Overwritten> ProgramDocument::overwritten() const {
  std::vector<edit::Overwritten> out;
  if (!overwritten_file_.empty()) {
    if (auto kept = edit::read_overwritten(overwritten_file_)) out = std::move(*kept);
  }
  if (program_ != nullptr) {
    for (edit::Overwritten& v : edit::program_overwritten(*program_)) out.push_back(std::move(v));
  }
  return out;
}

void ProgramDocument::keep_overwritten(const std::vector<edit::Overwritten>& values) {
  if (values.empty()) return;
  // In the sidecar, while the project's folder is there to hold it.
  const auto to_sidecar = [&] {
    if (overwritten_file_.empty()) return;
    if (!project_still_there(project_dir_)) {
      log_warn("edit", "can't keep the values analysis replaced in {}: its project's folder is gone", path_.toStdString());
      return;
    }
    (void)edit::append_overwritten(overwritten_file_, values);
  };
  if (!keeps_notes_in_program()) {
    to_sidecar();
    return;
  }
  const int kept = static_cast<int>(store_->get(analysis::keys::overwrite_kept, settings_context_));
  if (auto r = join_last_step([&](edit::Editor& e) { return edit::keep_overwritten(e, values, kept); }); !r) {
    log_warn("edit", "the values analysis replaced go in the sidecar: {}", r.error().message);
    to_sidecar();
  }
}

Result<void> ProgramDocument::keep_function_options(program::Address function, const std::string& toml) {
  return edit(tr("Decompiler Options of a Function"), [&](edit::Editor& e) -> Result<void> {
    if (toml.empty()) return e.remove_property(function, decomp::kFunctionOptionsMap).transform([](bool) {});
    program::PropertyValue value;
    value.map = std::string(decomp::kFunctionOptionsMap);
    value.kind = program::PropertyValue::String;
    value.text = toml;
    return e.set_property(function, value);
  });
}

Result<std::filesystem::path> ProgramDocument::export_buffer(const std::filesystem::path& scratch) {
  if (editor_ == nullptr) return db::current_buffer_file(data_dir_);
  std::error_code ec;
  std::filesystem::create_directories(scratch.parent_path(), ec);
  if (auto r = editor_->writer().save_copy(scratch); !r) return std::unexpected(r.error());
  return scratch;
}

bool ProgramDocument::keeps_notes_in_program() const { return store_->get(project::keys::program_data, settings_context_) == "program"; }

Result<void> ProgramDocument::write_plain_note(edit::Editor& e, std::int64_t symbol, const std::string* name) {
  const program::Symbol* s = listing_->symbols().find(symbol);
  if (s == nullptr) return {};
  const program::Address at = listing_->symbols().record_address(*s);
  auto now = e.property(at, program::kProvenanceMap);
  if (!now) return std::unexpected(now.error());
  program::ProvenanceRecords::AtAddress records;
  if (*now && (*now)->kind == program::PropertyValue::String) records = program::ProvenanceRecords::parse_row((*now)->text).value_or(records);
  if (name != nullptr) {
    program::ProvenanceRecord note;
    note.plain = *name;
    records[program::about_plain(symbol)] = std::move(note);
  } else if (records.erase(program::about_plain(symbol)) == 0) {
    return {};
  }
  if (records.empty()) return e.remove_property(at, program::kProvenanceMap).transform([](bool) {});
  program::PropertyValue value;
  value.map = std::string(program::kProvenanceMap);
  value.kind = program::PropertyValue::String;
  value.text = program::ProvenanceRecords::write_row(records);
  return e.set_property(at, value);
}

void ProgramDocument::note_plain_name(std::int64_t symbol, std::string name) {
  if (keeps_notes_in_program()) {
    // The note is the rename's: one step of undo with it.
    plain_names_.erase(symbol);
    if (auto r = join_last_step([&](edit::Editor& e) { return write_plain_note(e, symbol, &name); }); !r) log_warn("edit", "can't keep the note on a name: {}", r.error().message);
    return;
  }
  plain_names_[symbol] = std::move(name);
  write_plain_names();
}

void ProgramDocument::forget_plain_name(std::int64_t symbol) {
  const bool sidecar = plain_names_.erase(symbol) != 0;
  if (sidecar) write_plain_names();
  if (keeps_notes_in_program()) {
    if (auto r = join_last_step([&](edit::Editor& e) { return write_plain_note(e, symbol, nullptr); }); !r) log_warn("edit", "can't forget the note on a name: {}", r.error().message);
  }
}

Result<void> ProgramDocument::join_last_step(const std::function<Result<void>(edit::Editor&)>& body) {
  if (auto r = ensure_editor(); !r) return r;
  if (auto r = idle_for_edits(); !r) return r;
  if (run_ != nullptr) return edit(tr("Note on a Name"), body);  // analysis's steps are between: one of its own
  quiet_decompiler(true);
  const bool joined = editor_->can_undo();
  auto done = editor_->step("Note on a Name", [&] { return body(*editor_); }, joined);
  if (!done) return done;
  follow_change(joined ? 0 : 1);
  return {};
}

bool ProgramDocument::sidecar_holds_program_data() const {
  std::error_code ec;
  return !plain_names_.empty() || (!overwritten_file_.empty() && std::filesystem::exists(overwritten_file_, ec));
}

Result<void> ProgramDocument::move_notes_into_program() {
  if (!sidecar_holds_program_data() || !keeps_notes_in_program()) return {};
  const std::map<std::int64_t, std::string> notes = plain_names_;
  std::vector<edit::Overwritten> replaced;
  if (!overwritten_file_.empty()) {
    if (auto kept = edit::read_overwritten(overwritten_file_)) replaced = std::move(*kept);
  }
  // Values the sidecar kept have their address as text: read back here.
  for (edit::Overwritten& v : replaced) {
    if (auto a = changeset::parse_address(*program_, v.address_text)) v.address = *a;
  }
  const int kept = static_cast<int>(store_->get(analysis::keys::overwrite_kept, settings_context_));
  auto done = edit(tr("Move Geryon's Notes into the Program"), [&](edit::Editor& e) -> Result<void> {
    if (auto r = edit::keep_overwritten(e, replaced, kept); !r) return r;
    for (const auto& [symbol, name] : notes) {
      // Only a note that still counts: the symbol has exactly that name.
      const program::Symbol* s = listing_->symbols().find(symbol);
      if (s == nullptr || s->stored_name != name) continue;
      if (auto r = write_plain_note(e, symbol, &name); !r) return r;
    }
    return {};
  });
  if (!done) return done;
  plain_names_.clear();
  listing_->set_plain_names(plain_names_);
  moved_overwritten_ = !replaced.empty();
  return {};
}

void ProgramDocument::discard_recovery() {
  snapshot_due_ = false;
  if (snapshot_.valid()) snapshot_.wait();
  db::Store::clear_recovery(data_dir_);
}

Result<edit::Editor*> ProgramDocument::editor() {
  if (run_ != nullptr) return fail(Errc::InvalidArgument, "analysis is running");
  if (auto r = idle_for_edits(); !r) return std::unexpected(r.error());
  if (auto r = ensure_editor(); !r) return std::unexpected(r.error());
  return editor_.get();
}

Result<void> ProgramDocument::idle_for_edits() const {
  // A Save writes the program on its own thread, and the window answers what comes meanwhile (a
  // proposal applied, a timer): a change now would be lost, or half in what's written.
  if (saving_) return fail(Errc::InvalidArgument, "the program is being saved: try again when it's done");
  if (background_ != nullptr) return fail(Errc::InvalidArgument, "a header parse is changing the program: try again when it's done");
  return {};
}

Result<void> ProgramDocument::edit_in_background(BackgroundBody body, std::function<void(Result<void>)> done) {
  if (auto r = ensure_editor(); !r) return r;
  if (auto r = idle_for_edits(); !r) return r;
  if (run_ != nullptr) return fail(Errc::InvalidArgument, "analysis is running: try again when it's done");
#ifdef GERYON_SCRIPTING
  end_script_step();
#endif
  quiet_decompiler(true);
  auto database = db::Database::open(editor_->writer().shared_store());
  if (!database) return std::unexpected(database.error());
  auto view = program::Program::open(std::move(*database), program_->name(), std::static_pointer_cast<const InstallData>(keep_)->languages, program_->profile());
  if (!view) return std::unexpected(view.error());
  background_ = std::make_unique<Background>();
  background_->view = std::move(*view);
  background_->done = std::move(done);
  // The editor reads the run's view while it's away: what the document shows is read here.
  editor_->use_program(*background_->view);
  editor_->use_model(nullptr);
  Q_EMIT save_state_changed();
  Background* b = background_.get();
  b->thread = std::thread([this, b, body = std::move(body)] {
    b->result = body(*editor_, b->cancel);
    QMetaObject::invokeMethod(this, &ProgramDocument::background_over, Qt::QueuedConnection);
  });
  return {};
}

void ProgramDocument::cancel_background() {
  if (background_ != nullptr) background_->cancel = true;
}

void ProgramDocument::background_over() {
  if (background_ == nullptr) return;
  background_->thread.join();
  std::unique_ptr<Background> b = std::move(background_);
  // What was decompiled meanwhile read the program before this step.
  quiet_decompiler(true);
  editor_->use_program(*program_);
  editor_->use_model(listing_.get());
  if (b->result) {
    // The step it made, as an edit's: the document's program and views follow it.
    const db::Changes changes = editor_->changes();
    auto latest = editor_->snapshot();
    if (latest) edit::Editor::follow(*program_, *latest, changes);
    follow_changes(changes, 1);
  }
  Q_EMIT decompiler_changed();
  Q_EMIT save_state_changed();
  after_quiet();
  if (b->done) b->done(std::move(b->result));
}

Result<void> ProgramDocument::edit(const QString& name, const std::function<Result<void>(edit::Editor&)>& body) {
  if (auto r = ensure_editor(); !r) return r;
  if (auto r = idle_for_edits(); !r) return r;
#ifdef GERYON_SCRIPTING
  end_script_step();
#endif
  if (run_ != nullptr) {
    // An edit goes ahead of analysis, between its steps, as a step of undo of its own.
    if (!run_->pause()) return fail(Errc::InvalidArgument, "analysis is busy: try again in a moment");
    take_analysis(true);
    editor_->use_program(*program_);
    editor_->use_model(listing_.get());
    auto done = editor_->step(name.toStdString(), [&] { return body(*editor_); });
    if (done) {
      run_stepped_ = false;
      follow_change(1);
    }
    const db::Changes changes = done ? editor_->changes() : db::Changes{};
    editor_->use_program(run_->view());
    editor_->use_model(&run_->view_model());
    run_->resume(done ? &changes : nullptr);
    if (done) Q_EMIT user_edited(changes);
#ifdef GERYON_SCRIPTING
    if (!script_waiting_.empty()) run_->ask_pause();  // the hold was this edit's: theirs is the next
#endif
    return done;
  }
  quiet_decompiler(true);
  auto done = editor_->step(name.toStdString(), [&] { return body(*editor_); });
  if (!done) return done;  // what was asked for is asked again after it
  follow_change(1);
  const db::Changes changes = editor_->changes();
  Q_EMIT user_edited(changes);
  return {};
}

Result<void> ProgramDocument::edit_in_steps(const StepsBody& body) {
  if (auto r = ensure_editor(); !r) return r;
  if (auto r = idle_for_edits(); !r) return r;
#ifdef GERYON_SCRIPTING
  end_script_step();
#endif
  if (run_ != nullptr) return fail(Errc::InvalidArgument, "analysis is running: try again when it's done");
  quiet_decompiler(true);
  auto changed = body(*editor_, *program_, *listing_);
  if (!changed) {
    // Rolled back, the history may still have changed: the Edit menu says so.
    Q_EMIT save_state_changed();
    return std::unexpected(changed.error());
  }
  // Nothing changed is no step of undo, and no step away from what's saved.
  if (!changed->empty()) follow_changes(*changed, 1, true);
  return {};
}

std::function<Result<decomp::DecodedFunction>(const program::Function&)> ProgramDocument::synchronous_decompiler() {
  struct State {
    Result<decomp::DecompilerPool::Options> wanted = fail(Errc::Internal, "no options");
    std::map<std::string, std::shared_ptr<const decomp::DecompileSetup>> setups;
    std::unique_ptr<decomp::DecompilerPool> pool;
  };
  auto state = std::make_shared<State>();
  state->wanted = decompiler_options();
  state->setups = function_setups_;
  return [this, state](const program::Function& f) -> Result<decomp::DecodedFunction> {
    if (!loaded()) return fail(Errc::InvalidArgument, "the program isn't open");
    listing::ListingModel& m = listing();
    const program::Program& p = m.program();
    if (state->pool == nullptr) {
      if (!state->wanted) return std::unexpected(state->wanted.error());
      decomp::DecompilerPool::Options options = *state->wanted;
      options.processes = 1;
      options.cache_key.clear();
      options.syntax_tree = true;
      auto made = decomp::DecompilerPool::open(m, std::move(options));
      if (!made) return std::unexpected(made.error());
      state->pool = std::move(*made);
    }
    std::shared_ptr<const decomp::DecompileSetup> setup;
    if (auto it = state->setups.find(ProgramSettings::address_key(f.entry)); it != state->setups.end()) setup = it->second;
    // The pool answers on a thread of its own, so waiting here can't keep it from answering.
    std::promise<Result<decomp::Decompiled>> done;
    auto answer = done.get_future();
    state->pool->submit(f, decomp::DecompilerPool::Priority::Interactive, [&done](const program::Function&, Result<decomp::Decompiled> r) { done.set_value(std::move(r)); }, setup);
    Result<decomp::Decompiled> r = answer.get();
    if (!r) return std::unexpected(r.error());
    if (r->status != decomp::Decompiled::Status::Ok) return fail(Errc::Internal, "the decompiler: " + r->error);
    return decomp::decode_function(decomp::Ids(p.profile()), p.addresses(), r->output);
  };
}

namespace {

/// A copy of a program for its proposals: its own database over the program's, its model, its
/// editor and its decompiler, kept while its decompile runs.
struct ProposedCopy {
  std::shared_ptr<const db::Database> base;
  std::shared_ptr<program::Program> program;
  std::unique_ptr<listing::ListingModel> model;
  std::unique_ptr<edit::Editor> editor;
  std::unique_ptr<decomp::DecompilerPool> pool;
};

}  // namespace

Result<void> ProgramDocument::decompile_proposed(program::Address entry, const changeset::ChangeSet& changes, ProposedDone done) {
  if (!loaded()) return fail(Errc::InvalidArgument, "the program isn't open");
  auto wanted = decompiler_options();
  if (!wanted) return std::unexpected(wanted.error());
  auto copy = std::make_shared<ProposedCopy>();
  // The program as it is now, edits not yet saved too.
  if (editor_ != nullptr) {
    auto now = db::Database::open(editor_->writer().shared_store());
    if (!now) return std::unexpected(now.error());
    copy->base = std::move(*now);
  } else {
    copy->base = program_->database();
  }
  const db::Snapshot& commit = copy->base->file();
  auto file = db::BufferFile::over(commit, copy->base, commit.description() + " (proposed)", commit.file_id(), commit.block_size(), commit.free_buffers(), commit.parameters());
  auto store = db::Store::open(std::move(file), db::store_options(*store_));
  if (!store) return std::unexpected(store.error());
  auto database = db::Database::open(*store);
  if (!database) return std::unexpected(database.error());
  const auto install = std::static_pointer_cast<const InstallData>(keep_);
  auto program = program::Program::open(std::move(*database), program_->name(), install->languages, program_->profile());
  if (!program) return std::unexpected(program.error());
  copy->program = std::move(*program);
  auto config = listing::ListingModel::default_config(*copy->program);
  config.guids = &install->guids;
  auto model = listing::ListingModel::open(*copy->program, std::move(config));
  if (!model) return std::unexpected(model.error());
  copy->model = std::move(*model);
  auto editor = edit::Editor::open(*copy->program, {}, db::store_options(*store_));
  if (!editor) return std::unexpected(editor.error());
  copy->editor = std::move(*editor);
  copy->editor->use_model(copy->model.get());
  // Its decompiler first: the high_ ops ask it of the function as the copy has it so far.
  decomp::DecompilerPool::Options options = std::move(*wanted);
  options.processes = 1;
  options.cache_key.clear();
  options.syntax_tree = true;
  auto pool = decomp::DecompilerPool::open(*copy->model, std::move(options));
  if (!pool) return std::unexpected(pool.error());
  copy->pool = std::move(*pool);
  ProposedCopy* raw = copy.get();
  // Its changes, each by itself, but for the records (the copy keeps none): what doesn't apply
  // is left out, and said.
  QStringList left_out;
  {
    changeset::Target target{*copy->editor, *copy->program, copy->model.get(), {}, {}, {}, {}, {}};
    target.decompile = [raw](program::Address at) -> Result<decomp::DecodedFunction> {
      const program::Function* fn = raw->model->function_at(at);
      if (fn == nullptr) return fail(Errc::NotFound, "no function at " + at.str());
      // The pool answers on a thread of its own, so waiting here can't keep it from answering.
      std::promise<Result<decomp::Decompiled>> answered;
      auto answer = answered.get_future();
      raw->pool->submit(*fn, decomp::DecompilerPool::Priority::Interactive, [&answered](const program::Function&, Result<decomp::Decompiled> r) { answered.set_value(std::move(r)); });
      Result<decomp::Decompiled> r = answer.get();
      if (!r) return std::unexpected(r.error());
      if (r->status != decomp::Decompiled::Status::Ok) return fail(Errc::Internal, "the decompiler: " + r->error);
      return decomp::decode_function(decomp::Ids(raw->program->profile()), raw->program->addresses(), r->output);
    };
    changeset::ApplyOptions apply;
    apply.steps = changeset::ApplyOptions::Steps::One;
    apply.name = "Proposed";
    changeset::Applier applier(target, std::move(apply));
    for (const changeset::Item& item : changes.items) {
      if (item.op == "provenance_set") continue;
      if (auto made = applier.apply(item); !made) left_out << QString::fromStdString(item.op + ": " + made.error().message);
    }
  }
  const program::Function* f = copy->model->function_at(entry);
  if (f == nullptr) return fail(Errc::NotFound, "the function isn't in the copy");
  QPointer<ProgramDocument> self(this);
  copy->pool->submit(*f, decomp::DecompilerPool::Priority::Interactive, [self, copy, done, left_out](const program::Function&, Result<decomp::Decompiled> r) {
    // On the pool's thread: decoded here, told on the window's.
    Result<std::shared_ptr<const decomp::DecodedFunction>> decoded = fail(Errc::Internal, "nothing decompiled");
    if (!r) {
      decoded = std::unexpected(r.error());
    } else if (r->status != decomp::Decompiled::Status::Ok) {
      decoded = fail(Errc::Internal, "the decompiler: " + r->error);
    } else if (auto d = decomp::decode_function(decomp::Ids(copy->program->profile()), copy->program->addresses(), r->output)) {
      decoded = std::make_shared<const decomp::DecodedFunction>(std::move(*d));
    } else {
      decoded = std::unexpected(d.error());
    }
    QMetaObject::invokeMethod(
        self,
        [copy, done, left_out, decoded = std::move(decoded)]() mutable {
          done(std::move(decoded), left_out);
          (void)copy;  // its copy goes now
        },
        Qt::QueuedConnection);
  });
  return {};
}

Result<void> ProgramDocument::apply_changeset(const changeset::ChangeSet& changes,
                                              std::function<const program::DataTypeManager*(const std::string&)> type_sources,
                                              std::function<listing::ListingModel*(const std::string&)> program_sources,
                                              std::vector<changeset::Value>* results) {
  if (results != nullptr) results->clear();
  auto wanted = decompiler_options();
  std::unique_ptr<decomp::DecompilerPool> own;  // made when a decompiler op first wants it
  const auto setups = function_setups_;
  return edit_in_steps([&](edit::Editor& e, const program::Program& p, listing::ListingModel& m) -> Result<db::Changes> {
    changeset::Target target{e, p, &m, {}, {}, {}, {}, {}};
    target.decompile = [&](program::Address entry) -> Result<decomp::DecodedFunction> {
      const program::Function* f = m.function_at(entry);
      if (f == nullptr) return fail(Errc::NotFound, "there's no function at " + entry.str() + " to decompile");
      if (own == nullptr) {
        if (!wanted) return std::unexpected(wanted.error());
        decomp::DecompilerPool::Options options = *wanted;
        options.processes = 1;
        options.cache_key.clear();
        auto made = decomp::DecompilerPool::open(m, std::move(options));
        if (!made) return std::unexpected(made.error());
        own = std::move(*made);
      }
      std::shared_ptr<const decomp::DecompileSetup> setup;
      if (auto it = setups.find(ProgramSettings::address_key(entry)); it != setups.end()) setup = it->second;
      // The pool answers on a thread of its own, so waiting here can't keep it from answering.
      std::promise<Result<decomp::Decompiled>> done;
      auto answer = done.get_future();
      own->submit(*f, decomp::DecompilerPool::Priority::Interactive, [&done](const program::Function&, Result<decomp::Decompiled> r) { done.set_value(std::move(r)); }, setup);
      Result<decomp::Decompiled> r = answer.get();
      if (!r) return std::unexpected(r.error());
      if (r->status != decomp::Decompiled::Status::Ok) return fail(Errc::Internal, "the decompiler: " + r->error);
      return decomp::decode_function(decomp::Ids(p.profile()), p.addresses(), r->output);
    };
    changeset::ApplyOptions options;
    options.steps = changeset::ApplyOptions::Steps::One;
    options.collect_changes = true;
    options.name = changes.label.empty() ? std::string("Apply ChangeSet") : changes.label;
    options.type_sources = type_sources;
    options.program_sources = program_sources ? program_sources : program_sources_;
    changeset::Applier applier(target, std::move(options));
    db::Changes all;
    for (std::size_t i = 0; i < changes.items.size(); ++i) {
      auto r = applier.apply(changes.items[i]);
      if (!r) {
        // All or nothing: what applied before it goes, and can't be redone.
        if (applier.applied() > 0 && e.can_undo()) {
          if (auto undone = e.undo(); undone) {
            m.apply(e.changes());
            e.discard_undone();
          }
        }
        if (results != nullptr) results->clear();
        return fail(r.error().code, "item " + std::to_string(i + 1) + " (" + changes.items[i].op + "): " + r.error().message);
      }
      if (results != nullptr) results->push_back(std::move(*r));
      all.merge(applier.take_changes());
    }
    return all;
  });
}

bool ProgramDocument::can_undo() const { return !saving_ && run_ == nullptr && background_ == nullptr && editor_ != nullptr && editor_->can_undo(); }
bool ProgramDocument::can_redo() const { return !saving_ && run_ == nullptr && background_ == nullptr && editor_ != nullptr && editor_->can_redo(); }

QString ProgramDocument::undo_name() const {
  if (editor_ == nullptr || saving_ || run_ != nullptr || background_ != nullptr) return {};
  const auto names = editor_->undo_names();
  return names.empty() ? QString() : QString::fromStdString(names.front());
}

QString ProgramDocument::redo_name() const {
  if (editor_ == nullptr || saving_ || run_ != nullptr || background_ != nullptr) return {};
  const auto names = editor_->redo_names();
  return names.empty() ? QString() : QString::fromStdString(names.front());
}

Result<void> ProgramDocument::undo() {
  if (!can_undo()) return {};
#ifdef GERYON_SCRIPTING
  end_script_step();
#endif
  quiet_decompiler(true);
  auto done = editor_->undo();
  if (!done) return std::unexpected(done.error());
  follow_change(-1);
  return {};
}

Result<void> ProgramDocument::redo() {
  if (!can_redo()) return {};
#ifdef GERYON_SCRIPTING
  end_script_step();
#endif
  quiet_decompiler(true);
  auto done = editor_->redo();
  if (!done) return std::unexpected(done.error());
  follow_change(1);
  return {};
}

void ProgramDocument::discard_redo() {
  if (editor_ == nullptr || saving_ || !editor_->can_redo()) return;
  editor_->discard_undone();
  Q_EMIT save_state_changed();
}

std::uint64_t ProgramDocument::commits() const { return editor_ != nullptr ? editor_->commits() : 0; }

bool ProgramDocument::unsaved() const { return saving_ || run_ != nullptr || background_ != nullptr || (editor_ != nullptr && editor_->changed()); }

std::optional<int> ProgramDocument::unsaved_steps() const {
  if (!unsaved()) return 0;
  if (saving_ || run_ != nullptr || background_ != nullptr || editor_ == nullptr) return std::nullopt;
  const std::optional<int> steps = editor_->unsaved_steps();
  return steps.value_or(0) > 0 ? steps : std::nullopt;
}

Result<void> ProgramDocument::save() {
  if (run_ != nullptr) return fail(Errc::InvalidArgument, "analysis is running");
  if (auto r = idle_for_edits(); !r) return r;
  if (!unsaved()) return {};
  // The project's files are being read whole (an archive is written): nothing is written now.
  if (write_gate_) {
    if (const QString why = write_gate_(); !why.isEmpty()) return fail(Errc::Locked, why.toStdString());
  }
#ifdef GERYON_SCRIPTING
  end_script_step();
#endif
  // What the sidecar holds for the program moves into it.
  if (before_save_) before_save_();
  const bool moving = sidecar_holds_program_data() && keeps_notes_in_program();
  if (moving) {
    if (auto r = move_notes_into_program(); !r) log_warn("edit", "the sidecar's notes on names stay there: {}", r.error().message);
  }
  // What those edits set going (the program's options for functions read again) happens now,
  // not while the program is being written.
  QCoreApplication::sendPostedEvents(this, QEvent::MetaCall);
  const db::SaveOptions options{.backup_dir = backup_dir_, .backups_kept = static_cast<int>(store_->get(db::keys::backups_kept))};
  quiet_decompiler(false);  // a save changes nothing a result was made from
  const std::string saved_before = pool_ != nullptr ? saved_cache_key() : std::string();
  if (snapshot_.valid()) snapshot_.wait();
  // A big program takes seconds to write, so that's off this thread, with the window showing
  // how it's getting on, as Ghidra's task does. Keys and clicks wait for it.
  saving_ = true;
  // A card over the window in front, without Stop: a write can't stop part way. A quick save
  // shows nothing: keys and clicks are held for the first 0.4 s, then the card holds them.
  Progress shown;
  shown.title = tr("Saving %1").arg(name());
  shown.icon = "save";
  ProgressCard card(QApplication::activeWindow(), shown);
  card.set_stoppable(false);
  constexpr int kSaveQuietMs = 400;
  QEventLoop quiet;
  std::atomic<bool> over = false;
  Result<void> written;
  std::thread writer([&] {
    written = editor_->write_version(options);
    over = true;
    card.finish();
    QMetaObject::invokeMethod(&quiet, &QEventLoop::quit, Qt::QueuedConnection);
  });
  QTimer::singleShot(kSaveQuietMs, &quiet, &QEventLoop::quit);
  quiet.exec(QEventLoop::ExcludeUserInputEvents);
  if (!over) card.wait();
  writer.join();
  saving_ = false;
#ifdef GERYON_SCRIPTING
  // What scripts asked while it was written, in turn, once this has returned.
  if (!script_waiting_.empty()) {
    QMetaObject::invokeMethod(
        this, [this] {
          for (ScriptWaiting& waiting : std::exchange(script_waiting_, {})) script_request(std::move(waiting.request), std::move(waiting.done));
        },
        Qt::QueuedConnection);
  }
#endif
  if (!written) {
    after_quiet();
    return written;
  }
  if (moving && plain_names_.empty()) {
    std::error_code ec;
    if (!provenance_file_.empty()) std::filesystem::remove(provenance_file_, ec);
    if (moved_overwritten_ && !overwritten_file_.empty()) std::filesystem::remove(overwritten_file_, ec);
    moved_overwritten_ = false;
  }
  editor_->refresh();
  listing_->clear_unsaved();
  steps_from_saved_ = 0;
  if (pool_ != nullptr) {
    // What was kept for the state just saved is the saved program's now; what was kept for the
    // program as it was saved before is nobody's.
    const std::filesystem::path unsaved_results = cache_unsaved_ ? pool_->cache_directory() : std::filesystem::path();
    const std::string saved = saved_cache_key();
    std::error_code ec;
    if (!unsaved_results.empty() && unsaved_results.filename() == cache_key_ && saved != cache_key_) {
      const std::filesystem::path to = unsaved_results.parent_path() / saved;
      if (!std::filesystem::exists(to, ec)) std::filesystem::rename(unsaved_results, to, ec);
      cache_unsaved_ = false;  // moved, or left for the trim
    }
    if (!saved_before.empty() && saved_before != saved) std::filesystem::remove_all(pool_->options().cache_dir / saved_before, ec);
    pool_->use_cache(saved);
    cache_key_ = saved;
    cache_unsaved_ = false;
  }
  Q_EMIT edited({});
  Q_EMIT save_state_changed();
  after_quiet();
  return {};
}

void ProgramDocument::cancel_decompile(std::uint64_t ticket) {
  if ((ticket & kWaiting) != 0) {
    const auto drop = [&](std::vector<std::pair<std::uint64_t, std::function<void(std::shared_ptr<const DecompiledResult>)>>>& waiting) {
      return std::erase_if(waiting, [&](const auto& w) { return w.first == ticket; }) != 0;
    };
    for (auto& [function, wanted] : held_) drop(wanted.waiting);
    for (auto it = wanted_.begin(); it != wanted_.end(); ++it) {
      if (!drop(it->second.waiting)) continue;
      // Nobody waits for it now: what's running goes on into what's kept, as read-ahead does.
      if (it->second.waiting.empty() && it->second.priority == decomp::DecompilerPool::Priority::Interactive && pool_ != nullptr) {
        if (pool_->cancel_queued(it->second.ticket)) {
          wanted_.erase(it);
        } else {
          pool_->reprioritize(it->second.ticket, decomp::DecompilerPool::Priority::Prefetch);
          it->second.priority = decomp::DecompilerPool::Priority::Prefetch;
        }
      }
      return;
    }
    return;
  }
  // A ticket of a pool since replaced is nothing to cancel: this pool's own tickets start again
  // from 1, and one could be another's.
  if (pool_ != nullptr && ticket != 0 && (ticket >> kTicketBits) == pool_generation_) pool_->cancel(ticket & ((std::uint64_t{1} << kTicketBits) - 1));
}

void ProgramDocument::remember(const program::Function* function, std::shared_ptr<const DecompiledResult> result) {
  if (decompiled_.emplace(function, std::move(result)).second) decompiled_order_.push_back(function);
  while (decompiled_order_.size() > memory_limit_) {
    decompiled_.erase(decompiled_order_.front());
    decompiled_order_.pop_front();
  }
}

QString ProgramDocument::name() const { return path_.section(QLatin1Char('/'), -1); }

std::unique_ptr<listing::ListingModel> ProgramDocument::new_listing() const { return listing_->another_view(); }

void ProgramDocument::prefetch(const settings::Store& store) {
  const auto discovery = ghidra_env::discover(store);
  if (!discovery.selected) return;
  std::thread([root = discovery.selected->root] { (void)install_data(root); }).detach();
}

bool ProgramDocument::recovery_waiting(const project::Project& project, const std::string& project_path, std::filesystem::path& dir) {
  const auto [folder, name] = project::split_path(project_path);
  const auto* idata = project.file_system("idata");
  if (idata == nullptr) return false;
  // What can't be changed can't take up the work, and isn't ours to clean up after.
  auto files = project.files(folder);
  if (!files) return false;
  for (const project::FileEntry& file : *files) {
    if (file.name == name && project.why_read_only(file)) return false;
  }
  auto item = idata->item(folder, name);
  if (!item) return false;
  std::error_code ec;
  if (!std::filesystem::exists(item->data_dir / "snapshotA.grf", ec) && !std::filesystem::exists(item->data_dir / "snapshotB.grf", ec)) return false;
  dir = item->data_dir;
  auto current = db::current_buffer_file(dir);
  if (!current) return false;
  auto file = db::BufferFile::open(*current);
  if (!file) return false;
  auto store = db::Store::open(std::move(*file));
  return store && (*store)->can_recover(dir);
}

ProgramDocument* ProgramDocument::open(const settings::Store& store, const project::Project& project,
                                       const std::string& project_path, bool recover, QObject* parent) {
  auto* doc = new ProgramDocument(QString::fromStdString(project_path), parent);
  doc->store_ = &store;
  doc->recovered_ = recover;
  // What the worker needs, gathered here: the item's database, the install and the profile.
  auto loaded = std::make_shared<Loaded>();
  const auto [folder, name] = project::split_path(project_path);
  std::filesystem::path data_dir;
  if (const auto* idata = project.file_system("idata")) {
    if (auto item = idata->item(folder, name)) {
      data_dir = item->data_dir;
    } else {
      loaded->error = item.error();
    }
  } else {
    loaded->error = Error{Errc::NotFound, "the project has no data file system"};
  }
  if (auto files = project.files(folder)) {
    for (const project::FileEntry& file : *files) {
      if (file.name != name) continue;
      doc->backup_dir_ = project.backup_dir(file);
      doc->provenance_file_ = project.provenance_file(file);
      doc->overwritten_file_ = project.overwritten_file(file);
      doc->ui_state_file_ = project.ui_state_file(file);
      doc->project_dir_ = project.locator().dir;
      // Ghidra's per-user data: its source transforms and last location.
      if (auto user = project::read_user_data(project, file); user && *user) {
        doc->user_data_ = std::move(**user);
      } else if (!user) {
        log_warn("project", "can't read Ghidra's user data for {}: {}", file.name, user.error().message);
      }
      if (auto why = project.why_read_only(file)) doc->read_only_reason_ = QString::fromStdString(*why);
    }
  }
  const auto discovery = ghidra_env::discover(store);
  if (!discovery.selected && !loaded->error) {
    loaded->error = discovery.error.value_or(Error{Errc::NotFound, "no Ghidra install; languages are read from it"});
  }
  const compat::Profile* profile = discovery.selected ? discovery.selected->profile : nullptr;
  if (profile == nullptr && !loaded->error) loaded->error = Error{Errc::Unsupported, "no compatibility profile for this Ghidra"};
  const std::filesystem::path root = discovery.selected ? discovery.selected->root : std::filesystem::path();
  const db::UnpackOptions unpack = db::unpack_options(store);

  doc->data_dir_ = data_dir;
  doc->install_root_ = root;
  QPointer<ProgramDocument> target(doc);
  std::thread([=, item_name = name]() mutable {
    if (!loaded->error) {
      [&] {
        auto install = install_data(root);
        if (!install) return void(loaded->error = install.error());
        loaded->install = *install;
        auto database = db::Database::open(data_dir, unpack);
        if (!database) return void(loaded->error = database.error());
        if (recover) {
          const std::shared_ptr<db::Store> versions = (*database)->store();
          if (auto done = versions->recover(data_dir); !done) return void(loaded->error = done.error());
          database = db::Database::open(versions);
          if (!database) return void(loaded->error = database.error());
        }
        const db::WriteGate gate = program::write_gate(**database, *profile, loaded->install->languages);
        if (gate.verdict != db::WriteGate::Verdict::Writable) loaded->read_only = gate.reason;
        loaded->needs_upgrade = gate.verdict == db::WriteGate::Verdict::NeedsUpgrade;
        auto program = program::Program::open(std::move(*database), item_name, loaded->install->languages, *profile);
        if (!program) return void(loaded->error = program.error());
        loaded->program = std::move(*program);
        auto config = listing::ListingModel::default_config(*loaded->program);
        config.guids = &loaded->install->guids;
        auto model = listing::ListingModel::open(*loaded->program, std::move(config));
        if (!model) return void(loaded->error = model.error());
        loaded->listing = std::move(*model);
      }();
    }
    QMetaObject::invokeMethod(
        qApp, [target, loaded] {
          if (target) target->finish(loaded);
        },
        Qt::QueuedConnection);
  }).detach();
  return doc;
}

ProgramDocument* ProgramDocument::open_snapshot(const settings::Store& store, const project::Project* project, const std::string& project_path,
                                                const Snapshot& snapshot, QObject* parent) {
  using Kind = Snapshot::Kind;
  QString label;
  switch (snapshot.kind) {
    case Kind::LastSave: label = tr("%1 (last save)").arg(QString::fromStdString(project_path)); break;
    case Kind::Backup: label = tr("%1 (backup %2)").arg(QString::fromStdString(project_path)).arg(snapshot.number); break;
    case Kind::Version: label = tr("%1 (version %2)").arg(QString::fromStdString(project_path)).arg(snapshot.number); break;
    case Kind::Gzf: label = QString::fromStdString(snapshot.file.string()); break;
  }
  auto* doc = new ProgramDocument(label, parent);
  doc->store_ = &store;
  doc->read_only_reason_ = tr("it's a snapshot Program Diff compares with");
  auto loaded = std::make_shared<Loaded>();
  // Where its database is read from.
  std::filesystem::path data_dir, from;
  std::string name = snapshot.kind == Kind::Gzf ? snapshot.file.stem().string() : std::string();
  std::optional<project::FileEntry> file;
  if (snapshot.kind != Kind::Gzf) {
    const auto [folder, item_name] = project::split_path(project_path);
    name = item_name;
    if (project == nullptr) {
      loaded->error = Error{Errc::InvalidArgument, "no project is open"};
    } else if (auto entry = project->real_file(project_path); !entry) {
      loaded->error = Error{Errc::NotFound, "no file " + project_path};
    } else {
      file = *entry;
      if (snapshot.kind == Kind::Version) {
        auto item = project->file_system("versioned") != nullptr ? project->file_system("versioned")->item(folder, item_name) : Result<project::ItemInfo>(fail(Errc::NotFound, "no versioned file system"));
        if (!item) {
          loaded->error = Error{Errc::NotFound, project_path + " isn't under version control"};
        } else {
          data_dir = item->data_dir;
        }
      } else if (snapshot.kind == Kind::Backup) {
        from = project->backup_dir(*file) / ("db." + std::to_string(snapshot.number) + ".gbf");
      } else {
        from = file->item.data_dir;
      }
    }
  } else {
    from = snapshot.file;
  }
  const auto discovery = ghidra_env::discover(store);
  if (!discovery.selected && !loaded->error) loaded->error = discovery.error.value_or(Error{Errc::NotFound, "no Ghidra install; languages are read from it"});
  const compat::Profile* profile = discovery.selected ? discovery.selected->profile : nullptr;
  if (profile == nullptr && !loaded->error) loaded->error = Error{Errc::Unsupported, "no compatibility profile for this Ghidra"};
  const std::filesystem::path root = discovery.selected ? discovery.selected->root : std::filesystem::path();
  const db::UnpackOptions unpack = db::unpack_options(store);
  doc->install_root_ = root;
  QPointer<ProgramDocument> target(doc);
  const int version = snapshot.number;
  const bool versioned = snapshot.kind == Kind::Version;
  std::thread([=]() mutable {
    if (!loaded->error) {
      [&] {
        auto install = install_data(root);
        if (!install) return void(loaded->error = install.error());
        loaded->install = *install;
        Result<std::unique_ptr<db::Database>> database = fail(Errc::NotFound, "no database");
        if (versioned) {
          auto older = db::open_version(data_dir, version);
          if (!older) return void(loaded->error = older.error());
          database = db::Database::open(std::move(*older));
        } else {
          database = db::Database::open(from, unpack);
        }
        if (!database) return void(loaded->error = database.error());
        loaded->read_only = "it's a snapshot Program Diff compares with";
        auto program = program::Program::open(std::move(*database), name, loaded->install->languages, *profile);
        if (!program) return void(loaded->error = program.error());
        loaded->program = std::move(*program);
        auto config = listing::ListingModel::default_config(*loaded->program);
        config.guids = &loaded->install->guids;
        auto model = listing::ListingModel::open(*loaded->program, std::move(config));
        if (!model) return void(loaded->error = model.error());
        loaded->listing = std::move(*model);
      }();
    }
    QMetaObject::invokeMethod(
        qApp, [target, loaded] {
          if (target) target->finish(loaded);
        },
        Qt::QueuedConnection);
  }).detach();
  return doc;
}

Result<void> ProgramDocument::back_up() {
  if (backup_dir_.empty()) return fail(Errc::NotFound, "there's nowhere to keep a backup");
  auto current = db::current_buffer_file(data_dir_);
  if (!current) return std::unexpected(current.error());
  std::error_code ec;
  std::filesystem::create_directories(backup_dir_, ec);
  if (ec) return fail(Errc::Io, "can't make " + backup_dir_.string() + ": " + ec.message());
  std::filesystem::copy_file(*current, backup_dir_ / current->filename(), std::filesystem::copy_options::overwrite_existing, ec);
  if (ec) return fail(Errc::Io, "can't copy " + current->string() + ": " + ec.message());
  return {};
}

void ProgramDocument::finish(std::shared_ptr<Loaded> loaded) {
  if (loaded->error) {
    Q_EMIT failed(QString::fromStdString(loaded->error->message));
    return;
  }
  keep_ = std::const_pointer_cast<InstallData>(loaded->install);
  if (read_only_reason_.isEmpty()) read_only_reason_ = QString::fromStdString(loaded->read_only);
  needs_upgrade_ = loaded->needs_upgrade;
  program_ = std::move(loaded->program);
  listing_ = std::move(loaded->listing);
  apply_listing_options();
  apply_processor_options();
  listing_->set_stack_depths([model = listing_.get(), install = install_root_](const program::Function& f) { return analysis::stack_depths(*model, f, install); });
  guesses_shown_ = store_->get(keys::indicators_show);
  listing_->set_show_guesses(guesses_shown_);
  read_plain_names();
  // Recovered work is unsaved work, so it needs what tracks that from the start.
  if (recovered_) {
    if (auto r = ensure_editor(); !r) log_warn("edit", "recovering {}: {}", path_.toStdString(), r.error().message);
    snapshot_due_ = true;
  }
  // The scope the program had last time.
  if (const QJsonObject kept = ui_state(QStringLiteral("scope")); !kept.isEmpty()) {
    Scope scope;
    scope.label = kept.value(QStringLiteral("label")).toString();
    scope.view = kept.value(QStringLiteral("view")).toBool();
    scope.tree = kept.value(QStringLiteral("tree")).toString();
    for (const QJsonValue& r : kept.value(QStringLiteral("ranges")).toArray()) {
      const auto first = program_->addresses().parse(r.toArray().at(0).toString().toStdString());
      const auto last = program_->addresses().parse(r.toArray().at(1).toString().toStdString());
      if (first && last && first->space == last->space && !(*last < *first)) scope.set.add(*first, *last);
    }
    if (!scope.set.empty()) scope_ = std::move(scope);
  }
  Q_EMIT ready();
}

void ProgramDocument::set_scope(std::optional<Scope> scope) {
  if (scope && scope->set.empty()) scope.reset();
  scope_ = std::move(scope);
  // Kept for the next session.
  QJsonObject kept;
  if (scope_) {
    QJsonArray ranges;
    for (const program::AddressSet::Range& r : scope_->set.ranges()) ranges.append(QJsonArray{QString::fromStdString(r.first.str()), QString::fromStdString(r.last.str())});
    kept = QJsonObject{{QStringLiteral("label"), scope_->label}, {QStringLiteral("view"), scope_->view}, {QStringLiteral("tree"), scope_->tree}, {QStringLiteral("ranges"), ranges}};
  }
  set_ui_state(QStringLiteral("scope"), kept);
  Q_EMIT scope_changed();
}

project::SourcePathMaps ProgramDocument::source_maps() const {
  // Geryon's own first, then Ghidra's, then the setting's (as scripts read them too).
  std::vector<project::UserData::FileTransform> own;
  const QJsonObject mine = ui_state(QStringLiteral("source_transforms"));
  for (auto it = mine.begin(); it != mine.end(); ++it) own.push_back({"NONE", "", it.key().toStdString(), it.value().toString().toStdString()});
  return project::source_path_maps(std::move(own), user_data_, store_->get(keys::sources_path_map, settings_context_), store_->get(keys::sources_use_existing_path));
}

void ProgramDocument::set_source_transform(const std::string& path, const std::string& target) {
  QJsonObject mine = ui_state(QStringLiteral("source_transforms"));
  if (target.empty()) {
    mine.remove(QString::fromStdString(path));
  } else {
    mine.insert(QString::fromStdString(path), QString::fromStdString(target));
  }
  set_ui_state(QStringLiteral("source_transforms"), mine);
}

std::optional<std::filesystem::path> ProgramDocument::resolve_source(const program::SourceFile& file) const {
  const std::span<const unsigned char> id(reinterpret_cast<const unsigned char*>(file.identifier.data()), file.identifier.size());
  auto path = project::resolve_source_file(source_maps(), file.path, file.id_type, id);
  if (!path) return std::nullopt;
  return std::filesystem::path(*path);
}

QJsonObject ProgramDocument::ui_state(const QString& part) const {
  if (!ui_state_) {
    ui_state_ = QJsonObject();
    QFile f(QString::fromStdString(ui_state_file_.string()));
    if (!ui_state_file_.empty() && f.open(QIODevice::ReadOnly)) ui_state_ = QJsonDocument::fromJson(f.readAll()).object();
  }
  return ui_state_->value(part).toObject();
}

void ProgramDocument::set_ui_state(const QString& part, const QJsonObject& value) {
  (void)ui_state(part);
  if (value.isEmpty()) {
    ui_state_->remove(part);
  } else {
    ui_state_->insert(part, value);
  }
  if (ui_state_file_.empty()) return;
  if (!project_still_there(project_dir_)) {
    log_debug("ui", "the window's state of {} isn't kept: its project's folder is gone", path_.toStdString());
    return;
  }
  std::error_code ec;
  std::filesystem::create_directories(ui_state_file_.parent_path(), ec);
  QSaveFile f(QString::fromStdString(ui_state_file_.string()));
  if (!f.open(QIODevice::WriteOnly) || f.write(QJsonDocument(*ui_state_).toJson(QJsonDocument::Compact)) < 0 || !f.commit()) {
    log_warn("ui", "can't keep the window's state of {} in {}", path_.toStdString(), ui_state_file_.string());
  }
}

QString name_beside(const ProgramDocument& program, const ProgramDocument& other) {
  // A program beside a saved version of itself is named alike: the folder wouldn't tell them apart.
  if (&program == &other || program.name() != other.name() || program.path() == other.path()) return program.name();
  return program.path().section(QLatin1Char('/'), -2);
}

}  // namespace geryon::ui
