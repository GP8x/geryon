#include "view.hh"

#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <utility>

#include <nanobind/nanobind.h>
#include <nlohmann/json.hpp>

#include "errors.hh"
#include "geryon/ai/actions.hh"
#include "geryon/analysis/settings.hh"
#include "geryon/db/buffer_file.hh"
#include "geryon/db/database.hh"
#include "geryon/db/db_settings.hh"
#include "geryon/db/layout.hh"
#include "geryon/decomp/decomp_settings.hh"
#include "geryon/edit/editor.hh"
#include "geryon/importer/set_language.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/symbols.hh"
#include "geryon/project/user_data.hh"
#include "geryon/ui_core/ui_settings.hh"
#include "host.hh"

namespace nb = nanobind;

namespace geryon::script::detail {

void ProjectHandle::close() {
  if (project == nullptr) return;
  std::unique_ptr<project::Project> closing = std::move(project);  // closed, as its programs see it from here
  for (auto& [path, weak] : programs) {
    if (auto view = weak.lock()) view->close();
  }
  programs.clear();
  closing.reset();
  if (!temporary.empty()) {
    // gy.load made the directory for this project alone, and marked it as its own.
    std::error_code ec;
    if (std::filesystem::exists(temporary / kLoadMarker, ec)) std::filesystem::remove_all(temporary, ec);
  }
}

ProgramView::ProgramView() = default;

ProgramView::~ProgramView() { close(); }

ProgramView::Overlay::~Overlay() = default;

std::shared_ptr<ProgramView> ProgramView::borrow(std::shared_ptr<program::Program> program, listing::ListingModel& model, edit::Editor& editor, std::string path,
                                                 settings::Context context,
                                                 std::function<Result<void>(const std::string&, const std::function<Result<void>()>&)> step) {
  auto view = std::make_shared<ProgramView>();
  view->analysis = true;
  view->path = std::move(path);
  view->program = std::move(program);
  // The analysis's own: the view lets go of them as it closes, and never deletes them.
  view->model = std::shared_ptr<listing::ListingModel>(&model, [](listing::ListingModel*) {});
  view->editor = std::shared_ptr<edit::Editor>(&editor, [](edit::Editor*) {});
  // Without Python's lock: the analysis may wait between its steps (a pause, the user's edit), and
  // the rest of Python goes on meanwhile. What a step does is the analysis's own, in C++.
  auto unlocked = [step = std::move(step)](const std::string& name, const std::function<Result<void>()>& body) -> Result<void> {
    nb::gil_scoped_release release;
    return step(name, body);
  };
  view->target = std::make_unique<changeset::Target>(changeset::Target{editor, *view->program, &model, {}, {}, {}, {}, std::move(unlocked)});
  view->scopes.context = std::move(context);
  view->saved_commits = editor.commits();
  return view;
}

void ProgramView::refuse_in_analysis(std::string_view what) const {
  if (analysis) raise_error("Error", "a Python analyzer works in the analysis of " + path + ", which " + std::string(what) + " can't be in");
}

void ProgramView::close() {
  block.reset();
  overlay.reset();
  // What wasn't saved goes, and says so; gy.load's program was never to be kept. An
  // analyzer's writes are the analysis's, the application's to keep.
  const bool loaded = project != nullptr && !project->temporary.empty();
  if (!loaded && !analysis && editor != nullptr && editor->commits() != saved_commits && editor->changed()) {
    // Steps of undo, as the window's Edit menu counts them: a run's writes are one.
    const std::size_t undo = editor->undo_names().size();
    const std::size_t steps = undo > saved_steps ? undo - saved_steps : 0;
    const std::string count = steps == 0 ? std::string() : " (" + std::to_string(steps) + (steps == 1 ? " step)" : " steps)");
    warn("geryon: " + path + " closed with unsaved changes" + count + ": they are discarded; p.save() keeps them");
  }
  applier.reset();
  target.reset();
  editor.reset();
  names_.reset();
  trees_.reset();
  pool.reset();  // its processes stop, and nothing reads the model any more
  seen.reset();
  model.reset();
  // The program itself stays while anything holds the view: addresses point into its spaces.
  if (loaded && !project->closed()) project->close();  // with its directory
}

listing::ListingModel& ProgramView::live() {
  if (model == nullptr) raise_error("Error", "the program " + path + " is closed");
  if (busy) raise_error("Error", "the program " + path + " is being analyzed: p.analyze() hasn't returned yet");
  return *model;
}

void ProgramView::follow() {
  if (inbox == nullptr || !inbox->waiting.load()) return;
  // A block has its own view of the program: the application's changes wait for its end.
  if (overlay != nullptr && !inbox->closed.load()) return;
  if (inbox->closed.load()) {
    inbox->waiting.store(false);
    close();
    return;
  }
  std::deque<Inbox::Batch> batches;
  {
    std::lock_guard lock(inbox->mutex);
    batches.swap(inbox->batches);
    inbox->records = 0;
    inbox->waiting.store(false);
  }
  if (batches.empty() || model == nullptr) return;
  // The decompilers read the model from their own threads, and what they made is of the program
  // as it was: they go, and start again when next wanted.
  if (pool != nullptr) {
    pool->wait();
    pool.reset();
  }
  seen.reset();
  names_.reset();
  trees_.reset();
  for (const Inbox::Batch& batch : batches) {
    edit::Editor::follow(*program, batch.snapshot, batch.changes);
    if (batch.changes.everything) {
      // Everything may have moved (a new image base, a recovery): the model is read anew.
      pool.reset();
      auto config = listing::ListingModel::default_config(*program);
      if (auto ghidra = Host::get().ghidra()) config.guids = &(*ghidra)->guids;
      auto reopened = listing::ListingModel::open(*program, std::move(config));
      if (!reopened) {
        close();  // it can't be read any more: what's held of it says it's closed
        return;
      }
      model = std::move(*reopened);
    } else {
      model->apply(batch.changes);
    }
  }
}

std::optional<std::string> ProgramView::why_read_only() {
  if (model == nullptr) return "the program is closed";
  if (editor != nullptr) return std::nullopt;
  if (inbox != nullptr) {
    if (!shared_read_only.empty()) return shared_read_only;
    if (!act) return "the application shares it to be read";
    return std::nullopt;
  }
  if (project == nullptr || project->closed()) return "its project is closed";
  if (!project->read_only_reason.empty()) return "its project can only be read: " + project->read_only_reason;
  const auto file = project->project->real_file(path);
  if (!file) return "it is no longer in the project";
  if (auto why = project->project->why_read_only(*file)) return *why;
  auto ghidra = Host::get().ghidra();
  if (!ghidra) return ghidra.error().message;
  const db::WriteGate gate = program::write_gate(program->db(), *(*ghidra)->profile, (*ghidra)->languages);
  if (gate.verdict != db::WriteGate::Verdict::Writable) return gate.reason;
  return std::nullopt;
}

Result<edit::Editor*> ProgramView::reading_editor() {
  if (editor != nullptr) return editor.get();
  if (inbox != nullptr) return fail(Errc::Unsupported, "the application's own program has its types written from its window");
  if (auto why = why_read_only()) return fail(Errc::Unsupported, "the program can't be opened for its types: " + *why);
  return &writer();
}

edit::Editor& ProgramView::writer() {
  (void)live();
  if (editor != nullptr) return *editor;
  if (auto why = why_read_only()) raise_error("ReadOnly", "the program " + path + " can't be changed: " + *why);
  auto store = Host::get().store();
  if (!store) raise(store.error());
  auto opened = edit::Editor::open(*program, item_dir, db::store_options(**store));
  if (!opened) raise_error("ReadOnly", "the program " + path + " can't be changed: " + opened.error().message);
  editor = std::move(*opened);
  editor->use_model(model.get());
  target = std::make_unique<changeset::Target>(changeset::Target{*editor, *program, model.get(), {}, {}, {}, {}, {}});
  // Every address in it has moved (a new image base): the model is read anew.
  target->reopen_model = [this]() -> Result<listing::ListingModel*> {
    auto config = listing::ListingModel::default_config(*program);
    if (auto ghidra = Host::get().ghidra()) config.guids = &(*ghidra)->guids;
    auto reopened = listing::ListingModel::open(*program, std::move(config));
    if (!reopened) return std::unexpected(reopened.error());
    model = std::move(*reopened);
    editor->use_model(model.get());
    target->model = model.get();
    return model.get();
  };
  saved_commits = editor->commits();
  return *editor;
}

void ProgramView::model_follows() {
  const db::Changes& changes = editor->changes();
  // An image base set or taken back moves every address the model holds.
  const bool rebased = std::ranges::any_of(changes.records, [](const db::RecordChange& c) { return c.table == "Program" && c.key.bytes == "Image Offset"; });
  if ((changes.everything || rebased) && target != nullptr && target->reopen_model) {
    (void)unwrap(target->reopen_model());
    return;
  }
  model->apply(changes);
}

void ProgramView::before_change() {
  // The decompilers read the model from their own threads, and what they made is of the program
  // as it was: they go, and start again when next wanted.
  if (pool != nullptr) {
    pool->wait();
    pool.reset();
  }
  seen.reset();
  names_.reset();
  trees_.reset();
}

namespace {

/// What the program's own rules refuse is a conflict with what's there; the rest is raised by its
/// kind. A set that is all or nothing (a block at its end, a ChangeSet) fitted the program it was
/// made on: what it no longer finds there is the program having changed since, a conflict too.
[[noreturn]] void raise_refused(const Error& error, std::string_view all_or_nothing = {}) {
  if (!all_or_nothing.empty() && (error.code == Errc::NotFound || error.code == Errc::InvalidArgument)) {
    raise_error("Conflict", std::string(all_or_nothing) + error.message);
  }
  if (error.code == Errc::InvalidArgument) raise_error("Conflict", error.message);
  raise(error);
}

}  // namespace

changeset::Value ProgramView::ask(SharedProgram::Request request, std::string_view all_or_nothing) {
  Result<changeset::Value> result = ask_for(std::move(request));
  if (!result) raise_refused(result.error(), all_or_nothing);
  return std::move(*result);
}

Result<changeset::Value> ProgramView::ask_for(SharedProgram::Request request) {
  struct Answer {
    std::mutex mutex;
    std::condition_variable ready;
    std::optional<Result<changeset::Value>> result;
  };
  auto answer = std::make_shared<Answer>();
  const auto claim = request.claim;
  // Analysis is the application's once started: a script that stops waiting for it leaves it going.
  const bool lets_go = request.kind == SharedProgram::Request::Kind::Analyze;
  act(std::move(request), [answer](Result<changeset::Value> result) {
    std::lock_guard lock(answer->mutex);
    answer->result = std::move(result);
    answer->ready.notify_all();
  });
  bool interrupted = false, closed = false;
  {
    nb::gil_scoped_release release;  // the application does it on a thread of its own
    std::unique_lock lock(answer->mutex);
    while (!answer->result) {
      answer->ready.wait_for(lock, std::chrono::milliseconds(50));
      if (answer->result) break;
      // The script was interrupted, or the application closed the program: unless the request has
      // been taken up, it's given up and won't be done.
      const bool give_up = Host::get().cancel_requested() || inbox->closed.load();
      int untaken = 0;
      if (give_up && (claim->compare_exchange_strong(untaken, 2) || lets_go)) {
        closed = inbox->closed.load();
        interrupted = !closed;
        break;
      }
    }
  }
  if (closed) raise_error("Error", "the program " + path + " was closed");
  if (interrupted) {
    PyErr_SetNone(PyExc_KeyboardInterrupt);
    throw nb::python_error();
  }
  Result<changeset::Value> result = std::move(*answer->result);
  // Whatever it did is in the script's view before the script goes on.
  follow();
  return result;
}

changeset::Value ProgramView::write_as_ai(changeset::Item item, const std::string& record_text) {
  const nlohmann::json r = nlohmann::json::parse(record_text, nullptr, false);
  if (!r.is_object()) raise_error("Error", "an AI record is a JSON object");
  const ai::RunInfo info{r.value("run", std::string()), r.value("model", std::string()), r.value("profile", std::string()), r.value("client", std::string()),
                         r.value("time", std::string())};
  changeset::ChangeSet one;
  one.items.push_back(item);
  auto store = Host::get().store();
  if (!store) raise(store.error());
  ai::ReadAnswer read = ai::proposals_from_changeset(one, live(), analysis::overwrite_policy(**store, scopes.context).ai);
  if (read.proposals.empty()) {
    // Nothing a record is kept of (a bookmark, a tag): the AI's as its source says, where it has one.
    item.source = changeset::Source::Ai;
    return write(std::move(item));
  }
  ai::Proposal& p = read.proposals.front();
  if (!p.checked) raise_error("Conflict", "the overwrite policy's AI row protects what this AI value would replace: " + p.warning);
  p.reason = r.value("reason", std::string());
  p.confidence = r.value("confidence", -1);
  changeset::ChangeSet with_record = ai::proposals_changeset({&p}, info, false, Host::get().run_label());
  changeset::Value out;
  bool first = true;
  for (changeset::Item& i : with_record.items) {
    changeset::Value v = write(std::move(i));  // the AI's now, and its record: written as they are
    if (first) out = std::move(v);
    first = false;
  }
  return out;
}

changeset::Value ProgramView::write(changeset::Item item) {
  if (const std::optional<std::string>& record = Host::current().ai_record; record && item.op != "provenance_set" && item.source != changeset::Source::Ai) {
    return write_as_ai(std::move(item), *record);
  }
  // A decompiler op works from a decompile of the function as it is. This view makes it, of the
  // program as it has it, and the item takes it along: nothing else decompiles for it.
  const bool high = item.op.starts_with("high_");
  if (inbox != nullptr) {
    // The application's program: the application makes the change, as part of the run's step.
    (void)live();
    if (auto why = why_read_only()) raise_error("ReadOnly", "the program " + path + " can't be changed: " + *why);
    if (block) {
      // Inside a block the write goes to the block's own view, and is asked of the application
      // with the rest when the block ends.
      if (overlay == nullptr) start_overlay();
      if (high) {
        attach_decompile(item);
        block->decompiled = true;
      }
      before_change();
      auto made = overlay->applier->apply(item);
      if (!made) raise_refused(made.error());
      block->stepped = true;
      if (block->items != nullptr) block->items->items.push_back(std::move(item));
      return std::move(*made);
    }
    for (int attempt = 0;; ++attempt) {
      SharedProgram::Request request;
      if (high) {
        // Of the application's program as it is now: if it has moved on by the time the
        // application takes this up, the decompile is made again.
        follow();
        attach_decompile(item);
        request.basis = program->database();
      }
      request.changes.items.push_back(item);
      request.name = Host::get().run_label();
      request.run = Host::get().run();
      Result<changeset::Value> answer = ask_for(std::move(request));
      if (answer) return std::move(*answer);
      if (answer.error().message != kMovedOn) raise_refused(answer.error());
      if (attempt >= 4) raise_error("Conflict", "the program keeps changing under this edit, which works from a decompile of it: it can be made once the program is still");
    }
  }
  (void)writer();
  if (high) attach_decompile(item);
  before_change();
  // A run's writes are one step of undo, named for the run; a block's are one of its own.
  const bool in_block = block.has_value();
  if (applier == nullptr || (in_block ? !block->stepped : applier_run != Host::get().run())) {
    changeset::ApplyOptions options;
    options.steps = changeset::ApplyOptions::Steps::One;
    options.name = in_block && !block->name.empty() ? block->name : Host::get().run_label();
    options.program_sources = [](const std::string& path) -> listing::ListingModel* { return Host::get().model_of(path); };
    applier.reset();
    applier = std::make_unique<changeset::Applier>(*target, std::move(options));
    applier_run = in_block ? 0 : Host::get().run();
  }
  auto made = applier->apply(item);
  if (!made) raise_refused(made.error());
  if (in_block) {
    block->stepped = true;
    if (block->items != nullptr) block->items->items.push_back(std::move(item));
  }
  return std::move(*made);
}

void ProgramView::start_overlay() {
  // From the application's program as it is now: this is a step of the script's own, with nothing
  // of the view in hand.
  follow();
  if (model == nullptr) raise_error("Error", "the program " + path + " is closed");
  auto store_settings = Host::get().store();
  if (!store_settings) raise(store_settings.error());
  auto made = std::make_unique<Overlay>();
  made->base = program->database();
  const db::Snapshot& commit = made->base->file();
  auto file = db::BufferFile::over(commit, made->base, commit.description() + " (a script's own view)", commit.file_id(), commit.block_size(), commit.free_buffers(),
                                   commit.parameters());
  auto store = db::Store::open(std::move(file), db::store_options(**store_settings));
  if (!store) raise(store.error());
  auto database = db::Database::open(*store);
  if (!database) raise(database.error());
  // The same program, read through the private store from here on.
  program->adopt(std::shared_ptr<const db::Database>(std::move(*database)));
  auto own_editor = edit::Editor::open(*program, {}, db::store_options(**store_settings));
  if (!own_editor) {
    program->adopt(made->base);
    raise(own_editor.error());
  }
  made->editor = std::move(*own_editor);
  made->editor->use_model(model.get());
  made->target = std::make_unique<changeset::Target>(changeset::Target{*made->editor, *program, model.get(), {}, {}, {}, {}, {}});
  changeset::ApplyOptions options;
  options.steps = changeset::ApplyOptions::Steps::One;
  options.name = block && !block->name.empty() ? block->name : Host::get().run_label();
  options.program_sources = [](const std::string& path) -> listing::ListingModel* { return Host::get().model_of(path); };
  made->applier = std::make_unique<changeset::Applier>(*made->target, std::move(options));
  overlay = std::move(made);
}

void ProgramView::begin_block(std::string name, bool dry, std::shared_ptr<changeset::ChangeSet> items) {
  (void)live();
  refuse_in_analysis(dry ? "a dry run" : "a transaction");
  if (block) {
    // Inside another, it is part of it; a dry run inside a transaction would take back what the
    // transaction means to keep.
    if (dry && !block->dry) throw nb::value_error("a dry run can't be inside a transaction");
    ++block->depth;
    return;
  }
  applier.reset();  // what the run wrote before is a step of its own
  // On the application's program a transaction's items are what the application is asked at its end.
  if (items == nullptr && inbox != nullptr) items = std::make_shared<changeset::ChangeSet>();
  block = Block{1, dry, std::move(name), false, std::move(items)};
}

namespace {

/// The decompile a decompiler op's item brought was of the program as it was then: an item kept
/// for later (a dry run's) is kept without it, and gets one of the program it is applied to.
void drop_decompile(changeset::Item& item) {
  std::erase_if(item.fields, [](const changeset::Value::Member& field) { return field.first == "decompiled"; });
}

}  // namespace

void ProgramView::end_block(bool ok) {
  if (!block) return;
  if (--block->depth > 0) return;
  const Block ended = std::move(*block);
  block.reset();
  applier.reset();  // what the run writes next is a step of its own
  if (ended.dry && ended.items != nullptr) {
    for (changeset::Item& item : ended.items->items) drop_decompile(item);
  }
  if (inbox != nullptr) {
    // The application's program: the block's own view goes, and the script's view is the
    // application's again, with what the application changed meanwhile.
    std::shared_ptr<const db::Database> base;
    if (overlay != nullptr && model != nullptr) {
      before_change();
      overlay->applier.reset();
      if (ended.stepped) {
        if (auto undone = overlay->editor->undo(); undone && *undone) model->apply(overlay->editor->changes());
      }
      base = overlay->base;
      overlay.reset();
      program->adopt(base);
    }
    overlay.reset();
    follow();
    if (!ok || ended.dry || !ended.stepped || ended.items == nullptr || ended.items->items.empty()) return;
    // All of it, as one step, or none: a program that has moved on under it refuses.
    SharedProgram::Request request;
    request.changes = *ended.items;
    request.name = !ended.name.empty() ? ended.name : Host::get().run_label();
    request.run = Host::get().run();
    request.atomic = true;
    // A decompile it brings is of the program the block began at, and of no other.
    if (ended.decompiled) request.basis = base;
    Result<changeset::Value> answer = ask_for(std::move(request));
    if (answer) return;
    if (answer.error().message == kMovedOn) {
      raise_error("Conflict", "none of the transaction's changes were made: the program changed while it ran, and its decompiler edits were worked out from the program as it was");
    }
    raise_refused(answer.error(), "none of the transaction's changes were made: ");
  }
  if ((ok && !ended.dry) || !ended.stepped || editor == nullptr || model == nullptr) return;
  // All of it goes back: the block's one step is undone, and can't be redone.
  before_change();
  const bool undone = unwrap(editor->undo());
  if (undone) {
    model_follows();
    editor->discard_undone();
  }
}

void ProgramView::apply(const changeset::ChangeSet& changes) {
  if (block) throw nb::value_error("a ChangeSet is applied outside a transaction or a dry run");
  if (Host::current().ai_record || std::ranges::any_of(changes.items, [](const changeset::Item& item) { return item.op.starts_with("high_"); })) {
    // A decompiler op works from the function as it is when it's applied, which this view
    // decompiles as it comes to each: the set is gone through as a transaction is. So is one an
    // AI's values make (gy.provenance.ai), each item with its record beside it.
    (void)live();
    if (auto why = why_read_only()) raise_error("ReadOnly", "the program " + path + " can't be changed: " + *why);
    begin_block(!changes.label.empty() ? changes.label : Host::get().run_label(), false, nullptr);
    try {
      for (changeset::Item item : changes.items) {
        drop_decompile(item);
        (void)write(std::move(item));
      }
    } catch (...) {
      end_block(false);
      throw;
    }
    end_block(true);
    return;
  }
  if (inbox != nullptr) {
    (void)live();
    if (auto why = why_read_only()) raise_error("ReadOnly", "the program " + path + " can't be changed: " + *why);
    if (changes.items.empty()) return;
    SharedProgram::Request request;
    request.changes = changes;
    request.name = !changes.label.empty() ? changes.label : Host::get().run_label();
    request.run = Host::get().run();
    request.atomic = true;
    (void)ask(std::move(request), "none of the ChangeSet was applied: ");
    return;
  }
  (void)writer();
  before_change();
  applier.reset();
  changeset::ApplyOptions options;
  options.steps = changeset::ApplyOptions::Steps::One;
  options.name = !changes.label.empty() ? changes.label : Host::get().run_label();
  options.program_sources = [](const std::string& path) -> listing::ListingModel* { return Host::get().model_of(path); };
  auto applied = changeset::apply(*target, changes, options);
  if (!applied) raise_refused(applied.error(), "none of the ChangeSet was applied: ");
}

bool ProgramView::shared_state(const char* what) {
  (void)live();
  if (!act) return false;
  SharedProgram::Request request;
  request.kind = SharedProgram::Request::Kind::State;
  const changeset::Value state = ask(std::move(request));
  const changeset::Value* answer = state.find(what);
  return answer != nullptr && answer->as_bool() != nullptr && *answer->as_bool();
}

bool ProgramView::can_undo() { return inbox != nullptr ? shared_state("can_undo") : editor != nullptr && editor->can_undo(); }

bool ProgramView::can_redo() { return inbox != nullptr ? shared_state("can_redo") : editor != nullptr && editor->can_redo(); }

bool ProgramView::undo() {
  (void)live();
  refuse_in_analysis("an undo");
  if (block) throw nb::value_error("undo and redo aren't for inside a transaction or a dry run");
  if (inbox != nullptr) {
    if (!act) return false;
    SharedProgram::Request request;
    request.kind = SharedProgram::Request::Kind::Undo;
    const changeset::Value done = ask(std::move(request));
    return done.as_bool() != nullptr && *done.as_bool();
  }
  if (!can_undo()) return false;
  before_change();
  applier.reset();  // what the run writes next is a step of its own
  const bool done = unwrap(editor->undo());
  if (done) model_follows();
  return done;
}

bool ProgramView::redo() {
  (void)live();
  refuse_in_analysis("a redo");
  if (block) throw nb::value_error("undo and redo aren't for inside a transaction or a dry run");
  if (inbox != nullptr) {
    if (!act) return false;
    SharedProgram::Request request;
    request.kind = SharedProgram::Request::Kind::Redo;
    const changeset::Value done = ask(std::move(request));
    return done.as_bool() != nullptr && *done.as_bool();
  }
  if (!can_redo()) return false;
  before_change();
  applier.reset();
  const bool done = unwrap(editor->redo());
  if (done) model_follows();
  return done;
}

bool ProgramView::modified() {
  if (inbox != nullptr) return model != nullptr && shared_state("modified");
  return editor != nullptr && editor->commits() != saved_commits && editor->changed();
}

bool ProgramView::analyzing() { return inbox != nullptr && model != nullptr && shared_state("analyzing"); }

std::optional<std::filesystem::path> ProgramView::resolve_source(const program::SourceFile& file) {
  std::filesystem::path state = ui_state_file;
  std::optional<project::UserData> ghidra;
  if (ghidra_user_data != nullptr) ghidra = *ghidra_user_data;
  if (project != nullptr && !project->closed()) {
    // A program a script opened: what its project keeps for it, as the window would read it.
    if (const auto entry = project->project->real_file(path)) {
      state = project->project->ui_state_file(*entry);
      if (auto user = project::read_user_data(*project->project, *entry); user && *user) ghidra = std::move(**user);
    }
  }
  const settings::Store& store = *unwrap(Host::get().store());
  const project::SourcePathMaps maps = project::source_path_maps(project::own_source_transforms(state), ghidra, store.get(ui::keys::sources_path_map, scopes.context),
                                                                 store.get(ui::keys::sources_use_existing_path));
  const std::span<const unsigned char> id(reinterpret_cast<const unsigned char*>(file.identifier.data()), file.identifier.size());
  auto resolved = project::resolve_source_file(maps, file.path, file.id_type, id);
  if (!resolved) return std::nullopt;
  return std::filesystem::path(*resolved);
}

void ProgramView::save() {
  (void)live();
  refuse_in_analysis("a save");
  // A block is all or nothing, and what's saved stays.
  if (block) throw nb::value_error("a program is saved outside a transaction or a dry run");
  if (inbox != nullptr) {
    if (auto why = why_read_only()) raise_error("ReadOnly", "the program " + path + " can't be saved: " + *why);
    SharedProgram::Request request;
    request.kind = SharedProgram::Request::Kind::Save;
    (void)ask(std::move(request));
    return;
  }
  if (editor == nullptr) {
    if (auto why = why_read_only()) raise_error("ReadOnly", "the program " + path + " can't be saved: " + *why);
    return;  // nothing was changed: there's nothing to save
  }
  applier.reset();
  db::SaveOptions options;
  if (project != nullptr && !project->closed()) {
    if (const auto file = project->project->real_file(path)) {
      options.backup_dir = project->project->backup_dir(*file);
      if (auto store = Host::get().store()) options.backups_kept = static_cast<int>((*store)->get(db::keys::backups_kept));
    }
  }
  unwrap(editor->save(options));
  saved_commits = editor->commits();
  saved_steps = editor->undo_names().size();
  if (!overwritten.empty() && project != nullptr && !project->closed()) {
    if (const auto file = project->project->real_file(path)) unwrap(edit::append_overwritten(project->project->overwritten_file(*file), overwritten));
    overwritten.clear();
  }
}

void ProgramView::change_language(const std::string& language, const std::string& compiler) {
  (void)live();
  refuse_in_analysis("a language change");
  if (block) throw nb::value_error("a program's language is set outside a transaction or a dry run");
  if (project == nullptr || project->closed() || item_dir.empty()) raise_error("Error", "the program " + path + " has no project open to be saved in");
  // Set Language saves the program: what's in it now is to be kept first, or thrown away.
  if (modified()) raise_error("Error", "the program " + path + " has changes that aren't saved: p.save() them first");
  if (auto why = why_read_only()) raise_error("ReadOnly", "the program " + path + " can't be changed: " + *why);
  const auto file = project->project->real_file(path);
  if (!file) raise_error("NotFound", "no file " + path + " in the project " + project->name);
  auto store = Host::get().store();
  if (!store) raise(store.error());
  auto ghidra = Host::get().ghidra();
  if (!ghidra) raise(ghidra.error());
  importer::SetLanguageRequest request;
  request.item_dir = item_dir;
  request.name = file->name;
  request.language = language;
  request.compiler = compiler;
  request.store = db::store_options(**store);
  request.unpack = db::unpack_options(**store);
  request.save = db::SaveOptions{.backup_dir = project->project->backup_dir(*file), .backups_kept = static_cast<int>((*store)->get(db::keys::backups_kept))};
  // Nothing reads the program while it changes on disk; what reads it is made again after.
  before_change();
  applier.reset();
  target.reset();
  editor.reset();
  ids.reset();
  auto done = importer::set_language((*ghidra)->languages, *(*ghidra)->profile, request);
  // Read again either way: a refusal has written nothing.
  auto database = db::Database::open(item_dir, request.unpack);
  if (!database) raise(database.error());
  auto reopened = program::Program::open(std::move(*database), file->name, (*ghidra)->languages, *(*ghidra)->profile);
  if (!reopened) raise(reopened.error());
  auto config = listing::ListingModel::default_config(**reopened);
  config.guids = &(*ghidra)->guids;
  model.reset();
  retired_.push_back(std::move(program));
  program = std::move(*reopened);
  auto listed = listing::ListingModel::open(*program, std::move(config));
  if (!listed) raise(listed.error());
  model = std::move(*listed);
  saved_commits = 0;
  saved_steps = 0;
  if (!done) raise(done.error());
  for (const std::string& note : done->notes) warn("geryon: " + path + ": " + note);
}

Result<decomp::DecompilerPool*> ProgramView::decompiler() {
  if (model == nullptr) return fail(Errc::Unsupported, "the program " + path + " is closed");
  if (pool != nullptr) return pool.get();
  auto store = Host::get().store();
  if (!store) return std::unexpected(store.error());
  auto ghidra = Host::get().ghidra();
  if (!ghidra) return std::unexpected(ghidra.error());
  if ((*ghidra)->decompiler.empty()) return fail(Errc::NotFound, "the Ghidra install has no decompiler (decompile) for this platform");
  decomp::DecompilerPool::Options options = decomp::pool_options(**store);
  options.binary = (*ghidra)->decompiler;
  options.syntax_tree = true;  // what ties the C's tokens to addresses and variables
  auto opened = decomp::DecompilerPool::open(*model, std::move(options));
  if (!opened) return std::unexpected(opened.error());
  ids = std::make_unique<decomp::Ids>(program->profile());
  pool = std::move(*opened);
  return pool.get();
}

Result<const settings::Store*> ProgramView::settings_store() {
  if (scoped_ != nullptr) return scoped_;
  auto host = Host::get().store();
  if (!host) return std::unexpected(host.error());
  if (inbox != nullptr || project == nullptr || project->closed()) {
    // The application's: its windows read the program's scopes into its store, and said where.
    scoped_ = *host;
    return scoped_;
  }
  const std::filesystem::path sidecar = project->project->locator().sidecar();
  const std::string id = project->marker.string();
  if (project->settings == nullptr) {
    project->settings = (*host)->snapshot();
    decomp::load_project_scope(*project->settings, sidecar, id);
  }
  scopes = decomp::program_scopes(sidecar, id, path);
  (void)scopes.load(*project->settings);
  // A function's own options, which the program keeps, over a sidecar's.
  if (program != nullptr) (void)decomp::load_program_function_options(*project->settings, scopes, *program);
  scoped_ = project->settings.get();
  return scoped_;
}

Result<const decomp::SeenPcode*> ProgramView::seen_pcode() {
  if (model == nullptr) return fail(Errc::Unsupported, "the program " + path + " is closed");
  if (seen == nullptr) {
    auto opened = decomp::SeenPcode::open(*model);
    if (!opened) return std::unexpected(opened.error());
    seen = std::move(*opened);
  }
  return seen.get();
}

const std::vector<program::ProgramTree>& ProgramView::trees() {
  if (!trees_) trees_ = unwrap(program->program_trees());
  return *trees_;
}

const ProgramView::Names& ProgramView::names() {
  if (names_ != nullptr) return *names_;
  const listing::ListingModel& m = live();
  auto names = std::make_unique<Names>();
  const program::SymbolTable& symbols = m.symbols();
  for (const program::Symbol& s : symbols.all()) {
    names->symbols.emplace(symbols.name(s), s.id);
    names->symbol_paths.emplace(symbols.path(s), s.id);
  }
  for (const program::Function& f : m.functions().all()) {
    if (f.symbol == nullptr) continue;
    names->functions.emplace(symbols.name(*f.symbol), f.id);
    names->function_paths.emplace(symbols.path(*f.symbol), f.id);
  }
  names_ = std::move(names);
  return *names_;
}

Result<std::shared_ptr<ProjectHandle>> open_project(const std::filesystem::path& path, bool read_only) {
  auto locator = project::Locator::from_path(path);
  if (!locator) return std::unexpected(locator.error());
  if (!locator->exists()) return fail(Errc::NotFound, "no project at " + path.string());
  auto handle = std::make_shared<ProjectHandle>();
  handle->marker = locator->marker();
  handle->name = locator->name;
  if (read_only) {
    handle->read_only_reason = "it was opened to read";
  } else {
    auto writable = project::Project::open_for_write(*locator);
    if (writable) {
      handle->project = std::move(*writable);
      Host::get().track(handle);
      return handle;
    }
    // Ghidra has it open, or it's someone else's: it can still be read.
    if (writable.error().code != Errc::Locked && writable.error().code != Errc::PermissionDenied) return std::unexpected(writable.error());
    handle->read_only_reason = writable.error().message;
  }
  auto opened = project::Project::open(*locator, {.read_only_reason = handle->read_only_reason});
  if (!opened) return std::unexpected(opened.error());
  handle->project = std::move(*opened);
  Host::get().track(handle);
  return handle;
}

Result<std::vector<std::string>> program_paths(const ProjectHandle& project) {
  if (project.closed()) return fail(Errc::Unsupported, "the project " + project.name + " is closed");
  std::vector<std::string> paths;
  auto walked = project.project->walk([&](std::string_view, const std::vector<project::FileEntry>& files) {
    for (const project::FileEntry& file : files) {
      if (file.item.content_type == "Program") paths.push_back(file.path);
    }
  });
  if (!walked) return std::unexpected(walked.error());
  std::ranges::sort(paths);
  return paths;
}

Result<std::shared_ptr<ProgramView>> open_program(const std::shared_ptr<ProjectHandle>& project, std::string_view path) {
  if (project->closed()) return fail(Errc::Unsupported, "the project " + project->name + " is closed");
  std::string wanted(path);
  if (!wanted.starts_with('/')) wanted.insert(wanted.begin(), '/');
  if (auto it = project->programs.find(wanted); it != project->programs.end()) {
    if (auto view = it->second.lock(); view != nullptr && !view->closed()) return view;
  }
  auto file = project->project->real_file(wanted);
  if (!file) return fail(Errc::NotFound, "no file " + wanted + " in the project " + project->name);
  if (file->item.content_type != "Program") return fail(Errc::InvalidArgument, wanted + " is a " + file->item.content_type + ", not a program");
  auto store = Host::get().store();
  if (!store) return std::unexpected(store.error());
  auto ghidra = Host::get().ghidra();
  if (!ghidra) return std::unexpected(ghidra.error());
  auto database = db::Database::open(file->item.data_dir, db::unpack_options(**store));
  if (!database) return std::unexpected(database.error());
  auto program = program::Program::open(std::move(*database), file->name, (*ghidra)->languages, *(*ghidra)->profile);
  if (!program) return std::unexpected(program.error());
  auto config = listing::ListingModel::default_config(**program);
  config.guids = &(*ghidra)->guids;
  auto model = listing::ListingModel::open(**program, std::move(config));
  if (!model) return std::unexpected(model.error());

  auto view = std::make_shared<ProgramView>();
  view->project = project;
  view->path = wanted;
  view->program = std::move(*program);
  view->model = std::move(*model);
  view->item_dir = file->item.data_dir;
  project->programs[wanted] = view;
  Host::get().track_view(view);  // what a ChangeSet item's `from` may name (Host::model_of)
  return view;
}

}  // namespace geryon::script::detail

namespace geryon::script {

namespace {

/// Past this many changed records waiting, a view is better read anew than brought up to date.
constexpr std::size_t kMostWaiting = 200'000;

}  // namespace

SharedProgram::SharedProgram(Source source) : source_(std::move(source)), inbox_(std::make_shared<detail::Inbox>()) {}

SharedProgram::~SharedProgram() = default;

std::shared_ptr<SharedProgram> SharedProgram::make(Source source) { return std::shared_ptr<SharedProgram>(new SharedProgram(std::move(source))); }

void SharedProgram::changed(std::shared_ptr<const db::Database> snapshot, const db::Changes& changes) {
  if (snapshot == nullptr) return;
  std::lock_guard lock(inbox_->mutex);
  if (changes.everything || inbox_->records + changes.records.size() > kMostWaiting) {
    // Nobody has looked for a long while, or all of it changed: one batch that says so.
    inbox_->batches.clear();
    inbox_->batches.push_back({std::move(snapshot), db::Changes{.everything = true}});
    inbox_->records = 0;
  } else {
    inbox_->records += changes.records.size();
    inbox_->batches.push_back({std::move(snapshot), changes});
  }
  inbox_->waiting.store(true);
  detail::Host::get().schedule_sync();
}

void SharedProgram::close() {
  inbox_->closed.store(true);
  inbox_->waiting.store(true);
  detail::Host::get().schedule_sync();
}

std::shared_ptr<detail::ProgramView> SharedProgram::view() {
  using namespace detail;
  if (view_ != nullptr) return view_;
  if (!failed_.empty()) raise_error("Error", failed_);
  auto made = [&]() -> Result<std::shared_ptr<ProgramView>> {
    auto store = Host::get().store();
    if (!store) return std::unexpected(store.error());
    auto ghidra = Host::get().ghidra();
    if (!ghidra) return std::unexpected(ghidra.error());
    auto database = db::Database::open(source_.item_dir, db::unpack_options(**store));
    if (!database) return std::unexpected(database.error());
    auto program = program::Program::open(std::move(*database), source_.name, (*ghidra)->languages, *(*ghidra)->profile);
    if (!program) return std::unexpected(program.error());
    // What the application has changed and not saved: its view's commit, all of it.
    if (source_.snapshot != nullptr) edit::Editor::follow(**program, source_.snapshot, db::Changes{.everything = true});
    auto config = listing::ListingModel::default_config(**program);
    config.guids = &(*ghidra)->guids;
    auto model = listing::ListingModel::open(**program, std::move(config));
    if (!model) return std::unexpected(model.error());
    auto view = std::make_shared<ProgramView>();
    view->path = source_.path;
    view->program = std::move(*program);
    view->model = std::move(*model);
    view->inbox = inbox_;
    view->act = source_.act;
    view->shared_read_only = source_.read_only_reason;
    view->scopes.context = source_.settings;
    view->ui_state_file = source_.ui_state_file;
    view->ghidra_user_data = source_.ghidra_user_data;
    return view;
  }();
  if (!made) {
    failed_ = "the program " + source_.path + " can't be read: " + made.error().message;
    raise_error("Error", failed_);
  }
  source_.snapshot.reset();
  view_ = std::move(*made);
  Host::get().track_view(view_);
  return view_;
}

}  // namespace geryon::script
