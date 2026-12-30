#include "context_chips.hh"
#include "geryon/edit/editor.hh"
#include "geryon/ui/ai_work.hh"

#include "geryon/ui/answer_blocks.hh"

#include <QDate>
#include <QMetaObject>
#include <QDateTime>
#include <QLocale>
#include <QPointer>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <ctime>
#include <format>
#include <fstream>
#include <future>
#include <random>
#include <set>
#include <ranges>
#include <utility>

#include <nlohmann/json.hpp>

#include "geryon/ai/translate_action.hh"
#include "geryon/ai/triage.hh"
#include "geryon/ai/graph_ai.hh"
#include "geryon/ai/agent.hh"
#include "geryon/analysis/calls.hh"
#include "geryon/ai/brief.hh"
#include "geryon/ai/ai_settings.hh"
#include "geryon/ai/context.hh"
#include "geryon/ai/probe.hh"
#include "geryon/base/json_field.hh"
#include "geryon/ai/prompts.hh"
#include "geryon/analysis/settings.hh"
#include "geryon/base/file.hh"
#include "geryon/base/log.hh"
#include "geryon/changeset/changeset.hh"
#include "geryon/listing/model.hh"
#include "geryon/listing/provenance.hh"
#include "geryon/mcp/client.hh"
#include "geryon/program/data_types.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/type_text.hh"
#include "geryon/program/program.hh"
#include "geryon/program/provenance_records.hh"
#include "geryon/program/symbols.hh"
#include "geryon/project/project.hh"
#include "geryon/ui/ai_facts.hh"
#include "geryon/ui/ai_host.hh"
#include "geryon/ui/main_window.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/project_session.hh"
#include "geryon/ui/workspace.hh"

#ifdef GERYON_SCRIPTING
#include "geryon/script/runtime.hh"
#include "geryon/ui/script_host.hh"
#include "geryon/ui/script_tool_host.hh"
#endif

namespace geryon::ui {

namespace {

using json = nlohmann::json;

std::string new_run_id() {
  std::random_device random;
  std::uniform_int_distribution<std::uint64_t> any;
  return std::format("run-{:016x}", any(random));
}

using ai::utc_now;

QString q(const std::string& s) { return QString::fromStdString(s); }

json item_json(const ReviewRun::Item& i) { return ai::proposal_to_json(i.proposal, i.at.toStdString(), i.entry.toStdString()); }

std::optional<ReviewRun::Item> item_of(const json& j) {
  auto kept = ai::proposal_from_json(j);
  if (!kept) return std::nullopt;
  return ReviewRun::Item{std::move(kept->proposal), q(kept->at), q(kept->entry)};
}

QString proposal_line(const ai::Proposal& p) {
  QString line = QStringLiteral("- **%1** %2: %3 → `%4`").arg(q(p.kind), q(p.where), p.now.empty() ? QStringLiteral("(none)") : QStringLiteral("`%1`").arg(q(p.now)), q(p.proposed));
  if (p.confidence >= 0) line += QStringLiteral(" (%1%)").arg(p.confidence);
  if (!p.reason.empty()) line += QStringLiteral(" — ") + q(p.reason);
  if (const std::string look = ai::caution(p); !look.empty()) line += QStringLiteral(" ⚠ ") + q(look);
  return line;
}

/// What an action's answer is by: what ran and the profile it went to ("Explain · local-vllm").
QString said_by(const AiAnswer& a) {
  const std::string id = a.action.toStdString();
  const ai::ActionSpec* spec = ai::find_action(id);
  if (spec == nullptr) spec = id == "triage" ? &ai::program_triage_action() : ai::find_graph_action(id);
  QStringList said;
  if (spec != nullptr) said << q(spec->title);
  if (!a.profile.isEmpty()) said << a.profile;
  return said.join(QStringLiteral(" · "));
}

/// Unticks what takes a type the program hasn't got, and says which: it waits till it has. A
/// type the proposals define themselves is there by then; what else they do to types isn't followed.
void check_types(ProgramDocument& document, std::vector<ai::Proposal>& proposals) {
  auto editor = document.editor();
  if (!editor) return;
  const auto field = [](const changeset::Item& i, const char* name) {
    const changeset::Value* v = i.get(name);
    return v != nullptr && v->as_text() != nullptr ? *v->as_text() : std::string();
  };
  std::set<std::string> defined;
  bool other = false;
  const auto defines = [&](const changeset::Item& i) {
    if (const std::string path = field(i, "path"); i.op == "type_define") {
      defined.insert(path.substr(path.rfind('/') + 1));
    } else {
      other = other || i.op.starts_with("type_");
    }
  };
  for (const ai::Proposal& p : proposals) {
    std::ranges::for_each(p.before, defines);
    defines(p.item);
  }
  if (other) return;
  for (ai::Proposal& p : proposals) {
    std::string missing;
    if (p.item.op == "high_retype" || p.item.op == "variable_retype") {
      const std::string type = field(p.item, "type");
      if (!type.empty() && !(*editor)->parse_type(type)) missing = type;
    } else if (p.item.op == "signature") {
      const program::Function* f = p.at.valid() ? document.listing().function_at(p.at) : nullptr;
      auto edit = f != nullptr && f->symbol != nullptr ? (*editor)->function_edit(f->symbol->id) : Result<edit::FunctionEdit>(fail(Errc::NotFound, "no function"));
      if (!edit) continue;
      const auto parsed = (*editor)->parse_signature(*edit, field(p.item, "text"));
      // "Can't resolve return type: NoSuchType"
      if (const std::string why = parsed ? std::string() : parsed.error().message; why.starts_with("Can't resolve")) missing = why.substr(why.find(": ") + 2);
    }
    missing = missing.substr(0, missing.find_last_not_of(" *") + 1);
    if (missing.empty() || defined.contains(missing)) continue;
    p.checked = false;
    p.missing_type = missing;
  }
}

/// What waits for a type the program hadn't got, looked at again: whether one is there by now.
bool types_came(ProgramDocument& document, std::vector<ReviewRun>& review) {
  bool came = false;
  for (ReviewRun& run : review) {
    if (run.program != document.path()) continue;
    for (ReviewRun::Item& item : run.items) {
      if (item.proposal.missing_type.empty() || !document.editor()) continue;
      std::vector<ai::Proposal> alone{item.proposal};
      alone.front().missing_type.clear();
      check_types(document, alone);
      if (!alone.front().missing_type.empty()) continue;
      item.proposal.missing_type.clear();
      came = true;
    }
  }
  return came;
}

/// The answer to the message at `asked`, asked again: what came after it folds above the new
/// answer; what didn't answer (a failure, a stop) goes.
void fold_earlier(AiChat& c, std::size_t asked) {
  const auto after = c.entries.begin() + static_cast<std::ptrdiff_t>(asked) + 1;
  const bool answered = std::any_of(after, c.entries.end(), [](const AiChatEntry& e) { return e.kind == AiChatEntry::Kind::Assistant && !e.text.trimmed().isEmpty(); });
  if (!answered) {
    c.entries.erase(after, c.entries.end());
    return;
  }
  for (std::size_t k = asked + 1; k < c.entries.size(); ++k) c.entries[k].earlier = true;
}

/// A scope as a transcript keeps it, and back (none: as the settings say).
std::string scope_name(ChatScope s) {
  switch (s) {
    case ChatScope::Selection: return "selection";
    case ChatScope::Function: return "function";
    case ChatScope::Callees: return "callees";
    case ChatScope::Program: return "program";
  }
  return {};
}

std::optional<ChatScope> scope_named(const std::string& name) {
  for (const ChatScope s : {ChatScope::Selection, ChatScope::Function, ChatScope::Callees, ChatScope::Program}) {
    if (scope_name(s) == name) return s;
  }
  return std::nullopt;
}

constexpr int kMostReferences = 40;  ///< named in a message, of a string, an address or a function's callers

/// The functions `f` calls that have code of their own (no imports, no thunks), in its order.
std::vector<const program::Function*> callees_of(const listing::ListingModel& m, const program::Function& f) {
  constexpr std::size_t kMost = 12;
  std::vector<const program::Function*> out;
  const analysis::calls::ListingReader reader(m);
  for (const analysis::calls::Call& call : analysis::calls::callees(reader, f)) {
    const program::Function* callee = call.callee;
    if (callee == nullptr || callee->external || callee->thunked || callee->entry == f.entry || std::ranges::find(out, callee) != out.end()) continue;
    out.push_back(callee);
    if (out.size() == kMost) break;
  }
  return out;
}


}  // namespace

/// A run under way: what it's of, and what it needs when it's done.
struct AiWork::Running {
  std::weak_ptr<ProgramDocument> document;
  const ai::ActionSpec* action = nullptr;
  std::string target;
  std::string also;  ///< what was typed after the action (`/explain the error path`)
  std::string profile;
  std::shared_ptr<ai::Client> client;
  std::unique_ptr<ai::Prompts> prompts;
  std::shared_ptr<const decomp::DecodedFunction> decompiled;
  std::shared_ptr<ai::ActionRun> run;
  std::uint64_t decompile_ticket = 0;
  settings::Context scope;
  std::optional<ReviewRun::TypeTarget> type;  ///< a type's run's
  json snapshot;                              ///< the type as the context had it, to read the answer against
  std::optional<std::vector<ai::StringToTranslate>> strings;  ///< a translation's: what it asked about
  json history;  ///< the thread's conversation, for an action asked in one
  /// A triage's: the functions whose C goes with it, their decompiles as they come, how many are
  /// still to come, what to cancel; and the overview's counts, which the brief keeps.
  std::vector<std::pair<program::Address, std::shared_ptr<const DecompiledResult>>> code;
  std::size_t waiting = 0;
  std::vector<std::uint64_t> tickets;
  json sources;
};

AiWork::AiWork(Workspace& workspace, AiHost& host) : QObject(&host), workspace_(workspace), host_(host) {
  // An action's answer is a thread: opened as it's added, following it as it comes. (First, so
  // the thread is there for whoever else hears of the answer.)
  connect(this, &AiWork::answer_added, this, &AiWork::open_answer_thread);
  connect(this, &AiWork::answer_changed, this, &AiWork::sync_thread);
  connect(&workspace_.session(), &ProjectSession::opened, this, [this] {
    load();
    adopt_incoming();
  });
  // What an MCP client changed while its program wasn't open.
  connect(&workspace_, &Workspace::document_ready, this, [this] { adopt_incoming(); });
  // A type that something waits for, defined since: it waits no more.
  connect(&workspace_, &Workspace::document_ready, this, [this](const QString& path) {
    for (const auto& d : workspace_.open_documents()) {
      if (d->path() != path) continue;
      const auto look = [this, open = std::weak_ptr(d)] {
        const std::shared_ptr<ProgramDocument> document = open.lock();
        if (document == nullptr || !document->loaded() || !types_came(*document, review_)) return;
        save();
        Q_EMIT review_changed();
      };
      connect(d.get(), &ProgramDocument::edited, this, [this, look] { QTimer::singleShot(0, this, look); });  // not in the middle of an accept
    }
  });
  connect(&workspace_.session(), &ProjectSession::closed, this, [this] {
    live_.clear();
    review_.clear();
    cache_ = ai::AnswerCache{};
    Q_EMIT review_changed();
  });
  load();
  // The threads are read once for all the functions a panel lists, and again once they change.
  connect(this, &AiWork::chat_changed, this, [this] { filed_threads_.reset(); });
  facts_timer_.setSingleShot(true);
  facts_timer_.setInterval(0);
  connect(&facts_timer_, &QTimer::timeout, this, &AiWork::facts_changed);
  connect(this, &AiWork::review_changed, this, &AiWork::note_facts);
  connect(&workspace_.session(), &ProjectSession::opened, this, &AiWork::note_facts);
  connect(&workspace_.session(), &ProjectSession::closed, this, &AiWork::note_facts);
  // What it knows of a function, where the function is shown; nothing while it's off.
  set_ai_facts_source([this](const listing::ListingModel& model, program::Address entry) -> std::optional<FunctionAiFacts> {
    if (!host_.enabled()) return std::nullopt;
    FunctionAiFacts f;
    // Each view and panel reads the program through a model of its own.
    QString path;
    for (const auto& d : workspace_.open_documents()) {
      if (d->loaded() && &d->listing().program() == &model.program()) path = d->path();
    }
    if (!path.isEmpty()) {
      if (const std::optional<FunctionSummary> s = summary_of(path, entry)) {
        f.summary = s->text;
        f.summary_model = s->model;
      }
      f.waiting = static_cast<int>(pending_in(path, entry).size());
      if (!filed_threads_) filed_threads_ = threads();
      f.threads = static_cast<int>(about(*filed_threads_, path, entry).size());
    }
    // Its AI changes as the AI left them, by the records in its body.
    if (const program::Function* fn = model.function_at(entry)) {
      const auto& all = model.provenance_records().all();
      for (const auto& [first, last] : fn->body) {
        for (auto it = all.lower_bound(first); it != all.end() && it->first <= last; ++it) {
          for (const auto& [about, record] : it->second) {
            if (!record.ai) continue;
            const std::optional<program::Provenance> state = listing::recorded_provenance(model, it->first, about);
            if (state == program::Provenance::AiUnreviewed) ++f.unreviewed;
            if (state == program::Provenance::AiReviewed) ++f.reviewed;
          }
        }
      }
    }
    return f;
  });
}

AiWork::PauseHold::~PauseHold() {
  if (on) ai::hold_requests(false);
}

AiWork::~AiWork() {
  set_ai_facts_source({});
  for (auto& [id, running] : running_) {
    if (running->run) running->run->cancel();
  }
  cancel_graphs();
}

AiAnswer* AiWork::find(int id) {
  const auto it = std::ranges::find(answers_, id, &AiAnswer::id);
  return it == answers_.end() ? nullptr : &*it;
}

const AiAnswer* AiWork::answer(int id) const {
  const auto it = std::ranges::find(answers_, id, &AiAnswer::id);
  return it == answers_.end() ? nullptr : &*it;
}

Result<int> AiWork::run(const std::shared_ptr<ProgramDocument>& document, const program::Function& function, const QString& action_id, const QString& target,
                        const QString& thread, const QString& also, const QString& profile) {
  const ai::ActionSpec* action = ai::find_action(action_id.toStdString());
  if (action == nullptr) return fail(Errc::NotFound, "there's no AI action " + action_id.toStdString());
  if (document == nullptr || !document->loaded()) return fail(Errc::InvalidArgument, "the program isn't open");
  if (action->target && target.isEmpty()) return fail(Errc::InvalidArgument, "put the cursor on the variable that points to the structure");
  if (!thread.isEmpty()) {
    const AiChat* in = find_thread(thread);
    if (in == nullptr) return fail(Errc::NotFound, "that thread is gone");
    if (in->read_only) return fail(Errc::InvalidArgument, "this thread is to read: start a new one to ask about it");
    if (in->running || turn_in(thread) != nullptr || !in->asking.isEmpty()) return fail(Errc::Locked, "the thread is answering; stop it first");
    if (!in->program.isEmpty() && in->program != document->path()) return fail(Errc::InvalidArgument, "this thread is about " + in->program.toStdString() + ": start a new one");
  }
  const settings::Store& store = host_.workspace_store();
  auto running = std::make_shared<Running>();
  running->scope = workspace_.session().context();
  running->profile = !profile.isEmpty() ? profile.toStdString() : store.get(ai::keys::actions_profile, running->scope);
  std::shared_ptr<ai::Service> service = host_.service();
  auto client = service->client(ai::Surface::Builtin, running->profile, "built-in");
  if (!client) return std::unexpected(client.error());
  running->client = *client;
  running->document = document;
  running->action = action;
  running->target = target.toStdString();
  running->also = also.trimmed().toStdString();

  AiAnswer a;
  a.id = next_id_++;
  a.action = q(action->id);  // by its id now, though it was asked for by a former one
  const listing::ListingModel& model = document->listing();
  const QString name = function.symbol != nullptr ? q(model.symbols().name(*function.symbol)) : q(program::ghidra_address_string(function.entry));
  a.title = q(action->title) + QLatin1Char(' ') + name + (target.isEmpty() ? QString() : QStringLiteral(": ") + target);
  a.program = document->path();
  a.entry = function.entry;
  if (const ai::Profile* p = service->profile(running->profile)) {
    a.profile = q(p->name);
    a.model = q(p->model);
  }
  a.text = action->answer == ai::ActionSpec::Answer::Text ? QString() : tr("Asking for proposals…");
  const int id = a.id;
  // Asked in a thread: there, after what was said, as the thread's answer now.
  if (AiChat* c = thread.isEmpty() ? nullptr : find_thread(thread)) {
    a.thread = thread;
    running->history = c->history;
    if (again_ && *again_ < c->entries.size()) {
      c->entries[*again_].answer = id;  // asked again: the new answer under it
      c->entries[*again_].by = said_by(a);
    } else {
      AiChatEntry asked;
      asked.kind = AiChatEntry::Kind::User;
      asked.text = also.trimmed().isEmpty() ? q(action->title) : q(action->title) + QStringLiteral(": ") + also.trimmed();
      asked.function = name;
      asked.by = said_by(a);
      asked.answer = id;
      asked.history = static_cast<int>(c->history.size());
      asked.filed << q(function.entry.str());
      c->entries.push_back(std::move(asked));
    }
    progress_[thread] = {QDateTime::currentMSecsSinceEpoch()};
    AiChatEntry said;
    said.kind = AiChatEntry::Kind::Assistant;
    said.answer = id;
    c->entries.push_back(std::move(said));
    if (c->program.isEmpty()) c->program = document->path();
    c->answer = id;
    c->settled = false;
    c->running = true;
    c->time = q(utc_now());
  }
  answers_.push_back(a);
  running_[id] = running;
  Q_EMIT answer_added(id);
  if (!thread.isEmpty()) Q_EMIT chat_changed();

  // Its decompile first: the C goes in the prompt.
  const program::Address entry = function.entry;
  running->decompile_ticket = document->decompile(function, [this, id, entry](std::shared_ptr<const DecompiledResult> result) {
    const auto it = running_.find(id);
    if (it == running_.end()) return;
    std::shared_ptr<Running> r = it->second;
    auto doc = r->document.lock();
    if (doc == nullptr || !doc->loaded()) return finish(id, fail(Errc::Canceled, "the program closed"));
    listing::ListingModel& m = doc->listing();
    const program::Function* f = m.function_at(entry);
    if (f == nullptr) return finish(id, fail(Errc::NotFound, "the function is gone"));
    r->decompiled = result != nullptr ? result->function : nullptr;
    const settings::Store& s = host_.workspace_store();
    std::shared_ptr<ai::Service> svc = host_.service();
    ai::ActionRequest request;
    request.action = r->action;
    request.options = ai::ContextOptions::from(s, r->scope);
    request.context = ai::function_context(m, *f, r->decompiled.get(), request.options);
    if (r->action->target) {
      request.context["target"] = ai::target_context({&m, f, r->decompiled.get(), r->target});
      if (request.context["target"].is_null()) return finish(id, fail(Errc::NotFound, "there's no variable " + r->target + " in the function"));
    }
    // What's known of the endpoint, without asking it now: a probe made earlier, the profile's word.
    if (const ai::Profile* p = svc->profile(r->profile)) {
      request.capabilities = ai::cached_capabilities(p->base_url, p->model).value_or(ai::Capabilities{}).with(p->capabilities);  // the probe's word, else the profile's own
      request.context_window = p->context_window ? *p->context_window : request.capabilities.context_window.value_or(0);
    }
    // Explain and Vulnerabilities as cards, with a profile that keeps to a schema.
    if (const ai::ActionSpec* card = ai::card_action(r->action->id); card != nullptr && request.capabilities.json_schema && s.get(ai::keys::actions_structured, r->scope)) {
      r->action = card;
      request.action = card;
    }
    std::filesystem::path project_prompts;
    if (const project::Project* project = workspace_.session().project(); project != nullptr && s.get(ai::keys::prompts_project, r->scope)) {
      project_prompts = ai::project_prompts_dir(project->locator().sidecar());
    }
    r->prompts = std::make_unique<ai::Prompts>(ai::user_prompts_dir(), project_prompts);
    for (const std::string& problem : r->prompts->problems()) log_warn("ai", "a prompt isn't used: {}", problem);
    request.prompts = r->prompts.get();
    if (r->history.is_array()) request.history = r->history;
    request.also = r->also;
    QPointer<AiWork> self(this);
    const bool text = r->action->answer == ai::ActionSpec::Answer::Text;
    r->run = ai::ActionRun::start(
        r->client, std::move(request),
        [self, id, text](const ai::ChatDelta& d) {
          QMetaObject::invokeMethod(
              self,
              [self, id, text, d] {
                if (self == nullptr) return;
                AiAnswer* a = self->find(id);
                if (a == nullptr) return;
                if (text) a->text += q(d.content);
                a->reasoning += q(d.reasoning);
                if (const auto p = self->progress_.find(a->thread); p != self->progress_.end() && !d.content.empty()) {
                  p->second.wrote(d.content.size(), QDateTime::currentMSecsSinceEpoch());
                }
                Q_EMIT self->answer_changed(id);
              },
              Qt::QueuedConnection);
        },
        [self, id](Result<ai::ActionResult> done, const ai::Usage& spent) {
          QMetaObject::invokeMethod(
              self,
              [self, id, spent, done = std::move(done)]() mutable {
                if (self != nullptr) self->finish(id, std::move(done), spent);
              },
              Qt::QueuedConnection);
        });
  });
  return id;
}

Result<int> AiWork::run_type(const ReviewRun::TypeTarget& target, const ai::TypeSubject& subject, const QString& title, const QString& profile) {
  if (subject.types == nullptr || subject.types->find(subject.id) == nullptr) return fail(Errc::InvalidArgument, "there's no type to ask about");
  const settings::Store& store = host_.workspace_store();
  auto running = std::make_shared<Running>();
  running->scope = workspace_.session().context();
  running->profile = !profile.isEmpty() ? profile.toStdString() : store.get(ai::keys::actions_profile, running->scope);
  std::shared_ptr<ai::Service> service = host_.service();
  auto client = service->client(ai::Surface::Builtin, running->profile, "built-in");
  if (!client) return std::unexpected(client.error());
  running->client = *client;
  running->action = &ai::type_action();
  running->type = target;
  for (const auto& d : workspace_.open_documents()) {
    if (!target.program.isEmpty() && d->path() == target.program) running->document = d;
  }

  // The context now, while the editor's copy is there to read.
  ai::ActionRequest request;
  request.action = running->action;
  request.options = ai::ContextOptions::from(store, running->scope);
  request.context = ai::type_context(subject, request.options);
  running->snapshot = request.context["type"];
  if (const ai::Profile* p = service->profile(running->profile)) {
    request.capabilities = ai::cached_capabilities(p->base_url, p->model).value_or(ai::Capabilities{}).with(p->capabilities);  // the probe's word, else the profile's own
    request.context_window = p->context_window ? *p->context_window : request.capabilities.context_window.value_or(0);
  }
  std::filesystem::path project_prompts;
  if (const project::Project* project = workspace_.session().project(); project != nullptr && store.get(ai::keys::prompts_project, running->scope)) {
    project_prompts = ai::project_prompts_dir(project->locator().sidecar());
  }
  running->prompts = std::make_unique<ai::Prompts>(ai::user_prompts_dir(), project_prompts);
  for (const std::string& problem : running->prompts->problems()) log_warn("ai", "a prompt isn't used: {}", problem);
  request.prompts = running->prompts.get();

  AiAnswer a;
  a.id = next_id_++;
  a.action = q(running->action->id);
  a.title = title;
  a.program = target.program.isEmpty() ? target.archive : target.program;
  if (const ai::Profile* p = service->profile(running->profile)) {
    a.profile = q(p->name);
    a.model = q(p->model);
  }
  a.text = tr("Asking for proposals…");
  answers_.push_back(a);
  const int id = a.id;
  running_[id] = running;
  Q_EMIT answer_added(id);
  QPointer<AiWork> self(this);
  running->run = ai::ActionRun::start(
      running->client, std::move(request),
      [self, id](const ai::ChatDelta& d) {
        QMetaObject::invokeMethod(
            self,
            [self, id, d] {
              if (self == nullptr) return;
              if (AiAnswer* answer = self->find(id)) {
                answer->reasoning += q(d.reasoning);
                Q_EMIT self->answer_changed(id);
              }
            },
            Qt::QueuedConnection);
      },
      [self, id](Result<ai::ActionResult> done, const ai::Usage& spent) {
        QMetaObject::invokeMethod(
            self,
            [self, id, spent, done = std::move(done)]() mutable {
              if (self != nullptr) self->finish(id, std::move(done), spent);
            },
            Qt::QueuedConnection);
      });
  return id;
}

Result<int> AiWork::run_translate(const std::shared_ptr<ProgramDocument>& document, const program::AddressSet& where, const QString& profile) {
  if (document == nullptr || !document->loaded()) return fail(Errc::InvalidArgument, "there's no program to translate in");
  const settings::Store& store = host_.workspace_store();
  auto running = std::make_shared<Running>();
  running->scope = document->settings_context();
  const listing::ListingModel& model = document->listing();
  bool more = false;
  const auto most = static_cast<std::size_t>(std::max<std::int64_t>(1, store.get(ai::keys::translate_max_strings, running->scope)));
  running->strings = ai::strings_to_translate(model, where, most, &more);
  if (running->strings->empty()) return fail(Errc::InvalidArgument, "there are no strings there to translate");
  running->profile = !profile.isEmpty() ? profile.toStdString() : store.get(ai::keys::actions_profile, running->scope);
  std::shared_ptr<ai::Service> service = host_.service();
  auto client = service->client(ai::Surface::Builtin, running->profile, "built-in");
  if (!client) return std::unexpected(client.error());
  running->client = *client;
  running->action = &ai::translate_action();
  running->document = document;

  const std::string language = store.get(ai::keys::translate_language, running->scope);
  ai::ActionRequest request;
  request.action = running->action;
  request.options = ai::ContextOptions::from(store, running->scope);
  request.context = ai::translate_context(model, *running->strings, language);
  if (const ai::Profile* p = service->profile(running->profile)) {
    request.capabilities = ai::cached_capabilities(p->base_url, p->model).value_or(ai::Capabilities{}).with(p->capabilities);  // the probe's word, else the profile's own
    request.context_window = p->context_window ? *p->context_window : request.capabilities.context_window.value_or(0);
  }
  std::filesystem::path project_prompts;
  if (const project::Project* project = workspace_.session().project(); project != nullptr && store.get(ai::keys::prompts_project, running->scope)) {
    project_prompts = ai::project_prompts_dir(project->locator().sidecar());
  }
  running->prompts = std::make_unique<ai::Prompts>(ai::user_prompts_dir(), project_prompts);
  for (const std::string& problem : running->prompts->problems()) log_warn("ai", "a prompt isn't used: {}", problem);
  request.prompts = running->prompts.get();

  AiAnswer a;
  a.id = next_id_++;
  a.action = q(running->action->id);
  const int n = static_cast<int>(running->strings->size());
  a.title = (n == 1 ? tr("Translate a string into %1").arg(q(language)) : tr("Translate %1 strings into %2").arg(n).arg(q(language))) +
            (more ? tr(" (the first %1)").arg(n) : QString());
  a.program = document->path();
  if (const ai::Profile* p = service->profile(running->profile)) {
    a.profile = q(p->name);
    a.model = q(p->model);
  }
  a.text = tr("Asking for translations…");
  answers_.push_back(a);
  const int id = a.id;
  running_[id] = running;
  Q_EMIT answer_added(id);
  QPointer<AiWork> self(this);
  running->run = ai::ActionRun::start(
      running->client, std::move(request),
      [self, id](const ai::ChatDelta& d) {
        QMetaObject::invokeMethod(
            self,
            [self, id, d] {
              if (self == nullptr) return;
              if (AiAnswer* answer = self->find(id)) {
                answer->reasoning += q(d.reasoning);
                Q_EMIT self->answer_changed(id);
              }
            },
            Qt::QueuedConnection);
      },
      [self, id](Result<ai::ActionResult> done, const ai::Usage& spent) {
        QMetaObject::invokeMethod(
            self,
            [self, id, spent, done = std::move(done)]() mutable {
              if (self != nullptr) self->finish(id, std::move(done), spent);
            },
            Qt::QueuedConnection);
      });
  return id;
}

Result<int> AiWork::stage_type(const ReviewRun::TypeTarget& target, const std::vector<ai::Proposal>& proposals) {
  MainWindow* window = workspace_.active_window();
  if (window == nullptr && !workspace_.windows().empty()) window = workspace_.windows().front();
  if (window == nullptr) return fail(Errc::InvalidArgument, "there's no window to stage the proposals in");
  return window->stage_type_proposals(target, proposals);
}

void AiWork::stop(int id) {
  if (stop_graph(id)) return;
  const auto it = running_.find(id);
  if (it == running_.end()) return;
  std::shared_ptr<Running> r = it->second;
  if (r->run) {
    r->run->cancel();  // it ends as canceled, through finish
    return;
  }
  if (auto doc = r->document.lock(); doc != nullptr) {
    if (r->decompile_ticket != 0) doc->cancel_decompile(r->decompile_ticket);
    for (std::uint64_t t : r->tickets) doc->cancel_decompile(t);
  }
  finish(id, fail(Errc::Canceled, "stopped"));
}

void AiWork::finish(int id, Result<ai::ActionResult> result, const ai::Usage& spent) {
  const auto it = running_.find(id);
  if (it == running_.end()) return;
  const std::shared_ptr<Running> r = it->second;
  running_.erase(it);
  AiAnswer* a = find(id);
  if (a == nullptr) return;
  if (!result) {
    a->state = result.error().code == Errc::Canceled ? AiAnswer::State::Stopped : AiAnswer::State::Failed;
    a->error = q(result.error().message);
    // What it cost though it failed: the answer shows it as a finished one's does.
    a->prompt_tokens = spent.prompt_tokens;
    a->completion_tokens = spent.completion_tokens;
    a->cached_tokens = spent.cached_tokens;
    Q_EMIT answer_changed(id);
    return;
  }
  a->model = result->model.empty() ? a->model : q(result->model);
  const std::string run_id = new_run_id();
  a->run = q(run_id);
  keep_transcript(*a, *result);
  // What was asked and answered: its thread's history, so a follow-up there carries it.
  a->history = json::array();
  for (const json& m : result->messages) {
    if (json_field(m, "role", "") != "system") a->history.push_back(m);
  }
  a->history.push_back({{"role", "assistant"}, {"content", result->text}});
  a->prompt_tokens = result->usage.prompt_tokens;
  a->completion_tokens = result->usage.completion_tokens;
  a->cached_tokens = result->usage.cached_tokens;
  for (const std::string& t : result->truncated) a->truncated << q(t);
  if (r->action->answer == ai::ActionSpec::Answer::Text) {
    a->text = q(result->text);
    a->reasoning = q(result->reasoning);
    a->state = AiAnswer::State::Done;
    if (r->action->id == "summarize" || r->action->id == "explain") keep_summary(a->program, a->entry, a->title, a->text, a->model, a->profile, a->run);
    Q_EMIT answer_changed(id);
    return;
  }
  // A card's: its JSON, and as Markdown; not of its shape, its words as they came. A triage's is
  // kept as the program's brief.
  if (r->action->lenient && r->action->answer == ai::ActionSpec::Answer::Json) {
    const bool triage = r->action == &ai::program_triage_action();
    if (!result->answer.is_null()) {
      json card = result->answer;
      if (triage) card["sources"] = r->sources;
      a->card = q(card.dump());
      if (!triage && r->action->id == "explain" && card.contains("summary") && card["summary"].is_string()) {
        keep_summary(a->program, a->entry, a->title, q(card["summary"].get<std::string>()), a->model, a->profile, a->run);
      }
      a->text = q(triage ? ai::brief_markdown(result->answer, a->program.section(QLatin1Char('/'), -1).toStdString()) : ai::card_markdown(r->action->id, result->answer));
      const std::shared_ptr<ProgramDocument> doc = r->document.lock();
      const project::Project* project = workspace_.session().project();
      if (triage && doc != nullptr && doc->loaded() && project != nullptr) {
        ai::Brief brief;
        brief.program = a->program.toStdString();
        brief.written = utc_now();
        brief.profile = a->profile.toStdString();
        brief.model = (result->model.empty() ? a->model.toStdString() : result->model);
        brief.answer = result->answer;
        brief.sources = r->sources;
        brief.names = ai::function_names(doc->listing());
        if (auto kept = ai::keep_brief(project->locator().sidecar(), brief); !kept) log_warn("ai", "the brief of {} isn't kept: {}", brief.program, kept.error().message);
        Q_EMIT brief_changed(a->program);
      }
    } else {
      a->text = q(result->text);
      a->unshaped = true;
    }
    a->reasoning = q(result->reasoning);
    a->state = AiAnswer::State::Done;
    Q_EMIT answer_changed(id);
    return;
  }

  // A type's proposals: to review, or staged in its editor at once.
  if (r->type) {
    const ai::ReadAnswer read = ai::read_type_answer(result->answer, r->snapshot);
    for (const std::string& d : read.dropped) a->dropped << q(d);
    a->proposals = static_cast<int>(read.proposals.size());
    a->state = AiAnswer::State::Done;
    const ai::RunInfo info{run_id, result->model, a->profile.toStdString(), "built-in", utc_now()};
    QStringList lines;
    for (const ai::Proposal& p : read.proposals) lines << proposal_line(p);
    if (read.proposals.empty()) {
      a->text = tr("No proposals.");
    } else if (host_.workspace_store().get(ai::keys::review_enabled, r->scope) && !auto_apply_) {
      ReviewRun run;
      run.id = q(info.run);
      run.title = a->title;
      run.source = tr("AI action · %1 on %2").arg(a->model, a->profile);
      run.program = a->program;
      run.info = info;
      run.type = r->type;
      for (const ai::Proposal& p : read.proposals) run.items.push_back({p, QString(), QString()});
      wait_for_review(std::move(run));
      a->text = (tr("%n proposal(s) for review:", nullptr, static_cast<int>(lines.size()))) + QStringLiteral("\n\n") + lines.join(QLatin1Char('\n'));
    } else {
      // Without review: what the AI may change is staged, the rest held back.
      std::vector<ai::Proposal> allowed;
      QStringList held;
      for (const ai::Proposal& p : read.proposals) (p.checked ? allowed.push_back(p) : void(held << proposal_line(p)));
      auto staged = allowed.empty() ? Result<int>(0) : stage_type(*r->type, allowed);
      if (!staged) {
        a->state = AiAnswer::State::Failed;
        a->error = q(staged.error().message);
        Q_EMIT answer_changed(id);
        return;
      }
      a->text = tr("Staged %n change(s) in the type's editor, to apply there.", nullptr, *staged);
      if (!held.isEmpty()) a->text += QStringLiteral("\n\n") + tr("Not staged, as they'd replace names:") + QStringLiteral("\n\n") + held.join(QLatin1Char('\n'));
    }
    Q_EMIT answer_changed(id);
    return;
  }

  // Translations: applied at once, marked the AI's, unless review is asked for them too.
  if (r->strings) {
    auto doc = r->document.lock();
    if (doc == nullptr || !doc->loaded()) {
      a->state = AiAnswer::State::Failed;
      a->error = tr("the program is gone");
      Q_EMIT answer_changed(id);
      return;
    }
    ai::ReadAnswer read = ai::read_translations(result->answer, *r->strings, &doc->listing());
    for (const std::string& d : read.dropped) a->dropped << q(d);
    a->proposals = static_cast<int>(read.proposals.size());
    a->state = AiAnswer::State::Done;
    const ai::RunInfo info{run_id, result->model, a->profile.toStdString(), "built-in", utc_now()};
    if (read.proposals.empty()) {
      a->text = tr("No translations: the strings need none.");
    } else {
      const bool review = host_.workspace_store().get(ai::keys::review_translations, r->scope);
      auto taken = take(*doc, std::move(read.proposals), info, a->title, tr("AI action · %1 on %2").arg(a->model, a->profile), QString(), r->scope, !review);
      if (!taken) {
        a->state = AiAnswer::State::Failed;
        a->error = q(taken.error().message);
        Q_EMIT answer_changed(id);
        return;
      }
      a->text = taken->text;
      a->applied = taken->applied;
    }
    Q_EMIT answer_changed(id);
    return;
  }

  // Proposals: read for the function as it is now, then to review, or applied.
  auto doc = r->document.lock();
  const program::Function* f = doc != nullptr && doc->loaded() ? doc->listing().function_at(a->entry) : nullptr;
  if (f == nullptr) {
    a->state = AiAnswer::State::Failed;
    a->error = tr("the function, or its program, is gone");
    Q_EMIT answer_changed(id);
    return;
  }
  const settings::Store& store = host_.workspace_store();
  const ai::ActionSubject subject{&doc->listing(), f, r->decompiled.get(), r->target};
  ai::ReadAnswer read = ai::read_answer(*r->action, result->answer, subject, analysis::overwrite_policy(store, r->scope).ai);
  for (const std::string& d : read.dropped) a->dropped << q(d);
  a->proposals = static_cast<int>(read.proposals.size());
  a->state = AiAnswer::State::Done;
  const ai::RunInfo info{run_id, result->model, a->profile.toStdString(), "built-in", utc_now()};
  if (read.proposals.empty()) {
    a->text = tr("No proposals.");
  } else {
    auto taken = take(*doc, std::move(read.proposals), info, a->title, tr("AI action · %1 on %2").arg(a->model, a->profile), q(a->entry.str()), r->scope);
    if (!taken) {
      a->state = AiAnswer::State::Failed;
      a->error = q(taken.error().message);
      Q_EMIT answer_changed(id);
      return;
    }
    a->text = taken->text;
    a->applied = taken->applied;
  }
  Q_EMIT answer_changed(id);
}

Result<AiWork::Taken> AiWork::take(ProgramDocument& document, std::vector<ai::Proposal> proposals, const ai::RunInfo& info, const QString& title, const QString& source,
                                   const QString& entry, const settings::Context& scope, bool apply_now) {
  Taken out;
  QStringList lines;
  const int count = static_cast<int>(proposals.size());
  check_types(document, proposals);
  if (!apply_now && host_.workspace_store().get(ai::keys::review_enabled, scope) && !auto_apply_) {
    ReviewRun run;
    run.id = q(info.run);
    run.title = title;
    run.source = source;
    run.program = document.path();
    run.entry = entry;
    run.info = info;
    const listing::ListingModel& model = document.listing();
    for (ai::Proposal& p : proposals) {
      const QString at = p.at.valid() ? q(p.at.str()) : QString();
      // A run of many functions' changes (a chat's): each shows in its own function's diff.
      QString own;
      if (entry.isEmpty() && p.at.valid()) {
        if (const program::Function* f = model.function_containing(p.at)) own = q(f->entry.str());
      }
      run.items.push_back({std::move(p), at, own});
    }
    for (const ReviewRun::Item& i : run.items) lines << proposal_line(i.proposal);
    out.text = (tr("%n proposal(s) for review:", nullptr, static_cast<int>(count))) + QStringLiteral("\n\n") + lines.join(QLatin1Char('\n'));
    wait_for_review(std::move(run));
    return out;
  }
  // Without review: what the AI row allows applies at once, AI · unreviewed; the rest doesn't.
  std::vector<const ai::Proposal*> allowed;
  QStringList held, waiting;
  for (const ai::Proposal& p : proposals) {
    if (p.checked) allowed.push_back(&p);
    (p.checked ? lines : p.missing_type.empty() ? held : waiting) << proposal_line(p);
  }
  if (!allowed.empty()) {
    if (auto done = apply(document, allowed, info, false, QStringLiteral("AI: ") + title); !done) return std::unexpected(done.error());
    out.applied = true;
  }
  out.text = (tr("Applied %n change(s), AI · unreviewed:", nullptr, static_cast<int>(allowed.size()))) + QStringLiteral("\n\n") +
             lines.join(QLatin1Char('\n'));
  if (!held.isEmpty()) out.text += QStringLiteral("\n\n") + tr("Not applied, as the overwrite policy's AI row protects what they'd replace:") + QStringLiteral("\n\n") + held.join(QLatin1Char('\n'));
  if (!waiting.isEmpty()) out.text += QStringLiteral("\n\n") + tr("Not applied, as the program hasn't got the type they take:") + QStringLiteral("\n\n") + waiting.join(QLatin1Char('\n'));
  return out;
}

void AiWork::keep_transcript(AiAnswer& a, const ai::ActionResult& result) {
  const project::Project* project = workspace_.session().project();
  if (project == nullptr || !host_.workspace_store().get(ai::keys::transcripts, workspace_.session().context())) return;
  const std::filesystem::path file = project->locator().sidecar() / "ai" / "transcripts" / (a.run.toStdString() + ".json");
  json messages = result.messages;
  json answer = {{"role", "assistant"}, {"content", result.text}};
  if (!result.reasoning.empty()) answer["reasoning"] = result.reasoning;
  messages.push_back(std::move(answer));
  const json transcript = {{"run", a.run.toStdString()},
                           {"action", a.action.toStdString()},
                           {"title", a.title.toStdString()},
                           {"program", a.program.toStdString()},
                           {"function", a.entry.str()},
                           {"profile", a.profile.toStdString()},
                           {"model", result.model},
                           {"time", utc_now()},
                           {"messages", std::move(messages)},
                           {"usage", {{"prompt_tokens", result.usage.prompt_tokens}, {"completion_tokens", result.usage.completion_tokens}, {"cached_tokens", result.usage.cached_tokens}}},
                           {"attempts", result.attempts},
                           {"truncated", result.truncated}};
  if (auto r = write_file_atomic(file, transcript.dump(1, ' ', false, json::error_handler_t::replace)); !r) {
    log_warn("ai", "can't keep the transcript: {}", r.error().message);
    return;
  }
  a.transcript = QString::fromStdString(file.string());
}

Result<void> AiWork::apply(ProgramDocument& document, const std::vector<const ai::Proposal*>& proposals, const ai::RunInfo& info, bool reviewed, const QString& label) {
  std::vector<ai::RunProposal> all;
  for (const ai::Proposal* p : proposals) all.push_back({p, &info});
  return apply(document, all, reviewed, label);
}

Result<void> AiWork::apply(ProgramDocument& document, const std::vector<ai::RunProposal>& proposals, bool reviewed, const QString& label) {
  if (auto done = document.apply_changeset(ai::proposals_changeset(proposals, reviewed, label.toStdString())); !done) return done;
  // The structures it defined: their records in the sidecar, by path and universal id.
  const std::filesystem::path file = document.type_records_file();
  if (file.empty()) return {};
  std::string lines;
  for (const auto& [p, run] : proposals) {
    const ai::RunInfo& info = *run;
    std::vector<const changeset::Item*> items{&p->item};
    for (const changeset::Item& b : p->before) items.push_back(&b);
    for (const changeset::Item* given : items) {
      const changeset::Item& item = *given;
      const changeset::Value* path = item.op == "type_define" ? item.get("path") : nullptr;
      if (path == nullptr || path->as_text() == nullptr) continue;
      const program::DataTypeRecord* type = document.listing().types().listed_named(*path->as_text());
      json record = {{"path", *path->as_text()}, {"ai", true}, {"reviewed", reviewed}, {"model", info.model}, {"profile", info.profile},
                     {"client", info.client}, {"run", info.run}, {"time", info.time}, {"reason", p->reason}};
      if (type != nullptr && type->universal_id != 0) record["universal_id"] = type->universal_id;
      lines += record.dump() + "\n";
    }
  }
  if (lines.empty()) return {};
  std::error_code ec;
  std::filesystem::create_directories(file.parent_path(), ec);
  std::ofstream out(file, std::ios::app);
  if (!out || !(out << lines)) log_warn("ai", "can't keep the records of the structures the AI defined: {}", file.string());
  out.close();
  type_records_.erase(file.string());
  Q_EMIT type_records_changed(document.path());
  return {};
}

std::optional<AiWork::TypeRecord> AiWork::type_record(const ProgramDocument& document, std::string_view name) const {
  const std::filesystem::path file = document.type_records_file();
  std::error_code ec;
  if (file.empty() || !std::filesystem::exists(file, ec)) return std::nullopt;
  // Read again only once the file's been written since.
  const auto written = std::filesystem::last_write_time(file, ec);
  TypeRecords& kept = type_records_[file.string()];
  if (kept.records.empty() || kept.written != written) {
    kept.written = written;
    kept.records.clear();
    std::ifstream in(file, std::ios::binary);
    std::string line;
    while (std::getline(in, line)) {
      const json j = json::parse(line, nullptr, false);
      if (!j.is_object() || !j.contains("path") || !j["path"].is_string()) continue;
      const auto text = [&](const char* key) { return j.contains(key) && j[key].is_string() ? j[key].get<std::string>() : std::string(); };
      const auto flag = [&](const char* key) { return j.contains(key) && j[key].is_boolean() && j[key].get<bool>(); };
      kept.records.push_back({text("path"), flag("ai"), flag("reviewed"), text("model"), text("run"), text("time"), text("reason")});
    }
  }
  // The newest of the type's: by its path, or by its name (the path's last part).
  for (auto r = kept.records.rbegin(); r != kept.records.rend(); ++r) {
    const std::string_view path = r->path;
    const std::size_t slash = path.rfind('/');
    if (path == name || (slash != std::string_view::npos && path.substr(slash + 1) == name)) return *r;
  }
  return std::nullopt;
}

Result<void> AiWork::mark_type(ProgramDocument& document, const std::string& path, bool reviewed) {
  const std::filesystem::path file = document.type_records_file();
  if (file.empty()) return fail(Errc::InvalidArgument, "the program's records are kept in a project: open one");
  const std::optional<TypeRecord> was = type_record(document, path);
  if (!was || !was->ai) return fail(Errc::NotFound, "no AI change here");
  json record = {{"path", path}, {"ai", reviewed}, {"reviewed", reviewed}, {"model", was->model}, {"run", was->run}, {"time", utc_now()}, {"marked", true}};
  std::error_code ec;
  std::filesystem::create_directories(file.parent_path(), ec);
  std::ofstream out(file, std::ios::app);
  if (!out || !(out << record.dump() << "\n")) return fail(Errc::Io, "can't keep the type's record: " + file.string());
  out.close();
  type_records_.erase(file.string());  // read again
  Q_EMIT type_records_changed(document.path());
  return {};
}

Result<void> AiWork::keep_answer(int id) {
  const AiAnswer* a = answer(id);
  if (a == nullptr) return fail(Errc::NotFound, "the answer is gone");
  const bool pre = a->comment_at.has_value();
  const std::size_t waiting = review_.size();
  if (auto kept = pre ? propose_pre_comment(id) : propose_plate_comment(id); !kept) return kept;
  AiAnswer* mine = find(id);
  mine->kept = true;
  if (AiChat* c = find_thread(mine->thread)) {
    // Proposed: its card, while it waits; applied (review off): said.
    const bool proposed = review_.size() > waiting;
    AiChatEntry e;
    e.kind = AiChatEntry::Kind::Note;
    e.text = proposed ? (pre ? tr("Proposed as the pre-comment.") : tr("Proposed as the plate comment.")) : (pre ? tr("Kept as the pre-comment.") : tr("Kept as the plate comment."));
    if (proposed) e.changes = review_.back().id;
    c->entries.push_back(std::move(e));
    if (!c->read_only) keep_chat_transcript(*c);
  }
  Q_EMIT chat_changed();
  return {};
}

Result<void> AiWork::propose_plate_comment(int id) {
  const AiAnswer* a = answer(id);
  if (a == nullptr || a->state != AiAnswer::State::Done || a->text.trimmed().isEmpty()) return fail(Errc::InvalidArgument, "there's no answer to keep");
  std::shared_ptr<ProgramDocument> doc;
  for (const auto& d : workspace_.open_documents()) {
    if (d->path() == a->program) doc = d;
  }
  if (doc == nullptr || !doc->loaded()) return fail(Errc::InvalidArgument, "open " + a->program.toStdString() + " to keep the answer as its comment");
  const program::Function* f = doc->listing().function_at(a->entry);
  if (f == nullptr) return fail(Errc::NotFound, "the function is gone");
  return propose_comment(doc, f->entry, "plate", a->text, a->title, a->model, a->profile);
}

Result<void> AiWork::propose_comment(const std::shared_ptr<ProgramDocument>& doc, program::Address at, const std::string& kind, const QString& said, const QString& title,
                                     const QString& model, const QString& profile) {
  if (doc == nullptr || !doc->loaded()) return fail(Errc::InvalidArgument, "the program isn't open");
  const std::string text = said.trimmed().toStdString();
  if (text.empty()) return fail(Errc::InvalidArgument, "there's no answer to keep");
  const listing::ListingModel& m = doc->listing();
  const bool plate = kind == "plate", eol = kind == "eol";
  ai::Proposal p;
  p.item.op = "comment";
  p.item.source = changeset::Source::Ai;
  p.item.fields = {{"address", changeset::Value::text(at.str())}, {"kind", changeset::Value::text(plate ? "PLATE" : eol ? "EOL" : "PRE")}, {"text", changeset::Value::text(text)}};
  p.kind = plate ? "Plate comment" : eol ? "EOL comment" : "Pre-comment";
  p.at = at;
  p.about = program::about_comment(kind);
  p.where = program::ghidra_address_string(at);
  p.now = m.comment_at(at, plate ? 3 : eol ? 0 : 1).value_or("");
  p.proposed = text;
  if (!p.now.empty() && !listing::recorded_provenance(m, at, p.about)) {
    p.checked = false;
    p.warning = "replaces a comment you wrote";
  }
  return propose(doc, std::move(p), title, model, profile);
}

Result<void> AiWork::propose(const std::shared_ptr<ProgramDocument>& doc, ai::Proposal p, const QString& title, const QString& model, const QString& profile) {
  if (doc == nullptr || !doc->loaded()) return fail(Errc::InvalidArgument, "the program isn't open");
  const program::Function* f = doc->listing().function_containing(p.at);
  const QString what = q(p.kind);
  const settings::Context scope = workspace_.session().context();
  const ai::RunInfo info{new_run_id(), model.toStdString(), profile.toStdString(), "built-in", utc_now()};
  if (host_.workspace_store().get(ai::keys::review_enabled, scope) && !auto_apply_) {
    ReviewRun run;
    run.id = q(info.run);
    run.title = tr("%1 from %2").arg(what, title);
    run.source = tr("AI answer · %1 on %2").arg(model, profile);
    run.program = doc->path();
    run.entry = f != nullptr ? q(f->entry.str()) : QString();
    run.info = info;
    const QString at = q(p.at.str());
    run.items.push_back({std::move(p), at, QString()});
    wait_for_review(std::move(run));
    return {};
  }
  return apply(*doc, {&p}, info, false, tr("AI: %1 from %2").arg(what.toLower(), title));
}

Result<void> AiWork::propose_finding(int id, int n, bool bookmark) {
  const AiAnswer* a = answer(id);
  if (a == nullptr || a->card.isEmpty()) return fail(Errc::NotFound, "the answer is gone");
  const json card = json::parse(a->card.toStdString(), nullptr, false);
  const json* findings = card.is_object() && card.contains("findings") && card["findings"].is_array() ? &card["findings"] : nullptr;
  if (findings == nullptr || n < 0 || n >= static_cast<int>(findings->size())) return fail(Errc::NotFound, "that finding is gone");
  const json& f = (*findings)[static_cast<std::size_t>(n)];
  std::shared_ptr<ProgramDocument> doc;
  for (const auto& d : workspace_.open_documents()) {
    if (d->path() == a->program && d->loaded()) doc = d;
  }
  if (doc == nullptr) return fail(Errc::InvalidArgument, "open " + a->program.toStdString() + " to keep the finding");
  // Where: the first line it rests on, else its function.
  program::Address at = a->entry;
  if (const auto lines = f.find("at"); lines != f.end() && lines->is_array() && !lines->empty() && lines->front().is_string()) {
    if (auto parsed = changeset::parse_address(doc->program(), lines->front().get<std::string>())) at = *parsed;
  }
  const std::string title = json_field(f, "title", ""), detail = json_field(f, "detail", "");
  const std::string said = detail.empty() ? title : title + ": " + detail;
  const std::size_t waiting = review_.size();
  Result<void> kept;
  if (bookmark) {
    ai::Proposal p;
    p.item.op = "bookmark";
    p.item.source = changeset::Source::Ai;
    p.item.fields = {{"address", changeset::Value::text(at.str())}, {"type", changeset::Value::text("Note")}, {"category", changeset::Value::text("AI")},
                     {"comment", changeset::Value::text(said)}};
    p.kind = "Bookmark";
    p.at = at;
    p.where = program::ghidra_address_string(at);
    p.proposed = said;
    kept = propose(doc, std::move(p), a->title, a->model, a->profile);
  } else {
    kept = propose_comment(doc, at, "eol", q(said), a->title, a->model, a->profile);
  }
  if (!kept) return kept;
  if (AiChat* c = find_thread(a->thread)) {
    const bool proposed = review_.size() > waiting;
    const QString where = q(program::ghidra_address_string(at));
    AiChatEntry e;
    e.kind = AiChatEntry::Kind::Note;
    e.text = bookmark ? (proposed ? tr("Proposed a bookmark at %1.").arg(where) : tr("Bookmarked %1.").arg(where))
                      : (proposed ? tr("Proposed the comment at %1.").arg(where) : tr("Commented %1.").arg(where));
    if (proposed) e.changes = review_.back().id;
    c->entries.push_back(std::move(e));
    if (!c->read_only) keep_chat_transcript(*c);
  }
  Q_EMIT chat_changed();
  return {};
}

Result<void> AiWork::propose_pre_comment(const std::shared_ptr<ProgramDocument>& document, program::Address at, const QString& text, const QString& title, const QString& model,
                                         const QString& profile) {
  return propose_comment(document, at, "pre", text, title, model, profile);
}

Result<void> AiWork::propose_pre_comment(int id) {
  const AiAnswer* a = answer(id);
  if (a == nullptr || a->state != AiAnswer::State::Done || a->text.trimmed().isEmpty() || !a->comment_at) return fail(Errc::InvalidArgument, "there's no summary to keep");
  std::shared_ptr<ProgramDocument> doc;
  for (const auto& d : workspace_.open_documents()) {
    if (d->path() == a->program) doc = d;
  }
  if (doc == nullptr || !doc->loaded()) return fail(Errc::InvalidArgument, "open " + a->program.toStdString() + " to keep the summary as its comment");
  return propose_comment(doc, *a->comment_at, "pre", a->text, a->title, a->model, a->profile);
}

void AiWork::wait_for_review(ReviewRun run) {
  // What the model isn't sure of is for you to tick: accepting what's ticked never takes a guess.
  const auto sure = host_.workspace_store().get(ai::keys::review_confident, workspace_.session().context());
  for (ReviewRun::Item& i : run.items) {
    if (run.ai && i.proposal.confidence >= 0 && i.proposal.confidence < sure) i.proposal.checked = false;
  }
  review_.push_back(std::move(run));
  save();
  Q_EMIT review_changed();
}

int AiWork::pending() const {
  int n = 0;
  for (const ReviewRun& r : review_) n += static_cast<int>(r.items.size());
  return n;
}

bool AiWork::has_other_runs() const {
  return std::ranges::any_of(review_, [](const ReviewRun& r) { return !r.ai; });
}

Result<QString> AiWork::review_changes(ProgramDocument& document, const changeset::ChangeSet& changes, const QString& title, const QString& source) {
  const settings::Context scope = workspace_.session().context();
  ai::ReadAnswer read = ai::proposals_from_changeset(changes, document.listing(), analysis::overwrite_policy(host_.workspace_store(), scope).ai, true);
  if (read.proposals.empty()) return fail(Errc::NotFound, "nothing to review: none of its changes fit " + document.path().toStdString());
  ReviewRun run;
  run.info = {new_run_id(), {}, {}, changes.origin, utc_now()};
  run.id = q(run.info.run);
  run.title = title;
  run.source = source;
  run.program = document.path();
  run.ai = false;
  const listing::ListingModel& model = document.listing();
  int unticked = 0;
  for (ai::Proposal& p : read.proposals) {
    unticked += p.checked ? 0 : 1;
    const QString at = p.at.valid() ? q(p.at.str()) : QString();
    QString own;
    if (p.at.valid()) {
      if (const program::Function* f = model.function_containing(p.at)) own = q(f->entry.str());
    }
    run.items.push_back({std::move(p), at, own});
  }
  const int count = static_cast<int>(run.items.size());
  const QString id = run.id;
  wait_for_review(std::move(run));
  Q_EMIT review_asked(id);
  QString text = tr("%n change(s) for review", nullptr, static_cast<int>(count));
  if (unticked > 0) text += QStringLiteral(", ") + tr("%1 unticked as they'd replace what the overwrite policy protects").arg(unticked);
  if (!read.dropped.empty()) text += QStringLiteral("; ") + tr("%1 left out").arg(read.dropped.size());
  return text;
}

void AiWork::set_checked(const QString& run, int item, bool checked) {
  for (ReviewRun& r : review_) {
    if (r.id != run || item < 0 || item >= static_cast<int>(r.items.size())) continue;
    r.items[static_cast<std::size_t>(item)].proposal.checked = checked;
    save();
    Q_EMIT review_changed();
  }
}

void AiWork::set_checked(const std::vector<Tick>& ticks) {
  bool changed = false;
  for (const Tick& t : ticks) {
    const auto run = std::ranges::find(review_, t.run, &ReviewRun::id);
    if (run == review_.end() || t.item < 0 || t.item >= static_cast<int>(run->items.size())) continue;
    bool& now = run->items[static_cast<std::size_t>(t.item)].proposal.checked;
    changed = changed || now != t.on;
    now = t.on;
  }
  if (!changed) return;
  save();
  Q_EMIT review_changed();
}

Result<int> AiWork::accept(const QString& run_id, const std::vector<int>& indices) {
  const auto run = std::ranges::find(review_, run_id, &ReviewRun::id);
  if (run == review_.end()) return fail(Errc::NotFound, "that run isn't waiting for review");
  // A type's: staged in its editor, applied with its Apply.
  if (run->type) {
    std::vector<ai::Proposal> chosen;
    std::vector<int> taken;
    for (const int i : indices) {
      if (i < 0 || i >= static_cast<int>(run->items.size()) || std::ranges::find(taken, i) != taken.end()) continue;
      chosen.push_back(run->items[static_cast<std::size_t>(i)].proposal);
      taken.push_back(i);
    }
    if (chosen.empty()) return 0;
    auto staged = stage_type(*run->type, chosen);
    if (!staged) return std::unexpected(staged.error());
    take_out(run_id, taken);
    return *staged;
  }
  auto chosen = choose(*run, indices);
  if (!chosen) return std::unexpected(chosen.error());
  const auto& [doc, proposals, taken, missing] = *chosen;
  if (proposals.empty() && !missing.empty()) return fail(Errc::NotFound, missing + " isn't a type of this program: define it first");
  if (proposals.empty()) return 0;
  if (!run->ai) {
    // Another's: its items as they are, one step, no AI record.
    changeset::ChangeSet set;
    set.label = run->title.toStdString();
    set.origin = run->info.client;
    for (const ai::Proposal& p : proposals) {
      for (const changeset::Item& b : p.before) set.items.push_back(b);
      set.items.push_back(p.item);
    }
    if (auto done = doc->apply_changeset(set); !done) return std::unexpected(done.error());
    take_out(run_id, taken);
    return static_cast<int>(taken.size());
  }
  std::vector<const ai::Proposal*> pointers;
  for (const ai::Proposal& p : proposals) pointers.push_back(&p);
  if (auto done = apply(*doc, pointers, run->info, true, QStringLiteral("AI: ") + run->title); !done) return std::unexpected(done.error());
  take_out(run_id, taken);  // they're applied: they leave the queue
  return static_cast<int>(taken.size());
}

Result<AiWork::Chosen> AiWork::choose(const ReviewRun& run, const std::vector<int>& indices) const {
  Chosen out;
  for (const auto& d : workspace_.open_documents()) {
    if (d->path() == run.program) out.document = d;
  }
  if (out.document == nullptr || !out.document->loaded()) return fail(Errc::InvalidArgument, "open " + run.program.toStdString() + " to apply its proposals");
  for (const int i : indices) {
    if (i < 0 || i >= static_cast<int>(run.items.size()) || std::ranges::find(out.taken, i) != out.taken.end()) continue;
    ai::Proposal p = run.items[static_cast<std::size_t>(i)].proposal;
    const QString& where = run.items[static_cast<std::size_t>(i)].at;
    p.at = {};
    if (!where.isEmpty()) {
      auto at = changeset::parse_address(out.document->program(), where.toStdString());
      if (!at) return std::unexpected(at.error());
      p.at = *at;
    }
    out.proposals.push_back(std::move(p));
    out.taken.push_back(i);
  }
  // What takes a type the program still hasn't got stays where it waits: it would hold the rest.
  if (std::ranges::any_of(out.proposals, [](const ai::Proposal& p) { return !p.missing_type.empty(); })) {
    for (ai::Proposal& p : out.proposals) p.missing_type.clear();
    check_types(*out.document, out.proposals);
    for (std::size_t k = out.proposals.size(); k-- > 0;) {
      if (out.proposals[k].missing_type.empty()) continue;
      out.missing = out.proposals[k].missing_type;
      out.proposals.erase(out.proposals.begin() + static_cast<std::ptrdiff_t>(k));
      out.taken.erase(out.taken.begin() + static_cast<std::ptrdiff_t>(k));
    }
  }
  return out;
}

namespace {

/// Items by their runs, the runs in the order they come.
std::vector<std::pair<QString, std::vector<int>>> by_run(const std::vector<std::pair<QString, int>>& items) {
  std::vector<std::pair<QString, std::vector<int>>> out;
  for (const auto& [run, item] : items) {
    auto at = std::ranges::find(out, run, &std::pair<QString, std::vector<int>>::first);
    if (at == out.end()) at = out.insert(out.end(), {run, {}});
    at->second.push_back(item);
  }
  return out;
}

}  // namespace

Result<int> AiWork::accept(const std::vector<std::pair<QString, int>>& items) {
  // The AI's changes to one program go in together; a type's (staged in its editor), another
  // tool's and another program's as their own runs do.
  struct Part {
    QString run;
    ai::RunInfo info;
    Chosen chosen;
  };
  std::vector<Part> together;
  std::vector<std::pair<QString, std::vector<int>>> alone;
  std::string missing;
  for (auto& [id, indices] : by_run(items)) {
    const auto run = std::ranges::find(review_, id, &ReviewRun::id);
    if (run == review_.end()) return fail(Errc::NotFound, "that run isn't waiting for review");
    if (run->type || !run->ai) {
      alone.emplace_back(id, indices);
      continue;
    }
    auto chosen = choose(*run, indices);
    if (!chosen) return std::unexpected(chosen.error());
    if (!together.empty() && together.front().chosen.document != chosen->document) {
      alone.emplace_back(id, indices);
    } else if (!chosen->proposals.empty()) {
      together.push_back({id, run->info, std::move(*chosen)});
    } else if (!chosen->missing.empty()) {
      missing = chosen->missing;
    }
  }
  int done = 0;
  if (together.size() == 1) {
    alone.insert(alone.begin(), {together.front().run, together.front().chosen.taken});
  } else if (!together.empty()) {
    std::vector<ai::RunProposal> all;
    for (const Part& part : together) {
      for (const ai::Proposal& p : part.chosen.proposals) all.push_back({&p, &part.info});
    }
    if (auto applied = apply(*together.front().chosen.document, all, true, tr("AI: %1 changes").arg(all.size())); !applied) return std::unexpected(applied.error());
    for (const Part& part : together) take_out(part.run, part.chosen.taken);
    done = static_cast<int>(all.size());
  }
  for (const auto& [run, indices] : alone) {
    auto accepted = accept(run, indices);
    if (!accepted) return accepted;
    done += *accepted;
  }
  if (done == 0 && !missing.empty()) return fail(Errc::NotFound, missing + " isn't a type of this program: define it first");
  return done;
}

Result<std::int64_t> AiWork::define_first(const QString& run_id, int index) {
  const auto run = std::ranges::find(review_, run_id, &ReviewRun::id);
  if (run == review_.end() || index < 0 || index >= static_cast<int>(run->items.size())) return fail(Errc::NotFound, "that proposal isn't waiting");
  ai::Proposal& p = run->items[static_cast<std::size_t>(index)].proposal;
  const auto define = std::ranges::find(p.before, std::string("type_define"), &changeset::Item::op);
  if (define == p.before.end()) return fail(Errc::InvalidArgument, "it defines no type first");
  std::shared_ptr<ProgramDocument> doc;
  for (const auto& d : workspace_.open_documents()) {
    if (d->path() == run->program && d->loaded()) doc = d;
  }
  if (doc == nullptr) return fail(Errc::InvalidArgument, "open " + run->program.toStdString() + " to edit it");
  const changeset::Value* path = define->get("path");
  if (path == nullptr || path->as_text() == nullptr) return fail(Errc::InvalidArgument, "the type has no path");
  const std::string name = path->as_text()->substr(path->as_text()->rfind('/') + 1);
  changeset::ChangeSet set;
  set.label = "AI: define " + name;
  set.origin = run->info.client;
  set.items = p.before;
  if (auto done = doc->apply_changeset(set); !done) return std::unexpected(done.error());
  const program::DataTypeRecord* made = doc->listing().types().listed_named(name);
  if (made == nullptr) return fail(Errc::NotFound, "the type " + name + " isn't there after all");
  // Accept now retypes with it as it stands.
  p.before.clear();
  p.reason = (p.reason.empty() ? std::string() : p.reason + " ") + "(" + name + " defined for editing.)";
  save();
  Q_EMIT review_changed();
  return made->id;
}

namespace {

/// The indices that are a run's items, each once, in order.
std::vector<int> items_of(const ReviewRun& run, const std::vector<int>& indices) {
  std::vector<int> out;
  for (const int i : indices) {
    if (i >= 0 && i < static_cast<int>(run.items.size())) out.push_back(i);
  }
  std::ranges::sort(out);
  out.erase(std::ranges::unique(out).begin(), out.end());
  return out;
}

/// The run of that id in `runs`, made there with none of the items of `like` if it isn't.
ReviewRun& run_in(std::vector<ReviewRun>& runs, const ReviewRun& like) {
  if (const auto it = std::ranges::find(runs, like.id, &ReviewRun::id); it != runs.end()) return *it;
  ReviewRun made = like;
  made.items.clear();
  runs.push_back(std::move(made));
  return runs.back();
}

}  // namespace

void AiWork::take_out(const QString& run_id, const std::vector<int>& indices) {
  const auto run = std::ranges::find(review_, run_id, &ReviewRun::id);
  if (run == review_.end()) return;
  const std::vector<int> taken = items_of(*run, indices);
  for (const int i : std::views::reverse(taken)) run->items.erase(run->items.begin() + i);
  if (run->items.empty()) review_.erase(run);
  save();
  Q_EMIT review_changed();
}

void AiWork::reject(const QString& run_id, const std::vector<int>& indices) {
  const auto run = std::ranges::find(review_, run_id, &ReviewRun::id);
  if (run == review_.end()) return;
  if (run->ai) {
    const std::vector<int> taken = items_of(*run, indices);
    if (!taken.empty()) {
      ReviewRun& kept = run_in(rejected_, *run);
      for (const int i : taken) kept.items.push_back(run->items[static_cast<std::size_t>(i)]);
    }
  }
  take_out(run_id, indices);
}

void AiWork::reject(const std::vector<std::pair<QString, int>>& items) {
  for (const auto& [run, indices] : by_run(items)) reject(run, indices);
}

void AiWork::restore(const QString& run_id, const std::vector<int>& indices) {
  const auto kept = std::ranges::find(rejected_, run_id, &ReviewRun::id);
  if (kept == rejected_.end()) return;
  const std::vector<int> back = items_of(*kept, indices);
  if (back.empty()) return;
  ReviewRun& run = run_in(review_, *kept);
  for (const int i : back) run.items.push_back(kept->items[static_cast<std::size_t>(i)]);
  for (const int i : std::views::reverse(back)) kept->items.erase(kept->items.begin() + i);
  if (kept->items.empty()) rejected_.erase(kept);
  save();
  Q_EMIT review_changed();
}

void AiWork::clear_rejected() {
  if (rejected_.empty()) return;
  rejected_.clear();
  save();
  Q_EMIT review_changed();
}

void AiWork::restore_rejected(std::vector<ReviewRun> runs) {
  if (runs.empty()) return;
  for (ReviewRun& since : rejected_) {
    const auto same = std::ranges::find(runs, since.id, &ReviewRun::id);
    if (same == runs.end()) {
      runs.push_back(std::move(since));
    } else {
      same->items.insert(same->items.end(), std::make_move_iterator(since.items.begin()), std::make_move_iterator(since.items.end()));
    }
  }
  rejected_ = std::move(runs);
  save();
  Q_EMIT review_changed();
}

void AiWork::set_auto_apply(bool on) {
  auto_apply_ = on;
  Q_EMIT review_changed();
}

std::vector<AiWork::Pending> AiWork::pending_in(const QString& program, program::Address entry) const {
  std::vector<Pending> out;
  const QString wanted = q(entry.str());
  for (const ReviewRun& r : review_) {
    if (r.program != program) continue;
    for (std::size_t i = 0; i < r.items.size(); ++i) {
      if ((r.items[i].entry.isEmpty() ? r.entry : r.items[i].entry) == wanted) out.push_back({&r, static_cast<int>(i)});
    }
  }
  return out;
}

namespace {

/// A run as the queue's file keeps it.
json run_json(const ReviewRun& r) {
  json items = json::array();
  for (const ReviewRun::Item& i : r.items) items.push_back(item_json(i));
  json run = {{"id", r.id.toStdString()},
              {"title", r.title.toStdString()},
              {"source", r.source.toStdString()},
              {"program", r.program.toStdString()},
              {"entry", r.entry.toStdString()},
              {"ai", r.ai},
              {"info", {{"run", r.info.run}, {"model", r.info.model}, {"profile", r.info.profile}, {"client", r.info.client}, {"time", r.info.time}}},
              {"items", std::move(items)}};
  if (r.type) {
    run["type"] = {{"program", r.type->program.toStdString()}, {"archive", r.type->archive.toStdString()}, {"path", r.type->path},
                   {"universal_id", r.type->universal_id}, {"is_enum", r.type->is_enum}};
  }
  return run;
}

/// A run read back from the queue's file: none where it has no id or no items.
std::optional<ReviewRun> run_of(const json& r) {
  if (!r.is_object()) return std::nullopt;
  ReviewRun run;
  run.id = q(json_field(r, "id", ""));
  run.title = q(json_field(r, "title", ""));
  run.source = q(json_field(r, "source", ""));
  run.program = q(json_field(r, "program", ""));
  run.entry = q(json_field(r, "entry", ""));
  run.ai = json_field(r, "ai", true);
  const json info = json_object(r, "info");
  run.info = {json_field(info, "run", ""), json_field(info, "model", ""), json_field(info, "profile", ""), json_field(info, "client", ""), json_field(info, "time", "")};
  for (const json& i : json_array(r, "items")) {
    if (auto item = item_of(i)) run.items.push_back(std::move(*item));
  }
  if (const json type = json_object(r, "type"); !type.empty()) {
    ReviewRun::TypeTarget t;
    t.program = q(json_field(type, "program", ""));
    t.archive = q(json_field(type, "archive", ""));
    t.path = json_field(type, "path", "");
    t.universal_id = json_field(type, "universal_id", std::int64_t{0});
    t.is_enum = json_field(type, "is_enum", false);
    if (!t.path.empty()) run.type = std::move(t);
  }
  if (run.items.empty() || run.id.isEmpty()) return std::nullopt;
  return run;
}

std::filesystem::path queue_file(Workspace& workspace) {
  const project::Project* project = workspace.session().project();
  if (project == nullptr) return {};
  return project->locator().sidecar() / "ai" / "review.json";
}

}  // namespace

void AiWork::load() {
  if (const project::Project* project = workspace_.session().project()) pinned_ = ai::read_pinned(project->locator().sidecar());
  review_.clear();
  rejected_.clear();
  // The project's batches: one that was running when Geryon closed waits to be resumed.
  batches_.clear();
  batch_jobs_.clear();
  records_.clear();
  if (const project::Project* project = workspace_.session().project()) {
    batches_ = ai::list_batches(project->locator().sidecar());
    records_ = ai::kept_runs(project->locator().sidecar(), ai::utc_days_ago(7));
    for (ai::BatchState& b : batches_) {
      if (b.state == ai::BatchState::State::Running) {
        b.state = ai::BatchState::State::Paused;
        b.why = "Geryon closed while it ran";
      }
    }
  }
  // The graphs' answers: the project's, else this session's alone.
  {
    const project::Project* project = workspace_.session().project();
    const auto limit = static_cast<std::size_t>(std::max<std::int64_t>(1, host_.workspace_store().get(ai::keys::graph_cache_entries, workspace_.session().context())));
    cache_ = ai::AnswerCache(project != nullptr ? ai::answers_file(project->locator().sidecar()) : std::filesystem::path(), limit);
  }
  const std::filesystem::path file = queue_file(workspace_);
  if (!file.empty()) {
    if (auto text = read_text_file(file)) {
      const json j = json::parse(*text, nullptr, false);
      // The queue's file is the user's to damage: what's of the wrong kind is left out.
      for (const auto& [key, runs] : {std::pair{"runs", &review_}, std::pair{"rejected", &rejected_}}) {
        for (const json& r : json_array(j, key)) {
          if (auto run = run_of(r)) runs->push_back(std::move(*run));
        }
      }
    }
  }
  // A batch the command line finished, its proposals not reviewed yet: into the queue now.
  bool adopted = false;
  for (ai::BatchState& b : batches_) {
    if (b.state != ai::BatchState::State::Done || !b.review.empty()) continue;
    ReviewRun run;
    for (const std::string& f : b.functions) {
      const auto d = b.done.find(f);
      if (d == b.done.end()) continue;
      for (const json& i : d->second.items) {
        if (auto item = item_of(i)) run.items.push_back(std::move(*item));
      }
    }
    if (run.items.empty()) continue;
    run.info = {"run-" + b.id.substr(6), b.model, b.profile, "geryon-cli batch", b.time};
    run.id = q(run.info.run);
    run.title = tr("Batch: %1").arg(q(b.title));
    run.source = tr("AI batch · %1 on %2").arg(q(b.model), q(b.profile));
    run.program = q(b.program);
    b.review = run.info.run;
    review_.push_back(std::move(run));
    keep_batch(b);
    adopted = true;
  }
  if (adopted) save();
  Q_EMIT review_changed();
}

void AiWork::save() const {
  const std::filesystem::path file = queue_file(workspace_);
  if (file.empty()) return;
  json runs = json::array();
  for (const ReviewRun& r : review_) runs.push_back(run_json(r));
  json rejected = json::array();
  for (const ReviewRun& r : rejected_) rejected.push_back(run_json(r));
  if (auto r = write_file_atomic(file, json{{"runs", std::move(runs)}, {"rejected", std::move(rejected)}}.dump(1)); !r) {
    log_warn("ai", "can't keep the review queue: {}", r.error().message);
  }
}

// --- Batches ---------------------------------------------------------------------

/// What a batch needs while it runs in this session: its client, its prompts, the functions under way.
struct AiWork::BatchJob {
  std::weak_ptr<ProgramDocument> document;
  std::weak_ptr<ProgramDocument> other;  ///< a batch over pairs': the other program (Triage)
  const ai::ActionSpec* action = nullptr;
  std::shared_ptr<ai::Client> client;
  std::unique_ptr<ai::Prompts> prompts;
  ai::Capabilities capabilities;
  int window = 0;
  int concurrency = 4;  ///< the profile's, where the batch says none
  std::optional<ai::Prices> prices;
  settings::Context scope;
  int answer = 0;  ///< a text action's AI answer
  struct Under {
    std::uint64_t decompile_ticket = 0;
    std::shared_ptr<ai::ActionRun> run;
    std::shared_ptr<const decomp::DecodedFunction> decompiled;
    std::shared_ptr<const decomp::DecodedFunction> other;  ///< the pair's other function's
  };
  std::map<std::string, Under> running;
  std::chrono::steady_clock::time_point started = std::chrono::steady_clock::now();
  std::size_t done_before = 0;  ///< of the batch's functions, when it started
};

ai::BatchState* AiWork::find_batch(const QString& id) {
  const auto it = std::ranges::find(batches_, id.toStdString(), &ai::BatchState::id);
  return it == batches_.end() ? nullptr : &*it;
}

const ai::BatchState* AiWork::batch(const QString& id) const {
  const auto it = std::ranges::find(batches_, id.toStdString(), &ai::BatchState::id);
  return it == batches_.end() ? nullptr : &*it;
}

int AiWork::batch_running(const QString& id) const {
  const auto it = batch_jobs_.find(id);
  return it == batch_jobs_.end() ? 0 : static_cast<int>(it->second->running.size());
}

std::vector<std::string> AiWork::batch_under_way(const QString& id) const {
  std::vector<std::string> out;
  if (const auto it = batch_jobs_.find(id); it != batch_jobs_.end()) {
    for (const auto& [entry, under] : it->second->running) out.push_back(entry);
  }
  return out;
}

std::optional<AiWork::BatchSpeed> AiWork::batch_speed(const QString& id) const {
  const auto it = batch_jobs_.find(id);
  const ai::BatchState* b = batch(id);
  if (it == batch_jobs_.end() || b == nullptr) return std::nullopt;
  BatchSpeed speed;
  speed.done = static_cast<std::int64_t>(b->done.size()) - static_cast<std::int64_t>(it->second->done_before);
  speed.elapsed = std::chrono::duration_cast<std::chrono::seconds>(std::chrono::steady_clock::now() - it->second->started);
  return speed;
}

void AiWork::keep_batch(const ai::BatchState& b) {
  const project::Project* project = workspace_.session().project();
  if (project == nullptr) return;
  if (auto kept = ai::keep_batch(project->locator().sidecar(), b); !kept) log_warn("ai", "the batch {} isn't kept: {}", b.id, kept.error().message);
}

Result<std::shared_ptr<AiWork::BatchJob>> AiWork::batch_job(ai::BatchState& b) {
  const QString id = q(b.id);
  if (const auto it = batch_jobs_.find(id); it != batch_jobs_.end()) return it->second;
  std::shared_ptr<ProgramDocument> document;
  for (const auto& d : workspace_.open_documents()) {
    if (d->path() == q(b.program) && d->loaded()) document = d;
  }
  if (document == nullptr) return fail(Errc::InvalidArgument, "open " + b.program + " to run the batch on it");
  const ai::ActionSpec* action = b.action == ai::triage_action().id ? &ai::triage_action() : ai::find_action(b.action);
  if (action == nullptr) return fail(Errc::NotFound, "there's no AI action " + b.action);
  auto job = std::make_shared<BatchJob>();
  job->document = document;
  job->done_before = b.done.size();
  if (!b.others.empty()) {
    std::shared_ptr<ProgramDocument> other;
    for (const auto& d : workspace_.open_documents()) {
      if (d->path() == q(b.other_program) && d->loaded()) other = d;
    }
    if (other == nullptr) return fail(Errc::InvalidArgument, "open " + b.other_program + " to run the batch on its pairs");
    job->other = other;
  }
  job->action = action;
  job->scope = workspace_.session().context();
  const settings::Store& store = host_.workspace_store();
  std::shared_ptr<ai::Service> service = host_.service();
  auto client = service->client(ai::Surface::Builtin, b.profile, "built-in batch");
  if (!client) return std::unexpected(client.error());
  job->client = *client;
  if (const ai::Profile* p = service->profile(b.profile)) {
    job->capabilities = ai::cached_capabilities(p->base_url, p->model).value_or(ai::Capabilities{}).with(p->capabilities);
    job->window = p->context_window ? *p->context_window : job->capabilities.context_window.value_or(0);
    job->concurrency = p->max_concurrency;
    job->prices = ai::prices_of(*p);
    if (b.model.empty()) b.model = p->model;
  }
  std::filesystem::path project_prompts;
  if (const project::Project* project = workspace_.session().project(); project != nullptr && store.get(ai::keys::prompts_project, job->scope)) {
    project_prompts = ai::project_prompts_dir(project->locator().sidecar());
  }
  job->prompts = std::make_unique<ai::Prompts>(ai::user_prompts_dir(), project_prompts);
  if (action->answer == ai::ActionSpec::Answer::Text) {
    // One answer for the batch, a section a function; what it said before a restart first.
    AiAnswer a;
    a.id = next_id_++;
    a.action = q(action->id);  // a batch kept under a former id has its action's id now
    a.title = q(b.title);
    a.program = q(b.program);
    a.model = q(b.model);
    a.profile = q(b.profile);
    a.run = q(b.id);
    a.reopened = true;  // its report, to read: the batch keeps it
    a.report = true;
    for (const std::string& f : b.functions) {
      if (const auto d = b.done.find(f); d != b.done.end() && !d->second.text.empty()) a.text += q("## " + d->second.name + " (" + f + ")\n\n" + d->second.text + "\n\n");
    }
    answers_.push_back(a);
    job->answer = a.id;
    Q_EMIT answer_added(a.id);
  }
  batch_jobs_[id] = job;
  return job;
}

std::set<std::string> AiWork::answered_in_batches(const QString& program, const QString& action) const {
  std::set<std::string> out;
  for (const ai::BatchState& b : batches_) {
    if (b.program != program.toStdString() || b.action != action.toStdString() || !b.others.empty()) continue;
    for (const auto& [entry, done] : b.done) {
      if (!done.failed) out.insert(entry);
    }
  }
  return out;
}

Result<QString> AiWork::start_batch(const std::shared_ptr<ProgramDocument>& document, const QString& action_id, const std::vector<std::string>& entries, BatchOptions options) {
  const ai::ActionSpec* action = ai::find_action(action_id.toStdString());
  if (action == nullptr) return fail(Errc::NotFound, "there's no AI action " + action_id.toStdString());
  if (action->target) return fail(Errc::InvalidArgument, "the " + action->title + " action is about one variable: it runs on one function at a time");
  if (document == nullptr || !document->loaded()) return fail(Errc::InvalidArgument, "the program isn't open");
  if (entries.empty()) return fail(Errc::InvalidArgument, "no functions were chosen");
  if (workspace_.session().project() == nullptr) return fail(Errc::InvalidArgument, "a batch is kept in its project: open one");
  ai::BatchState b;
  b.id = "batch-" + new_run_id().substr(4);
  b.action = action->id;
  b.title = action->title + " " + std::to_string(entries.size()) + (entries.size() == 1 ? " function" : " functions");
  b.program = document->path().toStdString();
  b.profile = !options.profile.empty() ? options.profile : host_.workspace_store().get(ai::keys::batch_profile, workspace_.session().context());
  b.created = b.time = utc_now();
  b.functions = entries;
  b.max_tokens = options.max_tokens;
  b.max_cost = options.max_cost;
  b.concurrency = options.concurrency;
  batches_.insert(batches_.begin(), b);
  auto job = batch_job(batches_.front());
  if (!job) {
    batches_.erase(batches_.begin());
    return std::unexpected(job.error());
  }
  if ((*job)->prices) batches_.front().cost = 0;
  keep_batch(batches_.front());
  Q_EMIT batch_changed(q(b.id));
  pump(q(b.id));
  return q(b.id);
}

Result<QString> AiWork::start_triage(const std::shared_ptr<ProgramDocument>& a, const std::shared_ptr<ProgramDocument>& b,
                                     const std::vector<std::pair<program::Address, program::Address>>& pairs, BatchOptions options) {
  if (a == nullptr || !a->loaded() || b == nullptr || !b->loaded()) return fail(Errc::InvalidArgument, "both programs are to be open");
  if (pairs.empty()) return fail(Errc::InvalidArgument, "no changed pairs to triage");
  if (workspace_.session().project() == nullptr) return fail(Errc::InvalidArgument, "a batch is kept in its project: open one");
  const ai::ActionSpec& action = ai::triage_action();
  ai::BatchState batch;
  batch.id = "batch-" + new_run_id().substr(4);
  batch.action = action.id;
  batch.title = action.title + ": " + std::to_string(pairs.size()) + (pairs.size() == 1 ? " pair" : " pairs");
  batch.program = a->path().toStdString();
  batch.other_program = b->path().toStdString();
  batch.profile = host_.workspace_store().get(ai::keys::batch_profile, workspace_.session().context());
  batch.created = batch.time = utc_now();
  for (const auto& [x, y] : pairs) {
    if (batch.others.emplace(x.str(), y.str()).second) batch.functions.push_back(x.str());
  }
  batch.max_tokens = options.max_tokens;
  batch.max_cost = options.max_cost;
  batch.concurrency = options.concurrency;
  batches_.insert(batches_.begin(), batch);
  auto job = batch_job(batches_.front());
  if (!job) {
    batches_.erase(batches_.begin());
    return std::unexpected(job.error());
  }
  if ((*job)->prices) batches_.front().cost = 0;
  keep_batch(batches_.front());
  Q_EMIT batch_changed(q(batch.id));
  pump(q(batch.id));
  return q(batch.id);
}

void AiWork::pump(const QString& id) {
  ai::BatchState* b = find_batch(id);
  const auto found = batch_jobs_.find(id);
  if (b == nullptr || found == batch_jobs_.end() || b->state != ai::BatchState::State::Running) return;
  // All AI work paused: this one too, to go on with the rest.
  if (pause_.on) {
    paused_for_all_.insert(id);
    pause_batch(id);
    return;
  }
  std::shared_ptr<BatchJob> job = found->second;
  const int most = std::max(1, b->concurrency > 0 ? b->concurrency : job->concurrency);
  for (const std::string& entry : b->pending()) {
    if (static_cast<int>(job->running.size()) >= most) break;
    if (job->running.contains(entry)) continue;
    if (auto why = b->over_budget()) {
      b->state = ai::BatchState::State::Stopped;
      b->why = *why;
      keep_batch(*b);
      Q_EMIT batch_changed(id);
      break;
    }
    start_batch_function(id, entry);
    b = find_batch(id);  // starting one can finish it at once (a function that's gone)
    if (b == nullptr || b->state != ai::BatchState::State::Running) break;
  }
  b = find_batch(id);
  if (b != nullptr && b->state != ai::BatchState::State::Done && b->pending().empty() && job->running.empty()) complete_batch(id);
}

void AiWork::start_batch_function(const QString& id, const std::string& entry) {
  std::shared_ptr<BatchJob> job = batch_jobs_[id];
  std::shared_ptr<ProgramDocument> document = job->document.lock();
  ai::BatchState* b = find_batch(id);
  const auto gone = [&](const std::string& why) {
    ai::BatchState::Done d;
    d.failed = true;
    d.error = why;
    b->done[entry] = std::move(d);
    keep_batch(*b);
    Q_EMIT batch_changed(id);
  };
  if (document == nullptr || !document->loaded()) {
    b->state = ai::BatchState::State::Stopped;
    b->why = "its program closed";
    keep_batch(*b);
    Q_EMIT batch_changed(id);
    return;
  }
  auto at = changeset::parse_address(document->program(), entry);
  const program::Function* f = at ? document->listing().function_at(*at) : nullptr;
  if (f == nullptr) return gone("the function is gone");
  job->running[entry] = {};
  const program::Address function_entry = f->entry;
  if (const auto other_entry = b->others.find(entry); other_entry != b->others.end()) return start_pair(id, entry, function_entry, other_entry->second);
  job->running[entry].decompile_ticket = document->decompile(*f, [this, id, entry, function_entry](std::shared_ptr<const DecompiledResult> result) {
    const auto it = batch_jobs_.find(id);
    if (it == batch_jobs_.end() || !it->second->running.contains(entry)) return;
    std::shared_ptr<BatchJob> j = it->second;
    std::shared_ptr<ProgramDocument> doc = j->document.lock();
    const program::Function* fn = doc != nullptr && doc->loaded() ? doc->listing().function_at(function_entry) : nullptr;
    if (fn == nullptr) return finish_batch_function(id, entry, fail(Errc::NotFound, "the function is gone"));
    j->running[entry].decompile_ticket = 0;
    j->running[entry].decompiled = result != nullptr ? result->function : nullptr;
    ai::ActionRequest request;
    request.action = j->action;
    request.options = ai::ContextOptions::from(host_.workspace_store(), j->scope);
    request.context = ai::function_context(doc->listing(), *fn, j->running[entry].decompiled.get(), request.options);
    request.capabilities = j->capabilities;
    request.context_window = j->window;
    request.prompts = j->prompts.get();
    QPointer<AiWork> self(this);
    j->running[entry].run = ai::ActionRun::start(j->client, std::move(request), {}, [self, id, entry](Result<ai::ActionResult> done, const ai::Usage& spent) {
      QMetaObject::invokeMethod(
          self,
          [self, id, entry, spent, done = std::move(done)]() mutable {
            if (self != nullptr) self->finish_batch_function(id, entry, std::move(done), spent);
          },
          Qt::QueuedConnection);
    });
  });
}

void AiWork::start_pair(const QString& id, const std::string& entry, program::Address function_entry, const std::string& other_entry) {
  std::shared_ptr<BatchJob> job = batch_jobs_[id];
  std::shared_ptr<ProgramDocument> document = job->document.lock();
  std::shared_ptr<ProgramDocument> other = job->other.lock();
  if (other == nullptr || !other->loaded()) return finish_batch_function(id, entry, fail(Errc::InvalidArgument, "the other program closed"));
  auto at = changeset::parse_address(other->program(), other_entry);
  const program::Function* g = at ? other->listing().function_at(*at) : nullptr;
  if (g == nullptr) return finish_batch_function(id, entry, fail(Errc::NotFound, "the pair's other function is gone"));
  const program::Address theirs = g->entry;
  // Both decompiled, one after the other; then the pair's context and the ask.
  const auto ask = [this, id, entry, function_entry, theirs]() {
    const auto it = batch_jobs_.find(id);
    if (it == batch_jobs_.end() || !it->second->running.contains(entry)) return;
    std::shared_ptr<BatchJob> j = it->second;
    std::shared_ptr<ProgramDocument> da = j->document.lock();
    std::shared_ptr<ProgramDocument> db = j->other.lock();
    const program::Function* fa = da != nullptr && da->loaded() ? da->listing().function_at(function_entry) : nullptr;
    const program::Function* fb = db != nullptr && db->loaded() ? db->listing().function_at(theirs) : nullptr;
    if (fa == nullptr || fb == nullptr) return finish_batch_function(id, entry, fail(Errc::NotFound, "a function of the pair is gone"));
    BatchJob::Under& under = j->running[entry];
    auto context = ai::pair_context(da->listing(), *fa, under.decompiled.get(), db->listing(), *fb, under.other.get(),
                                    ai::GraphContextOptions::from(host_.workspace_store(), j->scope));
    if (!context) return finish_batch_function(id, entry, std::unexpected(context.error()));
    ai::ActionRequest request;
    request.action = j->action;
    request.options = ai::ContextOptions::from(host_.workspace_store(), j->scope);
    request.context = std::move(*context);
    request.capabilities = j->capabilities;
    request.context_window = j->window;
    request.prompts = j->prompts.get();
    request.stream = false;
    QPointer<AiWork> self(this);
    under.run = ai::ActionRun::start(j->client, std::move(request), {}, [self, id, entry](Result<ai::ActionResult> done, const ai::Usage& spent) {
      QMetaObject::invokeMethod(
          self,
          [self, id, entry, spent, done = std::move(done)]() mutable {
            if (self != nullptr) self->finish_batch_function(id, entry, std::move(done), spent);
          },
          Qt::QueuedConnection);
    });
  };
  const program::Function* fa = document->listing().function_at(function_entry);
  job->running[entry].decompile_ticket = document->decompile(*fa, [this, id, entry, theirs, ask](std::shared_ptr<const DecompiledResult> result) {
    const auto it = batch_jobs_.find(id);
    if (it == batch_jobs_.end() || !it->second->running.contains(entry)) return;
    std::shared_ptr<BatchJob> j = it->second;
    j->running[entry].decompiled = result != nullptr ? result->function : nullptr;
    std::shared_ptr<ProgramDocument> db = j->other.lock();
    const program::Function* fb = db != nullptr && db->loaded() ? db->listing().function_at(theirs) : nullptr;
    if (fb == nullptr) return finish_batch_function(id, entry, fail(Errc::NotFound, "the pair's other function is gone"));
    j->running[entry].decompile_ticket = db->decompile(*fb, [this, id, entry, ask](std::shared_ptr<const DecompiledResult> theirs_done) {
      const auto found = batch_jobs_.find(id);
      if (found == batch_jobs_.end() || !found->second->running.contains(entry)) return;
      found->second->running[entry].decompile_ticket = 0;
      found->second->running[entry].other = theirs_done != nullptr ? theirs_done->function : nullptr;
      ask();
    });
  });
}

void AiWork::finish_batch_function(const QString& id, const std::string& entry, Result<ai::ActionResult> result, const ai::Usage& spent) {
  const auto found = batch_jobs_.find(id);
  ai::BatchState* b = find_batch(id);
  if (found == batch_jobs_.end() || b == nullptr) return;
  std::shared_ptr<BatchJob> job = found->second;
  const auto under = job->running.find(entry);
  if (under == job->running.end()) return;
  std::shared_ptr<const decomp::DecodedFunction> decompiled = under->second.decompiled;
  job->running.erase(under);
  std::shared_ptr<ProgramDocument> document = job->document.lock();
  // What it spent counts though it failed or was stopped: the budget is what the endpoint billed.
  b->usage.prompt_tokens += spent.prompt_tokens;
  b->usage.completion_tokens += spent.completion_tokens;
  b->usage.cached_tokens += spent.cached_tokens;
  if (job->prices) b->cost = std::max(0.0, b->cost) + ai::cost_of(spent, *job->prices);
  // Stopped: it stays to do.
  if (!result && result.error().code == Errc::Canceled) {
    Q_EMIT batch_changed(id);
    if (b->pending().empty() || job->running.empty()) pump(id);
    return;
  }
  ai::BatchState::Done d;
  const program::Function* f = nullptr;
  if (document != nullptr && document->loaded()) {
    if (auto at = changeset::parse_address(document->program(), entry)) f = document->listing().function_at(*at);
  }
  if (f != nullptr) d.name = f->symbol != nullptr ? document->listing().symbols().name(*f->symbol) : program::ghidra_address_string(f->entry);
  d.usage = spent;
  if (!result) {
    d.failed = true;
    d.error = result.error().message;
  } else {
    if (!result->model.empty()) b->model = result->model;
    if (job->action->answer == ai::ActionSpec::Answer::Text) {
      d.text = result->text;
      if (f != nullptr && (job->action->id == "summarize" || job->action->id == "explain")) {
        keep_summary(q(b->program), f->entry, q(d.name), q(result->text), q(b->model), q(b->profile), q(b->id));
      }
      if (AiAnswer* a = find(job->answer)) {
        a->text += q("## " + d.name + " (" + entry + ")\n\n" + result->text + "\n\n");
        a->prompt_tokens = b->usage.prompt_tokens;
        a->completion_tokens = b->usage.completion_tokens;
        a->cached_tokens = b->usage.cached_tokens;
        Q_EMIT answer_changed(a->id);
      }
    } else if (job->action->answer == ai::ActionSpec::Answer::Json) {
      // Triage's: the answer checked, kept as JSON.
      if (auto read = ai::triage_answer(result->answer)) {
        d.text = ai::triage_json(*read).dump();
      } else {
        d.failed = true;
        d.error = read.error().message;
      }
    } else if (f == nullptr) {
      d.failed = true;
      d.error = "the function is gone";
    } else {
      const ai::ActionSubject subject{&document->listing(), f, decompiled.get(), {}};
      ai::ReadAnswer read = ai::read_answer(*job->action, result->answer, subject, analysis::overwrite_policy(host_.workspace_store(), job->scope).ai);
      check_types(*document, read.proposals);
      for (ai::Proposal& p : read.proposals) {
        const QString at = p.at.valid() ? q(p.at.str()) : QString();
        d.items.push_back(item_json({std::move(p), at, q(entry)}));
      }
      d.dropped = std::move(read.dropped);
    }
  }
  b->done[entry] = std::move(d);
  b->time = utc_now();
  // Its last function done, it's done, whatever it has spent.
  if (b->pending().empty() && job->running.empty()) return complete_batch(id);
  if (auto why = b->over_budget(); why && b->state == ai::BatchState::State::Running) {
    b->state = ai::BatchState::State::Stopped;
    b->why = *why;
  }
  keep_batch(*b);
  Q_EMIT batch_changed(id);
  pump(id);
}

void AiWork::complete_batch(const QString& id) {
  ai::BatchState* b = find_batch(id);
  if (b == nullptr) return;
  b->state = ai::BatchState::State::Done;
  b->time = utc_now();
  const auto found = batch_jobs_.find(id);
  std::shared_ptr<BatchJob> job = found != batch_jobs_.end() ? found->second : nullptr;
  // Its proposals, one run for the batch, each in its own function's diff.
  std::vector<ReviewRun::Item> items;
  for (const std::string& f : b->functions) {
    const auto d = b->done.find(f);
    if (d == b->done.end()) continue;
    for (const json& i : d->second.items) {
      if (auto item = item_of(i)) items.push_back(std::move(*item));
    }
  }
  std::shared_ptr<ProgramDocument> document;
  for (const auto& doc : workspace_.open_documents()) {
    if (doc->path() == q(b->program) && doc->loaded()) document = doc;
  }
  QString said = tr("%1: %2 of %3 done").arg(q(b->title)).arg(static_cast<int>(b->done.size()) - b->failed()).arg(b->functions.size());
  if (!items.empty() && b->review.empty()) {
    const ai::RunInfo info{"run-" + b->id.substr(6), b->model, b->profile, "built-in batch", utc_now()};
    const settings::Context scope = workspace_.session().context();
    if (host_.workspace_store().get(ai::keys::review_enabled, scope) && !auto_apply_) {
      ReviewRun run;
      run.id = q(info.run);
      run.title = tr("Batch: %1").arg(q(b->title));
      run.source = tr("AI batch · %1 on %2").arg(q(b->model), q(b->profile));
      run.program = q(b->program);
      run.info = info;
      run.items = std::move(items);
      const int count = static_cast<int>(run.items.size());
      b->review = info.run;
      wait_for_review(std::move(run));
      said += tr(", %n proposal(s) for review", nullptr, count);
    } else if (document != nullptr) {
      std::vector<ai::Proposal> chosen;
      for (ReviewRun::Item& item : items) {
        if (!item.proposal.checked) continue;
        if (!item.at.isEmpty()) {
          auto at = changeset::parse_address(document->program(), item.at.toStdString());
          if (!at) continue;
          item.proposal.at = *at;
        }
        chosen.push_back(std::move(item.proposal));
      }
      std::vector<const ai::Proposal*> pointers;
      for (const ai::Proposal& p : chosen) pointers.push_back(&p);
      if (!pointers.empty()) {
        if (auto done = apply(*document, pointers, info, false, tr("AI batch: %1").arg(q(b->title))); done) {
          b->review = info.run;
          said += tr(", %n change(s) applied, AI · unreviewed", nullptr, static_cast<int>(pointers.size()));
        } else {
          said += tr(", its changes weren't applied: %1").arg(q(done.error().message));
        }
      }
    }
  }
  if (job != nullptr) {
    if (AiAnswer* a = find(job->answer)) {
      a->state = AiAnswer::State::Done;
      Q_EMIT answer_changed(a->id);
    }
    batch_jobs_.erase(id);
  }
  keep_batch(*b);
  Q_EMIT message(said);
  Q_EMIT batch_changed(id);
}

void AiWork::pause_batch(const QString& id) {
  ai::BatchState* b = find_batch(id);
  if (b == nullptr || b->state != ai::BatchState::State::Running) return;
  b->state = ai::BatchState::State::Paused;
  b->why = "paused";
  keep_batch(*b);
  Q_EMIT batch_changed(id);
}

void AiWork::set_all_paused(bool paused) {
  if (paused == pause_.on) return;
  pause_.on = paused;
  ai::hold_requests(paused);
  if (paused) {
    std::vector<QString> running;
    for (const ai::BatchState& b : batches_) {
      if (b.state == ai::BatchState::State::Running) running.push_back(q(b.id));
    }
    for (const QString& id : running) {
      paused_for_all_.insert(id);
      pause_batch(id);
    }
    // Each thread a turn is under way in says so.
    std::vector<QString> going = answering();
    for (const AgentTurn& t : agent_turns()) going.push_back(t.chat);
    for (const QString& id : going) {
      if (AiChat* c = find_thread(id)) note_in(*c, tr("All AI work is paused: this goes on when it's resumed."));
    }
  } else {
    const std::set<QString> paused_ones = std::exchange(paused_for_all_, {});
    for (const QString& id : paused_ones) {
      const ai::BatchState* b = find_batch(id);
      if (b == nullptr || b->state != ai::BatchState::State::Paused) continue;
      if (auto resumed = resume_batch(id); !resumed) log_warn("ai", "batch {} didn't go on: {}", id.toStdString(), resumed.error().message);
    }
  }
  Q_EMIT all_paused_changed();
  Q_EMIT chat_changed();
}

Result<void> AiWork::resume_batch(const QString& id) {
  ai::BatchState* b = find_batch(id);
  if (b == nullptr) return fail(Errc::NotFound, "there's no batch " + id.toStdString());
  if (b->state == ai::BatchState::State::Done) return fail(Errc::InvalidArgument, "the batch is done");
  if (b->over_budget()) {
    const std::string spent = b->max_cost > 0 && b->cost >= b->max_cost ? ai::cost_text(b->cost) : QLocale().toString(static_cast<qlonglong>(b->usage.prompt_tokens) + b->usage.completion_tokens).toStdString() + " tokens";
    return fail(Errc::InvalidArgument, "it has spent " + spent + " already: allow more than that");
  }
  auto job = batch_job(*b);
  if (!job) return std::unexpected(job.error());
  b->state = ai::BatchState::State::Running;
  b->why.clear();
  keep_batch(*b);
  Q_EMIT batch_changed(id);
  pump(id);
  return {};
}

Result<void> AiWork::raise_batch_budget(const QString& id, std::int64_t max_tokens, double max_cost) {
  ai::BatchState* b = find_batch(id);
  if (b == nullptr) return fail(Errc::NotFound, "there's no batch " + id.toStdString());
  const auto [tokens, cost] = std::pair(b->max_tokens, b->max_cost);
  b->max_tokens = max_tokens;
  b->max_cost = max_cost;
  if (auto resumed = resume_batch(id); !resumed) {
    b->max_tokens = tokens;
    b->max_cost = cost;
    return resumed;
  }
  return {};
}

void AiWork::stop_batch(const QString& id) {
  ai::BatchState* b = find_batch(id);
  if (b == nullptr || b->state == ai::BatchState::State::Done) return;
  b->state = ai::BatchState::State::Stopped;
  b->why = "stopped";
  b->time = utc_now();
  if (const auto found = batch_jobs_.find(id); found != batch_jobs_.end()) {
    std::shared_ptr<BatchJob> job = found->second;
    std::shared_ptr<ProgramDocument> document = job->document.lock();
    for (auto& [entry, under] : job->running) {
      if (under.run) under.run->cancel();
      if (under.decompile_ticket != 0 && document != nullptr) document->cancel_decompile(under.decompile_ticket);
    }
    // A decompile canceled says nothing more: what was under way stays to do.
    std::erase_if(job->running, [](const auto& u) { return u.second.run == nullptr; });
  }
  keep_batch(*b);
  Q_EMIT batch_changed(id);
}

Result<void> AiWork::finish_batch(const QString& id) {
  ai::BatchState* b = find_batch(id);
  if (b == nullptr) return fail(Errc::NotFound, "there's no batch " + id.toStdString());
  if (b->state == ai::BatchState::State::Done) return {};
  stop_batch(id);
  if (const auto found = batch_jobs_.find(id); found != batch_jobs_.end()) found->second->running.clear();
  complete_batch(id);
  return {};
}

// --- The chat ----------------------------------------------------------

namespace {

/// A chat without tools: nothing open, or no Python.
class NoTools final : public ai::ToolHost {
 public:
  Result<json> tools() override { return json::array(); }
  Result<void> begin(const std::string&, const std::string&, bool) override { return {}; }
  Result<json> call(const std::string&, const std::string& name, const json&) override { return json{{"error", "there's no tool " + name}}; }
  Result<std::string> end(const std::string&) override { return std::string(); }
};


/// The chat's tools and one of its own, report_finding: a finding told while the turn goes on,
/// which the conversation shows at once with its lines lit in the code. It changes nothing.
class WithFindings final : public ai::ToolHost {
 public:
  explicit WithFindings(std::shared_ptr<ai::ToolHost> inner) : inner_(std::move(inner)) {}
  Result<json> tools() override {
    auto list = inner_->tools();
    if (!list) return list;
    json out = list->is_array() ? *list : json::array();
    out.push_back(json{{"name", "report_finding"},
                       {"description",
                        "Tell the user a finding as soon as you have it, while you work on: something worth their attention, such as "
                        "an unchecked length, an unsafe copy or what a function is for. They see it at once, its lines lit in the code. "
                        "Say it in your answer too."},
                       {"parameters",
                        {{"type", "object"},
                         {"properties",
                          {{"title", {{"type", "string"}, {"description", "a few words, such as 'an unchecked length'"}}},
                           {"finding", {{"type", "string"}, {"description", "one or two sentences; names in backticks"}}},
                           {"function", {{"type", "string"}, {"description", "the function it's in: its name or entry"}}},
                           {"addresses", {{"type", "array"}, {"items", {{"type", "string"}}}, {"description", "the addresses of the C lines it rests on"}}}}},
                         {"required", json::array({"title", "finding"})}}},
                       {"writes", false}});
    return out;
  }
  Result<void> begin(const std::string& session, const std::string& label, bool writes) override { return inner_->begin(session, label, writes); }
  Result<json> call(const std::string& session, const std::string& name, const json& arguments) override {
    if (name == "report_finding") return json{{"result", "noted: the user sees it now"}};
    return inner_->call(session, name, arguments);
  }
  Result<std::string> end(const std::string& session) override { return inner_->end(session); }
  void cancel() override { inner_->cancel(); }
  void interrupt() override { inner_->interrupt(); }

 private:
  std::shared_ptr<ai::ToolHost> inner_;
};

/// A tool's result kept with its call, at most: what its card can show.
constexpr qsizetype kMostResult = 16 * 1024;

QString shortened(QString text, int most) {
  text = text.simplified();
  return text.size() > most ? text.left(most - 1) + QStringLiteral("…") : text;
}

}  // namespace

/// The chat's turn under way.
struct AiWork::ChatTurn {
  std::vector<ContextItem> items;  ///< what the thread's + added, as it was when it was sent
  ai::FunctionForm form = ai::FunctionForm::Both;  ///< the cursor's function's
  int serial = 0;
  std::weak_ptr<ProgramDocument> document;
  bool had_document = false;
  std::vector<Mention> mentions;  ///< what the message mentions with @
  bool callees = false;   ///< its scope takes in the chip's function's callees
  bool overview = false;  ///< and the program's overview
  std::map<std::int64_t, std::shared_ptr<const DecompiledResult>> mentioned_c;  ///< the mentioned functions' C, by entry offset
  int mentions_decompiling = 0;
  std::shared_ptr<ai::Client> client;
  std::string profile;
  settings::Context scope;
  bool agent = false;
  bool waiting_for_agent = false;  ///< another agent turn on its program goes first
  QString program;                 ///< its thread's
  std::string text;  ///< what the user said
  std::string along;  ///< what the app tells the model with it
  std::optional<program::Address> entry;  ///< the function whose context goes with it
  program::AddressSet selection;          ///< the addresses whose listing goes with it
  std::shared_ptr<const decomp::DecodedFunction> decompiled;
  bool decompiling = false;
  std::uint64_t decompile_ticket = 0;
  /// The selection as blocks of a function's graph: their disassembly and C go, once
  /// that function's decompiled.
  std::optional<AiBlocks> blocks;
  std::shared_ptr<const decomp::DecodedFunction> blocks_decompiled;
  bool blocks_decompiling = false;
  std::uint64_t blocks_ticket = 0;
  bool waiting_for_python = false;
  std::shared_ptr<ai::AgentRun> run;
  std::vector<std::string> steers;  ///< steers sent before its run began, for it once it does
  int calls = 0;       ///< the tool calls it has made
  std::string run_id;  ///< the tool session's, and the records' of what it changes
  QString chat;        ///< its thread's id
  json system;         ///< the system prompt it was sent
  std::chrono::steady_clock::time_point began = std::chrono::steady_clock::now();
  std::string began_at = ai::utc_now();
  std::size_t from = 0;  ///< its entries, from what the user said
  ai::Usage spent;       ///< its tokens so far
  int max_steps = 0;
  std::int64_t max_tokens = 0;
};

Result<void> AiWork::send(const std::shared_ptr<ProgramDocument>& given, const program::Function* function, const program::AddressSet& selection, const QString& text,
                          bool agent, std::optional<AiBlocks> blocks, std::vector<Mention> mentions) {
  // Taken first: refused, the message leaves nothing of it for the next one.
  const QString along = std::exchange(chat_.along, {}), along_name = std::exchange(chat_.along_name, {});
  if (text.trimmed().isEmpty()) return fail(Errc::InvalidArgument, "say something");
  if (chat_.running || (!chat_.id.isEmpty() && turn_in(chat_.id) != nullptr)) return fail(Errc::Locked, "the thread is answering; stop it first");
  if (chat_.read_only) return fail(Errc::InvalidArgument, "this thread is to read: start a new one to ask about it");
  std::shared_ptr<ProgramDocument> document = given != nullptr && given->loaded() ? given : nullptr;
  program::AddressSet chosen = selection;
  // A conversation is about one program: its own, where it has one.
  if (!chat_.program.isEmpty() && (document == nullptr || document->path() != chat_.program)) {
    document = nullptr;
    function = nullptr;  // of another program, as the selection is
    chosen = {};
    for (const auto& d : workspace_.open_documents()) {
      if (d->path() == chat_.program && d->loaded()) document = d;
    }
    if (document == nullptr) return fail(Errc::InvalidArgument, "this chat is about " + chat_.program.toStdString() + ": open it, or start a new chat");
  }
  const settings::Store& store = host_.workspace_store();
  auto turn = std::make_shared<ChatTurn>();
  turn->serial = next_turn_++;
  turn->scope = workspace_.session().context();
  turn->profile = chat_.chosen.isEmpty() ? store.get(ai::keys::chat_profile, turn->scope) : chat_.chosen.toStdString();
  std::shared_ptr<ai::Service> service = host_.service();
  auto client = service->client(ai::Surface::Builtin, turn->profile, "built-in");
  if (!client) return std::unexpected(client.error());
  turn->client = *client;
  turn->document = document;
  turn->had_document = document != nullptr;
  turn->agent = agent;
  turn->text = text.trimmed().toStdString();
  turn->run_id = new_run_id();
  turn->max_steps = static_cast<int>(store.get(ai::keys::agent_max_steps, turn->scope));
  turn->max_tokens = store.get(ai::keys::agent_max_tokens, turn->scope);

  if (chat_.id.isEmpty()) chat_.id = q("chat-" + new_run_id().substr(4));
  turn->chat = chat_.id;
  progress_[chat_.id] = {QDateTime::currentMSecsSinceEpoch()};
  chat_.agent = agent;  // its mode, as it was last sent in
  chat_.time = q(utc_now());
  if (chat_.program.isEmpty() && document != nullptr) chat_.program = document->path();
  if (const ai::Profile* p = service->profile(turn->profile)) {
    chat_.profile = q(p->name);
    if (chat_.model.isEmpty()) chat_.model = q(p->model);
  }
  AiChatEntry said;
  said.kind = AiChatEntry::Kind::User;
  said.text = text.trimmed();
  said.agent = agent;
  if (function != nullptr && document != nullptr) {
    turn->entry = function->entry;
    const listing::ListingModel& model = document->listing();
    said.function = function->symbol != nullptr ? q(model.symbols().name(*function->symbol)) : q(program::ghidra_address_string(function->entry));
  }
  if (!chosen.empty() && document != nullptr) {
    turn->selection = chosen;
    said.selection = q(ai::selection_text(chosen));
    // Blocks of a graph: their function's decompile, for their C.
    if (blocks && !blocks->spans.empty() && document->listing().function_at(blocks->function) != nullptr) turn->blocks = std::move(blocks);
  }
  for (const Mention& m : mentions) {
    said.mentions << m.name;
    if (m.entity == answer::Entity::Function && document != nullptr) {
      if (const program::Function* f = document->listing().function_at(m.at)) said.filed << q(f->entry.str());
    }
  }
  if (function != nullptr && document != nullptr) said.filed.prepend(q(function->entry.str()));
  said.filed.removeDuplicates();
  for (const ContextItem& item : chat_.context.items) {
    if (document == nullptr) break;
    said.with << (item.kind == ContextItem::Kind::Function ? tr("%1 · %2").arg(item.name, form_word(item.form)) : item.name);
    if (item.kind == ContextItem::Kind::Function) said.filed << q(item.at);
  }
  said.filed.removeDuplicates();
  if (!along_name.isEmpty()) said.with << along_name;
  said.along = along;
  said.by = chat_.profile;
  turn->along = along.toStdString();
  turn->items = document != nullptr ? chat_.context.items : std::vector<ContextItem>{};
  turn->form = chat_form();
  turn->mentions = document != nullptr ? std::move(mentions) : std::vector<Mention>{};
  turn->callees = document != nullptr && function != nullptr && chat_scope() >= ChatScope::Callees;
  turn->overview = document != nullptr && (chat_scope() == ChatScope::Program || std::ranges::any_of(turn->items, [](const ContextItem& i) { return i.kind == ContextItem::Kind::Overview; }));
  said.history = static_cast<int>(chat_.history.size());
  turn->from = again_.value_or(chat_.entries.size());
  if (again_) {
    chat_.entries[*again_].by = said.by;  // perhaps another profile's now
  } else {
    chat_.entries.push_back(std::move(said));
  }
  AiChatEntry coming;  // what streams in
  coming.kind = AiChatEntry::Kind::Assistant;
  chat_.entries.push_back(std::move(coming));
  chat_.running = true;
  turn->program = chat_.program;
  // Agent turns on one program take turns: they stage into the same dry run.
  if (agent && !turn->program.isEmpty() && std::ranges::any_of(turns_, [&](const std::shared_ptr<ChatTurn>& t) { return t->agent && t->program == turn->program; })) {
    turn->waiting_for_agent = true;
    note_in(chat_, tr("Another agent turn is changing %1: this one starts when it ends.").arg(turn->program.section(QLatin1Char('/'), -1)));
  }
  turns_.push_back(turn);
  if (pause_.on) note_in(chat_, tr("All AI work is paused: this goes on when it's resumed."));

  // What it waits for: the function's decompile, whose C goes with the message, and Python, whose
  // tools it has.
  if (turn->entry) turn->decompiling = true;
  if (turn->blocks) turn->blocks_decompiling = true;
#ifdef GERYON_SCRIPTING
  if (document != nullptr) {
    ScriptHost& scripts = workspace_.scripts();
    if (scripts.python_version().isEmpty() && scripts.failure().isEmpty()) {
      turn->waiting_for_python = true;
      const auto ready = [this, serial = turn->serial] {
        const std::shared_ptr<ChatTurn> t = turn_by(serial);
        if (t == nullptr) return;
        t->waiting_for_python = false;
        start_turn(t);
      };
      connect(&scripts, &ScriptHost::started, this, ready, Qt::SingleShotConnection);
      connect(&scripts, &ScriptHost::failed, this, ready, Qt::SingleShotConnection);
    }
  }
#endif
  Q_EMIT chat_changed();
  if (turn->agent) Q_EMIT runs_changed();
  if (turn->entry) {
    turn->decompile_ticket = document->decompile(*function, [this, serial = turn->serial](std::shared_ptr<const DecompiledResult> result) {
      const std::shared_ptr<ChatTurn> t = turn_by(serial);
      if (t == nullptr) return;
      t->decompiled = result != nullptr ? result->function : nullptr;
      t->decompiling = false;
      t->decompile_ticket = 0;
      start_turn(t);
    });
  }
  // The functions it mentions: their C, as the chip's (all counted before any is asked for: one
  // kept already answers at once).
  std::vector<const program::Function*> mentioned;
  for (const Mention& m : turn->mentions) {
    if (m.entity != answer::Entity::Function) continue;
    const program::Function* f = document->listing().function_at(m.at);
    if (f == nullptr || f->external || (function != nullptr && f->entry == function->entry) || std::ranges::find(mentioned, f) != mentioned.end()) continue;
    mentioned.push_back(f);
  }
  if (turn->callees) {
    for (const program::Function* f : callees_of(document->listing(), *function)) {
      if (std::ranges::find(mentioned, f) == mentioned.end()) mentioned.push_back(f);
    }
  }
  if (document != nullptr) {
    for (const program::Function* f : functions_attached(*document)) {
      if (std::ranges::find(mentioned, f) == mentioned.end()) mentioned.push_back(f);
    }
  }
  turn->mentions_decompiling = static_cast<int>(mentioned.size());
  for (const program::Function* f : mentioned) {
    document->decompile(*f, [this, serial = turn->serial, at = static_cast<std::int64_t>(f->entry.offset)](std::shared_ptr<const DecompiledResult> result) {
      const std::shared_ptr<ChatTurn> t = turn_by(serial);
      if (t == nullptr) return;
      t->mentioned_c[at] = std::move(result);
      if (--t->mentions_decompiling == 0) start_turn(t);
    });
  }
  if (turn->blocks) {
    turn->blocks_ticket = document->decompile(*document->listing().function_at(turn->blocks->function), [this, serial = turn->serial](std::shared_ptr<const DecompiledResult> result) {
      const std::shared_ptr<ChatTurn> t = turn_by(serial);
      if (t == nullptr) return;
      t->blocks_decompiled = result != nullptr ? result->function : nullptr;
      t->blocks_decompiling = false;
      t->blocks_ticket = 0;
      start_turn(t);
    });
  }
  start_turn(turn);
  return {};
}

std::shared_ptr<AiWork::ChatTurn> AiWork::turn_by(int serial) const {
  const auto it = std::ranges::find_if(turns_, [&](const std::shared_ptr<ChatTurn>& t) { return t->serial == serial; });
  return it != turns_.end() ? *it : nullptr;
}

std::shared_ptr<AiWork::ChatTurn> AiWork::turn_in(const QString& chat) const {
  const auto it = std::ranges::find_if(turns_, [&](const std::shared_ptr<ChatTurn>& t) { return t->chat == chat; });
  return it != turns_.end() ? *it : nullptr;
}

void AiWork::start_turn(const std::shared_ptr<ChatTurn>& turn) {
  if (turn == nullptr || turn->run != nullptr || turn->decompiling || turn->blocks_decompiling || turn->waiting_for_python || turn->waiting_for_agent || turn->mentions_decompiling > 0) return;
  AiChat* c = find_thread(turn->chat);
  if (c == nullptr) return finish_turn(turn, fail(Errc::Canceled, "its thread is gone"));
  std::shared_ptr<ProgramDocument> document = turn->document.lock();
  if (turn->had_document && (document == nullptr || !document->loaded())) return finish_turn(turn, fail(Errc::Canceled, "the program closed"));
  const settings::Store& store = host_.workspace_store();
  std::shared_ptr<ai::Service> service = host_.service();
  std::filesystem::path project_prompts;
  if (const project::Project* project = workspace_.session().project(); project != nullptr && store.get(ai::keys::prompts_project, turn->scope)) {
    project_prompts = ai::project_prompts_dir(project->locator().sidecar());
  }
  const ai::Prompts prompts(ai::user_prompts_dir(), project_prompts);
  for (const std::string& problem : prompts.problems()) log_warn("ai", "a prompt isn't used: {}", problem);
  const ai::ContextOptions options = ai::ContextOptions::from(store, turn->scope);
  ai::Capabilities capabilities;
  int window = 0;
  if (const ai::Profile* p = service->profile(turn->profile)) {
    capabilities = ai::cached_capabilities(p->base_url, p->model).value_or(ai::Capabilities{}).with(p->capabilities);
    window = p->context_window ? *p->context_window : capabilities.context_window.value_or(0);
  }

  // The tools: the scripting runtime's, on the chat's program.
  std::shared_ptr<ai::ToolHost> tools;
  const std::string label = "AI chat: " + shortened(q(turn->text), 40).toStdString();
#ifdef GERYON_SCRIPTING
  if (document != nullptr) {
    if (script::Runtime* runtime = ScriptHost::runtime()) {
      tools = std::make_shared<ScriptToolHost>(*runtime, document->script_program(), label, QPointer<AiWork>(this), store.get(ai::keys::chat_navigation, turn->scope));
    }
  }
#endif
  if (tools == nullptr) tools = std::make_shared<NoTools>();
  // Findings told as it goes, where it has the program to find them in.
  if (document != nullptr) tools = std::make_shared<WithFindings>(tools);
  // The external MCP servers' tools beside them.
  std::shared_ptr<ai::ExternalTools> external = external_tools();
  if (external != nullptr) tools = std::make_shared<ai::CombinedToolHost>(tools, external);
  const bool has_tools = document != nullptr || external != nullptr;

  // The system prompt, made anew each turn: Agent may have been switched since.
  json about = {{"tools", has_tools}, {"writes", has_tools && turn->agent}, {"follow_ups", store.get(ai::keys::chat_follow_ups, turn->scope)},
                {"pinned", ai::pinned_context(pinned_for(turn->program))}};
  if (document != nullptr) about["program"] = ai::program_context(document->listing());
  auto system = prompts.messages("chat", about);
  if (!system) return finish_turn(turn, std::unexpected(system.error()));
  turn->system = *system;

  // The message, after what its chips attach: the function's context and the selection's,
  // each unless the chat has just said it.
  std::vector<std::string> attached;
  const program::Function* f = document != nullptr && turn->entry ? document->listing().function_at(*turn->entry) : nullptr;
  if (f != nullptr) {
    json context = ai::function_context(document->listing(), *f, turn->decompiled.get(), options.in_form(turn->form));
    context["with_addresses"] = true;
    const auto render = [&](const json& given) { return prompts.render("chat_function", given); };
    const int budget = options.max_tokens > 0 ? options.max_tokens : window > 0 ? window / 2 : 0;
    if (budget > 0) {
      auto fitted = ai::fit_context(std::move(context), budget, [&](const json& given) -> Result<int> {
        auto text = render(given);
        if (!text) return std::unexpected(text.error());
        return ai::estimate_tokens(*text);
      });
      if (!fitted) return finish_turn(turn, std::unexpected(fitted.error()));
      context = std::move(*fitted);
    }
    auto told = render(context);
    if (!told) return finish_turn(turn, std::unexpected(told.error()));
    std::string about_function = *told;
    while (!about_function.empty() && (about_function.back() == '\n' || about_function.back() == ' ')) about_function.pop_back();
    if (about_function == c->last_function_context) {
      attached.push_back("(The user is still looking at the function above, as it was.)");
    } else {
      c->last_function_context = about_function;
      attached.push_back(std::move(about_function));
    }
  }
  if (document != nullptr && !turn->selection.empty()) {
    // Blocks of a graph: their disassembly and C; else the selection's listing.
    const program::Function* of_blocks = turn->blocks ? document->listing().function_at(turn->blocks->function) : nullptr;
    Result<std::string> told = std::string();
    if (of_blocks != nullptr) {
      json blocks = ai::blocks_context(document->listing(), *of_blocks, turn->blocks_decompiled.get(), turn->blocks->spans, "blocks", {},
                                       ai::GraphContextOptions::from(store, turn->scope));
      blocks["with_addresses"] = true;
      told = prompts.render("chat_blocks", blocks);
    } else {
      told = prompts.render("chat_selection", json{{"selection", ai::selection_context(document->listing(), turn->selection, options)}});
    }
    if (!told) return finish_turn(turn, std::unexpected(told.error()));
    std::string about_selection = *told;
    while (!about_selection.empty() && (about_selection.back() == '\n' || about_selection.back() == ' ')) about_selection.pop_back();
    if (about_selection == c->last_selection_context) {
      attached.push_back("(The selection is as above.)");
    } else {
      c->last_selection_context = about_selection;
      attached.push_back(std::move(about_selection));
    }
  }
  // What it mentions with @ and its scope's callees: their contexts share a budget (the chip's
  // function isn't said twice). At the Program scope, the program's overview, unless just said.
  if (document != nullptr) {
    const int share = options.max_tokens > 0 ? options.max_tokens : window > 0 ? (turn->items.empty() ? window / 4 : window / 2) : 0;
    for (SharedPart& part : shared_contexts(*document, turn->mentions, turn->items, f, turn->callees, turn->mentioned_c, prompts, options, share)) {
      // One of the thread's items, as it was said last: not said again.
      if (part.item >= 0) {
        const ContextItem& item = turn->items[static_cast<std::size_t>(part.item)];
        const auto mine = std::ranges::find_if(c->context.items, [&](const ContextItem& o) { return o.same(item) && o.form == item.form; });
        if (mine != c->context.items.end() && !part.callee) {
          if (mine->told == part.text) {
            attached.push_back("(`" + item.name.toStdString() + "` is as above.)");
            continue;
          }
          mine->told = part.text;
        }
      }
      attached.push_back(std::move(part.text));
    }
    if (turn->overview) {
      json overview = ai::program_overview(document->listing(), {});
      const auto render = [&](const json& o) { return prompts.render("chat_overview", o); };
      if (share > 0) {
        if (auto fitted = ai::fit_overview(overview, share, [&](const json& o) -> Result<int> {
              auto text = render(o);
              if (!text) return std::unexpected(text.error());
              return ai::estimate_tokens(*text);
            })) {
          overview = std::move(*fitted);
        }
      }
      if (auto text = render(overview)) {
        std::string outline = std::move(*text);
        while (!outline.empty() && (outline.back() == '\n' || outline.back() == ' ')) outline.pop_back();
        if (outline == c->last_overview_context) {
          attached.push_back("(The program is as outlined above.)");
        } else {
          c->last_overview_context = outline;
          attached.push_back(std::move(outline));
        }
      }
    }
  }
  if (!c->brief.isEmpty()) {
    if (const std::optional<ai::Brief> b = brief(c->brief)) {
      attached.push_back("The program's brief, written " + b->written + (b->edited.empty() ? std::string() : " and edited since") + ":\n\n" +
                         ai::brief_text(*b));
    }
    c->brief.clear();
  }
  std::string content;
  if (!turn->along.empty()) attached.push_back(turn->along);
  for (const std::string& part : attached) content += part + "\n\n";
  if (!attached.empty()) content += "---\n\n";
  content += turn->text;
  json messages = *system;
  for (const json& m : c->history) messages.push_back(m);
  messages.push_back({{"role", "user"}, {"content", content}});
  if (const auto p = progress_.find(turn->chat); p != progress_.end()) {
    int sent = 0;
    for (const json& m : messages) sent += ai::estimate_tokens(json_field(m, "content", "")) + 8;
    p->second.sent = sent;
  }

  ai::AgentOptions agent;
  agent.max_steps = static_cast<int>(store.get(ai::keys::agent_max_steps, turn->scope));
  agent.max_tokens = static_cast<int>(std::min<std::int64_t>(store.get(ai::keys::agent_max_tokens, turn->scope), std::numeric_limits<int>::max()));
  agent.answer_tokens = options.answer_tokens;
  agent.writes = has_tools && turn->agent;
  QPointer<AiWork> self(this);
  const int serial = turn->serial;
  turn->run = ai::AgentRun::start(
      turn->client, tools, std::move(messages), capabilities, agent, turn->run_id, label,
      [self, serial](const ai::AgentEvent& e) {
        QMetaObject::invokeMethod(
            self,
            [self, serial, e] {
              if (self != nullptr) self->chat_event(serial, e);
            },
            Qt::QueuedConnection);
      },
      [self, serial](Result<ai::AgentResult> done) {
        QMetaObject::invokeMethod(
            self,
            [self, serial, done = std::move(done)]() mutable {
              if (self == nullptr) return;
              if (std::shared_ptr<ChatTurn> t = self->turn_by(serial)) self->finish_turn(std::move(t), std::move(done));
            },
            Qt::QueuedConnection);
      });
  for (std::string& early : turn->steers) turn->run->steer(std::move(early));
  turn->steers.clear();
}

void AiWork::chat_event(int serial, const ai::AgentEvent& e) {
  using Kind = AiChatEntry::Kind;
  const std::shared_ptr<ChatTurn> turn = turn_by(serial);
  if (turn == nullptr) return;
  turn->spent = e.usage;
  AiChat* found = find_thread(turn->chat);
  if (found == nullptr) return;
  AiChat& c = *found;
  // What the run says goes above the steers it hasn't seen yet, which wait at the foot.
  std::size_t tail = c.entries.size();
  while (tail > 0 && c.entries[tail - 1].steer_waiting) --tail;
  AiChatEntry* last = tail == 0 ? nullptr : &c.entries[tail - 1];
  const auto add = [&](AiChatEntry entry) -> AiChatEntry* {
    auto at = c.entries.insert(c.entries.begin() + static_cast<std::ptrdiff_t>(tail), std::move(entry));
    ++tail;
    return &*at;
  };
  const qint64 now = QDateTime::currentMSecsSinceEpoch();
  if (const auto p = progress_.find(turn->chat); p != progress_.end()) {
    // How long words have been coming for: from the first of a stretch to its last.
    if (e.kind == ai::AgentEvent::Kind::Text || e.kind == ai::AgentEvent::Kind::Reasoning) {
      p->second.wrote(e.text.size(), now);
    } else {
      p->second.last = 0;
    }
  }
  switch (e.kind) {
    case ai::AgentEvent::Kind::Steered: {
      // The oldest steer waiting: seen now, where the run is.
      const auto waiting = std::ranges::find_if(c.entries, [](const AiChatEntry& x) { return x.steer_waiting; });
      if (waiting != c.entries.end()) {
        AiChatEntry seen = std::move(*waiting);
        seen.steer_waiting = false;
        seen.steer = turn->calls;
        c.entries.erase(waiting);  // from the foot, below `tail`'s place
        add(std::move(seen));
      }
      break;
    }
    case ai::AgentEvent::Kind::Dropped:
      // Cut off for a steer: what it was writing isn't said.
      if (last != nullptr && last->kind == Kind::Assistant) {
        c.entries.erase(c.entries.begin() + static_cast<std::ptrdiff_t>(tail) - 1);
        --tail;
      }
      break;
    case ai::AgentEvent::Kind::Text:
    case ai::AgentEvent::Kind::Reasoning:
      if (last == nullptr || last->kind != Kind::Assistant) {
        AiChatEntry coming;
        coming.kind = Kind::Assistant;
        last = add(std::move(coming));
      }
      (e.kind == ai::AgentEvent::Kind::Text ? last->text : last->reasoning) += q(e.text);
      break;
    case ai::AgentEvent::Kind::ToolCall: {
      // A prompted call came in as the answer's text: it shows as the call it is.
      if (last != nullptr && last->kind == Kind::Assistant) {
        if (ai::prompted_call(last->text.toStdString())) last->text.clear();
        if (last->text.trimmed().isEmpty() && last->reasoning.isEmpty()) {
          c.entries.erase(c.entries.begin() + static_cast<std::ptrdiff_t>(tail) - 1);
          --tail;
        }
      }
      AiChatEntry call;
      call.kind = Kind::Tool;
      call.text = q(e.text);
      call.arguments = q(e.arguments.dump(-1, ' ', false, json::error_handler_t::replace));
      call.writes = e.writes;
      call.began = now;
      add(std::move(call));
      ++c.tool_calls;
      ++turn->calls;
      break;
    }
    case ai::AgentEvent::Kind::ToolResult:
      for (auto it = c.entries.rbegin(); it != c.entries.rend(); ++it) {
        if (it->kind != Kind::Tool || it->text != q(e.text) || !it->result.isEmpty()) continue;
        it->failed = e.result.contains("error");
        it->staged = e.staged;
        // A navigation tool's suggestion: a button in the chat.
        if (const json* r = e.result.contains("result") ? &e.result["result"] : nullptr; r != nullptr && json_field(*r, "suggested", false) && r->contains("action")) {
          it->navigate = q((*r)["action"].dump());
        }
        const json& shown = it->failed ? e.result["error"] : e.result.contains("result") ? e.result["result"] : e.result;
        it->result = q(shown.is_string() ? shown.get<std::string>() : shown.dump(-1, ' ', false, json::error_handler_t::replace));
        if (it->result.size() > kMostResult) it->result = it->result.left(kMostResult) + QChar(0x2026);
        if (it->result.isEmpty()) it->result = QStringLiteral("null");
        if (it->began > 0) it->ms = static_cast<int>(std::max<qint64>(0, now - it->began));
        break;
      }
      break;
  }
  Q_EMIT chat_changed();
}

void AiWork::note_in(AiChat& chat, const QString& markdown, bool failed) {
  AiChatEntry n;
  n.kind = AiChatEntry::Kind::Note;
  n.text = markdown;
  n.failed = failed;
  chat.entries.push_back(std::move(n));
}

void AiWork::nothing_in(AiChat& chat, int in, int out) {
  note_in(chat, tr("The model answered with nothing."));
  chat.entries.back().ended = QStringLiteral("nothing");
  chat.entries.back().in = in;
  chat.entries.back().out = out;
}

void AiWork::failed_in(AiChat& chat, const Error& error) {
  note_in(chat, tr("It failed: %1").arg(q(error.message)), true);
  chat.entries.back().result = q(error.message);
}

void AiWork::finish_turn(std::shared_ptr<ChatTurn> turn, Result<ai::AgentResult> result) {
  std::erase(turns_, turn);
  progress_.erase(turn->chat);
  // A turn that didn't get through: what it told of the function wasn't heard.
  if (!result) {
    if (AiChat* c = find_thread(turn->chat)) {
      c->last_function_context.clear();
      c->last_selection_context.clear();
      c->last_overview_context.clear();
      for (ContextItem& item : c->context.items) item.told.clear();
    }
  }
  settle_turn(turn, std::move(result));
  // An agent turn waiting for this program: its go, unless another is changing it still.
  if (!turn->agent || turn->program.isEmpty()) return;
  if (std::ranges::any_of(turns_, [&](const std::shared_ptr<ChatTurn>& t) { return t->agent && !t->waiting_for_agent && t->program == turn->program; })) return;
  for (const std::shared_ptr<ChatTurn>& next : turns_) {
    if (!next->agent || !next->waiting_for_agent || next->program != turn->program) continue;
    next->waiting_for_agent = false;
    start_turn(next);
    Q_EMIT runs_changed();
    break;
  }
}

void AiWork::settle_turn(const std::shared_ptr<ChatTurn>& turn, Result<ai::AgentResult> result) {
  AiChat* found = find_thread(turn->chat);
  if (found == nullptr) {  // its thread went with its project
    Q_EMIT chat_changed();
    return;
  }
  AiChat& c = *found;
  c.time = q(utc_now());
  c.running = false;
  // Steers the run never saw: out of the thread, to go on as its next message, or (stopped by
  // you) back to the composer.
  QStringList unseen;
  for (const AiChatEntry& e : c.entries) {
    if (e.steer_waiting) unseen << e.text;
  }
  if (!unseen.isEmpty()) {
    std::erase_if(c.entries, [](const AiChatEntry& e) { return e.steer_waiting; });
    const QString words = unseen.join(QStringLiteral("\n\n"));
    if (!result && result.error().code == Errc::Canceled) {
      QMetaObject::invokeMethod(this, [this, words] { Q_EMIT steer_returned(words); }, Qt::QueuedConnection);
    } else {
      QPointer<AiWork> self(this);
      const QString chat = c.id;
      const bool agent = turn->agent;
      std::shared_ptr<ProgramDocument> document = turn->document.lock();
      QMetaObject::invokeMethod(this, [self, chat, agent, document, words] {
        if (self == nullptr || self->chat_.id != chat || self->chat_.running) return;
        self->note_in(self->chat_, tr("The run had ended: sent as a new message."));
        (void)self->send(document, nullptr, {}, words, agent, std::nullopt, {});
      }, Qt::QueuedConnection);
    }
  }
  // An answer that never came.
  if (!c.entries.empty() && c.entries.back().kind == AiChatEntry::Kind::Assistant && c.entries.back().text.trimmed().isEmpty() &&
      c.entries.back().reasoning.isEmpty()) {
    c.entries.pop_back();
  }
  if (!result) {
    if (result.error().code == Errc::Canceled) {
      note_in(c, turn->calls > 0 && turn->agent ? tr("Stopped: what it changed is dropped.") : tr("Stopped."));
    } else {
      failed_in(c, result.error());
    }
    // What the user said stays in the conversation, unanswered.
    c.history.push_back({{"role", "user"}, {"content", turn->text}});
    c.system = turn->system;
    keep_chat_transcript(c);
    if (turn->agent) {
      const bool stopped = result.error().code == Errc::Canceled;
      end_agent_turn(c, *turn, stopped ? "stopped" : "failed", stopped ? std::string() : result.error().message, turn->calls,
                     static_cast<std::int64_t>(turn->spent.prompt_tokens) + turn->spent.completion_tokens, 0);
    }
    Q_EMIT chat_changed();
    return;
  }
  // The conversation as it now stands, without its system prompt.
  json history = json::array();
  for (const json& m : result->messages) {
    if (json_field(m, "role", "") != "system") history.push_back(m);
  }
  c.history = std::move(history);
  if (!result->model.empty()) c.model = q(result->model);
  c.prompt_tokens += result->usage.prompt_tokens;
  c.completion_tokens += result->usage.completion_tokens;
  c.cached_tokens += result->usage.cached_tokens;
  // The answer as it ended: what streamed, made whole.
  if (!result->answer.empty()) {
    if (!c.entries.empty() && c.entries.back().kind == AiChatEntry::Kind::Assistant) {
      c.entries.back().text = q(result->answer);
    } else {
      AiChatEntry whole;
      whole.kind = AiChatEntry::Kind::Assistant;
      whole.text = q(result->answer);
      c.entries.push_back(std::move(whole));
    }
  }
  // The answer's own: what it took, where the history was, the questions it suggests next.
  if (!c.entries.empty() && c.entries.back().kind == AiChatEntry::Kind::Assistant) {
    AiChatEntry& said = c.entries.back();
    said.in = result->usage.prompt_tokens;
    said.out = result->usage.completion_tokens;
    said.cached = result->usage.cached_tokens;
    said.ms = static_cast<int>(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - turn->began).count());
    said.history = static_cast<int>(c.history.size());
    said.when = q(utc_now());
    auto [words, next] = answer::take_follow_ups(said.text);
    said.text = std::move(words);
    said.follow_ups = std::move(next);
  }
  // Short of an answer, or of the end of one: what stopped it, and what it had spent by then.
  if (result->limit != ai::Limit::None) {
    AiChatEntry ended;
    ended.kind = AiChatEntry::Kind::Note;
    ended.text = result->limit == ai::Limit::You ? tr("Stopped: what it had changed is in Review.") : tr("It stopped at %1 (%2 tool calls).").arg(q(result->stopped)).arg(result->steps);
    ended.ended = result->limit == ai::Limit::Tokens   ? QStringLiteral("tokens")
                  : result->limit == ai::Limit::Steps  ? QStringLiteral("steps")
                  : result->limit == ai::Limit::Length ? QStringLiteral("length")
                                                       : QStringLiteral("you");
    ended.in = result->usage.prompt_tokens;
    ended.out = result->usage.completion_tokens;
    ended.of = result->limit == ai::Limit::Tokens ? turn->max_tokens : result->limit == ai::Limit::Steps ? turn->max_steps : 0;
    ended.steps = result->steps;
    c.entries.push_back(std::move(ended));
  }

  // What its write tools did: to review, or applied.
  int proposed = 0;
  if (!result->changes.empty()) {
    std::shared_ptr<ProgramDocument> document = turn->document.lock();
    auto changes = changeset::from_json(result->changes);
    if (!changes) {
      note_in(c, tr("Its changes can't be read: %1").arg(q(changes.error().message)), true);
    } else if (document == nullptr || !document->loaded()) {
      note_in(c, tr("The program closed: its changes are dropped."), true);
    } else if (!changes->items.empty()) {
      proposed = static_cast<int>(changes->items.size());
      ai::ReadAnswer read = ai::proposals_from_changeset(*changes, document->listing(), analysis::overwrite_policy(host_.workspace_store(), turn->scope).ai);
      const ai::RunInfo info{turn->run_id, c.model.toStdString(), c.profile.toStdString(), "built-in", utc_now()};
      const QString title = tr("Chat: %1").arg(shortened(q(turn->text), 48));
      // Kept with the conversation, to review again later.
      c.kept.push_back({turn->run_id, title.toStdString(), info.time, info.model, info.profile, json::parse(result->changes, nullptr, false)});
      auto taken = take(*document, std::move(read.proposals), info, title, tr("AI agent · %1 on %2").arg(c.model, c.profile), {}, turn->scope);
      if (!taken) {
        note_in(c, tr("Its changes weren't applied: %1").arg(q(taken.error().message)), true);
      } else {
        QString text = taken->text;
        if (!read.dropped.empty()) {
          QStringList dropped;
          for (const std::string& d : read.dropped) dropped << q(d);
          text += QStringLiteral("\n\n") + tr("Left out: %1").arg(dropped.join(QStringLiteral("; ")));
        }
        note_in(c, text);
      }
      c.entries.back().changes = q(turn->run_id);
    }
  }
  const bool nothing = result->limit == ai::Limit::None && proposed == 0 && q(result->answer).trimmed().isEmpty();
  if (nothing) nothing_in(c, result->usage.prompt_tokens, result->usage.completion_tokens);
  c.system = turn->system;
  keep_chat_transcript(c);
  if (turn->agent) {
    const bool by_you = result->limit == ai::Limit::You;
    end_agent_turn(c, *turn, nothing ? "nothing" : result->limit == ai::Limit::None ? "answered" : by_you ? "stopped" : "limit", by_you ? std::string() : result->stopped, result->steps,
                   static_cast<std::int64_t>(result->usage.prompt_tokens) + result->usage.completion_tokens, proposed);
  }
  Q_EMIT chat_changed();
}

void AiWork::end_agent_turn(const AiChat& c, const ChatTurn& turn, const std::string& ended, const std::string& why, int steps, std::int64_t tokens, int changes) {
  ai::RunRecord r;
  r.run = turn.run_id;
  r.chat = c.id.toStdString();
  r.program = c.program.toStdString();
  r.title = shortened(q(turn.text), 80).toStdString();
  r.started = turn.began_at;
  r.time = ai::utc_now();
  r.steps = steps;
  r.max_steps = turn.max_steps;
  r.tokens = tokens;
  r.max_tokens = turn.max_tokens;
  r.ended = ended;
  r.why = why;
  r.changes = changes;
  r.steers = static_cast<int>(std::count_if(c.entries.begin() + static_cast<std::ptrdiff_t>(std::min(turn.from, c.entries.size())), c.entries.end(),
                                            [](const AiChatEntry& e) { return e.steer >= 0 && !e.steer_waiting; }));
  r.from = static_cast<int>(turn.from);
  r.to = static_cast<int>(c.entries.size());
  // Kept beside its conversation: there while the conversation is.
  add_record(std::move(r), host_.workspace_store().get(ai::keys::transcripts, workspace_.session().context()));
}

void AiWork::add_record(ai::RunRecord record, bool keep) {
  std::erase_if(records_, [&](const ai::RunRecord& r) { return r.run == record.run; });
  const project::Project* project = workspace_.session().project();
  if (keep && project != nullptr) {
    if (auto kept = ai::keep_run(project->locator().sidecar(), record, ai::utc_days_ago(7)); !kept) log_warn("ai", "can't keep the run's record: {}", kept.error().message);
  }
  records_.insert(records_.begin(), std::move(record));
  Q_EMIT runs_changed();
}

std::vector<AiWork::AgentTurn> AiWork::agent_turns() const {
  std::vector<AgentTurn> out;
  for (const std::shared_ptr<ChatTurn>& turn : turns_) {
    if (!turn->agent) continue;
    AgentTurn t;
    t.run = q(turn->run_id);
    t.chat = turn->chat;
    t.title = q(turn->text);
    t.program = turn->program;
    t.steps = turn->calls;
    t.max_steps = turn->max_steps;
    t.tokens = static_cast<std::int64_t>(turn->spent.prompt_tokens) + turn->spent.completion_tokens;
    t.max_tokens = turn->max_tokens;
    t.started = turn->began;
    t.from = turn->from;
    t.waiting = turn->waiting_for_agent;
    out.push_back(std::move(t));
  }
  return out;
}

std::optional<AiWork::AgentTurn> AiWork::agent_turn(const QString& run) const {
  for (AgentTurn& t : agent_turns()) {
    if (t.run == run) return std::move(t);
  }
  return std::nullopt;
}

std::vector<QString> AiWork::answering() const {
  std::vector<QString> out;
  for (const std::shared_ptr<ChatTurn>& turn : turns_) {
    if (!turn->agent) out.push_back(turn->chat);
  }
  return out;
}

void AiWork::stop_turn(const QString& run, bool keep) {
  for (const std::shared_ptr<ChatTurn>& turn : turns_) {
    if (q(turn->run_id) == run) return stop_chat(turn->chat, keep);
  }
}

int AiWork::staged_in(const QString& thread) const {
  const std::shared_ptr<ChatTurn> turn = turn_in(thread);
  const AiChat* c = find_thread(thread);
  if (turn == nullptr || c == nullptr || !turn->agent) return 0;
  int staged = 0;
  for (std::size_t i = std::min(turn->from, c->entries.size()); i < c->entries.size(); ++i) {
    const AiChatEntry& e = c->entries[i];
    if (e.kind == AiChatEntry::Kind::Tool && e.writes && !e.failed && !e.result.isEmpty()) staged += e.staged >= 0 ? e.staged : 1;
  }
  return staged;
}

void AiWork::stop_chat(const QString& chat, bool keep) {
  const std::shared_ptr<ChatTurn> turn = turn_in(chat);
  if (turn == nullptr) return;
  if (keep && turn->run != nullptr) return turn->run->finish_early();  // it ends with what it has
  if (turn->run != nullptr) {
    turn->run->cancel();  // it ends as canceled, through finish_turn
    return;
  }
  if (auto document = turn->document.lock(); document != nullptr) {
    if (turn->decompile_ticket != 0) document->cancel_decompile(turn->decompile_ticket);
    if (turn->blocks_ticket != 0) document->cancel_decompile(turn->blocks_ticket);
  }
  finish_turn(turn, fail(Errc::Canceled, "stopped"));
}

QString AiWork::chat_profile() const {
  if (!chat_.chosen.isEmpty()) return chat_.chosen;
  const std::string named = host_.workspace_store().get(ai::keys::chat_profile, workspace_.session().context());
  if (!named.empty()) return q(named);
  const ai::Profile* p = host_.profiles().for_role("chat");
  return p != nullptr ? q(p->name) : QString();
}

void AiWork::set_chat_agent(bool agent) { chat_.agent = agent; }

void AiWork::fold_earlier_in(AiChat& c, std::size_t asked) { fold_earlier(c, asked); }

AiWork::BatchEstimate AiWork::estimate_batch(const std::shared_ptr<ProgramDocument>& document, const QString& action_id, const std::vector<std::string>& entries,
                                             const std::string& profile_name, int concurrency, std::size_t most) const {
  BatchEstimate out;
  out.functions = static_cast<int>(entries.size());
  const ai::ActionSpec* action = ai::find_action(action_id.toStdString());
  if (document == nullptr || !document->loaded() || action == nullptr || entries.empty()) return out;
  const settings::Store& store = host_.workspace_store();
  const settings::Context scope = workspace_.session().context();
  const std::string chosen = profile_name.empty() ? store.get(ai::keys::batch_profile, scope) : profile_name;
  const ai::Profile* profile = host_.profiles().resolve(chosen);
  if (profile != nullptr) {
    const ai::Capabilities caps = ai::cached_capabilities(profile->base_url, profile->model).value_or(ai::Capabilities{}).with(profile->capabilities);
    out.window = profile->context_window ? *profile->context_window : caps.context_window.value_or(0);
  }
  std::filesystem::path project_prompts;
  if (const project::Project* project = workspace_.session().project(); project != nullptr && store.get(ai::keys::prompts_project, scope)) {
    project_prompts = ai::project_prompts_dir(project->locator().sidecar());
  }
  const ai::Prompts prompts(ai::user_prompts_dir(), project_prompts);
  listing::ListingModel& m = document->listing();
  // Measured on an even spread of them.
  const std::size_t step = std::max<std::size_t>(1, entries.size() / std::max<std::size_t>(1, most));
  std::int64_t measured_total = 0;
  int measured_too_big = 0;
  for (std::size_t i = 0; i < entries.size() && static_cast<std::size_t>(out.measured) < most; i += step) {
    const auto at = changeset::parse_address(document->program(), entries[i]);
    const program::Function* f = at ? m.function_at(*at) : nullptr;
    if (f == nullptr) continue;
    ai::ActionRequest request;
    request.action = action;
    request.options = ai::ContextOptions::from(store, scope);
    request.context = ai::function_context(m, *f, nullptr, request.options);
    request.prompts = &prompts;
    request.context_window = 0;  // as it is, to see what doesn't fit
    auto messages = ai::action_messages(request);
    if (!messages) continue;
    std::int64_t n = 0;
    for (const json& message : messages->first) n += ai::estimate_tokens(json_field(message, "content", "")) + 8;
    ++out.measured;
    measured_total += n;
    if (n > out.largest) {
      out.largest = n;
      out.largest_name = f->symbol != nullptr ? q(m.symbols().name(*f->symbol)) : q(f->entry.str());
    }
    if (out.window > 0 && n > out.window - request.options.answer_tokens) ++measured_too_big;
  }
  if (out.measured == 0) return out;
  out.average = measured_total / out.measured;
  out.total_in = out.average * out.functions;
  out.too_big = static_cast<int>(std::llround(static_cast<double>(measured_too_big) * out.functions / out.measured));
  // An answer allowance: a proposals action answers short, a text one longer.
  const std::int64_t answer = action->answer == ai::ActionSpec::Answer::Text ? 600 : 400;
  out.out = answer * out.functions;
  if (profile != nullptr) {
    if (const auto prices = ai::prices_of(*profile)) {
      ai::Usage u;
      u.prompt_tokens = static_cast<int>(std::min<std::int64_t>(out.total_in, std::numeric_limits<int>::max()));
      u.completion_tokens = static_cast<int>(std::min<std::int64_t>(out.out, std::numeric_limits<int>::max()));
      out.cost = ai::cost_of(u, *prices);
    }
  }
  // At a stated speed: a prompt read at 1000 tokens a second, an answer written at 50.
  const int at_once = std::max(1, concurrency > 0 ? concurrency : profile != nullptr ? profile->max_concurrency : 1);
  out.seconds = (static_cast<double>(out.total_in) / 1000.0 + static_cast<double>(out.out) / 50.0) / at_once;
  return out;
}

namespace {

/// A name the program made up rather than someone gave: FUN_…, LAB_…, DAT_…, uVar1, local_10 …
bool default_name(const std::string& name) {
  static const QRegularExpression made(QStringLiteral(
      R"(^(?:(?:FUN|LAB|DAT|SUB|thunk_FUN)_[0-9a-fA-F]+|[a-z]*Var\d+|(?:local|param|auStack|uStack|iStack|lStack|pcStack|in|extraout|unaff)_\w+)$)"));
  return made.match(QString::fromStdString(name)).hasMatch();
}

}  // namespace

AiWork::GhostTally AiWork::ghost_tally() const { return ghost_day_ == QDate::currentDate() ? ghost_tally_ : GhostTally{}; }

bool AiWork::ghosts_on() const {
  const settings::Context scope = workspace_.session().context();
  if (!host_.enabled() || !host_.workspace_store().get(ai::keys::ghost_enabled, scope)) return false;
  const ai::Profile* p = host_.profiles().resolve(host_.workspace_store().get(ai::keys::batch_profile, scope));
  return p != nullptr && p->ghost_names;
}

std::string AiWork::ghost_key(ProgramDocument& document, const program::Function& f, const decomp::DecodedFunction* decompiled) const {
  // Of the code as the request would see it: its context, hashed.
  const ai::ContextOptions options = ai::ContextOptions::from(host_.workspace_store(), workspace_.session().context());
  const json context = ai::function_context(document.listing(), f, decompiled, options);
  return ai::cache_key("ghost", context, "", "");
}

void AiWork::want_ghosts(const std::shared_ptr<ProgramDocument>& document, const program::Function& function, std::shared_ptr<const DecompiledResult> decompiled) {
  if (document == nullptr || !document->loaded() || !ghosts_on()) return;
  // Only where it has a default name to suggest for.
  bool any = function.symbol != nullptr && default_name(document->listing().symbols().name(*function.symbol));
  for (const auto* vars : {&function.params, &function.locals}) {
    for (const program::Variable& v : *vars) any = any || default_name(v.name);
  }
  if (decompiled != nullptr && decompiled->function != nullptr) any = true;  // the C's own names (uVar1 …) aren't stored
  if (!any) return;
  const decomp::DecodedFunction* c = decompiled != nullptr ? decompiled->function.get() : nullptr;
  const std::string key = ghost_key(*document, function, c);
  const std::string subject = "ghost:" + function.entry.str();
  if (const ai::CachedAnswer* asked = cache_.find(key)) {  // of this code already
    // Back at code asked about before (a name taken was undone): its suggestions again.
    if (cache_.latest(document->path().toStdString(), subject) != asked) {
      cache_.put(ai::CachedAnswer(*asked));
      Q_EMIT ghosts_changed(document->path(), function.entry.offset);
    }
    return;
  }
  if (const auto it = ghosts_settled_.find({document->path(), function.entry.offset}); it != ghosts_settled_.end()) {
    const bool only_taken = it->second == document->content_generation();
    ghosts_settled_.erase(it);
    if (const ai::CachedAnswer* kept = cache_.latest(document->path().toStdString(), subject); only_taken && kept != nullptr) {
      ai::CachedAnswer again = *kept;
      again.key = key;
      cache_.put(std::move(again));
      return;
    }
  }
  GhostAsk ask{document, function.entry, std::move(decompiled)};
  if (ghost_run_ != nullptr) {
    ghost_next_ = std::move(ask);
    return;
  }
  ask_ghosts(std::move(ask));
}

void AiWork::ask_ghosts(GhostAsk ask) {
  const std::shared_ptr<ProgramDocument> doc = ask.document.lock();
  const program::Function* f = doc != nullptr && doc->loaded() ? doc->listing().function_at(ask.entry) : nullptr;
  const ai::ActionSpec* action = ai::find_action("name");
  if (f == nullptr || action == nullptr || !ghosts_on()) return;
  const settings::Store& store = host_.workspace_store();
  const settings::Context scope = workspace_.session().context();
  const std::string profile = store.get(ai::keys::batch_profile, scope);
  auto client = host_.service()->client(ai::Surface::Builtin, profile, "ghost names");  // the audit log's own line
  if (!client) return;
  const decomp::DecodedFunction* c = ask.decompiled != nullptr ? ask.decompiled->function.get() : nullptr;
  ai::ActionRequest request;
  request.action = action;
  request.options = ai::ContextOptions::from(store, scope);
  request.context = ai::function_context(doc->listing(), *f, c, request.options);
  if (const ai::Profile* p = host_.service()->profile(profile)) {
    request.capabilities = ai::cached_capabilities(p->base_url, p->model).value_or(ai::Capabilities{}).with(p->capabilities);
    request.context_window = p->context_window ? *p->context_window : request.capabilities.context_window.value_or(0);
  }
  std::filesystem::path project_prompts;
  if (const project::Project* project = workspace_.session().project(); project != nullptr && store.get(ai::keys::prompts_project, scope)) {
    project_prompts = ai::project_prompts_dir(project->locator().sidecar());
  }
  auto prompts = std::make_shared<ai::Prompts>(ai::user_prompts_dir(), project_prompts);
  request.prompts = prompts.get();
  const std::string key = ghost_key(*doc, *f, c);
  QPointer<AiWork> self(this);
  ghost_run_ = ai::ActionRun::start(*client, std::move(request), {}, [self, ask, key, prompts](Result<ai::ActionResult> done, const ai::Usage& spent) {
    QMetaObject::invokeMethod(
        self,
        [self, ask, key, spent, done = std::move(done)]() mutable {
          if (self == nullptr) return;
          self->ghost_run_.reset();
          // Counted for Runs, today's.
          if (const QDate today = QDate::currentDate(); self->ghost_day_ != today) {
            self->ghost_day_ = today;
            self->ghost_tally_ = {};
          }
          ++self->ghost_tally_.functions;
          self->ghost_tally_.tokens += static_cast<std::int64_t>(spent.prompt_tokens) + spent.completion_tokens;
          Q_EMIT self->runs_changed();
          const std::shared_ptr<ProgramDocument> d = ask.document.lock();
          const program::Function* fn = d != nullptr && d->loaded() ? d->listing().function_at(ask.entry) : nullptr;
          if (done && fn != nullptr) {
            // Its renames of default names, kept as the proposals they are.
            const ai::ActionSubject subject{&d->listing(), fn, ask.decompiled != nullptr ? ask.decompiled->function.get() : nullptr, {}};
            const ai::ReadAnswer read = ai::read_answer(*ai::find_action("name"), done->answer, subject,
                                                        analysis::overwrite_policy(self->host_.workspace_store(), self->workspace_.session().context()).ai);
            json kept = json::array();
            for (const ai::Proposal& p : read.proposals) {
              if ((p.kind == "Rename variable" || p.kind == "Rename function") && default_name(p.now) && !p.proposed.empty()) {
                kept.push_back(ai::proposal_to_json(p, p.at.valid() ? p.at.str() : std::string(), ask.entry.str()));
              }
            }
            ai::CachedAnswer a;
            a.key = key;
            a.ask = "ghost";
            a.program = d->path().toStdString();
            a.subject = "ghost:" + ask.entry.str();
            a.text = kept.dump();
            a.model = done->model;
            a.time = utc_now();
            self->cache_.put(std::move(a));
            Q_EMIT self->ghosts_changed(d->path(), ask.entry.offset);
          }
          if (self->ghost_next_) {
            GhostAsk next = std::move(*self->ghost_next_);
            self->ghost_next_.reset();
            self->ask_ghosts(std::move(next));
          }
        },
        Qt::QueuedConnection);
  });
}

std::map<QString, QString> AiWork::ghosts_of(const QString& program, program::Address entry) const {
  std::map<QString, QString> out;
  if (!ghosts_on()) return out;  // off, those kept aren't shown either
  const ai::CachedAnswer* kept = cache_.latest(program.toStdString(), "ghost:" + entry.str());
  if (kept == nullptr) return out;
  const json list = json::parse(kept->text, nullptr, false);
  if (!list.is_array()) return out;
  for (const json& j : list) {
    if (const auto p = ai::proposal_from_json(j)) out[q(p->proposal.now)] = q(p->proposal.proposed);
  }
  return out;
}

Result<void> AiWork::take_ghost(const QString& program, program::Address entry, const QString& name) {
  if (auto done = take(program, entry, name); !done) return std::unexpected(done.error());
  return {};
}

Result<int> AiWork::take_ghosts(const QString& program, program::Address entry) { return take(program, entry, std::nullopt); }

QString AiWork::ghost_reason(const QString& program, program::Address entry, const QString& name) const {
  const ai::CachedAnswer* kept = cache_.latest(program.toStdString(), "ghost:" + entry.str());
  const json list = kept != nullptr ? json::parse(kept->text, nullptr, false) : json();
  if (!list.is_array()) return {};
  for (const json& j : list) {
    if (const auto p = ai::proposal_from_json(j); p && q(p->proposal.now) == name) return q(p->proposal.reason);
  }
  return {};
}

Result<int> AiWork::take(const QString& program, program::Address entry, const std::optional<QString>& name) {
  const ai::CachedAnswer* kept = cache_.latest(program.toStdString(), "ghost:" + entry.str());
  if (kept == nullptr) return fail(Errc::NotFound, "no names are suggested here");
  std::shared_ptr<ProgramDocument> doc;
  for (const auto& d : workspace_.open_documents()) {
    if (d->path() == program && d->loaded()) doc = d;
  }
  if (doc == nullptr) return fail(Errc::InvalidArgument, "open " + program.toStdString() + " first");
  const json list = json::parse(kept->text, nullptr, false);
  if (!list.is_array()) return fail(Errc::Parse, "the suggestions can't be read");
  std::vector<ai::Proposal> taken;
  json left = json::array();
  for (const json& j : list) {
    auto p = ai::proposal_from_json(j);
    if (!p || (name && q(p->proposal.now) != *name)) {
      left.push_back(j);
      continue;
    }
    // Where it is, as the program reads it back (the JSON keeps it as text).
    if (auto at = changeset::parse_address(doc->program(), p->at.empty() ? entry.str() : p->at)) p->proposal.at = *at;
    taken.push_back(std::move(p->proposal));
  }
  if (taken.empty()) return fail(Errc::NotFound, name ? "no name is suggested for " + name->toStdString() : std::string("no names are suggested here"));
  std::vector<const ai::Proposal*> chosen;
  for (const ai::Proposal& p : taken) chosen.push_back(&p);
  ai::CachedAnswer rest = *kept;  // before the change, which may ask again
  const ai::RunInfo info{new_run_id(), rest.model, rest.profile, "built-in", utc_now()};
  const QString label = name ? tr("AI: ghost name %1").arg(*name) : tr("AI: %n ghost name(s)", nullptr, static_cast<int>(taken.size()));
  if (auto done = apply(*doc, chosen, info, true, label); !done) return std::unexpected(done.error());
  // The whole answer stays under the code it was about (Undo comes back to it); what's left goes
  // on for the code as it is now.
  rest.key += "+" + std::to_string(left.size());
  rest.text = left.dump();
  cache_.put(std::move(rest));
  ghosts_settled_[{program, entry.offset}] = doc->content_generation();
  Q_EMIT ghosts_changed(program, entry.offset);
  return static_cast<int>(taken.size());
}

void AiWork::drop_ghost(const QString& program, program::Address entry, const QString& name) {
  const ai::CachedAnswer* kept = cache_.latest(program.toStdString(), "ghost:" + entry.str());
  if (kept == nullptr) return;
  json list = json::parse(kept->text, nullptr, false);
  if (!list.is_array()) return;
  json left = json::array();
  for (const json& j : list) {
    if (const auto p = ai::proposal_from_json(j); p && q(p->proposal.now) == name) continue;
    left.push_back(j);
  }
  ai::CachedAnswer again = *kept;
  again.text = left.dump();
  cache_.put(std::move(again));
  Q_EMIT ghosts_changed(program, entry.offset);
}

std::vector<ai::PinnedNote> AiWork::pinned_for(const QString& program) const {
  std::vector<ai::PinnedNote> out = pinned_;
  if (program.isEmpty()) return out;
  // The program's notes while pinned, cut to a few thousand characters.
  if (const ai::Notes n = notes(program); n.pinned && !n.text.empty()) {
    constexpr std::size_t kMost = 6000;
    out.push_back({"Project notes", n.text.size() > kMost ? n.text.substr(0, kMost) + " …" : n.text});
  }
  return out;
}

ai::Notes AiWork::notes(const QString& program) const {
  const project::Project* project = workspace_.session().project();
  if (project == nullptr || program.isEmpty()) return {};
  return ai::read_notes(project->locator().sidecar(), program.toStdString());
}

Result<void> AiWork::set_notes(const QString& program, const ai::Notes& given, const ai::SectionAuthor& by) {
  const project::Project* project = workspace_.session().project();
  if (project == nullptr) return fail(Errc::InvalidArgument, "notes are kept in a project: open one");
  // Who wrote each section: as it was, or whoever changed it now, today.
  const ai::Notes was = notes(program);
  ai::SectionAuthor author = by;
  if (!author.author.empty() && author.date.empty()) author.date = QDate::currentDate().toString(Qt::ISODate).toStdString();
  ai::Notes n = given;
  n.authors = ai::authors_after(was.text, was.authors, n.text, author);
  if (auto kept = ai::keep_notes(project->locator().sidecar(), program.toStdString(), n); !kept) return kept;
  Q_EMIT notes_changed(program);
  return {};
}

Result<void> AiWork::add_to_notes(const QString& program, const QString& title, const QString& markdown, const QString& model) {
  ai::Notes n = notes(program);
  if (!n.text.empty() && n.text.back() != '\n') n.text += '\n';
  n.text += (n.text.empty() ? "" : "\n") + ("## " + title.toStdString()) + "\n\n" + markdown.trimmed().toStdString() + "\n";
  return set_notes(program, n, {.author = "ai", .model = model.toStdString()});  // its foot says who and when
}

std::vector<QString> AiWork::threads_about(const QString& program, program::Address entry) const { return about(threads(), program, entry); }

std::vector<QString> AiWork::about(const std::vector<ai::ChatSummary>& threads, const QString& program, program::Address entry) const {
  std::vector<QString> out;
  std::string name;
  for (const auto& d : workspace_.open_documents()) {
    if (d->loaded() && d->path() == program) {
      if (const program::Function* f = d->listing().function_at(entry); f != nullptr && f->symbol != nullptr) name = d->listing().symbols().name(*f->symbol);
    }
  }
  const std::string at = entry.str(), path = program.toStdString();
  for (const ai::ChatSummary& s : threads) {
    if (s.program != path) continue;
    const bool by_entry = std::ranges::find(s.entries, at) != s.entries.end();
    const bool by_name = s.entries.empty() && !name.empty() && std::ranges::find(s.functions, name) != s.functions.end();
    if (by_entry || by_name) out.push_back(q(s.chat));
  }
  return out;
}

std::optional<AiWork::FunctionSummary> AiWork::summary_of(const QString& program, program::Address entry) const {
  const ai::CachedAnswer* kept = cache_.latest(program.toStdString(), "summary:" + entry.str());
  if (kept == nullptr) return std::nullopt;
  return FunctionSummary{q(kept->text), q(kept->model), q(kept->time)};
}

void AiWork::keep_summary(const QString& program, program::Address entry, const QString& title, const QString& words, const QString& model, const QString& profile,
                          const QString& run) {
  const QString sentence = answer::first_sentence(words);
  if (program.isEmpty() || !entry.valid() || sentence.isEmpty()) return;
  ai::CachedAnswer kept;
  kept.ask = "summary";
  kept.program = program.toStdString();
  kept.subject = "summary:" + entry.str();
  kept.key = ai::cache_key("summary", json{{"program", kept.program}, {"entry", entry.str()}, {"text", sentence.toStdString()}}, profile.toStdString(), model.toStdString());
  kept.title = title.toStdString();
  kept.text = sentence.toStdString();
  kept.model = model.toStdString();
  kept.profile = profile.toStdString();
  kept.run = run.toStdString();
  kept.time = utc_now();
  cache_.put(std::move(kept));
  note_facts();
}

void AiWork::note_facts() {
  filed_threads_.reset();
  facts_timer_.start();
}

ChatScope AiWork::chat_scope() const {
  if (chat_.scope) return *chat_.scope;
  const settings::Context scope = workspace_.session().context();
  return host_.workspace_store().get(ai::keys::chat_chip_function, scope) ? ChatScope::Function : ChatScope::Selection;
}

void AiWork::set_chat_scope(ChatScope scope) { chat_.scope = scope; }

void AiWork::set_chat_context(ChatContext context) {
  chat_.context = std::move(context);
  if (!chat_.entries.empty() && !chat_.running && !chat_.read_only) keep_chat_transcript(chat_);
  Q_EMIT chat_changed();
}

ai::FunctionForm AiWork::chat_form() const {
  if (chat_.context.form) return *chat_.context.form;
  return ai::form_named(host_.workspace_store().get(ai::keys::context_function_form, workspace_.session().context()));
}

std::array<int, 3> AiWork::form_costs(ProgramDocument& document, const program::Function& function, const decomp::DecodedFunction* decompiled) const {
  const ai::ContextOptions options = ai::ContextOptions::from(host_.workspace_store(), workspace_.session().context());
  const ai::Prompts prompts(ai::user_prompts_dir(), {});
  std::array<int, 3> out{};
  for (const ai::FunctionForm form : {ai::FunctionForm::Both, ai::FunctionForm::Listing, ai::FunctionForm::Decompilation}) {
    json context = ai::function_context(document.listing(), function, decompiled, options.in_form(form));
    context["with_addresses"] = true;
    if (auto text = prompts.render("chat_attached", context)) out[static_cast<std::size_t>(form)] = ai::estimate_tokens(*text);
  }
  return out;
}

std::vector<const program::Function*> AiWork::functions_attached(const ProgramDocument& document) const {
  std::vector<const program::Function*> out;
  if (!document.loaded()) return out;
  const listing::ListingModel& m = document.listing();
  const auto add = [&](const program::Function* f) {
    if (f != nullptr && std::ranges::find(out, f) == out.end()) out.push_back(f);
  };
  for (const ContextItem& item : chat_.context.items) {
    const bool function = item.kind == ContextItem::Kind::Function && item.form != ai::FunctionForm::Listing;
    if (!function && item.kind != ContextItem::Kind::Callees) continue;
    const auto at = changeset::parse_address(document.program(), item.at);
    const program::Function* f = at ? m.function_at(*at) : nullptr;
    if (f == nullptr) continue;
    if (function) {
      add(f);
    } else {
      for (const program::Function* callee : callees_of(m, *f)) add(callee);
    }
  }
  return out;
}

std::optional<AiWork::Progress> AiWork::progress(const QString& thread) const {
  const auto it = progress_.find(thread);
  if (it == progress_.end()) return std::nullopt;
  return it->second;
}

void AiWork::attach_brief(const QString& program) {
  chat_.brief = program;
  Q_EMIT chat_changed();
}

void AiWork::attach_text(const QString& name, const QString& text) {
  chat_.along = text;
  chat_.along_name = name;
}

std::optional<ai::Brief> AiWork::brief(const QString& program) const {
  const project::Project* project = workspace_.session().project();
  if (project == nullptr) return std::nullopt;
  return ai::read_brief(project->locator().sidecar(), program.toStdString());
}

Result<int> AiWork::triage(const std::shared_ptr<ProgramDocument>& document, const QString& thread, const QString& profile) {
  if (document == nullptr || !document->loaded()) return fail(Errc::InvalidArgument, "the program isn't open");
  if (!thread.isEmpty()) {
    const AiChat* in = find_thread(thread);
    if (in == nullptr) return fail(Errc::NotFound, "that thread is gone");
    if (in->read_only) return fail(Errc::InvalidArgument, "this thread is to read: start a new one to ask about it");
    if (in->running || turn_in(thread) != nullptr || !in->asking.isEmpty()) return fail(Errc::Locked, "the thread is answering; stop it first");
    if (!in->program.isEmpty() && in->program != document->path()) return fail(Errc::InvalidArgument, "this thread is about " + in->program.toStdString() + ": start a new one");
  }
  const ai::ActionSpec* action = &ai::program_triage_action();
  const settings::Store& store = host_.workspace_store();
  auto running = std::make_shared<Running>();
  running->scope = workspace_.session().context();
  running->profile = !profile.isEmpty() ? profile.toStdString() : store.get(ai::keys::actions_profile, running->scope);
  std::shared_ptr<ai::Service> service = host_.service();
  auto client = service->client(ai::Surface::Builtin, running->profile, "built-in");
  if (!client) return std::unexpected(client.error());
  running->client = *client;
  running->document = document;
  running->action = action;
  const listing::ListingModel& model = document->listing();
  const std::vector<program::Address> chosen = ai::triage_functions(model, 6);

  AiAnswer a;
  a.id = next_id_++;
  a.action = QStringLiteral("triage");
  a.title = tr("Triage %1").arg(document->name());
  a.program = document->path();
  a.entry = !chosen.empty() ? chosen.front() : program::Address{};
  if (const ai::Profile* p = service->profile(running->profile)) {
    a.profile = q(p->name);
    a.model = q(p->model);
  }
  const int id = a.id;
  if (AiChat* c = thread.isEmpty() ? nullptr : find_thread(thread)) {
    a.thread = thread;
    running->history = c->history;
    AiChatEntry asked;
    asked.kind = AiChatEntry::Kind::User;
    asked.text = tr("Triage");
    asked.by = said_by(a);
    asked.answer = id;
    c->entries.push_back(std::move(asked));
    AiChatEntry said;
    said.kind = AiChatEntry::Kind::Assistant;
    said.answer = id;
    c->entries.push_back(std::move(said));
    if (c->program.isEmpty()) c->program = document->path();
    c->answer = id;
    c->settled = false;
    c->running = true;
    c->time = q(utc_now());
    progress_[thread] = {QDateTime::currentMSecsSinceEpoch()};
  }
  answers_.push_back(a);
  running_[id] = running;
  Q_EMIT answer_added(id);
  if (!thread.isEmpty()) Q_EMIT chat_changed();
  // The functions that matter most, decompiled; the request once they're all in.
  running->waiting = chosen.size();
  for (program::Address entry : chosen) running->code.emplace_back(entry, nullptr);
  if (chosen.empty()) {
    triage_ask(id);
    return id;
  }
  for (std::size_t k = 0; k < chosen.size(); ++k) {
    const program::Function* f = model.function_at(chosen[k]);
    if (f == nullptr) {
      --running->waiting;
      continue;
    }
    running->tickets.push_back(document->decompile(*f, [this, id, k](std::shared_ptr<const DecompiledResult> result) {
      const auto it = running_.find(id);
      if (it == running_.end()) return;
      const std::shared_ptr<Running> r = it->second;
      if (k < r->code.size()) r->code[k].second = std::move(result);
      if (r->waiting > 0 && --r->waiting == 0) triage_ask(id);
    }));
  }
  if (running->waiting == 0) triage_ask(id);
  return id;
}

void AiWork::triage_ask(int id) {
  const auto it = running_.find(id);
  if (it == running_.end()) return;
  const std::shared_ptr<Running> r = it->second;
  r->tickets.clear();
  auto doc = r->document.lock();
  if (doc == nullptr || !doc->loaded()) return finish(id, fail(Errc::Canceled, "the program closed"));
  const listing::ListingModel& m = doc->listing();
  std::vector<std::pair<const program::Function*, const decomp::DecodedFunction*>> code;
  for (const auto& [entry, result] : r->code) {
    if (const program::Function* f = m.function_at(entry); f != nullptr && result != nullptr && result->function != nullptr) code.emplace_back(f, result->function.get());
  }
  json overview = ai::program_overview(m, code);
  const settings::Store& s = host_.workspace_store();
  std::shared_ptr<ai::Service> svc = host_.service();
  ai::ActionRequest request;
  request.action = r->action;
  request.options = ai::ContextOptions::from(s, r->scope);
  if (const ai::Profile* p = svc->profile(r->profile)) {
    request.capabilities = ai::cached_capabilities(p->base_url, p->model).value_or(ai::Capabilities{}).with(p->capabilities);
    request.context_window = p->context_window ? *p->context_window : request.capabilities.context_window.value_or(0);
  }
  std::filesystem::path project_prompts;
  if (const project::Project* project = workspace_.session().project(); project != nullptr && s.get(ai::keys::prompts_project, r->scope)) {
    project_prompts = ai::project_prompts_dir(project->locator().sidecar());
  }
  r->prompts = std::make_unique<ai::Prompts>(ai::user_prompts_dir(), project_prompts);
  request.prompts = r->prompts.get();
  // Fitted here, as a program's overview is cut (the request's own fitting is a function's).
  const int budget = request.options.max_tokens > 0 ? request.options.max_tokens
                     : request.context_window > 0   ? request.context_window - ai::answer_budget(request.options.answer_tokens, request.context_window)
                                                    : 0;
  if (budget > 0) {
    auto fitted = ai::fit_overview(std::move(overview), budget, [&](const json& o) -> Result<int> {
      auto messages = r->prompts->messages(r->action->prompt, o);
      if (!messages) return std::unexpected(messages.error());
      int n = 0;
      for (const json& message : *messages) n += ai::estimate_tokens(json_field(message, "content", "")) + 8;
      return n;
    });
    if (!fitted) return finish(id, std::unexpected(fitted.error()));
    overview = std::move(*fitted);
  }
  r->sources = {{"functions", overview["code"].size()},
                {"strings", overview["strings"].size()},
                {"imports", json_field(overview, "import_count", 0)},
                {"unnamed", overview["functions"]["unnamed"]},
                {"total", overview["functions"]["count"]}};
  request.context = std::move(overview);
  request.context_window = 0;  // fitted already
  if (r->history.is_array()) request.history = r->history;
  QPointer<AiWork> self(this);
  r->run = ai::ActionRun::start(
      r->client, std::move(request),
      [self, id](const ai::ChatDelta& d) {
        QMetaObject::invokeMethod(
            self,
            [self, id, d] {
              if (self == nullptr) return;
              AiAnswer* a = self->find(id);
              if (a == nullptr) return;
              a->reasoning += q(d.reasoning);
              if (const auto p = self->progress_.find(a->thread); p != self->progress_.end() && !d.content.empty()) {
                p->second.wrote(d.content.size(), QDateTime::currentMSecsSinceEpoch());
              }
              Q_EMIT self->answer_changed(id);
            },
            Qt::QueuedConnection);
      },
      [self, id](Result<ai::ActionResult> done, const ai::Usage& spent) {
        QMetaObject::invokeMethod(
            self,
            [self, id, spent, done = std::move(done)]() mutable {
              if (self != nullptr) self->finish(id, std::move(done), spent);
            },
            Qt::QueuedConnection);
      });
}

Result<void> AiWork::set_pinned_notes(std::vector<ai::PinnedNote> notes) {
  const project::Project* project = workspace_.session().project();
  if (project == nullptr) return fail(Errc::InvalidArgument, "open a project first");
  if (auto kept = ai::keep_pinned(project->locator().sidecar(), notes); !kept) return kept;
  pinned_ = std::move(notes);
  Q_EMIT chat_changed();
  return {};
}

std::vector<AiWork::SharedPart> AiWork::shared_contexts(ProgramDocument& document, const std::vector<Mention>& mentions, const std::vector<ContextItem>& items, const program::Function* chip, bool callees,
                                                        const std::map<std::int64_t, std::shared_ptr<const DecompiledResult>>& c, const ai::Prompts& prompts,
                                                        const ai::ContextOptions& options, int budget) const {
  struct Part {
    SharedPart said;
    std::optional<json> context = std::nullopt;  ///< a function's, to fit
    const char* prompt = nullptr;
    int tokens = 0;
  };
  std::vector<Part> parts;
  listing::ListingModel& m = document.listing();
  std::vector<const program::Function*> told;  // each function once
  if (chip != nullptr) told.push_back(chip);
  const auto function_part = [&](const program::Function& f, QString name, bool callee, const ai::ContextOptions& in_form, int item = -1) {
    if (std::ranges::find(told, &f) != told.end()) return;
    told.push_back(&f);
    const auto known = c.find(static_cast<std::int64_t>(f.entry.offset));
    const decomp::DecodedFunction* decoded = known != c.end() && known->second != nullptr ? known->second->function.get() : nullptr;
    json context = ai::function_context(m, f, decoded, in_form);
    context["with_addresses"] = true;
    const char* prompt = callee ? "chat_callee" : item >= 0 ? "chat_attached" : "chat_mention";
    if (auto text = prompts.render(prompt, context)) {
      const int n = ai::estimate_tokens(*text);
      parts.push_back({{std::move(name), callee, std::move(*text), item}, std::move(context), prompt, n});
    }
  };
  // What was added to the thread, in its order.
  for (std::size_t k = 0; k < items.size(); ++k) {
    const ContextItem& item = items[k];
    const int index = static_cast<int>(k);
    const auto at = item.at.empty() ? Result<program::Address>(fail(Errc::NotFound, "")) : changeset::parse_address(document.program(), item.at);
    const program::Function* f = at ? m.function_at(*at) : nullptr;
    const std::string name = item.name.toStdString();
    std::string text;
    using K = ContextItem::Kind;
    switch (item.kind) {
      case K::Function:
        if (f != nullptr) function_part(*f, tr("%1 · %2").arg(item.name, form_word(item.form)), false, options.in_form(item.form), index);
        continue;
      case K::Type: {
        std::string c_text = program::plain_text(program::type_as_c(m.types(), item.type));
        while (!c_text.empty() && c_text.back() == '\n') c_text.pop_back();
        if (c_text.empty()) continue;
        text = "The user attached the type `" + name + "`:\n```c\n" + c_text + "\n```";
        break;
      }
      case K::Range: {
        const auto to = changeset::parse_address(document.program(), item.to);
        if (!at || !to) continue;
        program::AddressSet range;
        range.add(*at, *to);
        const json listing = ai::selection_context(m, range, options);
        text = "The user attached the listing of " + json_field(listing, "text", name) + ":\n```\n" + json_field(listing, "listing", "") + "\n```";
        break;
      }
      case K::String:
      case K::References: {
        if (!at) continue;
        std::string users;
        int shown = 0, more = 0;
        for (const listing::ListingModel::Xref& x : m.references_to(*at)) {
          if (!x.from.valid()) continue;
          if (++shown > kMostReferences) {
            ++more;
            continue;
          }
          const program::Function* in = m.function_containing(x.from);
          users += "\n- " + program::ghidra_address_string(x.from) + (in != nullptr && in->symbol != nullptr ? " in " + m.symbols().name(*in->symbol) : std::string()) + ": " + x.type;
        }
        if (more > 0) users += "\n- and " + std::to_string(more) + " more";
        const std::string where = program::ghidra_address_string(*at);
        text = item.kind == K::String ? "The user attached the string at " + where + ": " + name : "The user attached the references to " + name + " (" + where + ")";
        text += users.empty() ? std::string("\nNothing refers to it.") : "\nReferred to from:" + users;
        break;
      }
      case K::Callers: {
        if (f == nullptr) continue;
        const std::string of = f->symbol != nullptr ? m.symbols().name(*f->symbol) : item.at;
        text = "What calls `" + of + "`:";
        const analysis::calls::ListingReader reader(m);
        std::vector<const program::Function*> seen;
        for (const analysis::calls::Call& call : analysis::calls::callers(reader, *f)) {
          if (call.caller == nullptr || std::ranges::find(seen, call.caller) != seen.end()) continue;
          seen.push_back(call.caller);
          if (seen.size() > static_cast<std::size_t>(kMostReferences)) continue;
          text += "\n- " + program::ghidra_address_string(call.caller->entry) + ": " + m.signature(*call.caller);
        }
        if (seen.size() > static_cast<std::size_t>(kMostReferences)) text += "\n- and " + std::to_string(seen.size() - static_cast<std::size_t>(kMostReferences)) + " more";
        if (seen.empty()) text += " nothing found.";
        break;
      }
      case K::Callees:
        if (f != nullptr) {
          for (const program::Function* callee : callees_of(m, *f)) {
            function_part(*callee, callee->symbol != nullptr ? q(m.symbols().name(*callee->symbol)) : q(program::ghidra_address_string(callee->entry)), true, options, index);
          }
        }
        continue;
      case K::Notes: {
        const ai::Notes kept = notes(document.path());
        if (kept.text.empty()) continue;
        text = "The notes kept on the program:\n\n" + kept.text;
        break;
      }
      case K::Overview: continue;  // apart: it's fitted as its own
    }
    const int n = ai::estimate_tokens(text);
    parts.push_back({{item.name, false, std::move(text), index}, std::nullopt, nullptr, n});
  }
  for (const Mention& mention : mentions) {
    const std::string at = program::ghidra_address_string(mention.at);
    // A string's quotes are its own; a name's are only how it was written.
    const bool quoted = mention.entity != answer::Entity::String && mention.name.size() > 2 && mention.name.startsWith(QLatin1Char('"')) && mention.name.endsWith(QLatin1Char('"'));
    const std::string name = (quoted ? mention.name.mid(1).chopped(1) : mention.name).toStdString();
    const QString said = QLatin1Char('@') + mention.name;
    std::string text;
    switch (mention.entity) {
      case answer::Entity::Function:
        if (const program::Function* f = m.function_at(mention.at)) function_part(*f, said, false, options);
        continue;
      case answer::Entity::Type: {
        text = program::plain_text(program::type_as_c(m.types(), mention.type));
        while (!text.empty() && text.back() == '\n') text.pop_back();
        text = "The message mentions the type `" + name + "`:\n```c\n" + text + "\n```";
        break;
      }
      case answer::Entity::String: {
        std::vector<std::string> users;
        for (const listing::ListingModel::Xref& x : m.references_to(mention.at)) {
          if (const program::Function* user = m.function_containing(x.from); user != nullptr && user->symbol != nullptr) {
            const std::string n = m.symbols().name(*user->symbol);
            if (std::ranges::find(users, n) == users.end() && users.size() < 8) users.push_back(n);
          }
        }
        // One that's mentioned by its address: what it says.
        const auto of = std::ranges::find_if(m.places(), [&](const listing::ListingModel::Place& p) { return p.kind == listing::ListingModel::Place::Kind::String && p.address == mention.at; });
        text = "The message mentions the string at " + at + ": " + (name.starts_with('"') || of == m.places().end() ? name : '"' + of->name + '"');
        if (!users.empty()) {
          text += "\nUsed in:";
          for (const std::string& u : users) text += " " + u;
        }
        break;
      }
      case answer::Entity::Label:
      case answer::Entity::Address: {
        text = "The message mentions " + (mention.entity == answer::Entity::Label ? "`" + name + "` at " + at : at);
        if (const program::Function* in = m.function_containing(mention.at); in != nullptr && in->symbol != nullptr) text += ", in " + m.symbols().name(*in->symbol);
        text += ".";
        break;
      }
      default: continue;
    }
    const int n = ai::estimate_tokens(text);
    parts.push_back({{said, false, std::move(text)}, std::nullopt, nullptr, n});
  }
  if (callees && chip != nullptr) {
    for (const program::Function* f : callees_of(m, *chip)) {
      function_part(*f, f->symbol != nullptr ? q(m.symbols().name(*f->symbol)) : q(program::ghidra_address_string(f->entry)), true, options);
    }
  }
  // Over the budget: each gets an equal share of it, those under theirs kept whole and the rest
  // shared again; a function over its share is fitted to it (its least useful parts cut first).
  int total = 0;
  for (const Part& p : parts) total += p.tokens;
  if (budget > 0 && total > budget && !parts.empty()) {
    std::vector<int> sizes;
    for (const Part& p : parts) sizes.push_back(p.tokens);
    std::ranges::sort(sizes);
    int left = budget;
    int share = budget / static_cast<int>(sizes.size());
    for (std::size_t k = 0; k < sizes.size(); ++k) {
      share = left / static_cast<int>(sizes.size() - k);
      if (sizes[k] > share) break;
      left -= sizes[k];
    }
    for (Part& p : parts) {
      if (p.tokens <= share || !p.context) continue;
      const auto render = [&](const json& context) { return prompts.render(p.prompt, context); };
      auto fitted = ai::fit_context(*p.context, share, [&](const json& context) -> Result<int> {
        auto text = render(context);
        if (!text) return std::unexpected(text.error());
        return ai::estimate_tokens(*text);
      });
      if (!fitted) continue;  // it can't be cut that far: as it is
      if (auto text = render(*fitted)) p.said.text = std::move(*text);
    }
  }
  std::vector<SharedPart> out;
  for (Part& p : parts) {
    while (!p.said.text.empty() && (p.said.text.back() == '\n' || p.said.text.back() == ' ')) p.said.text.pop_back();
    out.push_back(std::move(p.said));
  }
  return out;
}
int AiWork::ContextEstimate::total() const {
  int n = 0;
  for (const ContextPart& p : parts) n += p.tokens;
  return n;
}

AiWork::ContextEstimate AiWork::estimate(const std::shared_ptr<ProgramDocument>& document, const program::Function* function, const decomp::DecodedFunction* decompiled,
                                        const program::AddressSet& selection, const QString& text, bool agent, const std::vector<Mention>& mentions,
                                        const std::map<std::int64_t, std::shared_ptr<const DecompiledResult>>& c) const {
  ContextEstimate out;
  const settings::Store& store = host_.workspace_store();
  const settings::Context scope = workspace_.session().context();
  const std::string profile = chat_.chosen.isEmpty() ? store.get(ai::keys::chat_profile, scope) : chat_.chosen.toStdString();
  if (const ai::Profile* p = host_.profiles().resolve(profile)) {
    const ai::Capabilities caps = ai::cached_capabilities(p->base_url, p->model).value_or(ai::Capabilities{}).with(p->capabilities);
    out.window = p->context_window ? *p->context_window : caps.context_window.value_or(0);
  }
  const auto tokens_of = [](const json& messages) {
    int n = 0;
    for (const json& m : messages) n += ai::estimate_tokens(json_field(m, "content", "")) + 8;
    return n;
  };
  std::filesystem::path project_prompts;
  if (const project::Project* project = workspace_.session().project(); project != nullptr && store.get(ai::keys::prompts_project, scope)) {
    project_prompts = ai::project_prompts_dir(project->locator().sidecar());
  }
  const ai::Prompts prompts(ai::user_prompts_dir(), project_prompts);
  // The instructions, and what's pinned (counted apart).
  json about = {{"tools", true}, {"writes", agent}, {"follow_ups", store.get(ai::keys::chat_follow_ups, scope)}, {"pinned", json::array()}};
  if (document != nullptr && document->loaded()) about["program"] = ai::program_context(document->listing());
  if (auto system = prompts.messages("chat", about)) out.parts.push_back({tr("Instructions"), tokens_of(*system)});
  if (const std::vector<ai::PinnedNote> pinned = pinned_for(document != nullptr ? document->path() : chat_.program); !pinned.empty()) {
    int n = 0;
    for (const ai::PinnedNote& p : pinned) n += ai::estimate_tokens(p.label + ": " + p.text) + 2;
    out.parts.push_back({tr("Pinned notes"), n});
  }
  if (const int said = tokens_of(chat_.history); said > 0) out.parts.push_back({tr("What's been said"), said});
  // What the chips attach.
  const ai::ContextOptions options = ai::ContextOptions::from(store, scope);
  if (document != nullptr && document->loaded() && function != nullptr) {
    const ai::FunctionForm form = chat_form();
    json context = ai::function_context(document->listing(), *function, decompiled, options.in_form(form));
    context["with_addresses"] = true;
    if (auto told = prompts.render("chat_function", context)) {
      const listing::ListingModel& m = document->listing();
      const QString name = function->symbol != nullptr ? q(m.symbols().name(*function->symbol)) : q(program::ghidra_address_string(function->entry));
      const QString said = tr("%1 · %2").arg(name, form_word(form));
      out.parts.push_back({decompiled != nullptr || form == ai::FunctionForm::Listing ? said : tr("%1 (its C not counted yet)").arg(said), ai::estimate_tokens(*told)});
    }
  }
  if (document != nullptr && document->loaded() && !selection.empty()) {
    if (auto told = prompts.render("chat_selection", json{{"selection", ai::selection_context(document->listing(), selection, options)}})) {
      out.parts.push_back({tr("Selection"), ai::estimate_tokens(*told)});
    }
  }
  const ChatScope scope_now = chat_scope();
  if (document != nullptr && document->loaded()) {
    const std::vector<ContextItem>& items = chat_.context.items;
    const int share = options.max_tokens > 0 ? options.max_tokens : out.window > 0 ? (items.empty() ? out.window / 4 : out.window / 2) : 0;
    int callees = 0, callee_tokens = 0;
    for (const SharedPart& part : shared_contexts(*document, mentions, items, function, function != nullptr && scope_now >= ChatScope::Callees, c, prompts, options, share)) {
      if (!part.callee) {
        out.parts.push_back({part.name, ai::estimate_tokens(part.text)});
        continue;
      }
      ++callees;
      callee_tokens += ai::estimate_tokens(part.text);
    }
    if (callees > 0) out.parts.push_back({tr("Its callees (%1)").arg(callees), callee_tokens});
    if (scope_now == ChatScope::Program || std::ranges::any_of(items, [](const ContextItem& i) { return i.kind == ContextItem::Kind::Overview; })) {
      if (auto outline = prompts.render("chat_overview", ai::program_overview(document->listing(), {}))) {
        out.parts.push_back({tr("Program overview"), share > 0 ? std::min(share, ai::estimate_tokens(*outline)) : ai::estimate_tokens(*outline)});
      }
    }
  }
  if (!text.trimmed().isEmpty()) out.parts.push_back({tr("Your message"), ai::estimate_tokens(text.toStdString()) + 8});
  return out;
}

Result<void> AiWork::ask_about_thread() {
  QStringList said;
  for (const AiChatEntry& e : chat_.entries) {
    if (e.kind == AiChatEntry::Kind::Assistant && !e.text.trimmed().isEmpty()) said << e.text.trimmed();
  }
  if (said.isEmpty()) return fail(Errc::NotFound, "there's nothing said in it to ask about");
  constexpr qsizetype kMost = 24'000;  // of its words, in characters: some six thousand tokens
  AiChat b;
  b.program = chat_.program;
  b.chosen = chat_.chosen;
  b.scope = chat_.scope;
  const QString title = chat_.title.isEmpty() ? tr("a thread") : chat_.title;
  b.title = tr("About %1").arg(title);
  b.history = json::array({{{"role", "user"}, {"content", "For background, from before (" + title.toStdString() + "):\n\n" + said.join(QStringLiteral("\n\n")).left(kMost).toStdString()}},
                           {{"role", "assistant"}, {"content", "I have read it. What would you like to know?"}}});
  b.id = q("chat-" + new_run_id().substr(4));
  b.started = b.time = q(utc_now());
  note_in(b, tr("What “%1” says goes with this thread.").arg(title));
  put_away();
  chat_ = std::move(b);
  Q_EMIT chat_changed();
  return {};
}

Result<void> AiWork::branch(std::size_t entry) {
  if (entry >= chat_.entries.size()) return fail(Errc::NotFound, "that answer is gone");
  const AiChatEntry& at = chat_.entries[entry];
  if (at.history < 0) return fail(Errc::InvalidArgument, "only a finished answer can be branched from");
  AiChat b;
  b.program = chat_.program;
  b.chosen = chat_.chosen;
  b.agent = chat_.agent;
  b.scope = chat_.scope;
  b.profile = chat_.profile;
  b.model = chat_.model;
  QString title = chat_.title;
  if (title.isEmpty()) {
    const auto first = std::ranges::find(chat_.entries, AiChatEntry::Kind::User, &AiChatEntry::kind);
    title = first != chat_.entries.end() ? first->text.simplified().left(48) : QString();
  }
  b.title = tr("%1 (branch)").arg(title);
  b.entries.assign(chat_.entries.begin(), chat_.entries.begin() + static_cast<std::ptrdiff_t>(entry) + 1);
  for (AiChatEntry& e : b.entries) e.answer = 0;  // an action's answer stays with its own thread
  b.history = json::array();
  for (int i = 0; i < at.history && i < static_cast<int>(chat_.history.size()); ++i) b.history.push_back(chat_.history[static_cast<std::size_t>(i)]);
  b.id = q("chat-" + new_run_id().substr(4));
  b.started = b.time = q(utc_now());
  put_away();
  chat_ = std::move(b);
  keep_chat_transcript(chat_);
  Q_EMIT chat_changed();
  return {};
}

bool AiWork::steerable() const {
  return chat_.running && std::ranges::any_of(turns_, [&](const std::shared_ptr<ChatTurn>& t) { return t->chat == chat_.id && t->agent; });
}

Result<void> AiWork::steer(const QString& text, bool interrupt) {
  const QString words = text.trimmed();
  if (words.isEmpty()) return fail(Errc::InvalidArgument, "say something to steer it with");
  std::shared_ptr<ChatTurn> turn;
  for (const std::shared_ptr<ChatTurn>& t : turns_) {
    if (t->chat == chat_.id && t->agent) turn = t;
  }
  if (turn == nullptr || !chat_.running) return fail(Errc::InvalidArgument, "no agent run is going in this thread to steer");
  AiChatEntry e;
  e.kind = AiChatEntry::Kind::User;
  e.text = words;
  e.steer = 0;
  e.steer_waiting = true;
  chat_.entries.push_back(std::move(e));
  if (turn->run != nullptr) {
    turn->run->steer(words.toStdString(), interrupt);
  } else {
    turn->steers.push_back(words.toStdString());  // it hasn't begun: for it once it does
  }
  Q_EMIT chat_changed();
  return {};
}

void AiWork::queue(const QString& text) {
  chat_.queued.push_back(text.trimmed());
  Q_EMIT chat_changed();
}

void AiWork::unqueue(std::size_t index) {
  if (index >= chat_.queued.size()) return;
  chat_.queued.erase(chat_.queued.begin() + static_cast<std::ptrdiff_t>(index));
  Q_EMIT chat_changed();
}

std::optional<QString> AiWork::take_queued() {
  if (chat_.queued.empty()) return std::nullopt;
  QString first = std::move(chat_.queued.front());
  chat_.queued.erase(chat_.queued.begin());
  return first;
}

std::vector<QString> AiWork::take_all_queued() { return std::exchange(chat_.queued, {}); }

Result<void> AiWork::carry_on() {
  std::shared_ptr<ProgramDocument> document;
  for (const auto& d : workspace_.open_documents()) {
    if (d->path() == chat_.program && d->loaded()) document = d;
  }
  return send(document, nullptr, {}, tr("Continue from where you stopped."), chat_.agent);
}

Result<void> AiWork::retry(const QString& profile, std::vector<Mention> mentions) {
  if (chat_.running || turn_in(chat_.id) != nullptr) return fail(Errc::Locked, "the thread is answering; stop it first");
  if (chat_.read_only) return fail(Errc::InvalidArgument, "this thread is to read: start a new one to ask about it");
  // The last thing asked: what came after it goes, and it's asked again.
  const auto asked = std::ranges::find_if(chat_.entries.rbegin(), chat_.entries.rend(), [](const AiChatEntry& e) { return e.kind == AiChatEntry::Kind::User && e.steer < 0; });
  if (asked == chat_.entries.rend()) return fail(Errc::NotFound, "nothing was asked in this thread");
  const AiChatEntry was = *asked;
  const auto at = static_cast<std::ptrdiff_t>(chat_.entries.size()) - 1 - std::distance(chat_.entries.rbegin(), asked);
  // Refused (no profile, nothing open …), the thread is as it was: the model knows what it shows.
  const AiChat before = chat_;
  std::shared_ptr<ProgramDocument> document;
  for (const auto& d : workspace_.open_documents()) {
    if (d->path() == chat_.program && d->loaded()) document = d;
  }
  // An action: the action again, on its function.
  if (was.answer != 0) {
    const AiAnswer* a = answer(was.answer);
    if (a == nullptr) return fail(Errc::NotFound, "that action's answer is gone: run it again from its menu");
    if (document == nullptr) {
      for (const auto& d : workspace_.open_documents()) {
        if (d->path() == a->program && d->loaded()) document = d;
      }
    }
    if (document == nullptr) return fail(Errc::InvalidArgument, "open " + a->program.toStdString() + " to ask again");
    const program::Function* f = document->listing().function_at(a->entry);
    if (f == nullptr) return fail(Errc::NotFound, "the function is gone");
    const ai::ActionSpec* spec = ai::find_action(a->action.toStdString());
    const QString target = spec != nullptr && spec->target ? a->title.section(QStringLiteral(": "), -1) : QString();
    const QString action = a->action;
    // The new answer under the earlier one, which folds; the history as it was when it was asked.
    fold_earlier(chat_, static_cast<std::size_t>(at));
    if (was.history >= 0 && was.history < static_cast<int>(chat_.history.size())) chat_.history.erase(chat_.history.begin() + was.history, chat_.history.end());
    chat_.answer = 0;
    again_ = static_cast<std::size_t>(at);
    auto started = run(document, *f, action, target, chat_.id);
    again_.reset();
    if (!started) {
      chat_ = before;
      Q_EMIT chat_changed();
      return std::unexpected(started.error());
    }
    Q_EMIT chat_changed();
    return {};
  }
  // A message: as it was sent, on its function where it went with one.
  const program::Function* f = nullptr;
  if (document != nullptr && !was.function.isEmpty()) {
    if (const auto a = document->listing().find(was.function.toStdString())) f = document->listing().function_at(*a);
  }
  if (!profile.isEmpty()) set_chat_profile(profile);
  // The new answer under the earlier one, which folds; the history as it was when it was asked.
  fold_earlier(chat_, static_cast<std::size_t>(at));
  if (was.history >= 0 && was.history < static_cast<int>(chat_.history.size())) chat_.history.erase(chat_.history.begin() + was.history, chat_.history.end());
  chat_.last_function_context.clear();
  chat_.last_selection_context.clear();
  chat_.last_overview_context.clear();
  for (ContextItem& item : chat_.context.items) item.told.clear();
  again_ = static_cast<std::size_t>(at);
  chat_.along = was.along;
  auto sent = send(document, f, {}, was.text, chat_.agent, std::nullopt, std::move(mentions));
  again_.reset();
  if (!sent) {
    chat_ = before;
    Q_EMIT chat_changed();
  }
  return sent;
}

void AiWork::set_chat_profile(const QString& name) {
  if (name == chat_.chosen) return;
  chat_.chosen = name;
  chat_.asking.clear();  // it was about the profile it had
  Q_EMIT chat_changed();
}

void AiWork::set_asking(const QString& host) {
  if (host == chat_.asking) return;
  chat_.asking = host;
  Q_EMIT chat_changed();
}

void AiWork::open_answer_thread(int id) {
  AiAnswer* a = find(id);
  if (a == nullptr || !a->thread.isEmpty()) return;
  // Its title: the action and what it's on ("Explain · parse_record"); what was asked: the action,
  // its function as a chip.
  const ai::ActionSpec* spec = ai::find_action(a->action.toStdString());
  const QString action = spec != nullptr ? q(spec->title) : QString();
  QString on;
  if (!action.isEmpty() && a->title.startsWith(action + QLatin1Char(' '))) on = a->title.mid(action.size() + 1);
  AiChat t;
  // A batch's report: one thread for the batch, whenever its report is made again.
  t.id = a->report && !a->run.isEmpty() ? QStringLiteral("chat-") + a->run : q("chat-" + new_run_id().substr(4));
  t.report = a->report;
  t.program = a->program;
  t.title = on.isEmpty() ? a->title : action + QStringLiteral(" · ") + on;
  t.profile = a->profile;
  t.model = a->model;
  t.started = t.time = q(utc_now());
  t.answer = id;
  t.read_only = a->reopened;
  t.running = a->state == AiAnswer::State::Running;
  AiChatEntry asked;
  asked.kind = AiChatEntry::Kind::User;
  asked.text = on.isEmpty() ? a->title : action;
  if (!on.isEmpty()) asked.function = on.section(QStringLiteral(": "), 0, 0);
  if (const QString target = on.section(QStringLiteral(": "), 1); !target.isEmpty()) asked.with << target;  // the variable it's about
  if (a->entry.valid()) asked.filed << q(a->entry.str());
  asked.by = said_by(*a);
  asked.answer = id;
  t.entries.push_back(std::move(asked));
  if (t.running) progress_[t.id] = {QDateTime::currentMSecsSinceEpoch()};
  AiChatEntry answer;
  answer.kind = AiChatEntry::Kind::Assistant;
  answer.text = a->text;
  answer.reasoning = a->reasoning;
  answer.answer = id;
  t.entries.push_back(std::move(answer));
  a->thread = t.id;
  // In front, the thread that was going behind; a batch's report behind, not in the way.
  if (a->report) {
    live_.push_back(std::move(t));
  } else {
    put_away();
    chat_ = std::move(t);
  }
  Q_EMIT chat_changed();
  sync_thread(id);  // one that's over already (kept, reopened) says so now
}

void AiWork::sync_thread(int id) {
  const AiAnswer* a = id != 0 ? answer(id) : nullptr;
  if (a == nullptr || a->thread.isEmpty()) return;
  AiChat* c = find_thread(a->thread);
  if (c == nullptr || c->answer != id || c->settled) return;
  using Kind = AiChatEntry::Kind;
  // Its answer: the entry it streams into (the one that asked for it carries its id too).
  const auto said = std::ranges::find_if(c->entries, [&](const AiChatEntry& e) { return e.answer == id && e.kind != Kind::User; });
  if (said != c->entries.end()) {
    said->text = a->text;
    said->reasoning = a->reasoning;
  }
  c->running = a->state == AiAnswer::State::Running;
  if (c->running) {
    Q_EMIT chat_changed();
    return;
  }
  // Ended: how, in the thread; what it cost; its exchange to carry on from; kept as threads are.
  c->settled = true;
  const qint64 began = progress_.contains(c->id) ? progress_[c->id].started : 0;
  progress_.erase(c->id);
  c->time = q(utc_now());
  if (!a->model.isEmpty()) c->model = a->model;
  c->prompt_tokens += a->prompt_tokens;
  c->completion_tokens += a->completion_tokens;
  c->cached_tokens += a->cached_tokens;
  if (a->state == AiAnswer::State::Done) {
    if (!a->history.empty()) c->history = a->history;
    if (said != c->entries.end()) {
      said->in = a->prompt_tokens;
      said->out = a->completion_tokens;
      said->cached = a->cached_tokens;
      if (began > 0) said->ms = static_cast<int>(QDateTime::currentMSecsSinceEpoch() - began);
      said->history = static_cast<int>(c->history.size());
      said->when = q(utc_now());
      // A card's next questions.
      if (!a->card.isEmpty()) {
        const json card = json::parse(a->card.toStdString(), nullptr, false);
        if (const auto f = card.is_object() ? card.find("follow_ups") : card.end(); card.is_object() && f != card.end() && f->is_array()) {
          for (const json& q_ : *f) {
            if (q_.is_string() && said->follow_ups.size() < 3) said->follow_ups << q(q_.get<std::string>());
          }
        }
      }
    }
    // Proposals: a note of them, which is their card while they wait.
    const ai::ActionSpec* spec = ai::find_action(a->action.toStdString());
    const bool proposals = !a->run.isEmpty() && (spec == nullptr || spec->answer != ai::ActionSpec::Answer::Text) &&
                           (a->proposals > 0 || std::ranges::any_of(review_, [&](const ReviewRun& r) { return r.id == a->run; }));
    if (proposals && said != c->entries.end()) {
      said->kind = Kind::Note;
      said->changes = a->run;
      said->reasoning.clear();
    }
    if (!proposals && a->card.isEmpty() && a->text.trimmed().isEmpty()) nothing_in(*c, a->prompt_tokens, a->completion_tokens);
    // From the answers kept: nothing was sent.
    if (a->cached) note_in(*c, a->asked.isEmpty() ? tr("Kept from before: nothing was sent.") : tr("Kept from %1: nothing was sent.").arg(a->asked));
    if (!a->truncated.isEmpty()) note_in(*c, tr("Left out to fit: %1.").arg(a->truncated.join(QStringLiteral(", "))));
    // Asked for twice, and it came as words. Words that are an answer are shown as one; where it
    // was trying to be what was asked for, that's said.
    if (a->unshaped && a->text.contains(QLatin1Char('{'))) {
      note_in(*c, tr("The model didn't keep to the form asked for, so there are no cards. It was asked twice."));
      c->entries.back().ended = QStringLiteral("unshaped");
    }
  } else {
    if (said != c->entries.end() && said->text.trimmed().isEmpty() && said->reasoning.isEmpty()) c->entries.erase(said);
    if (a->state == AiAnswer::State::Stopped) {
      note_in(*c, tr("Stopped."));
    } else {
      failed_in(*c, Error{Errc::Io, a->error.toStdString()});
    }
  }
  if (!c->read_only || c->report) keep_chat_transcript(*c);  // a batch's report is kept, to read
  Q_EMIT chat_changed();
}

Result<void> AiWork::edit_kept_thread(const QString& id, const std::function<void(ai::ChatTranscript&)>& change) {
  const project::Project* project = workspace_.session().project();
  if (project == nullptr) return fail(Errc::InvalidArgument, "open a project first");
  const std::filesystem::path sidecar = project->locator().sidecar();
  auto t = ai::read_chat(sidecar, id.toStdString());
  if (!t) return std::unexpected(t.error());
  change(*t);
  if (auto kept = ai::keep_chat(sidecar, *t); !kept) return std::unexpected(kept.error());
  return {};
}

Result<void> AiWork::rename_thread(const QString& id, const QString& title) {
  const QString said = title.simplified();
  // This session's: as it is; kept already, its file too. Else only its file.
  AiChat* c = find_thread(id);
  if (c != nullptr) c->title = said;
  if (c == nullptr || !c->transcript.isEmpty()) {
    if (auto r = edit_kept_thread(id, [&](ai::ChatTranscript& t) { t.title = said.toStdString(); }); !r) return r;
  }
  Q_EMIT chat_changed();
  return {};
}

Result<void> AiWork::pin_thread(const QString& id, bool pinned) {
  AiChat* c = find_thread(id);
  if (c != nullptr) c->pinned = pinned;
  if (c == nullptr || !c->transcript.isEmpty()) {
    if (auto r = edit_kept_thread(id, [&](ai::ChatTranscript& t) { t.pinned = pinned; }); !r) return r;
  }
  Q_EMIT chat_changed();
  return {};
}

Result<void> AiWork::delete_thread(const QString& id) {
  AiChat* c = find_thread(id);
  if (turn_in(id) != nullptr || (c != nullptr && c->running)) return fail(Errc::Locked, "it's answering: stop it first");
  if (c == nullptr || !c->transcript.isEmpty()) {
    const project::Project* project = workspace_.session().project();
    if (project == nullptr) return fail(Errc::InvalidArgument, "open a project first");
    if (auto gone = ai::forget_chat(project->locator().sidecar(), id.toStdString()); !gone) return gone;
  }
  if (c == &chat_) {
    chat_ = AiChat{};
  } else {
    std::erase_if(live_, [&](const AiChat& l) { return l.id == id; });
  }
  // The actions it showed: their answers stay, shown nowhere.
  for (AiAnswer& a : answers_) {
    if (a.thread == id) a.thread.clear();
  }
  Q_EMIT chat_changed();
  return {};
}

void AiWork::stop_thread(bool keep) {
  if (turn_in(chat_.id) != nullptr) return stop_chat(chat_.id, keep);
  if (chat_.answer != 0 && chat_.running) stop(chat_.answer);
}

void AiWork::new_chat() {
  put_away();
  Q_EMIT chat_changed();
}

void AiWork::put_away() {
  // A thread with something said in it stays for the session: History lists it, and a turn
  // still answering in it goes on there.
  if (!chat_.id.isEmpty() && !chat_.entries.empty()) {
    std::erase_if(live_, [&](const AiChat& c) { return c.id == chat_.id; });
    live_.push_back(std::move(chat_));
  }
  chat_ = AiChat{};
}

AiChat* AiWork::find_thread(const QString& id) {
  if (id.isEmpty()) return nullptr;
  if (chat_.id == id) return &chat_;
  const auto it = std::ranges::find(live_, id, &AiChat::id);
  return it == live_.end() ? nullptr : &*it;
}

const AiChat* AiWork::find_thread(const QString& id) const { return const_cast<AiWork*>(this)->find_thread(id); }

namespace {

const char* kind_name(AiChatEntry::Kind kind) {
  static constexpr const char* kKinds[] = {"user", "assistant", "tool", "note"};
  return kKinds[static_cast<int>(kind)];
}

AiChatEntry::Kind kind_of(const std::string& name) {
  if (name == "user") return AiChatEntry::Kind::User;
  if (name == "assistant") return AiChatEntry::Kind::Assistant;
  if (name == "tool") return AiChatEntry::Kind::Tool;
  return AiChatEntry::Kind::Note;
}

}  // namespace

json ChatContext::to_json() const {
  static constexpr const char* kKinds[] = {"function", "type", "string", "range", "callers", "callees", "references", "overview", "notes"};
  json out = json::object();
  json list = json::array();
  for (const ContextItem& i : items) {
    json one = {{"kind", kKinds[static_cast<int>(i.kind)]}, {"name", i.name.toStdString()}};
    if (!i.at.empty()) one["at"] = i.at;
    if (!i.to.empty()) one["to"] = i.to;
    if (i.type != 0) one["type"] = i.type;
    if (i.kind == ContextItem::Kind::Function) one["form"] = std::string(ai::form_name(i.form));
    list.push_back(std::move(one));
  }
  if (!list.empty()) out["items"] = std::move(list);
  if (!follow) out["follow"] = false;
  if (form) out["form"] = std::string(ai::form_name(*form));
  return out;
}

ChatContext ChatContext::from_json(const json& j) {
  static constexpr std::string_view kKinds[] = {"function", "type", "string", "range", "callers", "callees", "references", "overview", "notes"};
  ChatContext out;
  if (!j.is_object()) return out;
  for (const json& one : json_array(j, "items")) {
    const std::string kind = json_field(one, "kind", "");
    const auto known = std::ranges::find(kKinds, kind);
    if (known == std::end(kKinds)) continue;  // a later version's
    ContextItem i;
    i.kind = static_cast<ContextItem::Kind>(known - std::begin(kKinds));
    i.name = q(json_field(one, "name", ""));
    i.at = json_field(one, "at", "");
    i.to = json_field(one, "to", "");
    i.type = json_field(one, "type", std::int64_t{0});
    i.form = ai::form_named(json_field(one, "form", ""));
    out.items.push_back(std::move(i));
  }
  out.follow = json_field(j, "follow", true);
  if (const std::string form = json_field(j, "form", ""); !form.empty()) out.form = ai::form_named(form);
  return out;
}

void AiWork::keep_chat_transcript(AiChat& chat) {
  note_facts();
  const project::Project* project = workspace_.session().project();
  if (project == nullptr || chat.id.isEmpty() || !host_.workspace_store().get(ai::keys::transcripts, workspace_.session().context())) return;
  ai::ChatTranscript t;
  t.chat = chat.id.toStdString();
  t.program = chat.program.toStdString();
  t.title = chat.title.toStdString();
  t.profile = chat.profile.toStdString();
  t.model = chat.model.toStdString();
  t.time = utc_now();
  if (chat.started.isEmpty()) chat.started = q(t.time);
  t.started = chat.started.toStdString();
  t.messages = chat.system.is_array() ? chat.system : json::array();
  for (const json& m : chat.history) t.messages.push_back(m);
  for (const AiChatEntry& e : chat.entries) {
    ai::ChatEntry kept;
    kept.kind = kind_name(e.kind);
    kept.text = e.text.toStdString();
    kept.reasoning = e.reasoning.toStdString();
    kept.arguments = e.arguments.toStdString();
    kept.result = e.result.toStdString();
    kept.failed = e.failed;
    kept.function = e.function.toStdString();
    kept.selection = e.selection.toStdString();
    kept.changes = e.changes.toStdString();
    kept.navigate = e.navigate.toStdString();
    for (const QString& m : e.mentions) kept.mentions.push_back(m.toStdString());
    for (const QString& at : e.filed) kept.filed.push_back(at.toStdString());
    for (const QString& w : e.with) kept.with.push_back(w.toStdString());
    kept.along = e.along.toStdString();
    kept.by = e.by.toStdString();
    kept.when = e.when.toStdString();
    kept.earlier = e.earlier;
    kept.steer = e.steer;
    if (e.steer_waiting) continue;  // not said yet
    kept.in = e.in;
    kept.out = e.out;
    kept.cached = e.cached;
    kept.ms = e.ms;
    kept.history = e.history;
    for (const QString& f : e.follow_ups) kept.follow_ups.push_back(f.toStdString());
    kept.writes = e.writes;
    kept.staged = e.staged;
    kept.agent = e.agent;
    kept.ended = e.ended.toStdString();
    kept.of = e.of;
    kept.steps = e.steps;
    t.entries.push_back(std::move(kept));
  }
  t.usage = {chat.prompt_tokens, chat.completion_tokens, chat.cached_tokens};
  t.tool_calls = chat.tool_calls;
  t.changes = chat.kept;
  t.pinned = chat.pinned;
  t.agent = chat.agent;
  if (chat.scope) t.scope = scope_name(*chat.scope);
  t.context = chat.context.to_json();
  t.report = chat.report;
  auto kept = ai::keep_chat(project->locator().sidecar(), t);
  if (!kept) {
    log_warn("ai", "can't keep the chat's transcript: {}", kept.error().message);
    return;
  }
  chat.transcript = QString::fromStdString(kept->string());
}

std::vector<ai::ChatSummary> AiWork::saved_chats() const {
  const project::Project* project = workspace_.session().project();
  if (project == nullptr) return {};
  return ai::list_chats(project->locator().sidecar());
}

std::vector<ai::ChatSummary> AiWork::threads() const {
  std::vector<ai::ChatSummary> out;
  std::set<std::string> seen;
  const auto add = [&](const AiChat& c) {
    if (c.id.isEmpty() || c.entries.empty() || !seen.insert(c.id.toStdString()).second) return;
    ai::ChatSummary s;
    s.chat = c.id.toStdString();
    s.program = c.program.toStdString();
    s.title = c.title.toStdString();
    s.time = (c.time.isEmpty() ? c.started : c.time).toStdString();
    for (const AiChatEntry& e : c.entries) {
      if (e.kind != AiChatEntry::Kind::User) continue;
      if (s.turns++ == 0) s.first = e.text.toStdString();
      if (std::string f = e.function.toStdString(); !f.empty() && std::ranges::find(s.functions, f) == s.functions.end()) s.functions.push_back(std::move(f));
      for (const QString& at : e.filed) {
        if (std::ranges::find(s.entries, at.toStdString()) == s.entries.end()) s.entries.push_back(at.toStdString());
      }
    }
    s.changes = ai::changes_in(c.kept);
    s.pinned = c.pinned;
    s.tokens = static_cast<std::int64_t>(c.prompt_tokens) + c.completion_tokens;
    out.push_back(std::move(s));
  };
  add(chat_);
  for (const AiChat& c : live_) add(c);
  for (ai::ChatSummary& kept : saved_chats()) {
    if (seen.insert(kept.chat).second) out.push_back(std::move(kept));
  }
  std::ranges::stable_sort(out, std::greater<>{}, &ai::ChatSummary::time);
  return out;
}

Result<void> AiWork::open_chat(const QString& id) {
  if (!id.isEmpty() && id == chat_.id) return {};
  if (const auto live = std::ranges::find(live_, id, &AiChat::id); live != live_.end()) {
    AiChat chat = std::move(*live);
    live_.erase(live);
    put_away();
    chat_ = std::move(chat);
    Q_EMIT chat_changed();
    return {};
  }
  const project::Project* project = workspace_.session().project();
  if (project == nullptr) return fail(Errc::InvalidArgument, "open a project first");
  auto t = ai::read_chat(project->locator().sidecar(), id.toStdString());
  if (!t) return std::unexpected(t.error());
  AiChat chat;
  chat.id = q(t->chat);
  chat.program = q(t->program);
  chat.title = q(t->title);
  chat.time = q(t->time);
  chat.pinned = t->pinned;
  chat.agent = t->agent;
  chat.scope = scope_named(t->scope);
  chat.context = ChatContext::from_json(t->context);
  chat.report = t->report;
  chat.read_only = t->report;  // a batch's report: to read
  chat.model = q(t->model);
  chat.profile = q(t->profile);
  chat.prompt_tokens = t->usage.prompt_tokens;
  chat.completion_tokens = t->usage.completion_tokens;
  chat.cached_tokens = t->usage.cached_tokens;
  chat.tool_calls = t->tool_calls;
  chat.started = q(t->started);
  chat.history = t->history();
  chat.system = json::array();
  for (const json& m : t->messages) {
    if (json_field(m, "role", "") == "system") chat.system.push_back(m);
  }
  chat.kept = t->changes;
  chat.transcript = QString::fromStdString((ai::transcripts_dir(project->locator().sidecar()) / (t->chat + ".json")).string());
  for (const ai::ChatEntry& e : t->entries) {
    AiChatEntry entry;
    entry.kind = kind_of(e.kind);
    entry.text = q(e.text);
    entry.reasoning = q(e.reasoning);
    entry.arguments = q(e.arguments);
    entry.result = q(e.result);
    entry.failed = e.failed;
    entry.function = q(e.function);
    entry.selection = q(e.selection);
    entry.changes = q(e.changes);
    entry.navigate = q(e.navigate);
    for (const std::string& m : e.mentions) entry.mentions << q(m);
    for (const std::string& w : e.with) entry.with << q(w);
    entry.along = q(e.along);
    entry.by = q(e.by);
    for (const std::string& at : e.filed) entry.filed << q(at);
    entry.when = q(e.when);
    entry.earlier = e.earlier;
    entry.steer = e.steer;
    entry.in = e.in;
    entry.out = e.out;
    entry.cached = e.cached;
    entry.ms = e.ms;
    entry.history = e.history;
    for (const std::string& f : e.follow_ups) entry.follow_ups << q(f);
    entry.writes = e.writes;
    entry.staged = e.staged;
    entry.agent = e.agent;
    entry.ended = q(e.ended);
    entry.of = e.of;
    entry.steps = e.steps;
    chat.entries.push_back(std::move(entry));
  }
  // What its chips sent is in its history: the next message says it again, as it is now.
  put_away();
  chat_ = std::move(chat);
  Q_EMIT chat_changed();
  return {};
}

Result<QString> AiWork::take_changes(const ai::Incoming& in) {
  const project::Project* project = workspace_.session().project();
  if (project == nullptr) return fail(Errc::InvalidArgument, "no project is open");
  std::shared_ptr<ProgramDocument> document;
  for (const auto& d : workspace_.open_documents()) {
    if (d->path() == q(in.program) && d->loaded()) document = d;
  }
  // As the AI's runs list it.
  ai::RunRecord record;
  record.kind = "mcp";
  record.run = in.run.empty() ? new_run_id() : in.run;
  record.client = in.client;
  record.program = in.program;
  record.title = shortened(in.title.empty() ? tr("changes") : q(in.title), 80).toStdString();
  record.started = record.time = in.time.empty() ? utc_now() : in.time;
  if (document == nullptr) {
    // Kept for when it is.
    if (auto kept = ai::keep_incoming(project->locator().sidecar(), in); !kept) return std::unexpected(kept.error());
    record.ended = "waiting";
    add_record(std::move(record), true);
    return tr("They wait for %1 to be opened.").arg(q(in.program));
  }
  auto changes = changeset::from_json(in.changes.dump());
  if (!changes) return std::unexpected(changes.error());
  const settings::Context scope = workspace_.session().context();
  const settings::Store& store = host_.workspace_store();
  ai::ReadAnswer read = ai::proposals_from_changeset(*changes, document->listing(), analysis::overwrite_policy(store, scope).ai);
  QStringList dropped;
  for (const std::string& d : read.dropped) dropped << q(d);
  if (read.proposals.empty()) {
    record.ended = "none";
    record.why = dropped.join(QStringLiteral("; ")).toStdString();
    add_record(std::move(record), true);
    return tr("None of its changes fit %1 now.").arg(q(in.program)) + (dropped.isEmpty() ? QString() : QStringLiteral(" ") + tr("Left out: %1").arg(dropped.join(QStringLiteral("; "))));
  }
  record.changes = static_cast<int>(read.proposals.size());
  const QString client = in.client.empty() ? tr("an MCP client") : q(in.client);
  const settings::StringList trusted = store.get(ai::keys::mcp_server_auto_apply, scope);
  const bool apply_now = !in.client.empty() && std::ranges::find(trusted, in.client) != trusted.end();
  const ai::RunInfo info{record.run, {}, {}, "mcp:" + (in.client.empty() ? std::string("client") : in.client), record.time};
  const QString title = tr("MCP · %1: %2").arg(client, shortened(in.title.empty() ? tr("changes") : q(in.title), 48));
  auto taken = take(*document, std::move(read.proposals), info, title, tr("MCP client %1").arg(client), {}, scope, apply_now);
  if (!taken) return std::unexpected(taken.error());
  record.ended = taken->applied ? "applied" : "sent";
  record.why = dropped.join(QStringLiteral("; ")).toStdString();
  add_record(std::move(record), true);
  Q_EMIT message(title + QStringLiteral(": ") + taken->text.section(QLatin1Char('\n'), 0, 0));
  return taken->text + (dropped.isEmpty() ? QString() : QStringLiteral("\n\n") + tr("Left out: %1").arg(dropped.join(QStringLiteral("; "))));
}

void AiWork::adopt_incoming() {
  const project::Project* project = workspace_.session().project();
  if (project == nullptr) return;
  for (const ai::Incoming& in : ai::read_incoming(project->locator().sidecar())) {
    bool open = false;
    for (const auto& d : workspace_.open_documents()) open = open || (d->path() == q(in.program) && d->loaded());
    if (!open) continue;
    std::error_code ec;
    std::filesystem::remove(in.file, ec);  // taken now, or failed for good
    if (auto taken = take_changes(in); !taken) log_warn("ai", "{}'s changes for {} weren't taken: {}", in.client, in.program, taken.error().message);
  }
}

std::shared_ptr<ai::ExternalTools> AiWork::external_tools() {
  const settings::Store& store = host_.workspace_store();
  if (!ai::allowed(store, ai::Surface::McpClient)) {
    external_.reset();
    return nullptr;
  }
  const std::filesystem::path file = mcp::servers_path();
  std::error_code ec;
  const auto stamp = std::filesystem::last_write_time(file, ec);
  if (ec) {
    external_.reset();
    return nullptr;
  }
  if (external_ != nullptr && stamp == external_stamp_) return external_;
  auto servers = mcp::load_servers(file);
  if (!servers) {
    log_warn("mcp", "mcp.toml isn't used: {}", servers.error().message);
    external_.reset();
    return nullptr;
  }
  external_stamp_ = stamp;
  // What it lets always changed alone (an "Always" kept): the servers stay connected.
  if (external_ != nullptr && external_->same_servers(*servers)) {
    external_->take_always(*servers);
    return external_;
  }
  ai::ExternalTools::Options options;
  options.servers = std::move(*servers);
  options.file = file;
  options.secret = [keys = &host_.keys()](std::string_view reference) { return ai::resolve_key(reference, *keys); };
  if (const project::Project* project = workspace_.session().project(); project != nullptr && store.get(ai::keys::audit_enabled, workspace_.session().context())) {
    options.audit = std::make_shared<ai::AuditLog>(project->locator().sidecar() / "ai" / "audit.jsonl", store.get(ai::keys::audit_bodies, workspace_.session().context()));
  }
  options.self = {"geryon", "chat"};
  // Asked in the chat, on the window's thread; the run waits for the answer, or its stop.
  options.approve = [self = QPointer<AiWork>(this)](const ai::ExternalTools::Ask& ask, const std::function<bool()>& canceled) {
    auto promise = std::make_shared<std::promise<ai::ExternalTools::Answer>>();
    auto answer = promise->get_future();
    QMetaObject::invokeMethod(
        self.data(),
        [self, ask, promise] {
          if (self == nullptr) return promise->set_value(ai::ExternalTools::Answer::Deny);
          const int id = self->next_ask_++;
          self->asks_[id] = promise;
          AiChatEntry n;
          n.kind = AiChatEntry::Kind::Note;
          n.ask = id;
          n.text = tr("**%1** wants to run its tool `%2` with `%3`.").arg(q(ask.server), q(ask.tool), shortened(q(ask.arguments.dump(-1, ' ', false, json::error_handler_t::replace)), 300));
          self->chat_.entries.push_back(std::move(n));
          Q_EMIT self->chat_changed();
        },
        Qt::QueuedConnection);
    while (answer.wait_for(std::chrono::milliseconds(50)) != std::future_status::ready) {
      if (canceled && canceled()) {
        QMetaObject::invokeMethod(self.data(), [self, promise] {
          if (self == nullptr) return;
          for (auto it = self->asks_.begin(); it != self->asks_.end(); ++it) {
            if (it->second == promise) {
              self->answer_ask(it->first, ai::ExternalTools::Answer::Deny);
              break;
            }
          }
        }, Qt::QueuedConnection);
        return ai::ExternalTools::Answer::Deny;
      }
    }
    try {
      return answer.get();
    } catch (const std::future_error&) {
      return ai::ExternalTools::Answer::Deny;
    }
  };
  external_ = std::make_shared<ai::ExternalTools>(std::move(options));
  if (!external_->any()) external_.reset();
  return external_;
}

void AiWork::answer_ask(int id, ai::ExternalTools::Answer answer) {
  const auto it = asks_.find(id);
  if (it == asks_.end()) return;
  std::shared_ptr<std::promise<ai::ExternalTools::Answer>> promise = it->second;
  asks_.erase(it);
  for (AiChatEntry& e : chat_.entries) {
    if (e.ask != id) continue;
    e.ask = 0;
    e.text += QStringLiteral(" ") + (answer == ai::ExternalTools::Answer::Once     ? tr("Allowed once.")
                                     : answer == ai::ExternalTools::Answer::Always ? tr("Allowed always (kept in mcp.toml).")
                                                                                   : tr("Denied."));
  }
  try {
    promise->set_value(answer);
  } catch (const std::future_error&) {
  }
  Q_EMIT chat_changed();
}

Result<std::string> AiWork::navigate(const json& action) const {
  if (!navigator_) return fail(Errc::Unsupported, "there's no window to move");
  return navigator_(action);
}

Result<int> AiWork::open_transcript(const QString& run_id) {
  const project::Project* project = workspace_.session().project();
  if (project == nullptr) return fail(Errc::InvalidArgument, "no project is open");
  const std::filesystem::path sidecar = project->locator().sidecar();
  const std::string run = run_id.toStdString();
  // A chat's agent turn: its conversation, reopened.
  for (const ai::ChatSummary& c : ai::list_chats(sidecar)) {
    if (c.changes == 0) continue;
    auto t = ai::read_chat(sidecar, c.chat);
    if (!t || std::ranges::none_of(t->changes, [&](const ai::KeptChanges& k) { return k.run == run; })) continue;
    if (auto opened = open_chat(q(c.chat)); !opened) return std::unexpected(opened.error());
    return 0;
  }
  AiAnswer a;
  a.id = next_id_++;
  a.state = AiAnswer::State::Done;
  a.reopened = true;
  a.run = run_id;
  // An action's: its prompt and its answer.
  if (auto text = read_text_file(ai::transcripts_dir(sidecar) / (run + ".json"))) {
    const json t = json::parse(*text, nullptr, false);
    if (t.is_object()) {
      // A transcript kept under an action's former id has the action's id now.
      const std::string action = json_field(t, "action", std::string());
      const ai::ActionSpec* spec = ai::find_action(action);
      a.action = q(spec != nullptr ? spec->id : action);
      a.title = tr("Transcript: %1").arg(q(json_field(t, "title", run)));
      a.program = q(json_field(t, "program", ""));
      a.model = q(json_field(t, "model", ""));
      a.profile = q(json_field(t, "profile", ""));
      for (const json& m : json_array(t, "messages")) {
        if (!m.is_object()) continue;
        const json content = json_field<json>(m, "content", json());
        a.text += QStringLiteral("**%1**\n\n").arg(q(json_field(m, "role", ""))) +
                  q(content.is_string() ? content.get<std::string>() : content.dump(-1, ' ', false, json::error_handler_t::replace)) + QStringLiteral("\n\n");
      }
      a.transcript = QString::fromStdString((ai::transcripts_dir(sidecar) / (run + ".json")).string());
      answers_.push_back(a);
      Q_EMIT answer_added(a.id);
      return a.id;
    }
  }
  // A batch's: what it said, or proposed, of each function.
  for (const ai::BatchState& b : batches_) {
    if ("run-" + b.id.substr(std::min<std::size_t>(6, b.id.size())) != run) continue;
    a.title = tr("Batch: %1").arg(q(b.title));
    a.program = q(b.program);
    a.model = q(b.model);
    a.profile = q(b.profile);
    for (const std::string& f : b.functions) {
      const auto d = b.done.find(f);
      if (d == b.done.end()) continue;
      a.text += q("## " + d->second.name + " (" + f + ")\n\n");
      if (!d->second.text.empty()) a.text += q(d->second.text) + QStringLiteral("\n\n");
      for (const json& i : d->second.items) {
        if (auto item = item_of(i)) a.text += proposal_line(item->proposal) + QStringLiteral("\n");
      }
      a.text += QStringLiteral("\n");
    }
    answers_.push_back(a);
    Q_EMIT answer_added(a.id);
    return a.id;
  }
  return fail(Errc::NotFound, "no transcript is kept of " + run + " (ai.transcripts was off, or it came from elsewhere)");
}

bool AiWork::waiting(const QString& run) const { return std::ranges::any_of(review_, [&](const ReviewRun& r) { return r.id == run; }); }

Result<int> AiWork::review_again(const QString& run, const std::shared_ptr<ProgramDocument>& given) {
  const auto kept = std::ranges::find(chat_.kept, run.toStdString(), &ai::KeptChanges::run);
  if (kept == chat_.kept.end()) return fail(Errc::NotFound, "this chat kept no changes of " + run.toStdString());
  std::shared_ptr<ProgramDocument> document = given != nullptr && given->loaded() ? given : nullptr;
  if (document == nullptr) {
    for (const auto& d : workspace_.open_documents()) {
      if (d->path() == chat_.program && d->loaded()) document = d;
    }
  }
  if (document == nullptr) return fail(Errc::InvalidArgument, "open " + chat_.program.toStdString() + ", or the program to review them on");
  auto changes = changeset::from_json(kept->changes.dump());
  if (!changes) return std::unexpected(changes.error());
  const settings::Context scope = workspace_.session().context();
  ai::ReadAnswer read = ai::proposals_from_changeset(*changes, document->listing(), analysis::overwrite_policy(host_.workspace_store(), scope).ai);
  if (read.proposals.empty()) return fail(Errc::NotFound, "none of its changes fit " + document->path().toStdString() + " now");
  const int count = static_cast<int>(read.proposals.size());
  // A run of its own: the first may still be waiting, or have been taken.
  const ai::RunInfo info{new_run_id(), kept->model, kept->profile, "built-in", utc_now()};
  const QString title = tr("Again: %1").arg(q(kept->title));
  auto taken = take(*document, std::move(read.proposals), info, title, tr("AI agent, again · %1 on %2").arg(q(kept->model), q(kept->profile)), {}, scope);
  if (!taken) return std::unexpected(taken.error());
  // Its first card counts it, with the first run's outcomes; what didn't fit, said here.
  kept->again.push_back(info.run);
  if (!read.dropped.empty()) {
    QStringList dropped;
    for (const std::string& d : read.dropped) dropped << q(d);
    note_in(chat_, tr("Reviewing its changes again, on %1. Left out: %2").arg(document->path(), dropped.join(QStringLiteral("; "))));
  }
  keep_chat_transcript(chat_);
  Q_EMIT chat_changed();
  return count;
}

}  // namespace geryon::ui
