// The AI in the graphs: AiWork's side of what the graphs ask. Each ask is one answer in the AI
// panel; each of its items a question, answered from the cache (the same question about the same
// code, with the same profile and model) or asked as an action is, its transcript and cost kept the
// same way.

#include <QDateTime>
#include <QMetaObject>
#include <QPointer>

#include <algorithm>
#include <format>
#include <random>

#include <nlohmann/json.hpp>

#include "geryon/ai/ai_settings.hh"
#include "geryon/ai/graph_ai.hh"
#include "geryon/ai/probe.hh"
#include "geryon/ai/prompts.hh"
#include "geryon/ai/service.hh"
#include "geryon/base/file.hh"
#include "geryon/base/log.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/symbols.hh"
#include "geryon/project/project.hh"
#include "geryon/ui/ai_host.hh"
#include "geryon/ui/ai_work.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/project_session.hh"
#include "geryon/ui/workspace.hh"

namespace geryon::ui {

namespace {

using json = nlohmann::json;

QString q(const std::string& s) { return QString::fromStdString(s); }

/// A run's id, as ai_work.cc makes them.
std::string graph_run_id() {
  std::random_device random;
  std::uniform_int_distribution<std::uint64_t> any;
  return std::format("run-{:016x}", any(random));
}

/// How many asks Ask Afresh can ask again: the newest.
constexpr std::size_t kAskedKept = 64;

}  // namespace

/// A graph's ask under way: its client and prompts, and each item's state.
struct AiWork::GraphJob {
  GraphAsk ask;
  int answer = 0;
  std::weak_ptr<ProgramDocument> document;
  const ai::ActionSpec* action = nullptr;
  std::shared_ptr<ai::Client> client;
  std::unique_ptr<ai::Prompts> prompts;
  std::string profile;  ///< the profile's name
  std::string model;    ///< as the profile names it: what the cache's key has
  ai::Capabilities capabilities;
  int window = 0;
  int concurrency = 1;
  settings::Context scope;
  struct Under {
    std::vector<std::shared_ptr<const DecompiledResult>> decompiled;
    std::size_t waiting = 0;
    std::vector<std::uint64_t> tickets;
    std::shared_ptr<ai::ActionRun> run;
    std::string key;
  };
  std::map<std::size_t, Under> running;  ///< by item
  std::size_t next = 0;                  ///< the next item to start
  std::size_t finished = 0;
  std::vector<std::optional<QString>> texts;  ///< per item, once answered
  std::vector<QString> errors;                ///< per item, why it wasn't
  std::size_t hits = 0;                       ///< answered from the cache
  std::string hit_time;                       ///< when the last of those was asked
  bool stopped = false;
  QString streamed;  ///< one item's answer as it streams in
};

Result<int> AiWork::ask_graph(GraphAsk ask) {
  const ai::ActionSpec* action = ai::find_graph_action(ask.action.toStdString());
  if (action == nullptr) return fail(Errc::NotFound, "there's no graph question " + ask.action.toStdString());
  if (ask.document == nullptr || !ask.document->loaded()) return fail(Errc::InvalidArgument, "the program isn't open");
  if (ask.items.empty()) return fail(Errc::InvalidArgument, "there's nothing to ask about");
  const settings::Store& store = host_.workspace_store();
  auto job = std::make_shared<GraphJob>();
  job->scope = workspace_.session().context();
  const std::string chosen = !ask.profile.isEmpty() ? ask.profile.toStdString() : store.get(ask.batch ? ai::keys::batch_profile : ai::keys::actions_profile, job->scope);
  std::shared_ptr<ai::Service> service = host_.service();
  auto client = service->client(ai::Surface::Builtin, chosen, ask.batch ? "built-in batch" : "built-in");
  if (!client) return std::unexpected(client.error());
  job->client = *client;
  job->action = action;
  job->document = ask.document;
  job->profile = chosen;
  if (const ai::Profile* p = service->profile(chosen)) {
    job->profile = p->name;
    job->model = p->model;
    job->capabilities = ai::cached_capabilities(p->base_url, p->model).value_or(ai::Capabilities{}).with(p->capabilities);
    job->window = p->context_window ? *p->context_window : job->capabilities.context_window.value_or(0);
    if (ask.batch) job->concurrency = std::max(1, p->max_concurrency);
  }
  std::filesystem::path project_prompts;
  if (const project::Project* project = workspace_.session().project(); project != nullptr && store.get(ai::keys::prompts_project, job->scope)) {
    project_prompts = ai::project_prompts_dir(project->locator().sidecar());
  }
  job->prompts = std::make_unique<ai::Prompts>(ai::user_prompts_dir(), project_prompts);
  for (const std::string& problem : job->prompts->problems()) log_warn("ai", "a prompt isn't used: {}", problem);

  AiAnswer a;
  a.id = next_id_++;
  a.action = ask.action;
  a.title = ask.title;
  a.program = ask.document->path();
  a.entry = ask.entry;
  a.profile = q(job->profile);
  a.model = q(job->model);
  a.comment_at = ask.comment_at;
  a.afresh = true;
  // Asked again in its thread: the new answer under the earlier one, which folds.
  if (AiChat* c = ask.thread.isEmpty() ? nullptr : find_thread(ask.thread); c != nullptr && !c->running && !c->read_only) {
    const auto asked = std::ranges::find(c->entries.rbegin(), c->entries.rend(), AiChatEntry::Kind::User, &AiChatEntry::kind);
    if (asked != c->entries.rend()) {
      const auto at = static_cast<std::size_t>(std::distance(asked, c->entries.rend()) - 1);
      fold_earlier_in(*c, at);
      c->entries[at].answer = a.id;
      AiChatEntry said;
      said.kind = AiChatEntry::Kind::Assistant;
      said.answer = a.id;
      c->entries.push_back(std::move(said));
      a.thread = c->id;
      c->answer = a.id;
      c->settled = false;
      c->running = true;
      c->time = QString::fromStdString(ai::utc_now());
      progress_[c->id] = {QDateTime::currentMSecsSinceEpoch()};
    }
  }
  answers_.push_back(a);
  job->answer = a.id;
  job->texts.assign(ask.items.size(), std::nullopt);
  job->errors.assign(ask.items.size(), QString());
  graph_jobs_[a.id] = job;
  // Kept to ask again (Ask Afresh), the newest only.
  asked_[a.id] = ask;
  while (asked_.size() > kAskedKept) asked_.erase(asked_.begin());
  job->ask = std::move(ask);
  Q_EMIT answer_added(a.id);
  pump_graph(a.id);
  return a.id;
}

Result<int> AiWork::ask_afresh(int id) {
  const auto it = asked_.find(id);
  if (it == asked_.end()) return fail(Errc::NotFound, "that answer can't be asked again: it isn't a graph's, or it's too old");
  GraphAsk again = it->second;
  again.fresh = true;
  if (const AiAnswer* was = answer(id)) again.thread = was->thread;  // answered in the same thread
  auto asked = ask_graph(std::move(again));
  if (asked) Q_EMIT chat_changed();
  return asked;
}

std::optional<QString> AiWork::kept_answer(const QString& program, const QString& subject) const {
  const ai::CachedAnswer* kept = cache_.latest(program.toStdString(), subject.toStdString());
  if (kept == nullptr) return std::nullopt;
  return q(kept->text);
}

void AiWork::pump_graph(int id) {
  const auto it = graph_jobs_.find(id);
  if (it == graph_jobs_.end()) return;
  const std::shared_ptr<GraphJob> job = it->second;
  if (job->stopped) return;
  while (job->running.size() < static_cast<std::size_t>(std::max(1, job->concurrency)) && job->next < job->ask.items.size()) {
    start_graph_item(id, job->next++);
    if (!graph_jobs_.contains(id)) return;  // it ended
  }
  if (job->finished == job->ask.items.size() && job->running.empty()) finish_graph(id);
}

void AiWork::start_graph_item(int id, std::size_t i) {
  const std::shared_ptr<GraphJob> job = graph_jobs_.at(id);
  const std::shared_ptr<ProgramDocument> doc = job->document.lock();
  if (doc == nullptr || !doc->loaded()) {
    job->running[i] = {};
    graph_item_done(id, i, fail(Errc::Canceled, "the program closed"), {});
    return;
  }
  const GraphAsk::Item& item = job->ask.items[i];
  std::vector<const program::Function*> functions;
  for (const program::Address& entry : item.decompile) {
    const program::Function* f = doc->listing().function_at(entry);
    if (f == nullptr) {
      job->running[i] = {};
      graph_item_done(id, i, fail(Errc::NotFound, "the function at " + program::ghidra_address_string(entry) + " is gone"), {});
      return;
    }
    functions.push_back(f);
  }
  GraphJob::Under& under = job->running[i];
  under.decompiled.assign(functions.size(), nullptr);
  under.waiting = functions.size();
  QPointer<AiWork> self(this);
  if (functions.empty()) {
    QMetaObject::invokeMethod(this, [self, id, i] {
      if (self != nullptr) self->graph_item_ready(id, i);
    }, Qt::QueuedConnection);
    return;
  }
  for (std::size_t k = 0; k < functions.size(); ++k) {
    auto done = [self, id, i, k](std::shared_ptr<const DecompiledResult> result) {
      if (self == nullptr) return;
      const auto found = self->graph_jobs_.find(id);
      if (found == self->graph_jobs_.end()) return;
      const auto under_way = found->second->running.find(i);
      if (under_way == found->second->running.end()) return;
      under_way->second.decompiled[k] = std::move(result);
      if (--under_way->second.waiting == 0) self->graph_item_ready(id, i);
    };
    // As an action's and a batch's functions are: decompile_in_background's would never answer
    // for one an edit stops, and the ask would wait for it.
    const std::uint64_t ticket = doc->decompile(*functions[k], done);
    if (ticket != 0) under.tickets.push_back(ticket);
  }
}

void AiWork::graph_item_ready(int id, std::size_t i) {
  const auto found = graph_jobs_.find(id);
  if (found == graph_jobs_.end()) return;
  const std::shared_ptr<GraphJob> job = found->second;
  const auto under = job->running.find(i);
  if (under == job->running.end()) return;
  under->second.tickets.clear();
  const std::shared_ptr<ProgramDocument> doc = job->document.lock();
  if (doc == nullptr || !doc->loaded()) return graph_item_done(id, i, fail(Errc::Canceled, "the program closed"), {});
  std::vector<const decomp::DecodedFunction*> decompiled;
  for (const auto& r : under->second.decompiled) decompiled.push_back(r != nullptr ? r->function.get() : nullptr);
  const GraphAsk::Item& item = job->ask.items[i];
  Result<json> context = item.context ? item.context(doc->listing(), decompiled) : Result<json>(fail(Errc::InvalidArgument, "nothing to ask about"));
  if (!context) return graph_item_done(id, i, std::unexpected(context.error()), {});
  // The same question about the same code, profile and model: the answer kept, nothing sent.
  under->second.key = ai::cache_key(job->action->id, *context, job->profile, job->model);
  const settings::Store& store = host_.workspace_store();
  if (!job->ask.fresh && store.get(ai::keys::graph_cache, job->scope)) {
    if (const ai::CachedAnswer* hit = cache_.find(under->second.key)) return graph_item_done(id, i, q(hit->text), {}, hit, q(hit->model));
  }
  ai::ActionRequest request;
  request.action = job->action;
  request.context = std::move(*context);
  request.options = ai::ContextOptions::from(store, job->scope);
  request.prompts = job->prompts.get();
  request.capabilities = job->capabilities;
  request.context_window = job->window;
  // One question's answer streams into the panel; a card's is cut to its line when it's in.
  const bool stream = job->ask.items.size() == 1 && job->action->id != "graph.card";
  QPointer<AiWork> self(this);
  under->second.run = ai::ActionRun::start(
      job->client, std::move(request),
      [self, id, stream](const ai::ChatDelta& d) {
        if (!stream) return;
        QMetaObject::invokeMethod(
            self,
            [self, id, d] {
              if (self == nullptr) return;
              const auto it = self->graph_jobs_.find(id);
              AiAnswer* a = self->find(id);
              if (it == self->graph_jobs_.end() || a == nullptr) return;
              it->second->streamed += q(d.content);
              a->reasoning += q(d.reasoning);
              a->text = it->second->streamed;
              Q_EMIT self->answer_changed(id);
            },
            Qt::QueuedConnection);
      },
      [self, id, i](Result<ai::ActionResult> done, const ai::Usage& spent) {
        QMetaObject::invokeMethod(
            self,
            [self, id, i, spent, done = std::move(done)]() mutable {
              if (self != nullptr) self->graph_item_answered(id, i, std::move(done), spent);
            },
            Qt::QueuedConnection);
      });
}

void AiWork::graph_item_answered(int id, std::size_t i, Result<ai::ActionResult> result, const ai::Usage& spent) {
  const auto found = graph_jobs_.find(id);
  if (found == graph_jobs_.end()) return;
  const std::shared_ptr<GraphJob> job = found->second;
  const auto under = job->running.find(i);
  if (under == job->running.end()) return;
  if (!result) return graph_item_done(id, i, std::unexpected(result.error()), spent);
  const GraphAsk::Item& item = job->ask.items[i];
  const settings::Store& store = host_.workspace_store();
  QString text = q(result->text).trimmed();
  if (job->action->id == "graph.card") text = q(ai::card_line(result->text, ai::GraphContextOptions::from(store, job->scope).card_length));
  if (text.isEmpty()) return graph_item_done(id, i, fail(Errc::Parse, "the answer said nothing"), spent);
  // Its prompt and answer kept as an action's are (ai.transcripts), and the answer, by its key.
  const std::string run = graph_run_id();
  QString transcript;
  if (AiAnswer* a = find(job->answer)) {
    transcript = keep_graph_transcript(run, *a, item.name.isEmpty() ? a->title : a->title + QStringLiteral(": ") + item.name, *result);
    if (job->ask.items.size() == 1) {
      a->run = q(run);
      a->transcript = transcript;
      a->reasoning = q(result->reasoning);
      for (const std::string& t : result->truncated) a->truncated << q(t);
    }
  }
  ai::CachedAnswer kept;
  kept.key = under->second.key;
  kept.ask = job->action->id;
  kept.program = job->ask.document != nullptr ? job->ask.document->path().toStdString() : std::string();
  kept.subject = item.subject.toStdString();
  kept.title = (item.name.isEmpty() ? job->ask.title : item.name).toStdString();
  kept.text = text.toStdString();
  kept.model = result->model.empty() ? job->model : result->model;
  kept.profile = job->profile;
  kept.run = run;
  kept.time = ai::utc_now();
  kept.usage = result->usage;
  cache_.set_limit(static_cast<std::size_t>(std::max<std::int64_t>(1, store.get(ai::keys::graph_cache_entries, job->scope))));
  cache_.put(std::move(kept));
  graph_item_done(id, i, text, result->usage, nullptr, q(result->model.empty() ? job->model : result->model));
}

void AiWork::graph_item_done(int id, std::size_t i, Result<QString> text, const ai::Usage& spent, const ai::CachedAnswer* hit, QString model) {
  const auto found = graph_jobs_.find(id);
  if (found == graph_jobs_.end()) return;
  const std::shared_ptr<GraphJob> job = found->second;
  job->running.erase(i);
  ++job->finished;
  QString profile = q(job->profile);
  if (text) {
    job->texts[i] = *text;
    if (hit != nullptr) {
      ++job->hits;
      job->hit_time = hit->time;
      profile = q(hit->profile);
    }
  } else {
    job->errors[i] = q(text.error().message);
  }
  if (AiAnswer* a = find(job->answer)) {
    // What it cost though it failed, as an action's does.
    a->prompt_tokens += spent.prompt_tokens;
    a->completion_tokens += spent.completion_tokens;
    a->cached_tokens += spent.cached_tokens;
    if (!model.isEmpty()) a->model = model;
    if (hit != nullptr && job->ask.items.size() == 1) {
      // The run that asked it, and its transcript where it's kept.
      a->run = q(hit->run);
      a->profile = profile;
      if (const project::Project* project = workspace_.session().project(); project != nullptr && !hit->run.empty()) {
        const std::filesystem::path kept = ai::transcripts_dir(project->locator().sidecar()) / (hit->run + ".json");
        std::error_code ec;
        if (std::filesystem::exists(kept, ec)) a->transcript = QString::fromStdString(kept.string());
      }
    }
    compose_graph_answer(*job, *a);
    Q_EMIT answer_changed(a->id);
  }
  if (text && job->ask.answered) job->ask.answered(job->ask.items[i], *text, model.isEmpty() ? q(job->model) : model, profile);
  pump_graph(id);
}

void AiWork::compose_graph_answer(const GraphJob& job, AiAnswer& a) const {
  const std::size_t n = job.ask.items.size();
  if (n == 1) {
    a.text = job.texts[0] ? *job.texts[0] : job.streamed;
    if (!job.errors[0].isEmpty()) a.error = job.errors[0];
    return;
  }
  // Several: a section each, as a batch's text answers are.
  QString text;
  for (std::size_t i = 0; i < n && i < job.next; ++i) {
    text += QStringLiteral("## ") + job.ask.items[i].name + QStringLiteral("\n\n");
    if (job.texts[i]) {
      text += *job.texts[i];
    } else if (!job.errors[i].isEmpty()) {
      text += QStringLiteral("⚠ ") + job.errors[i];
    } else {
      text += QStringLiteral("…");
    }
    text += QStringLiteral("\n\n");
  }
  a.text = text.trimmed();
}

void AiWork::finish_graph(int id) {
  const auto found = graph_jobs_.find(id);
  if (found == graph_jobs_.end()) return;
  const std::shared_ptr<GraphJob> job = found->second;
  graph_jobs_.erase(found);
  AiAnswer* a = find(job->answer);
  if (a == nullptr) return;
  const std::size_t answered = static_cast<std::size_t>(std::ranges::count_if(job->texts, [](const auto& t) { return t.has_value(); }));
  compose_graph_answer(*job, *a);
  if (job->stopped) {
    a->state = AiAnswer::State::Stopped;
    if (a->error.isEmpty()) a->error = tr("stopped");
  } else if (answered == 0) {
    a->state = AiAnswer::State::Failed;
    for (const QString& e : job->errors) {
      if (a->error.isEmpty() && !e.isEmpty()) a->error = e;
    }
  } else {
    a->state = AiAnswer::State::Done;
    if (job->ask.items.size() > 1) a->error.clear();
  }
  // Every item from the cache: nothing was sent.
  a->cached = answered > 0 && job->hits == job->ask.items.size();
  a->asked = a->cached && job->ask.items.size() == 1 ? q(job->hit_time) : QString();
  Q_EMIT answer_changed(a->id);
}

bool AiWork::stop_graph(int id) {
  const auto found = graph_jobs_.find(id);
  if (found == graph_jobs_.end()) return false;
  const std::shared_ptr<GraphJob> job = found->second;
  job->stopped = true;
  const std::shared_ptr<ProgramDocument> doc = job->document.lock();
  for (auto& [item, under] : job->running) {
    if (under.run != nullptr) under.run->cancel();
    if (doc != nullptr) {
      for (const std::uint64_t ticket : under.tickets) doc->cancel_decompile(ticket);
    }
  }
  job->running.clear();
  finish_graph(id);
  return true;
}

void AiWork::cancel_graphs() {
  for (auto& [id, job] : graph_jobs_) {
    job->stopped = true;
    for (auto& [item, under] : job->running) {
      if (under.run != nullptr) under.run->cancel();
    }
  }
  graph_jobs_.clear();
}

QString AiWork::keep_graph_transcript(const std::string& run, const AiAnswer& a, const QString& title, const ai::ActionResult& result) {
  const project::Project* project = workspace_.session().project();
  if (project == nullptr || !host_.workspace_store().get(ai::keys::transcripts, workspace_.session().context())) return {};
  const std::filesystem::path file = ai::transcripts_dir(project->locator().sidecar()) / (run + ".json");
  json messages = result.messages;
  json said = {{"role", "assistant"}, {"content", result.text}};
  if (!result.reasoning.empty()) said["reasoning"] = result.reasoning;
  messages.push_back(std::move(said));
  const json transcript = {{"run", run},
                           {"action", a.action.toStdString()},
                           {"title", title.toStdString()},
                           {"program", a.program.toStdString()},
                           {"function", a.entry.valid() ? a.entry.str() : std::string()},
                           {"profile", a.profile.toStdString()},
                           {"model", result.model},
                           {"time", ai::utc_now()},
                           {"messages", std::move(messages)},
                           {"usage", {{"prompt_tokens", result.usage.prompt_tokens}, {"completion_tokens", result.usage.completion_tokens}, {"cached_tokens", result.usage.cached_tokens}}},
                           {"attempts", result.attempts},
                           {"truncated", result.truncated}};
  if (auto r = write_file_atomic(file, transcript.dump(1, ' ', false, json::error_handler_t::replace)); !r) {
    log_warn("ai", "can't keep the transcript: {}", r.error().message);
    return {};
  }
  return QString::fromStdString(file.string());
}

}  // namespace geryon::ui
