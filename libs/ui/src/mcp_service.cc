#include "geryon/ui/mcp_service.hh"

#include <QPointer>
#include <QThread>
#include <QTimer>

#include <atomic>
#include <condition_variable>
#include <future>
#include <map>
#include <mutex>
#include <thread>

#include "geryon/ai/ai_settings.hh"
#include "geryon/ai/transcript.hh"
#include "geryon/base/log.hh"
#include "geryon/base/version.hh"
#include "geryon/mcp/server.hh"
#include "geryon/mcp/transport.hh"
#include "geryon/project/project.hh"
#include "geryon/ui/ai_host.hh"
#include "geryon/ui/ai_surface.hh"
#include "geryon/ui/ai_work.hh"
#include "geryon/ui/editor_area.hh"
#include "geryon/ui/main_window.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/program_tab.hh"
#include "geryon/ui/project_session.hh"
#include "geryon/ui/workspace.hh"

#ifdef GERYON_SCRIPTING
#include "geryon/ui/script_host.hh"
#include "geryon/ui/script_tool_host.hh"
#endif

namespace geryon::ui {

using json = nlohmann::json;

/// What the transports' threads read of the window: kept up to date on its thread, under the mutex.
struct McpService::Shared {
  std::mutex mutex;
  std::vector<std::string> programs;  ///< open and read
#ifdef GERYON_SCRIPTING
  std::map<std::string, std::shared_ptr<script::SharedProgram>> views;
#endif
  std::string front;
  std::filesystem::path sidecar;
  std::string navigation = "act";
  QPointer<AiWork> work;
  std::atomic<bool> stopping{false};
  // The idle drafts' clock.
  std::thread idle;
  std::condition_variable wake;
  bool quit = false;
  std::chrono::minutes idle_after{30};

  /// A draft's changes on their way to review: taken on the window's thread, or, with the
  /// server going or the program closed, kept in the sidecar for later.
  Result<std::string> submit(const ai::McpTools::Submitted& s) {
    ai::Incoming in{mcp::new_id("run"), s.program, s.client, s.title, ai::utc_now(), json::parse(s.changes, nullptr, false), {}};
    if (!in.changes.is_object()) return fail(Errc::Parse, "the draft's changes can't be read");
    QPointer<AiWork> w;
    std::filesystem::path kept_in;
    {
      std::lock_guard lock(mutex);
      w = work;
      kept_in = sidecar;
    }
    const auto keep = [&]() -> Result<std::string> {
      if (kept_in.empty()) return fail(Errc::InvalidArgument, "no project is open");
      if (auto kept = ai::keep_incoming(kept_in, in); !kept) return std::unexpected(kept.error());
      return "The changes wait in the project for " + s.program + " to be opened.";
    };
    if (w == nullptr) return keep();
    if (QThread::currentThread() == w->thread()) {
      auto taken = w->take_changes(in);
      if (!taken) return std::unexpected(taken.error());
      return taken->toStdString();
    }
    if (stopping) return keep();
    // On the window's thread; whoever claims it first does it, so it's done once.
    auto claimed = std::make_shared<std::atomic<bool>>(false);
    auto done = std::make_shared<std::promise<Result<std::string>>>();
    auto answer = done->get_future();
    QMetaObject::invokeMethod(
        w.data(),
        [w, in, claimed, done] {
          if (claimed->exchange(true)) return;
          if (w == nullptr) return done->set_value(fail(Errc::Canceled, "the window closed"));
          auto taken = w->take_changes(in);
          done->set_value(taken ? Result<std::string>(taken->toStdString()) : Result<std::string>(std::unexpected(taken.error())));
        },
        Qt::QueuedConnection);
    while (answer.wait_for(std::chrono::milliseconds(50)) != std::future_status::ready) {
      if (stopping && !claimed->exchange(true)) return keep();
    }
    return answer.get();
  }
};

McpService::McpService(Workspace& workspace, AiHost& host) : QObject(&host), workspace_(workspace), host_(host), shared_(std::make_shared<Shared>()) {
  shared_->work = &host.work();
  connect(&workspace_.session(), &ProjectSession::opened, this, &McpService::update);
  connect(&workspace_.session(), &ProjectSession::about_to_close, this, &McpService::stop);
  connect(&workspace_, &Workspace::document_ready, this, &McpService::refresh);
  connect(&workspace_, &Workspace::document_closed, this, [this](const QString& path) {
    refresh();
    // Its drafts go to review (kept for when it opens again), off this thread: a call may be under way.
    if (std::shared_ptr<ai::McpTools> tools = tools_) std::thread([tools, p = path.toStdString()] { tools->forget_program(p); }).detach();
  });
  // The program in front, which a call naming none is on.
  auto* timer = new QTimer(this);
  timer->setInterval(500);
  connect(timer, &QTimer::timeout, this, &McpService::refresh);
  timer->start();
  subscription_ = workspace_.store().subscribe([this](const std::vector<std::string>& changed) {
    if (std::ranges::none_of(changed, [](const std::string& k) { return k.starts_with("ai."); })) return;
    QMetaObject::invokeMethod(this, &McpService::update, Qt::QueuedConnection);
  });
  // The AI off stops it at once; on, it starts as its settings say.
  hold_ai_surface(host_.surfaces(), this, {"service:mcp.server", AiSurfaceKind::Service, [this](bool on) {
                                             if (on) {
                                               QMetaObject::invokeMethod(this, &McpService::update, Qt::QueuedConnection);
                                             } else if (running()) {
                                               stop();
                                               Q_EMIT changed();
                                             }
                                           },
                                           [this] { return running(); }});
}

McpService::~McpService() { stop(); }

void McpService::refresh() {
  std::vector<std::string> programs;
#ifdef GERYON_SCRIPTING
  std::map<std::string, std::shared_ptr<script::SharedProgram>> views;
#endif
  for (const auto& d : workspace_.open_documents()) {
    if (!d->loaded()) continue;
    programs.push_back(d->path().toStdString());
#ifdef GERYON_SCRIPTING
    views[d->path().toStdString()] = d->script_program();
#endif
  }
  std::string front;
  if (MainWindow* w = workspace_.active_window()) {
    if (ProgramTab* tab = w->editor().current_tab(); tab != nullptr && tab->document() != nullptr) front = tab->document()->path().toStdString();
  }
  std::lock_guard lock(shared_->mutex);
  shared_->programs = std::move(programs);
#ifdef GERYON_SCRIPTING
  shared_->views = std::move(views);
#endif
  shared_->front = std::move(front);
}

void McpService::update() {
  const settings::Store& store = host_.workspace_store();
  const settings::Context scope = workspace_.session().context();
  const project::Project* project = workspace_.session().project();
  const bool wanted = project != nullptr && ai::allowed(store, ai::Surface::McpServer).has_value() &&
                      (store.get(ai::keys::mcp_server_socket) || store.get(ai::keys::mcp_server_http));
  // What it was started with: a change in those starts it again.
  const std::string navigation = store.get(ai::keys::mcp_server_navigation);
  const bool same = running() && (socket_ != nullptr) == store.get(ai::keys::mcp_server_socket) && (http_ != nullptr) == store.get(ai::keys::mcp_server_http) &&
                    (http_ == nullptr || store.get(ai::keys::mcp_server_port) == 0 || http_url().contains(QStringLiteral(":%1/").arg(store.get(ai::keys::mcp_server_port)))) &&
                    shared_->navigation == navigation;
  {
    std::lock_guard lock(shared_->mutex);
    shared_->idle_after = std::chrono::minutes(store.get(ai::keys::mcp_server_draft_idle, scope));
  }
  if (wanted && same) return;
  if (running()) stop();
  if (wanted) start();
  Q_EMIT changed();
}

void McpService::start() {
  const settings::Store& store = host_.workspace_store();
  const project::Project* project = workspace_.session().project();
  if (project == nullptr) return;
  error_.clear();
  refresh();
  {
    std::lock_guard lock(shared_->mutex);
    shared_->sidecar = project->locator().sidecar();
    shared_->navigation = store.get(ai::keys::mcp_server_navigation);
    shared_->stopping = false;
    shared_->quit = false;
  }
  ai::McpTools::Hooks hooks;
  std::shared_ptr<Shared> shared = shared_;
  hooks.programs = [shared] {
    std::lock_guard lock(shared->mutex);
    return shared->programs;
  };
  hooks.default_program = [shared] {
    std::lock_guard lock(shared->mutex);
    if (!shared->front.empty()) return shared->front;
    return shared->programs.empty() ? std::string() : shared->programs.front();
  };
  hooks.host = [shared](const std::string& program) -> Result<std::shared_ptr<ai::ToolHost>> {
#ifdef GERYON_SCRIPTING
    std::lock_guard lock(shared->mutex);
    const auto it = shared->views.find(program);
    if (it == shared->views.end()) return fail(Errc::NotFound, program + " isn't open in Geryon's window");
    script::Runtime* runtime = ScriptHost::runtime();
    if (runtime == nullptr) return fail(Errc::Unsupported, "Geryon's Python isn't running yet: try again in a moment");
    return std::make_shared<ScriptToolHost>(*runtime, it->second, "MCP", shared->work, shared->navigation == "act" ? "act" : "off");
#else
    (void)shared;
    return fail(Errc::Unsupported, "this Geryon was built without Python, which the tools are");
#endif
  };
  hooks.submit = [shared](const ai::McpTools::Submitted& s) { return shared->submit(s); };
  hooks.navigation = shared_->navigation == "act";
  hooks.where = "Geryon's window";
  tools_ = std::make_shared<ai::McpTools>(std::move(hooks));
  server_ = std::make_unique<mcp::Server>(tools_, mcp::Implementation{"geryon", std::string(geryon_version())});
  if (store.get(ai::keys::mcp_server_socket)) {
    auto listening = mcp::UnixServer::start(*server_, mcp::socket_path(project->locator().marker()));
    if (listening) {
      socket_ = std::move(*listening);
    } else {
      error_ = QString::fromStdString(listening.error().message);
      log_warn("mcp", "the MCP server's socket: {}", listening.error().message);
    }
  }
  if (store.get(ai::keys::mcp_server_http)) {
    token_ = QString::fromStdString(mcp::new_token());
    auto listening = mcp::HttpServer::start(*server_, {.port = static_cast<int>(store.get(ai::keys::mcp_server_port)), .token = token_.toStdString()});
    if (listening) {
      http_ = std::move(*listening);
    } else {
      error_ = QString::fromStdString(listening.error().message);
      log_warn("mcp", "the MCP server's HTTP: {}", listening.error().message);
    }
  }
  // Drafts left unused go to review by themselves, off the window's thread.
  shared_->idle = std::thread([shared, tools = tools_] {
    std::unique_lock lock(shared->mutex);
    while (!shared->quit) {
      shared->wake.wait_for(lock, std::chrono::seconds(30));
      if (shared->quit) break;
      const auto after = shared->idle_after;
      lock.unlock();
      if (after.count() > 0) tools->submit_idle(after);
      lock.lock();
    }
  });
}

void McpService::stop() {
  if (!running()) return;
  // Drafts the transports' calls submit as they're given up wait in the sidecar; the rest go to
  // review here, the programs still open.
  shared_->stopping = true;
  {
    std::lock_guard lock(shared_->mutex);
    shared_->quit = true;
  }
  shared_->wake.notify_all();
  if (shared_->idle.joinable()) shared_->idle.join();
  socket_.reset();
  http_.reset();
  tools_->submit_all();
  server_.reset();
  tools_.reset();
  token_.clear();
  Q_EMIT changed();
}

QString McpService::socket_path() const { return socket_ != nullptr ? QString::fromStdString(socket_->path().string()) : QString(); }

QString McpService::http_url() const { return http_ != nullptr ? QString::fromStdString(http_->url()) : QString(); }

int McpService::connections() const { return socket_ != nullptr ? socket_->connections() : 0; }

std::vector<ai::McpTools::Draft> McpService::drafts() const { return tools_ != nullptr ? tools_->drafts() : std::vector<ai::McpTools::Draft>{}; }

void McpService::take_draft(const std::string& id) {
  // Off the window's thread: a call of the draft's may be under way; it comes back to review here.
  if (std::shared_ptr<ai::McpTools> tools = tools_) {
    std::thread([tools, id, self = QPointer<McpService>(this)] {
      (void)tools->submit(id, {});
      QMetaObject::invokeMethod(self.data(), [self] { if (self != nullptr) Q_EMIT self->changed(); }, Qt::QueuedConnection);
    }).detach();
  }
}

void McpService::take_all_drafts() {
  for (const ai::McpTools::Draft& d : drafts()) take_draft(d.id);
}

}  // namespace geryon::ui
