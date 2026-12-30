#include "geryon/ui/ai_host.hh"

#include <QApplication>
#include <QMetaObject>
#include <QThread>

#include <algorithm>
#include <set>

#include "geryon/ai/ai_settings.hh"
#include "geryon/project/project.hh"
#include "geryon/settings/files.hh"
#include "geryon/ui/ai_work.hh"
#include "geryon/ui/icons.hh"
#include "geryon/ui/main_window.hh"
#include "geryon/ui/messages.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/project_session.hh"
#include "geryon/ui/mcp_service.hh"
#include "geryon/ui/workspace.hh"

namespace geryon::ui {

AiHost::AiHost(Workspace& workspace) : QObject(&workspace), workspace_(workspace), keys_(ai::secret_service()) {
  surfaces_.set_on(enabled());
  reload();
  work_ = new AiWork(workspace_, *this);
  mcp_ = new McpService(workspace_, *this);
  // A project opened or closed: its policy, consent and audit log are another's.
  const auto forget = [this] {
    std::lock_guard lock(mutex_);
    service_.reset();
  };
  connect(&workspace_.session(), &ProjectSession::opened, this, forget);
  connect(&workspace_.session(), &ProjectSession::closed, this, forget);
  subscription_ = workspace_.store().subscribe([this](const std::vector<std::string>& changed) {
    if (std::ranges::none_of(changed, [](const std::string& k) { return k.starts_with("ai."); })) return;
    QMetaObject::invokeMethod(this, [this] {
      {
        std::lock_guard lock(mutex_);
        service_.reset();  // the audit settings are read as a service is made
      }
      const bool on = enabled();
      surfaces_.set_on(on);
      Q_EMIT enabled_changed(on);
    }, Qt::QueuedConnection);
  });
}

AiHost::~AiHost() = default;

void AiHost::reload() {
  auto read = ai::load_profiles();
  if (read) {
    profiles_ = std::move(*read);
    error_.clear();
  } else {
    error_ = QString::fromStdString(read.error().message);
  }
  {
    std::lock_guard lock(mutex_);
    service_.reset();
  }
  Q_EMIT profiles_changed();
}

Result<void> AiHost::save_profiles(ai::Profiles profiles) {
  if (auto saved = ai::save_profiles(profiles); !saved) return saved;
  reload();
  return {};
}

void AiHost::use_keys(std::unique_ptr<ai::KeyStore> keys) {
  std::lock_guard lock(mutex_);
  keys_ = std::move(keys);
  service_.reset();
}

void AiHost::set_confirm(std::function<bool(const ai::Profile&, const std::string&)> confirm) {
  std::lock_guard lock(mutex_);
  confirm_ = std::move(confirm);
  service_.reset();
}

bool AiHost::enabled() const { return ai::ai_enabled(workspace_.store()); }

std::shared_ptr<ai::Service> AiHost::service() {
  std::lock_guard lock(mutex_);
  if (service_ == nullptr) service_ = make_service(profiles_);
  return service_;
}

std::shared_ptr<ai::Service> AiHost::service_for(ai::Profiles profiles, ai::KeyStore* keys) {
  // What was allowed for a session without a project is kept in the service in use alone.
  std::set<std::string> allowed;
  if (workspace_.session().project() == nullptr) allowed = service()->consent().hosts();
  std::lock_guard lock(mutex_);
  std::shared_ptr<ai::Service> made = make_service(std::move(profiles), keys);
  for (const std::string& host : allowed) (void)made->consent().give(host);
  return made;
}

const settings::Store& AiHost::workspace_store() const { return workspace_.store(); }

std::shared_ptr<ai::Service> AiHost::make_service(ai::Profiles profiles, ai::KeyStore* keys) {
  ai::ServiceOptions options;
  options.store = &workspace_.store();
  options.keys = keys != nullptr ? keys : keys_.get();
  if (const project::Project* project = workspace_.session().project()) {
    options.context = workspace_.session().context();
    options.sidecar = project->locator().sidecar();
  }
  options.confirm = [this](const ai::Profile& profile, const std::string& host) { return confirm(profile, host); };
  return std::make_shared<ai::Service>(std::move(profiles), std::move(options));
}

bool AiHost::confirm(const ai::Profile& profile, const std::string& host) {
  std::function<bool(const ai::Profile&, const std::string&)> given;
  {
    std::lock_guard lock(mutex_);
    given = confirm_;
  }
  if (given) return given(profile, host);
  // No card to ask on: asked in the window in front, on the windows' thread, whatever thread wants
  // to know. Sending code off the machine takes a click: Enter is Cancel.
  bool yes = false;
  const auto question = [&] {
    QWidget* parent = workspace_.active_window();
    const bool open = workspace_.session().project() != nullptr;
    const QString program = program_in_front();
    const QString what = !program.isEmpty() ? program : open ? tr("this project") : tr("this session");
    const QString where = QString::fromStdString(host);
    Ask a;
    a.kind = AskKind::Assistant;
    a.title = tr("Send parts of %1 to %2?").arg(what, where);
    a.body = (open ? tr("The profile <b>%1</b> is not on your machine or a host you trust. Allowing it will send decompiled code, names and strings from this project to <b>%2</b>, until you change it.")
                   : tr("The profile <b>%1</b> is not on your machine or a host you trust. Allowing it will send decompiled code, names and strings from this session to <b>%2</b>."))
                 .arg(QString::fromStdString(profile.name).toHtmlEscaped(), QString::fromStdString(profile.base_url).toHtmlEscaped());
    a.tick = tr("Trust %1 in every project").arg(where);
    a.tick_setting = QStringLiteral("ai.trusted_hosts");
    a.accept = open ? tr("Allow for this project") : tr("Allow for this session");
    a.enter_cancels = true;
    a.width = AskWidth::Medium;
    const Answered answered = ui::ask(parent, a);
    yes = answered.accepted();
    if (yes && answered.ticked) trust(host);
  };
  if (QThread::currentThread() == qApp->thread()) {
    question();
  } else {
    QMetaObject::invokeMethod(this, question, Qt::BlockingQueuedConnection);
  }
  return yes;
}

ai::Reach AiHost::reach(const std::string& base_url) const { return ai::reach(base_url, workspace_.store().get(ai::keys::trusted_hosts)); }

QIcon reach_badge(ai::Reach reach) {
  switch (reach) {
    case ai::Reach::Local: return icon("lock", "ui.success");
    case ai::Reach::Trusted: return icon("shield-check", "ui.success");
    case ai::Reach::Remote: break;
  }
  return icon("globe", "ui.warning");
}

QString reach_words(ai::Reach reach) {
  switch (reach) {
    case ai::Reach::Local: return AiHost::tr("Local: this machine. Never asks.");
    case ai::Reach::Trusted: return AiHost::tr("Trusted: a host you have named as yours. Never asks.");
    case ai::Reach::Remote: break;
  }
  return AiHost::tr("Remote: asks once per project before anything goes to it");
}

QString AiHost::program_in_front() const {
  const MainWindow* window = workspace_.active_window();
  const std::shared_ptr<ProgramDocument> document = window != nullptr ? window->current_document() : nullptr;
  return document != nullptr ? document->name() : QString();
}

QString nothing_sent(const std::string& host) { return AiHost::tr("Nothing was sent to %1").arg(QString::fromStdString(host)); }

void AiHost::trust(const std::string& host) {
  settings::Store& store = workspace_.store();
  settings::StringList hosts = store.get(ai::keys::trusted_hosts);
  if (std::ranges::find(hosts, host) != hosts.end()) return;
  hosts.push_back(host);
  if (store.set(ai::keys::trusted_hosts.name, hosts, settings::Scope::User)) (void)settings::save_scope(store, settings::Scope::User, workspace_.config_dir());
}

}  // namespace geryon::ui
