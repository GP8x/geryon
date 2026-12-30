#include "geryon/ui/ai_setup_card.hh"

#include <QAction>
#include <QApplication>
#include <QBoxLayout>
#include <QComboBox>
#include <QElapsedTimer>
#include <QLabel>
#include <QLineEdit>
#include <QLocale>
#include <QPushButton>
#include <QTimer>

#include <thread>
#include <vector>

#include "geryon/ai/ai_settings.hh"
#include "geryon/ai/endpoints.hh"
#include "geryon/ai/keys.hh"
#include "geryon/ai/profile.hh"
#include "geryon/ai/service.hh"
#include "geryon/ui/ai_host.hh"
#include "geryon/ui/ai_trust_card.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui/fonts.hh"
#include "geryon/ui/icons.hh"
#include "geryon/ui/main_window.hh"
#include "geryon/ui/messages.hh"
#include "geryon/ui/shell_style.hh"
#include "geryon/ui_core/design.hh"
#include "icon_label.hh"

namespace geryon::ui {

namespace {

QString q(const std::string& s) { return QString::fromStdString(s); }

QLabel* field_label(const QString& text, QWidget* parent) {
  auto* l = new QLabel(text, parent);
  l->setFont(role_font(TextRole::Label, l->font()));
  l->setForegroundRole(QPalette::PlaceholderText);
  return l;
}

/// How long typing stops before the endpoint is checked.
constexpr int kTypingMs = 600;

}  // namespace

AiSetupCard::AiSetupCard(AiHost& host, MainWindow& window, QWidget* parent) : QWidget(parent), host_(host), window_(window) {
  setObjectName(QStringLiteral("AiSetup"));
  const QFont code = code_font(host_.workspace_store());
  auto* col = new QVBoxLayout(this);
  col->setContentsMargins(0, space(Space::XL), 0, 0);
  col->setSpacing(space(Space::M));
  // What it is: connect a model, and nothing leaves until you do.
  auto* head = new QVBoxLayout;
  head->setSpacing(space(Space::XS));
  auto* logo = new QLabel(this);
  logo->setPixmap(app_icon().pixmap(QSize(48, 48), logo->devicePixelRatioF()));  // lint:allow(raw-size): the app's mark over what to do first
  head->addWidget(logo, 0, Qt::AlignHCenter);
  auto* title = new QLabel(tr("Connect a model"), this);
  title->setObjectName(QStringLiteral("AiSetupTitle"));
  set_text_role(title, TextRole::Title);
  head->addWidget(title, 0, Qt::AlignHCenter);
  auto* about = new QLabel(tr("Geryon talks to any OpenAI-compatible endpoint. Nothing leaves this machine until you add one."), this);
  about->setObjectName(QStringLiteral("AiSetupAbout"));
  about->setAlignment(Qt::AlignHCenter);
  about->setWordWrap(true);
  head->addWidget(about);
  col->addLayout(head);

  // The card: the endpoint, the model and the key, what it can do, Use This Profile.
  auto* card = new QFrame(this);
  card->setObjectName(QStringLiteral("AiSetupCard"));
  auto* in = new QVBoxLayout(card);
  in->setContentsMargins(space(Space::M), space(Space::M), space(Space::M), space(Space::M));
  in->setSpacing(space(Space::S));
  auto* where = new QVBoxLayout;
  where->setSpacing(space(Space::XS));
  where->addWidget(field_label(tr("Endpoint"), card));
  endpoint_ = new QLineEdit(card);
  endpoint_->setObjectName(QStringLiteral("AiSetupEndpoint"));
  endpoint_->setFont(code);
  endpoint_->setPlaceholderText(QStringLiteral("http://localhost:8000/v1"));
  endpoint_->setToolTip(tr("An OpenAI-compatible endpoint: vLLM, SGLang, llama.cpp's server, a gateway"));
  reach_ = endpoint_->addAction(QIcon(), QLineEdit::TrailingPosition);
  reach_->setObjectName(QStringLiteral("AiSetupReach"));
  where->addWidget(endpoint_);
  in->addLayout(where);
  auto* which = new QHBoxLayout;
  which->setSpacing(space(Space::S));
  model_ = new QComboBox(card);
  model_->setObjectName(QStringLiteral("AiSetupModel"));
  model_->setEditable(true);
  model_->setInsertPolicy(QComboBox::NoInsert);
  model_->setFont(code);
  model_->lineEdit()->setFont(code);
  model_->lineEdit()->setPlaceholderText(tr("model"));
  model_->setToolTip(tr("The model, as the endpoint names it: chosen from what it lists, or typed"));
  which->addWidget(model_, 3);
  key_ = new QLineEdit(card);
  key_->setObjectName(QStringLiteral("AiSetupKey"));
  key_->setEchoMode(QLineEdit::Password);
  key_->setPlaceholderText(tr("no key"));
  key_->setToolTip(tr("Its API key, if it takes one: kept in the Secret Service, never in a file"));
  key_->addAction(icon("key-round", "ui.secondary_text"), QLineEdit::LeadingPosition);
  which->addWidget(key_, 2);
  in->addLayout(which);
  // What it can do, as checked.
  checks_box_ = new QWidget(card);
  checks_box_->setObjectName(QStringLiteral("AiSetupChecks"));
  auto* checked = new QVBoxLayout(checks_box_);
  checked->setContentsMargins(0, space(Space::XS), 0, 0);
  checked->setSpacing(space(Space::S));
  auto* rule = new QFrame(checks_box_);
  rule->setObjectName(QStringLiteral("FormRule"));
  rule->setFixedHeight(metrics::hairline);
  checked->addWidget(rule);
  checked->addWidget(field_label(tr("Checked just now"), checks_box_));
  checks_ = new QVBoxLayout;
  checks_->setSpacing(space(Space::XS));
  checked->addLayout(checks_);
  checks_box_->hide();
  in->addWidget(checks_box_);
  auto* buttons = new QHBoxLayout;
  buttons->setSpacing(space(Space::S));
  use_ = new QPushButton(tr("Use this profile"), card);
  use_->setObjectName(QStringLiteral("AiSetupUse"));
  use_->setProperty("primary", true);
  use_->setEnabled(false);
  buttons->addWidget(use_, 1);
  test_ = new QPushButton(tr("Test"), card);
  test_->setObjectName(QStringLiteral("AiSetupTest"));
  test_->setToolTip(tr("Lists its models, then tries the model: tool calls, JSON schemas, its context window"));
  test_->setEnabled(false);
  buttons->addWidget(test_);
  in->addLayout(buttons);
  col->addWidget(card);
  asking_ = new AiTrustCard(host_, this);
  col->addWidget(asking_);
  connect(asking_, &AiTrustCard::answered, this, [this](AiTrustCard::Answer a) {
    if (a == AiTrustCard::Answer::Allowed) return test();
    if (a == AiTrustCard::Answer::Trusted) return endpoint_edited();  // its badge, and checked without asking
    notify(this, nothing_sent(asking_->host()));
  });

  // A private address: remote until trusted, and trusted from here.
  private_ = new QWidget(this);
  private_->setObjectName(QStringLiteral("AiSetupPrivate"));
  auto* note = new QHBoxLayout(private_);
  note->setContentsMargins(space(Space::XS), 0, space(Space::XS), 0);
  note->setSpacing(space(Space::S));
  auto* globe = new QLabel(private_);
  set_label_icon(globe, "globe", metrics::icon, "ui.warning");
  note->addWidget(globe, 0, Qt::AlignTop);
  auto* said = new QLabel(tr("A private address counts as remote until you trust it."), private_);
  said->setObjectName(QStringLiteral("AiSetupPrivateText"));
  said->setWordWrap(true);
  note->addWidget(said, 1);
  auto* trust = new QPushButton(tr("Trust this host"), private_);
  trust->setObjectName(QStringLiteral("AiSetupTrust"));
  trust->setProperty("link", true);
  trust->setCursor(Qt::PointingHandCursor);
  trust->setToolTip(tr("Adds it to the hosts you trust: no project asks about it again"));
  note->addWidget(trust, 0, Qt::AlignTop);
  private_->hide();
  col->addWidget(private_);

  typing_ = new QTimer(this);
  typing_->setSingleShot(true);
  typing_->setInterval(kTypingMs);
  connect(typing_, &QTimer::timeout, this, &AiSetupCard::test);
  connect(endpoint_, &QLineEdit::textChanged, this, &AiSetupCard::endpoint_edited);
  connect(test_, &QPushButton::clicked, this, &AiSetupCard::test);
  connect(use_, &QPushButton::clicked, this, [this] { (void)use(); });
  connect(trust, &QPushButton::clicked, this, &AiSetupCard::trust_host);
  // Another model or key: what was found of the last one isn't its.
  const auto edited = [this] {
    update_use();
    if (probing_ || (!found_ && probe_error_.isEmpty())) return;
    found_.reset();
    probe_error_.clear();
    show_checks();
  };
  connect(model_, &QComboBox::currentTextChanged, this, edited);
  connect(key_, &QLineEdit::textChanged, this, edited);
  for (QLineEdit* field : {endpoint_, model_->lineEdit(), key_}) connect(field, &QLineEdit::returnPressed, this, &AiSetupCard::test);
  setFocusProxy(endpoint_);
  endpoint_edited();
}

AiSetupCard::~AiSetupCard() = default;

std::string AiSetupCard::url() const { return ai::endpoint_url(endpoint_->text().toStdString()); }

ai::Profile AiSetupCard::trial(const std::string& model) const {
  ai::Profile p;
  p.base_url = url();
  p.name = ai::profile_name_for(p.base_url, host_.profiles());
  p.model = model;
  if (!key_->text().isEmpty()) p.api_key = "secret:" + p.name;
  return p;
}

void AiSetupCard::endpoint_edited() {
  ++asked_;  // what was asked of the endpoint before is about another
  reached_.reset();
  unreached_.clear();
  probing_ = false;
  found_.reset();
  probe_error_.clear();
  model_->clear();
  asking_->hide();
  show_checks();
  const std::string u = url();
  const ai::Reach reach = u.empty() ? ai::Reach::Remote : ai::reach(u, host_.workspace_store().get(ai::keys::trusted_hosts));
  reach_->setVisible(!u.empty());
  reach_->setIcon(reach_badge(reach));
  reach_->setToolTip(reach_words(reach));
  private_->setVisible(!u.empty() && reach == ai::Reach::Remote && ai::private_address(u));
  test_->setText(tr("Test"));
  test_->setEnabled(!u.empty());
  update_use();
  // This machine's and a trusted host's are checked as typing stops; another's when asked.
  if (!u.empty() && reach != ai::Reach::Remote) {
    typing_->start();
  } else {
    typing_->stop();
  }
}

void AiSetupCard::update_use() {
  // Held, it says what for.
  const bool where = !url().empty(), model = !model_->currentText().trimmed().isEmpty();
  use_->setEnabled(where && model);
  use_->setText(!where ? tr("Use this profile: needs an endpoint") : !model ? tr("Use this profile: needs a model") : tr("Use this profile"));
}

void AiSetupCard::trust_host() {
  const std::string u = url();
  if (u.empty()) return;
  host_.trust(ai::host_of(u));
  endpoint_edited();  // trusted now: its badge, and checked without asking
}

void AiSetupCard::test() {
  typing_->stop();
  const std::string u = url();
  if (u.empty()) return;
  const int asked = ++asked_;
  reached_.reset();
  unreached_.clear();
  found_.reset();
  probe_error_.clear();
  if (auto ok = ai::allowed(host_.workspace_store(), ai::Surface::Builtin); !ok) {
    unreached_ = q(ok.error().message);
    finish();
    return;
  }
  if (asking_->ask(trial({}), host_.program_in_front(), AiTrustCard::For::Test)) return show_checks();
  probing_ = true;
  test_->setEnabled(false);
  test_->setText(tr("Testing…"));
  show_checks();
  const ai::Profile p = trial({});
  ai::Profiles profiles;
  profiles.profiles.push_back(p);
  std::shared_ptr<ai::KeyStore> keys = ai::memory_store();
  if (!key_->text().isEmpty()) (void)keys->store(p.name, key_->text().toStdString());
  auto service = host_.service_for(std::move(profiles), keys.get());
  const QPointer<AiSetupCard> self(this);
  std::thread([self, service, keys, name = p.name, asked] {
    std::vector<std::string> models;
    QString error;
    QElapsedTimer took;
    took.start();
    if (auto client = service->client(ai::Surface::Builtin, name, "set-up"); !client) {
      error = q(client.error().message);
    } else if (auto got = (*client)->get("/models"); !got) {
      error = q(got.error().message);
    } else if (const auto data_of = got->find("data"); data_of != got->end() && data_of->is_array()) {
      for (const nlohmann::json& m : *data_of) {
        if (const auto id = m.find("id"); id != m.end() && id->is_string()) models.push_back(id->get<std::string>());
      }
    }
    const qint64 ms = took.elapsed();
    QMetaObject::invokeMethod(qApp, [self, models = std::move(models), error, asked, ms] {
      if (self == nullptr || asked != self->asked_) return;
      if (!error.isEmpty()) {
        self->unreached_ = error;
        self->finish();
        return;
      }
      const QString n = tr("%n model(s)", nullptr, static_cast<int>(models.size()));
      self->reached_ = tr("%1 · %2 ms").arg(n).arg(ms);
      // What it lists, the model typed kept where it's one of them or none is listed.
      const QString typed = self->model_->currentText().trimmed();
      self->model_->clear();
      for (const std::string& m : models) self->model_->addItem(q(m));
      if (!typed.isEmpty() && self->model_->findText(typed) >= 0) {
        self->model_->setCurrentText(typed);
      } else if (!typed.isEmpty() && models.empty()) {
        self->model_->setEditText(typed);
      }
      if (self->model_->currentText().trimmed().isEmpty()) {
        self->finish();  // nothing to try: type the model's name, and Test again
        return;
      }
      self->probe();
    });
  }).detach();
}

void AiSetupCard::probe() {
  const std::string model = model_->currentText().trimmed().toStdString();
  const int asked = asked_;
  show_checks();
  const ai::Profile p = trial(model);
  ai::Profiles profiles;
  profiles.profiles.push_back(p);
  std::shared_ptr<ai::KeyStore> keys = ai::memory_store();
  if (!key_->text().isEmpty()) (void)keys->store(p.name, key_->text().toStdString());
  auto service = host_.service_for(std::move(profiles), keys.get());
  const QPointer<AiSetupCard> self(this);
  std::thread([self, service, keys, name = p.name, asked] {
    auto found = service->capabilities(ai::Surface::Builtin, name, true);
    std::optional<ai::Capabilities> got;
    QString error;
    if (found) {
      got = std::move(*found);
    } else {
      error = q(found.error().message);
    }
    QMetaObject::invokeMethod(qApp, [self, got = std::move(got), error, asked] {
      if (self == nullptr || asked != self->asked_) return;
      self->found_ = got;
      self->probe_error_ = error;
      self->finish();
    });
  }).detach();
}

void AiSetupCard::finish() {
  probing_ = false;
  test_->setText(tr("Test again"));
  test_->setEnabled(!url().empty());
  show_checks();
  Q_EMIT tested();
}

void AiSetupCard::show_checks() {
  while (QLayoutItem* item = checks_->takeAt(0)) {
    delete item->widget();
    delete item;
  }
  const int px = metrics::icon;
  int row = 0;
  // A line each: its mark, what was checked, and what was found after it, dim.
  const auto line = [&](const char* mark, const char* tone, const QString& name, const QString& what) {
    auto* checked = new QWidget(checks_box_);
    checked->setObjectName(QStringLiteral("AiSetupCheck"));
    auto* h = new QHBoxLayout(checked);
    h->setContentsMargins(0, 0, 0, 0);
    h->setSpacing(space(Space::S));
    auto* glyph = new QLabel(checked);
    set_label_icon(glyph, mark, px, tone);
    h->addWidget(glyph, 0, Qt::AlignTop);
    auto* named = new QLabel(name, checked);
    named->setObjectName(QStringLiteral("AiSetupCheckName"));
    h->addWidget(named, 0, Qt::AlignTop);
    auto* said = new QLabel(what, checked);
    said->setObjectName(QStringLiteral("AiSetupCheckWhat"));
    said->setWordWrap(true);
    h->addWidget(said, 1);
    checks_->addWidget(checked);
    ++row;
  };
  const auto can = [&](bool yes, const QString& name, const QString& what) { line(yes ? "circle-check" : "circle-alert", yes ? "ui.success" : "ui.warning", name, what); };
  if (!unreached_.isEmpty()) line("circle-x", "ui.error", tr("Reachable"), unreached_);
  if (reached_) line("circle-check", "ui.success", tr("Reachable"), *reached_);
  if (probing_ && reached_) line("loader", "ui.secondary_text", tr("Trying the model"), tr("a tool call and a JSON answer"));
  if (probing_ && !reached_) line("loader", "ui.secondary_text", tr("Reaching it"), tr("its models"));
  if (!probe_error_.isEmpty()) line("circle-x", "ui.error", tr("Answers"), probe_error_);
  if (found_) {
    can(found_->tools, tr("Tool calls"), found_->tools ? tr("server-side") : tr("prompted: the server parses none"));
    can(found_->json_schema, tr("JSON schema output"), found_->json_schema ? tr("guided decoding") : tr("checked after it answers"));
    can(found_->context_window.has_value(), tr("Context window"),
        found_->context_window ? tr("%1 tokens").arg(QLocale().toString(*found_->context_window)) : tr("not given: set it in Settings if it matters"));
    can(found_->reasoning, tr("Reasoning"), found_->reasoning ? tr("given apart") : tr("not given apart"));
  }
  checks_box_->setVisible(row > 0);
}

QStringList AiSetupCard::checks() const {
  QStringList out;
  for (int i = 0; i < checks_->count(); ++i) {
    const QWidget* checked = checks_->itemAt(i)->widget();
    const auto* name = checked->findChild<QLabel*>(QStringLiteral("AiSetupCheckName"));
    const auto* what = checked->findChild<QLabel*>(QStringLiteral("AiSetupCheckWhat"));
    if (name != nullptr && what != nullptr) out << name->text() + QStringLiteral(": ") + what->text();
  }
  return out;
}

bool AiSetupCard::use() {
  const std::string model = model_->currentText().trimmed().toStdString();
  if (url().empty() || model.empty()) return false;
  const ai::Profile p = trial(model);
  if (!key_->text().isEmpty()) {
    if (auto ok = host_.keys().available(); !ok) {
      notify_error(this, tr("Couldn't reach the Secret Service"), q(ok.error().message));
      return false;
    }
    if (auto kept = host_.keys().store(p.name, key_->text().toStdString()); !kept) {
      notify_error(this, tr("Couldn't keep the key"), q(kept.error().message));
      return false;
    }
  }
  ai::Profiles next = host_.profiles();
  next.profiles.push_back(p);
  next.roles["chat"] = p.name;
  next.roles["batch"] = p.name;
  if (auto saved = host_.save_profiles(std::move(next)); !saved) {
    notify_error(this, tr("Couldn't save the profile"), q(saved.error().message));
    return false;
  }
  key_->clear();
  notify(&window_, tr("The Assistant uses %1 now").arg(q(p.name)), Tone::Success);
  return true;
}

}  // namespace geryon::ui
