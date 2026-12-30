#include "settings_ai.hh"

#include <QAbstractTextDocumentLayout>
#include <QApplication>
#include <QCheckBox>
#include <QClipboard>
#include <QComboBox>
#include <QFormLayout>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QPlainTextEdit>
#include <QPointer>
#include <QProcess>
#include <QPushButton>
#include <QRegularExpression>
#include <QScrollBar>
#include <QSpinBox>
#include <QTextBlock>
#include <QTextDocument>
#include <QTimer>
#include <QToolButton>
#include <QUrl>
#include <QVBoxLayout>

#include <algorithm>
#include <cmath>
#include <thread>

#include "geryon/ai/ai_settings.hh"
#include "geryon/ai/endpoints.hh"
#include "geryon/ai/failure.hh"
#include "geryon/ai/keys.hh"
#include "geryon/ai/probe.hh"
#include "geryon/base/json_field.hh"
#include "geryon/project/project.hh"
#include "geryon/settings/sections.hh"
#include "geryon/ui/ai_host.hh"
#include "geryon/ui/ai_trust_card.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui/fonts.hh"
#include "geryon/ui/form_dialog.hh"
#include "geryon/ui/item_menu.hh"
#include "geryon/ui/shell_style.hh"
#include "geryon/ui/icons.hh"
#include "geryon/ui/mcp_service.hh"
#include "geryon/ui/messages.hh"
#include "geryon/ui/project_session.hh"
#include "geryon/ui/settings_window.hh"
#include "geryon/ui/words.hh"
#include "geryon/ui/workspace.hh"
#include "geryon/ui_core/design.hh"
#include "icon_label.hh"
#include "settings_lists.hh"
#include "settings_rows.hh"

namespace geryon::ui::settings_window {

namespace {

using nlohmann::json;

QString q(const std::string& s) { return QString::fromStdString(s); }

QLabel* text_label(const QString& text, TextRole role, QWidget* parent, bool quiet = false) {
  auto* l = new QLabel(text, parent);
  l->setTextFormat(Qt::PlainText);
  l->setWordWrap(true);
  set_text_role(l, role);
  if (quiet) l->setProperty("quiet", true);
  return l;
}

/// Keeps a box as tall as its text, from `least` lines to `most`, its long lines whole behind a
/// scroll bar.
void fit_lines(QPlainTextEdit* box, int least, int most) {
  box->setLineWrapMode(QPlainTextEdit::NoWrap);
  const auto fit = [box, least, most] {
    const QTextDocument* text = box->document();
    double high = std::max(0, least - text->blockCount()) * QFontMetricsF(box->font()).lineSpacing() + 2 * text->documentMargin();
    int lines = 0;
    for (QTextBlock b = text->begin(); b.isValid() && lines < most; b = b.next(), ++lines) high += text->documentLayout()->blockBoundingRect(b).height();
    // What's round the text: the frame with its padding, and the scroll bar under it while there's one.
    const QMargins frame = box->contentsMargins();
    const QScrollBar* under = box->horizontalScrollBar();
    const int bar = under->maximum() > under->minimum() ? under->sizeHint().height() : 0;
    box->setFixedHeight(static_cast<int>(std::ceil(high)) + frame.top() + frame.bottom() + bar);
  };
  QObject::connect(box, &QPlainTextEdit::textChanged, box, fit);
  QObject::connect(box->horizontalScrollBar(), &QScrollBar::rangeChanged, box, fit);
  QObject::connect(box->verticalScrollBar(), &QScrollBar::rangeChanged, box, fit);
  fit();
}

/// A name nothing in the list has: "server", then "server-2".
template <typename Taken>
std::string free_name(const std::string& base, const Taken& taken) {
  std::string name = base;
  for (int n = 2; taken(name); ++n) name = base + "-" + std::to_string(n);
  return name;
}

/// Why something couldn't be done, for a person: without the setting's key at its end, which is
/// where it can be changed.
Answer refusal(const std::string& message) {
  static const QRegularExpression named(QStringLiteral(R"( \(([a-z0-9_]+(?:\.[a-z0-9_]+)+)\)$)"));
  Answer a;
  a.state = Answer::State::Failed;
  a.text = q(message);
  if (const QRegularExpressionMatch m = named.match(a.text); m.hasMatch()) {
    a.setting = m.captured(1);
    a.text.truncate(m.capturedStart());
  }
  if (!a.text.isEmpty()) a.text[0] = a.text[0].toUpper();
  return a;
}

/// Why a request to `host` failed, in one plain sentence; `keyed`: it was sent with a key.
Answer failure(const std::string& message, const std::string& host, bool keyed) {
  Answer a = refusal(message);
  if (!a.setting.isEmpty() || host.empty()) return a;
  const QString at = q(host);
  switch (ai::failure_kind(message)) {
    case ai::FailureKind::KeyRefused: a.text = (keyed ? AiProfilesPage::tr("%1 refused the key") : AiProfilesPage::tr("%1 asks for a key")).arg(at); break;
    case ai::FailureKind::RateLimited: a.text = AiProfilesPage::tr("%1 has had too many requests: wait a little").arg(at); break;
    case ai::FailureKind::Unreachable: a.text = AiProfilesPage::tr("Nothing answers at %1").arg(at); break;
    case ai::FailureKind::Unavailable: a.text = AiProfilesPage::tr("%1 couldn't answer").arg(at); break;
    default: return a;
  }
  a.more = q(message);
  return a;
}

/// What an endpoint can do, for a person.
Answer capabilities_said(const ai::Capabilities& found, const ai::Profile& p) {
  // Neither question answered: the model isn't there, whatever else is.
  const auto unanswered = [&found](std::string_view question) {
    const auto it = std::ranges::find_if(found.notes, [question](const std::string& note) { return note.starts_with(question); });
    return it != found.notes.end() ? it->substr(question.size()) : std::string();
  };
  if (const std::string why = unanswered("tools: "); !why.empty() && !unanswered("json_schema: ").empty()) {
    const std::string host = ai::host_of(p.base_url);
    Answer a = failure(why, host, !p.api_key.empty());
    if (ai::failure_kind(why) == ai::FailureKind::NoModel) {
      a.text = AiProfilesPage::tr("%1 has no model called %2").arg(q(host), q(p.model));
      a.more = q(why);
    }
    return a;
  }
  QStringList can;
  if (found.context_window) can << AiProfilesPage::tr("%1 tokens of context").arg(number_text(*found.context_window));
  can << (found.tools ? AiProfilesPage::tr("tool calls") : AiProfilesPage::tr("tool calls through the prompt"));
  can << (found.json_schema ? AiProfilesPage::tr("JSON answers") : AiProfilesPage::tr("JSON through the prompt"));
  Answer a;
  a.state = Answer::State::Works;
  a.text = AiProfilesPage::tr("Works: %1").arg(can.join(QStringLiteral(", ")));
  QStringList more;
  for (const std::string& note : found.notes) more << q(note);
  a.more = more.join(QLatin1Char('\n'));
  return a;
}

/// A row of a list whose things have a form of their own: a name, a line about it, then a switch
/// where it can be off, Test, Edit and ⋯.
struct EntryRow {
  QWidget* row = nullptr;
  QVBoxLayout* lines = nullptr;  ///< what a test said, and the form, go under the first
  QHBoxLayout* title = nullptr;  ///< the name's line, for what goes beside it
  QLabel* line = nullptr;
  QPushButton* test = nullptr;
  QPushButton* edit = nullptr;
  QToolButton* more = nullptr;
  ItemMenu* menu = nullptr;
};

EntryRow entry_row(const QString& kind, const QString& name, const QString& line, Switch* on, QWidget* card) {
  EntryRow e;
  e.row = new QWidget(card);
  e.row->setObjectName(kind);
  e.lines = new QVBoxLayout(e.row);
  e.lines->setContentsMargins(space(Space::L), space(Space::S), space(Space::S), space(Space::S));
  e.lines->setSpacing(space(Space::S));
  auto* h = new QHBoxLayout;
  h->setSpacing(space(Space::M));
  auto* words = new QVBoxLayout;
  words->setSpacing(0);
  e.title = new QHBoxLayout;
  e.title->setSpacing(space(Space::S));
  QLabel* named = text_label(name, TextRole::Body, e.row);
  named->setObjectName(kind + QStringLiteral("Name"));
  named->setWordWrap(false);
  e.title->addWidget(named);
  e.title->addStretch(1);
  words->addLayout(e.title);
  e.line = text_label(line, TextRole::Small, e.row, true);
  e.line->setObjectName(kind + QStringLiteral("Line"));
  words->addWidget(e.line);
  h->addLayout(words, 1);
  if (on != nullptr) {
    on->setParent(e.row);
    h->addWidget(on, 0, Qt::AlignVCenter);
  }
  const auto push = [&](const QString& text, const char* object) {
    auto* b = new QPushButton(text, e.row);
    b->setObjectName(kind + QLatin1String(object));
    b->setAutoDefault(false);
    h->addWidget(b, 0, Qt::AlignVCenter);
    return b;
  };
  e.test = push(AiProfilesPage::tr("Test"), "Test");
  e.edit = push(AiProfilesPage::tr("Edit"), "Edit");
  e.more = new QToolButton(e.row);
  e.more->setObjectName(kind + QStringLiteral("More"));
  e.more->setIcon(icon("ellipsis"));
  e.more->setAutoRaise(true);
  e.more->setPopupMode(QToolButton::InstantPopup);
  e.menu = new ItemMenu(e.more);
  e.more->setMenu(e.menu);
  h->addWidget(e.more, 0, Qt::AlignVCenter);
  e.lines->addLayout(h);
  return e;
}

QString text_of(const json& j) { return j.is_object() && !j.empty() ? QString::fromStdString(j.dump(2)) : QString(); }

/// The JSON object typed into `box`, empty for none; else why it isn't one. `what`: the box's name.
std::expected<json, Fault> object_in(QPlainTextEdit* box, const QString& what) {
  const std::string text = box->toPlainText().toStdString();
  if (box->toPlainText().trimmed().isEmpty()) return json::object();
  try {
    json j = json::parse(text);
    if (!j.is_object()) return std::unexpected(Fault{AiProfilesPage::tr("%1 is a JSON object: {\"name\": value, …}").arg(what), box});
    return j;
  } catch (const json::parse_error& e) {
    // Where the reading stopped, both counted from 1.
    const QString read = QString::fromStdString(text.substr(0, e.byte > 0 ? e.byte - 1 : 0));
    const qsizetype line = read.count(QLatin1Char('\n')) + 1;
    const qsizetype column = read.size() - read.lastIndexOf(QLatin1Char('\n'));
    return std::unexpected(Fault{AiProfilesPage::tr("%1 isn't valid JSON (line %2, column %3)").arg(what).arg(line).arg(column), box});
  } catch (const json::exception&) {
    return std::unexpected(Fault{AiProfilesPage::tr("%1 isn't valid JSON").arg(what), box});
  }
}

/// Why `field` doesn't hold an address, if it doesn't; `example`: one that would do.
std::optional<Fault> wrong_address(QLineEdit* field, const QString& example) {
  const QString text = field->text().trimmed();
  if (text.isEmpty()) return Fault{AiProfilesPage::tr("Say where it is: an address like %1").arg(example), field};
  const QUrl url(text, QUrl::StrictMode);
  if (url.scheme() != QLatin1String("http") && url.scheme() != QLatin1String("https")) return Fault{AiProfilesPage::tr("An address starts with http:// or https://"), field};
  if (!url.isValid() || url.host().isEmpty()) return Fault{AiProfilesPage::tr("The address has no host: %1 has %2").arg(example, QUrl(example).host()), field};
  return std::nullopt;
}

/// "Name: value" or "NAME=value" lines typed into `box`, as a map; or why a line isn't one.
std::expected<std::map<std::string, std::string>, Fault> pairs_in(QPlainTextEdit* box, QChar between, const QString& how) {
  std::map<std::string, std::string> out;
  const QStringList lines = box->toPlainText().split(QLatin1Char('\n'));
  for (const QString& line : lines) {
    if (line.trimmed().isEmpty()) continue;
    const qsizetype at = line.indexOf(between);
    if (at <= 0 || line.left(at).trimmed().isEmpty()) return std::unexpected(Fault{how, box});
    out[line.left(at).trimmed().toStdString()] = line.mid(at + 1).trimmed().toStdString();
  }
  return out;
}

/// Says `fault` under its field, with the keyboard there; one without a field on `whole`, the form's
/// own line. It replaces what was said in the form before.
void say_fault(const Fault& fault, QWidget* form, QLabel* whole) {
  const QList<QWidget*> fields = form->findChildren<QWidget*>();
  for (QWidget* field : fields) {
    if (field != fault.field && !field_problem(field).isEmpty()) set_field_problem(field, {});
  }
  const bool own = fault.field != nullptr && !fault.why.isEmpty();
  whole->setText(own ? QString() : fault.why);
  whole->setVisible(!own && !fault.why.isEmpty());
  if (!own) return;
  set_field_problem(fault.field, fault.why);
  fault.field->setFocus(Qt::OtherFocusReason);
  bring_into_view(fault.field);
}

/// Where a profile's key is, in words.
QString key_words(const ai::Profile& p) {
  const QString key = QString::fromStdString(p.api_key);
  if (key.startsWith(QStringLiteral("secret:"))) return AiProfilesPage::tr("Key in the Secret Service");
  if (key.startsWith(QStringLiteral("env:"))) return AiProfilesPage::tr("Key from %1").arg(key.mid(4));
  return AiProfilesPage::tr("No key");
}

/// The roles, as the page names them.
const std::vector<std::pair<std::string, QString>>& roles() {
  static const std::vector<std::pair<std::string, QString>> all = {{"chat", AiProfilesPage::tr("Chat and the agent")},
                                                                    {"batch", AiProfilesPage::tr("Batch work")},
                                                                    {"embed", AiProfilesPage::tr("Embeddings")}};
  return all;
}

}  // namespace

/// What a test came to, in a line: its sign, its words, and the setting in the way as a link to it.
class AnswerLine final : public QWidget {
 public:
  AnswerLine(const QString& name, const settings::Registry& registry, QWidget* parent) : QWidget(parent), registry_(registry) {
    auto* h = new QHBoxLayout(this);
    h->setContentsMargins(0, 0, 0, 0);
    h->setSpacing(space(Space::S));
    sign_ = new QLabel(this);
    h->addWidget(sign_, 0, Qt::AlignTop);
    said_ = text_label({}, TextRole::Small, this);
    said_->setObjectName(name);
    said_->setTextInteractionFlags(Qt::TextSelectableByMouse);
    h->addWidget(said_, 1);
    link_ = new QPushButton(this);
    link_->setObjectName(QStringLiteral("AnswerSetting"));
    link_->setProperty("link", true);
    link_->setAutoDefault(false);
    link_->setCursor(Qt::PointingHandCursor);
    set_text_role(link_, TextRole::Small);
    connect(link_, &QPushButton::clicked, this, [this] {
      // Queued: the page this is on goes.
      if (auto* w = qobject_cast<SettingsWindow*>(window())) QMetaObject::invokeMethod(w, [w, key = key_] { w->show_key(key); }, Qt::QueuedConnection);
    });
    h->addWidget(link_, 0, Qt::AlignTop);
    hide();
  }

  void say(const Answer& a) {
    const bool failed = a.state == Answer::State::Failed;
    if (failed) set_label_icon(sign_, "triangle-alert", metrics::icon, "ui.error");
    else if (a.state == Answer::State::Works) set_label_icon(sign_, "circle-check", metrics::icon, "ui.success");
    else set_label_icon(sign_, "loader", metrics::icon, "ui.secondary_text");
    sign_->setVisible(a.state != Answer::State::Stopped);
    said_->setText(a.text);
    said_->setToolTip(a.more);
    said_->setProperty("error", failed);
    said_->setProperty("quiet", !failed);
    repolish(said_);
    key_ = a.setting;
    const settings::Spec* named = registry_.find(key_.toStdString());
    if (named != nullptr) link_->setText(q(settings::title(*named)));
    link_->setVisible(named != nullptr);
    setVisible(!a.text.isEmpty());
  }

 private:
  const settings::Registry& registry_;
  QLabel* sign_ = nullptr;
  QLabel* said_ = nullptr;
  QPushButton* link_ = nullptr;
  QString key_;
};

AiProfilesPage::AiProfilesPage(AiHost& host, bool editable, QWidget* parent) : QWidget(parent), host_(host), editable_(editable), shown_(host.profiles()) {
  setObjectName(QStringLiteral("AiProfilesPage"));
  v_ = new QVBoxLayout(this);
  v_->setContentsMargins(0, 0, 0, 0);
  v_->setSpacing(space(Space::XL));  // as a page's cards stand
  // Saved elsewhere (another window, the file by hand): shown again, unless a form is open.
  connect(&host_, &AiHost::profiles_changed, this, [this] {
    if (editing_ >= 0) return;
    shown_ = host_.profiles();
    QTimer::singleShot(0, this, [this] { rebuild(); });
  });
  rebuild();
}

void AiProfilesPage::rebuild() {
  InPlace in_place(this, "profile");
  if (go_to_) in_place.go_to(go_to_->first, go_to_->second);
  go_to_.reset();
  tested_.clear();
  key_state_ = nullptr;
  key_clear_ = nullptr;
  // Gone at once, deleted later: the button that asked for this may be in it.
  while (QLayoutItem* item = v_->takeAt(0)) {
    if (QWidget* w = item->widget()) {
      w->hide();
      w->setParent(nullptr);
      w->deleteLater();
    }
    delete item;
  }
  name_ = base_url_ = model_ = prices_ = nullptr;
  concurrency_ = context_ = nullptr;
  ghost_ = nullptr;
  extra_body_ = headers_ = capabilities_ = nullptr;
  error_ = nullptr;
  if (!host_.profiles_error().isEmpty()) {
    QLabel* unread = text_label(tr("ai.toml can't be read, so it isn't changed here: %1").arg(host_.profiles_error()), TextRole::Body, this);
    unread->setObjectName(QStringLiteral("AiProfilesUnread"));
    unread->setProperty("warning", true);
    v_->addWidget(unread);
  }
  const bool can = editable_ && host_.profiles_error().isEmpty();

  // Which profile does what.
  auto* uses = new SettingsCard(tr("What uses which"), this);
  for (const auto& [role, words] : roles()) {
    auto* row = new QWidget(uses);
    row->setObjectName(QStringLiteral("AiRole"));
    auto* h = new QHBoxLayout(row);
    h->setContentsMargins(space(Space::L), space(Space::S), space(Space::L), space(Space::S));
    h->addWidget(text_label(words, TextRole::Body, row), 1);
    auto* combo = new QComboBox(row);
    combo->setObjectName(QStringLiteral("role_") + QString::fromStdString(role));
    combo->addItem(tr("The first profile"), QString());
    int at = 0;
    for (const ai::Profile& p : host_.profiles().profiles) {
      combo->addItem(reach_badge(host_.reach(p.base_url)), QString::fromStdString(p.name), QString::fromStdString(p.name));
      if (host_.profiles().roles.contains(role) && host_.profiles().roles.at(role) == p.name) at = combo->count() - 1;
    }
    combo->setCurrentIndex(at);
    combo->setEnabled(can && !host_.profiles().profiles.empty());
    connect(combo, &QComboBox::activated, this, [this, combo, role = role] { set_role(role, combo->currentData().toString()); });
    h->addWidget(combo);
    uses->add_widget(row);
  }
  uses->finish();
  v_->addWidget(uses);

  // The profiles.
  auto* card = new SettingsCard(tr("Profiles"), this);
  card->setObjectName(QStringLiteral("AiProfiles"));
  card->set_count(static_cast<int>(host_.profiles().profiles.size()));
  QPushButton* adding = card->add_link(tr("Add Profile"));
  adding->setObjectName(QStringLiteral("AiProfileAdd"));
  adding->setEnabled(can && editing_ < 0);
  connect(adding, &QPushButton::clicked, this, &AiProfilesPage::add_profile);
  for (int i = 0; i < static_cast<int>(shown_.profiles.size()); ++i) {
    const ai::Profile& p = shown_.profiles[static_cast<std::size_t>(i)];
    QStringList used;
    for (const auto& [role, name] : roles()) {
      if (const ai::Profile* r = host_.profiles().for_role(role); r != nullptr && r->name == p.name) used << name;
    }
    const std::string host = ai::host_of(p.base_url);
    const QString where = p.model.empty() ? tr("Not saved yet") : tr("%1 at %2 · %3").arg(q(p.model), q(host.empty() ? p.base_url : host), key_words(p));
    const EntryRow e = entry_row(QStringLiteral("AiProfile"), p.name.empty() ? tr("New profile") : q(p.name), where, nullptr, card);
    QWidget* row = e.row;
    row->setProperty("profile", q(p.name));
    e.line->setToolTip(q(p.base_url));
    if (!p.base_url.empty()) {
      // Its badge: where its requests go.
      const ai::Reach reach = host_.reach(p.base_url);
      auto* badge = new QLabel(row);
      badge->setObjectName(QStringLiteral("AiProfileReach"));
      set_label_icon(badge, reach_badge(reach), metrics::icon);
      badge->setToolTip(reach_words(reach));
      e.title->insertWidget(0, badge);
    }
    if (!used.isEmpty()) {
      QLabel* uses_it = text_label(used.join(QStringLiteral(" · ")), TextRole::Small, row);
      uses_it->setObjectName(QStringLiteral("AiProfileUses"));
      uses_it->setProperty("accent", true);
      uses_it->setWordWrap(false);
      e.title->insertWidget(e.title->count() - 1, uses_it);
    }
    e.test->setToolTip(tr("Ask the endpoint what it can do: two short requests"));
    e.test->setEnabled(!p.model.empty());
    connect(e.test, &QPushButton::clicked, this, [this, i] { probe(i); });
    if (editing_ == i) e.edit->setText(tr("Editing"));
    e.edit->setEnabled(can && editing_ < 0);
    connect(e.edit, &QPushButton::clicked, this, [this, i] { edit(i); });
    e.more->setEnabled(can && !p.model.empty() && editing_ < 0);  // another row's would change what Save saves over
    connect(e.menu->addAction(tr("Set key…")), &QAction::triggered, this, [this, i] { set_key(i); });
    e.menu->addSeparator();
    connect(e.menu->addAction(tr("Remove")), &QAction::triggered, this, [this, i] { remove(i); });
    auto* said = new AnswerLine(QStringLiteral("AiProbeResult"), host_.workspace_store().registry(), row);
    if (editing_ != i) e.lines->addWidget(said);
    tested_[p.name] = {said, e.test};
    if (const auto it = probes_.find(p.name); it != probes_.end()) show_probe(p.name, it->second);

    // Its fields, in place.
    if (editing_ == i) {
      auto* form_box = new QWidget(row);
      form_box->setObjectName(QStringLiteral("AiProfileForm"));
      form_box->setMaximumWidth(760);  // fields as long as a URL or a header needs, no longer
      auto* fv = new QVBoxLayout(form_box);
      fv->setContentsMargins(0, space(Space::S), 0, 0);
      auto* form = new QFormLayout;
      form->setLabelAlignment(Qt::AlignLeft);
      const auto line = [&](const char* object, const QString& hint, const std::string& value) {
        auto* edit = new QLineEdit(QString::fromStdString(value), form_box);
        edit->setObjectName(QString::fromLatin1(object));
        edit->setPlaceholderText(hint);
        return edit;
      };
      name_ = line("name", tr("local-vllm"), p.name);
      base_url_ = line("base_url", QStringLiteral("http://10.0.0.5:8000/v1"), p.base_url);
      model_ = line("model", QStringLiteral("qwen3-coder-30b"), p.model);
      // The key itself is never in the form: where it is, and the ways to say where.
      key_ref_ = p.api_key;
      key_state_ = new QLabel(form_box);
      key_state_->setObjectName(QStringLiteral("AiProfileKey"));
      auto* key_row = new QHBoxLayout;
      key_row->addWidget(key_state_, 1);
      auto* set = new QPushButton(tr("Set key…"), form_box);
      set->setObjectName(QStringLiteral("AiProfileSetKey"));
      set->setAutoDefault(false);
      set->setToolTip(tr("Type a key, kept in the Secret Service under this profile's name"));
      connect(set, &QPushButton::clicked, this, [this, i] { set_key(i); });
      key_row->addWidget(set);
      auto* variable = new QPushButton(tr("Use a variable…"), form_box);
      variable->setObjectName(QStringLiteral("AiProfileKeyVariable"));
      variable->setAutoDefault(false);
      variable->setToolTip(tr("The key is read from an environment variable each time it's needed"));
      connect(variable, &QPushButton::clicked, this, [this] { use_variable(); });
      key_row->addWidget(variable);
      key_clear_ = new QPushButton(tr("Clear"), form_box);
      key_clear_->setObjectName(QStringLiteral("AiProfileKeyClear"));
      key_clear_->setAutoDefault(false);
      key_clear_->setProperty("quiet", true);
      connect(key_clear_, &QPushButton::clicked, this, &AiProfilesPage::clear_key);
      key_row->addWidget(key_clear_);
      show_key();
      concurrency_ = new QSpinBox(form_box);
      concurrency_->setObjectName(QStringLiteral("max_concurrency"));
      concurrency_->setRange(1, 4096);
      concurrency_->setValue(p.max_concurrency);
      ghost_ = new QCheckBox(tr("Allow ghost names"), form_box);
      ghost_->setObjectName(QStringLiteral("ghost_names"));
      ghost_->setChecked(p.ghost_names);
      ghost_->setToolTip(tr("With AI ▸ Ghost names on too, this profile is asked about every function you open, in the background: on a local endpoint that costs time "
                            "and power; on a remote one it costs money and sends each function's code."));
      context_ = new QSpinBox(form_box);
      context_->setObjectName(QStringLiteral("context_window"));
      context_->setRange(0, 10'000'000);
      context_->setSpecialValueText(tr("as the endpoint says"));
      context_->setValue(p.context_window.value_or(0));
      prices_ = line("prices", tr("as the endpoint says (prompt / completion / cached)"), {});
      prices_->setToolTip(tr("Dollars a million tokens: prompt / completion, and cached prompt tokens' if they cost less"));
      if (p.prices) prices_->setText(QStringLiteral("%1 / %2").arg(p.prices->prompt).arg(p.prices->completion) + (p.prices->cached ? QStringLiteral(" / %1").arg(*p.prices->cached) : QString()));
      const auto box = [&](const char* object, const QString& hint, const QString& value) {
        auto* edit = new QPlainTextEdit(value, form_box);
        edit->setObjectName(QString::fromLatin1(object));
        edit->setPlaceholderText(hint);
        fit_lines(edit, 2, 16);
        return edit;
      };
      extra_body_ = box("extra_body", tr("{\"chat_template_kwargs\": {\"enable_thinking\": false}}"), text_of(p.extra_body));
      QString headers;
      for (const auto& [k, value] : p.headers) headers += QString::fromStdString(k + ": " + value) + QLatin1Char('\n');
      headers_ = box("headers", tr("Name: value, a line each"), headers);
      capabilities_ = box("capabilities", tr("What Test finds, overridden: {\"tools\": false}"), text_of(p.capabilities));
      form->addRow(tr("Name"), name_);
      form->addRow(tr("Base URL"), base_url_);
      form->addRow(tr("Model"), model_);
      form->addRow(tr("Key"), key_row);
      form->addRow(tr("Requests at once"), concurrency_);
      form->addRow(tr("Background"), ghost_);
      form->addRow(tr("Context window"), context_);
      form->addRow(tr("Prices ($/M tokens)"), prices_);
      form->addRow(tr("Extra body"), extra_body_);
      form->addRow(tr("Headers"), headers_);
      form->addRow(tr("Capabilities"), capabilities_);
      fv->addLayout(form);
      error_ = text_label({}, TextRole::Small, form_box);
      error_->setObjectName(QStringLiteral("AiProfileError"));
      error_->setProperty("error", true);
      error_->hide();
      fv->addWidget(error_);
      fv->addWidget(said);  // a test of what's typed, the form as it was
      const auto ready = [this, test = e.test] { test->setEnabled(!model_->text().trimmed().isEmpty() && !base_url_->text().trimmed().isEmpty()); };
      connect(model_, &QLineEdit::textChanged, said, ready);
      connect(base_url_, &QLineEdit::textChanged, said, ready);
      ready();
      auto* buttons = new QHBoxLayout;
      buttons->addStretch(1);
      auto* cancel = new QPushButton(tr("Cancel"), form_box);
      cancel->setAutoDefault(false);
      connect(cancel, &QPushButton::clicked, this, &AiProfilesPage::cancel_edit);
      buttons->addWidget(cancel);
      auto* save = new QPushButton(adding_ ? tr("Add Profile") : tr("Save"), form_box);
      save->setObjectName(QStringLiteral("AiProfileSave"));
      save->setAutoDefault(false);
      save->setProperty("primary", true);
      connect(save, &QPushButton::clicked, this, [this] { (void)save_edit(); });
      buttons->addWidget(save);
      fv->addLayout(buttons);
      e.lines->addWidget(form_box);
    }
    card->add_widget(row);
  }
  if (shown_.profiles.empty()) {
    QLabel* none = text_label(tr("None yet: Add Profile names an endpoint and a model, local or remote."), TextRole::Small, card, true);
    none->setContentsMargins(space(Space::L), space(Space::S), space(Space::L), space(Space::S));
    card->add_widget(none);
  }
  card->finish();
  v_->addWidget(card);
  for (int i = 0; i < v_->count(); ++i) {
    if (QWidget* w = v_->itemAt(i)->widget()) w->show();
  }
  if (name_ != nullptr && adding_) name_->selectAll();
}

void AiProfilesPage::add_profile() {
  if (editing_ >= 0) return;
  ai::Profile p;
  p.name = free_name("profile", [this](const std::string& name) { return shown_.find(name) != nullptr; });
  shown_.profiles.push_back(p);
  adding_ = true;
  editing_ = static_cast<int>(shown_.profiles.size()) - 1;
  go_to_ = {q(p.name), QStringLiteral("name")};
  rebuild();
}

void AiProfilesPage::edit(int at) {
  if (at < 0 || at >= static_cast<int>(shown_.profiles.size())) return;
  editing_ = at;
  go_to_ = {q(shown_.profiles[static_cast<std::size_t>(at)].name), QStringLiteral("name")};
  rebuild();
}

void AiProfilesPage::cancel_edit() {
  if (editing_ >= 0 && editing_ < static_cast<int>(shown_.profiles.size())) {
    const std::string name = shown_.profiles[static_cast<std::size_t>(editing_)].name;
    probes_.erase(name);  // it was of what's been given up
    go_to_ = adding_ ? std::pair(QString(), QStringLiteral("AiProfileAdd")) : std::pair(q(name), QStringLiteral("AiProfileEdit"));
  }
  editing_ = -1;
  adding_ = false;
  shown_ = host_.profiles();
  rebuild();
}

void AiProfilesPage::refuse(const Fault& fault) {
  if (error_ != nullptr) say_fault(fault, error_->parentWidget(), error_);
}

std::expected<ai::Profile, Fault> AiProfilesPage::form_profile() const {
  if (name_ == nullptr) return std::unexpected(Fault{tr("No profile is open")});
  ai::Profile p;
  p.name = name_->text().trimmed().toStdString();
  p.base_url = base_url_->text().trimmed().toStdString();
  p.model = model_->text().trimmed().toStdString();
  p.api_key = key_ref_;
  p.max_concurrency = concurrency_->value();
  p.ghost_names = ghost_ != nullptr && ghost_->isChecked();
  p.context_window = context_->value() > 0 ? std::optional<int>(context_->value()) : std::nullopt;
  if (auto wrong = wrong_address(base_url_, QStringLiteral("http://localhost:8000/v1"))) return std::unexpected(*std::move(wrong));
  if (p.model.empty()) return std::unexpected(Fault{tr("Name its model, as the endpoint does"), model_});
  if (const QStringList parts = prices_->text().split(QLatin1Char('/'), Qt::SkipEmptyParts); !prices_->text().trimmed().isEmpty()) {
    bool ok1 = false, ok2 = false, ok3 = true;
    ai::Prices prices{parts.value(0).trimmed().toDouble(&ok1), parts.value(1).trimmed().toDouble(&ok2), std::nullopt};
    if (parts.size() >= 3) prices.cached = parts[2].trimmed().toDouble(&ok3);
    if (!ok1 || !ok2 || !ok3) return std::unexpected(Fault{tr("Prices are numbers: prompt / completion, and cached if they cost less"), prices_});
    p.prices = prices;
  }
  auto extra = object_in(extra_body_, tr("Extra body"));
  if (!extra) return std::unexpected(extra.error());
  p.extra_body = *std::move(extra);
  auto headers = pairs_in(headers_, QLatin1Char(':'), tr("A header is written Name: value"));
  if (!headers) return std::unexpected(headers.error());
  p.headers = *std::move(headers);
  auto caps = object_in(capabilities_, tr("Capabilities"));
  if (!caps) return std::unexpected(caps.error());
  p.capabilities = *std::move(caps);
  return p;
}

bool AiProfilesPage::keep(const ai::Profiles& next, const QString& said, std::function<void(ai::Profiles&)> back) {
  const auto show = [this](const std::string& message) {
    if (error_ != nullptr) refuse({refusal(message).text});
    else ui::notify_error(this, tr("Couldn't save the profiles"), QString::fromStdString(message));
  };
  // What ai.toml reads is what is saved.
  if (auto checked = ai::parse_profiles(ai::to_toml(next), "the profiles"); !checked) {
    const std::string& m = checked.error().message;
    const auto colon = m.find(": ");
    show(colon == std::string::npos ? m : m.substr(colon + 2));
    return false;
  }
  if (auto saved = host_.save_profiles(next); !saved) {
    show(saved.error().message);
    return false;
  }
  if (!said.isEmpty()) {
    Note note;
    if (back) {
      note.undo = [host = QPointer<AiHost>(&host_), back = std::move(back)] {
        if (host == nullptr) return;
        ai::Profiles now = host->profiles();
        back(now);
        (void)host->save_profiles(now);
      };
    }
    ui::notify(this, said, Tone::Neutral, std::move(note));
  }
  return true;
}

bool AiProfilesPage::save_edit() {
  if (editing_ < 0) return false;
  ai::Profiles next = host_.profiles();
  const std::string name = name_->text().trimmed().toStdString();
  if (name.empty()) return refuse({tr("Give it a name: the chat and the settings show it by that"), name_}), false;
  const auto taken = std::ranges::find(next.profiles, name, &ai::Profile::name);
  if (taken != next.profiles.end() && (adding_ || taken - next.profiles.begin() != editing_)) return refuse({tr("Another profile is called %1").arg(q(name)), name_}), false;
  auto p = form_profile();
  if (!p) return refuse(p.error()), false;
  refuse({});
  const bool added = adding_;
  if (added) {
    next.profiles.push_back(*p);
  } else if (editing_ < static_cast<int>(next.profiles.size())) {
    // A rename keeps its roles.
    const std::string was = next.profiles[static_cast<std::size_t>(editing_)].name;
    for (auto& [role, used] : next.roles) {
      if (used == was) used = p->name;
    }
    next.profiles[static_cast<std::size_t>(editing_)] = *p;
  }
  const std::string was = shown_.profiles[static_cast<std::size_t>(editing_)].name;
  if (!keep(next)) return false;
  // What a test said was of the profile as it was.
  probes_.erase(was);
  probes_.erase(p->name);
  go_to_ = {q(p->name), QStringLiteral("AiProfileEdit")};
  editing_ = -1;
  adding_ = false;
  shown_ = host_.profiles();
  rebuild();
  ui::notify(this, added ? tr("Added the profile %1").arg(QString::fromStdString(p->name)) : tr("Saved the profile %1").arg(QString::fromStdString(p->name)), Tone::Success);
  return true;
}

void AiProfilesPage::remove(int at) {
  ai::Profiles next = host_.profiles();
  if (at < 0 || at >= static_cast<int>(next.profiles.size())) return;
  const ai::Profile gone = next.profiles[static_cast<std::size_t>(at)];
  next.profiles.erase(next.profiles.begin() + at);
  // A role whose profile goes uses the first.
  std::vector<std::string> held;
  for (const auto& [role, name] : next.roles) {
    if (name == gone.name) held.push_back(role);
  }
  for (const std::string& role : held) next.roles.erase(role);
  (void)keep(next, tr("Removed the profile %1").arg(q(gone.name)), [gone, held, at](ai::Profiles& now) {
    if (now.find(gone.name) != nullptr) return;
    now.profiles.insert(now.profiles.begin() + std::min(at, static_cast<int>(now.profiles.size())), gone);
    for (const std::string& role : held) now.roles.try_emplace(role, gone.name);
  });
}

void AiProfilesPage::set_role(const std::string& role, const QString& profile) {
  ai::Profiles next = host_.profiles();
  const auto had = next.roles.find(role);
  const std::string was = had != next.roles.end() ? had->second : std::string();
  if (profile.isEmpty()) next.roles.erase(role);
  else next.roles[role] = profile.toStdString();
  if (next.roles == host_.profiles().roles) return;
  const auto words = std::ranges::find(roles(), role, &std::pair<std::string, QString>::first);
  (void)keep(next, tr("%1 uses %2").arg(words != roles().end() ? words->second : QString::fromStdString(role), profile.isEmpty() ? tr("the first profile") : profile),
             [role, was](ai::Profiles& now) {
               if (was.empty()) now.roles.erase(role);
               else if (now.find(was) != nullptr) now.roles[role] = was;
             });
}

void AiProfilesPage::set_key(int at) {
  if (at < 0 || at >= static_cast<int>(shown_.profiles.size())) return;
  const std::string name = editing_ == at && name_ != nullptr ? name_->text().trimmed().toStdString() : shown_.profiles[static_cast<std::size_t>(at)].name;
  if (auto ok = host_.keys().available(); !ok) {
    ui::notify_error(this, tr("Couldn't reach the Secret Service"), QString::fromStdString(ok.error().message));
    return;
  }
  Prompt p;
  p.title = tr("Set the API key for %1?").arg(QString::fromStdString(name));
  p.hint = tr("It's kept in the Secret Service, not in ai.toml.");
  p.accept = tr("Save key");
  p.password = true;
  const std::optional<QString> key = prompt(this, p);
  if (!key || key->isEmpty()) return;
  if (auto kept = host_.keys().store(name, key->toStdString()); !kept) {
    ui::notify_error(this, tr("Couldn't keep the key"), QString::fromStdString(kept.error().message));
    return;
  }
  const std::string where = "secret:" + name;
  if (editing_ == at && key_state_ != nullptr) {
    key_ref_ = where;
    show_key();
  } else {
    ai::Profiles next = host_.profiles();
    if (at < static_cast<int>(next.profiles.size())) next.profiles[static_cast<std::size_t>(at)].api_key = where;
    (void)keep(next);
  }
  ui::notify(this, tr("The key for %1 is in the Secret Service").arg(QString::fromStdString(name)), Tone::Success);
}

void AiProfilesPage::show_key() {
  if (key_state_ == nullptr) return;
  ai::Profile p;
  p.api_key = key_ref_;
  key_state_->setText(key_words(p));
  key_clear_->setVisible(!key_ref_.empty());
}

void AiProfilesPage::use_variable(const QString& name) {
  QString variable = name;
  if (variable.isEmpty()) {
    Prompt p;
    p.title = tr("Read the key from which variable?");
    p.hint = tr("Its name, not the key: Geryon reads it from its environment each time.");
    p.placeholder = QStringLiteral("OPENAI_API_KEY");
    p.accept = tr("Use it");
    if (key_ref_.starts_with("env:")) p.value = QString::fromStdString(key_ref_.substr(4));
    p.check = [](const QString& text) {
      static const QRegularExpression named(QStringLiteral("^[A-Za-z_][A-Za-z0-9_]*$"));
      return named.match(text.trimmed()).hasMatch() ? QString() : tr("A variable's name: letters, digits and _");
    };
    const std::optional<QString> said = prompt(this, p);
    if (!said) return;
    variable = said->trimmed();
  }
  key_ref_ = "env:" + variable.toStdString();
  show_key();
}

void AiProfilesPage::clear_key() {
  key_ref_.clear();
  show_key();
}

void AiProfilesPage::show_probe(const std::string& name, Answer answer) {
  if (const auto it = tested_.find(name); it != tested_.end()) {
    if (it->second.line != nullptr) it->second.line->say(answer);
    if (it->second.button != nullptr) it->second.button->setText(answer.state == Answer::State::Asking ? tr("Testing…") : tr("Test"));
  }
  probes_[name] = std::move(answer);
}

void AiProfilesPage::probe(int at) {
  if (at < 0 || at >= static_cast<int>(shown_.profiles.size())) return;
  // The profile as the page has it, saved or not.
  ai::Profiles profiles = host_.profiles();
  const std::string row = shown_.profiles[static_cast<std::size_t>(at)].name;
  if (const auto it = probes_.find(row); it != probes_.end() && it->second.state == Answer::State::Asking) return;
  ai::Profile asked = shown_.profiles[static_cast<std::size_t>(at)];
  if (editing_ == at) {
    auto p = form_profile();
    refuse(p ? Fault{} : p.error());
    if (!p) return Q_EMIT probed();
    asked = *p;
    if (adding_) profiles.profiles.push_back(*p);
    else if (at < static_cast<int>(profiles.profiles.size())) profiles.profiles[static_cast<std::size_t>(at)] = *p;
  }
  if (auto ok = ai::allowed(host_.workspace_store(), ai::Surface::Builtin); !ok) {
    show_probe(row, refusal(ok.error().message));
    Q_EMIT probed();
    return;
  }
  if (ask_first(row, asked)) return;
  Answer asking;
  asking.text = tr("Testing…");
  asking.test = ++started_;
  show_probe(row, asking);
  auto service = host_.service_for(std::move(profiles));
  const QPointer<AiProfilesPage> self(this);
  std::thread([self, service, asked, row, test = asking.test] {
    const auto found = service->capabilities(ai::Surface::Builtin, asked.name, true);
    Answer answer = found ? capabilities_said(*found, asked) : failure(found.error().message, ai::host_of(asked.base_url), !asked.api_key.empty());
    answer.test = test;
    QMetaObject::invokeMethod(qApp, [self, row, answer] {
      if (self == nullptr) return;
      // Saved or closed since: it was of something else.
      if (const auto it = self->probes_.find(row); it != self->probes_.end() && it->second.test == answer.test) self->show_probe(row, answer);
      Q_EMIT self->probed();
    });
  }).detach();
}

bool AiProfilesPage::ask_first(const std::string& name, const ai::Profile& profile) {
  if (asking_ != nullptr) {  // one question at a time
    asking_->hide();
    asking_->deleteLater();
  }
  const auto row = tested_.find(name);
  AnswerLine* line = row != tested_.end() ? row->second.line : nullptr;
  auto* in = line != nullptr ? qobject_cast<QBoxLayout*>(line->parentWidget()->layout()) : nullptr;
  if (in == nullptr) return false;
  auto* card = new AiTrustCard(host_, line->parentWidget());
  asking_ = card;
  in->insertWidget(in->indexOf(line) + 1, card);
  if (!card->ask(profile, host_.program_in_front(), AiTrustCard::For::Test)) {
    delete card;
    return false;
  }
  Answer waiting;  // what the test before said goes: this one hasn't begun
  waiting.state = Answer::State::Stopped;
  show_probe(name, waiting);
  connect(card, &AiTrustCard::answered, this, [this, card, name](AiTrustCard::Answer a) {
    card->deleteLater();
    if (a == AiTrustCard::Answer::Canceled) {
      Answer refused;
      refused.state = Answer::State::Stopped;
      refused.text = nothing_sent(card->host());
      show_probe(name, refused);
      return Q_EMIT probed();
    }
    const std::string which = a == AiTrustCard::Answer::UseInstead ? card->instead().toStdString() : name;
    if (a == AiTrustCard::Answer::Trusted && editing_ < 0) rebuild();  // its badge says so, and those of its host's others
    const auto at = std::ranges::find(shown_.profiles, which, &ai::Profile::name);
    if (at != shown_.profiles.end()) probe(static_cast<int>(at - shown_.profiles.begin()));
  });
  return true;
}

QString AiProfilesPage::probe_text(int at) const {
  if (at < 0 || at >= static_cast<int>(shown_.profiles.size())) return {};
  const auto it = probes_.find(shown_.profiles[static_cast<std::size_t>(at)].name);
  return it != probes_.end() ? it->second.text : QString();
}

}  // namespace geryon::ui::settings_window

// --- MCP --------------------------------------------------------------------------------------

namespace geryon::ui::settings_window {

namespace {

QString lines(const std::map<std::string, std::string>& m, const QString& between) {
  QStringList out;
  for (const auto& [k, v] : m) out << q(k) + between + q(v);
  return out.join(QLatin1Char('\n'));
}

QString command_line(const mcp::ServerConfig& s) {
  QStringList parts;
  for (const std::string& p : s.command) {
    const QString part = q(p);
    parts << (part.contains(QLatin1Char(' ')) ? QStringLiteral("\"%1\"").arg(part) : part);
  }
  return parts.join(QLatin1Char(' '));
}

}  // namespace

McpServerCard::McpServerCard(AiHost& host, QWidget* parent) : QWidget(parent), host_(host) {
  setObjectName(QStringLiteral("McpServerCard"));
  auto* v = new QVBoxLayout(this);
  v->setContentsMargins(0, 0, 0, 0);
  auto* card = new SettingsCard(McpServerCard::tr("Geryon's server now"), this);
  auto* body = new QWidget(card);
  auto* b = new QVBoxLayout(body);
  b->setContentsMargins(space(Space::L), space(Space::M), space(Space::L), space(Space::M));
  b->setSpacing(space(Space::M));
  status_ = text_label({}, TextRole::Body, body);
  status_->setObjectName(QStringLiteral("McpStatus"));
  status_->setTextInteractionFlags(Qt::TextSelectableByMouse);
  b->addWidget(status_);
  auto* token_row = new QHBoxLayout;
  token_row->setSpacing(space(Space::M));
  token_row->addWidget(text_label(tr("HTTP bearer token"), TextRole::Body, body));
  token_ = new QLineEdit(body);
  token_->setObjectName(QStringLiteral("McpToken"));
  token_->setReadOnly(true);
  token_->setEchoMode(QLineEdit::Password);
  token_->setPlaceholderText(tr("made when HTTP starts"));
  token_row->addWidget(token_, 1);
  show_token_ = new QPushButton(tr("Show"), body);
  show_token_->setCheckable(true);
  show_token_->setAutoDefault(false);
  connect(show_token_, &QPushButton::toggled, this, [this](bool on) { token_->setEchoMode(on ? QLineEdit::Normal : QLineEdit::Password); });
  token_row->addWidget(show_token_);
  copy_token_ = new QPushButton(icon("copy"), tr("Copy"), body);
  copy_token_->setAutoDefault(false);
  connect(copy_token_, &QPushButton::clicked, this, [this] {
    QApplication::clipboard()->setText(token_->text());
    ui::notify(this, tr("Copied the token"), Tone::Success);
  });
  token_row->addWidget(copy_token_);
  b->addLayout(token_row);
  auto* snippet_head = new QHBoxLayout;
  snippet_head->addWidget(text_label(tr("A client's configuration, in the usual \"mcpServers\" form"), TextRole::Body, body), 1);
  copy_snippet_ = new QPushButton(icon("copy"), tr("Copy"), body);
  copy_snippet_->setAutoDefault(false);
  connect(copy_snippet_, &QPushButton::clicked, this, [this] {
    QApplication::clipboard()->setText(snippet_->toPlainText());
    ui::notify(this, tr("Copied the configuration"), Tone::Success);
  });
  snippet_head->addWidget(copy_snippet_);
  b->addLayout(snippet_head);
  snippet_ = new QPlainTextEdit(body);
  snippet_->setObjectName(QStringLiteral("McpSnippet"));
  snippet_->setReadOnly(true);
  snippet_->setFont(code_face(snippet_->font()));
  fit_lines(snippet_, 2, 16);
  b->addWidget(snippet_);
  auto* drafts_row = new QHBoxLayout;
  drafts_ = text_label({}, TextRole::Body, body, true);
  drafts_->setObjectName(QStringLiteral("McpDrafts"));
  drafts_row->addWidget(drafts_, 1);
  take_drafts_ = new QPushButton(tr("Take drafts now"), body);
  take_drafts_->setAutoDefault(false);
  take_drafts_->setToolTip(tr("Bring the clients' drafts to Review now"));
  connect(take_drafts_, &QPushButton::clicked, this, [this] { host_.mcp().take_all_drafts(); });
  drafts_row->addWidget(take_drafts_);
  b->addLayout(drafts_row);
  card->add_widget(body);
  card->finish();
  v->addWidget(card);
  connect(&host_.mcp(), &McpService::changed, this, &McpServerCard::refresh);
  auto* poll = new QTimer(this);  // connections and drafts come and go without a word
  poll->setInterval(1000);
  connect(poll, &QTimer::timeout, this, &McpServerCard::refresh);
  poll->start();
  refresh();
}

void McpServerCard::refresh() {
  const McpService& mcp = host_.mcp();
  const project::Project* project = host_.workspace().session().project();
  QStringList said;
  if (mcp.running()) {
    if (!mcp.socket_path().isEmpty()) said << tr("It listens for geryon-cli mcp at %1 (%n client(s) now).", nullptr, mcp.connections()).arg(mcp.socket_path());
    if (!mcp.http_url().isEmpty()) said << tr("It serves HTTP at %1.").arg(mcp.http_url());
  } else if (project == nullptr) {
    said << tr("It runs while a project is open.");
  } else if (auto ok = ai::allowed(host_.workspace_store(), ai::Surface::McpServer); !ok) {
    said << refusal(ok.error().message).text + QLatin1Char('.');
  } else {
    said << tr("It's off: neither its socket nor HTTP is on.");
  }
  if (!mcp.error().isEmpty()) said << tr("Last problem: %1").arg(mcp.error());
  status_->setText(said.join(QLatin1Char(' ')));
  if (token_->text() != mcp.token()) token_->setText(mcp.token());
  // Only what there is can be shown, copied or taken.
  show_token_->setVisible(!mcp.token().isEmpty());
  copy_token_->setVisible(!mcp.token().isEmpty());
  if (mcp.token().isEmpty()) show_token_->setChecked(false);
  QString snippet;
  if (project != nullptr) {
    snippet = QStringLiteral("{\n  \"mcpServers\": {\n    \"geryon\": {\n      \"command\": \"geryon-cli\",\n      \"args\": [\"mcp\", \"--project\", \"%1\"]\n    }")
                  .arg(q(project->locator().marker().string()));
    if (!mcp.http_url().isEmpty()) {
      snippet += QStringLiteral(",\n    \"geryon-http\": {\n      \"type\": \"http\",\n      \"url\": \"%1\",\n      \"headers\": {\"Authorization\": \"Bearer <the token above>\"}\n    }").arg(mcp.http_url());
    }
    snippet += QStringLiteral("\n  }\n}");
  }
  if (snippet_->toPlainText() != snippet) snippet_->setPlainText(snippet);
  copy_snippet_->setVisible(!snippet.isEmpty());
  snippet_->setPlaceholderText(tr("A project open, its configuration shows here."));
  const auto drafts = mcp.drafts();
  take_drafts_->setVisible(!drafts.empty());
  drafts_->setText(drafts.empty() ? tr("No drafts in progress.") : tr("%n draft(s) in progress.", nullptr, static_cast<int>(drafts.size())));
}

QString McpServerCard::status_text() const { return status_->text(); }

QString McpServerCard::snippet() const { return snippet_->toPlainText(); }

McpServersCard::McpServersCard(AiHost& host, bool editable, QWidget* parent) : QWidget(parent), host_(host), editable_(editable) {
  setObjectName(QStringLiteral("McpServersCard"));
  v_ = new QVBoxLayout(this);
  v_->setContentsMargins(0, 0, 0, 0);
  if (auto loaded = mcp::load_servers()) {
    saved_ = std::move(*loaded);
  } else {
    unread_ = q(loaded.error().message);
  }
  shown_ = saved_;
  rebuild();
}

McpServersCard::~McpServersCard() {
  for (const auto& [name, stop] : going_) stop->store(true);
}

void McpServersCard::rebuild() {
  InPlace in_place(this, "server");
  if (go_to_) in_place.go_to(go_to_->first, go_to_->second);
  go_to_.reset();
  tested_.clear();
  while (QLayoutItem* item = v_->takeAt(0)) {
    if (QWidget* w = item->widget()) {
      w->hide();
      w->setParent(nullptr);
      w->deleteLater();
    }
    delete item;
  }
  name_ = command_ = cwd_ = url_ = bearer_ = always_ = nullptr;
  env_ = headers_ = nullptr;
  transport_ = nullptr;
  timeout_ = nullptr;
  error_ = nullptr;
  const bool can = editable_ && unread_.isEmpty();
  auto* card = new SettingsCard(tr("External servers"), this);
  card->setObjectName(QStringLiteral("McpServers"));
  card->set_count(static_cast<int>(saved_.servers.size()));
  QPushButton* adding = card->add_link(tr("Add Server"));
  adding->setObjectName(QStringLiteral("McpServerAdd"));
  adding->setEnabled(can && editing_ < 0);
  connect(adding, &QPushButton::clicked, this, &McpServersCard::add_server);
  if (!unread_.isEmpty()) {
    QLabel* unread = text_label(tr("mcp.toml can't be read, so it isn't changed here: %1").arg(unread_), TextRole::Body, card);
    unread->setProperty("warning", true);
    unread->setContentsMargins(space(Space::L), space(Space::S), space(Space::L), space(Space::S));
    card->add_widget(unread);
  }
  for (int i = 0; i < static_cast<int>(shown_.servers.size()); ++i) {
    const mcp::ServerConfig& s = shown_.servers[static_cast<std::size_t>(i)];
    const bool unsaved = adding_ && i == editing_;
    auto* on = new Switch(card);
    on->setObjectName(QStringLiteral("McpServerEnabled"));
    on->setAccessibleName(tr("Offer %1's tools to the chat").arg(q(s.name)));
    on->setChecked(s.enabled);
    on->setEnabled(can && editing_ < 0);
    on->setToolTip(s.enabled ? tr("On: its tools are offered to the chat") : tr("Off: the chat has none of its tools"));
    connect(on, &Switch::toggled, this, [this, i](bool checked) { set_enabled(i, checked); });
    const QString how = unsaved ? tr("Not saved yet") : !s.url.empty() ? q(s.url) : command_line(s);
    const EntryRow e = entry_row(QStringLiteral("McpServer"), q(s.name), s.enabled || unsaved ? how : tr("Off · %1").arg(how), on, card);
    QWidget* row = e.row;
    row->setProperty("server", q(s.name));
    e.test->setToolTip(tr("Connect to it and list its tools"));
    connect(e.test, &QPushButton::clicked, this, [this, i] { test(i); });
    if (editing_ == i) e.edit->setText(tr("Editing"));
    e.edit->setEnabled(can && editing_ < 0);
    connect(e.edit, &QPushButton::clicked, this, [this, i] { edit(i); });
    e.more->setEnabled(can && editing_ < 0);
    connect(e.menu->addAction(tr("Remove")), &QAction::triggered, this, [this, i] { remove(i); });
    auto* said = new AnswerLine(QStringLiteral("McpTestResult"), host_.workspace_store().registry(), row);
    if (editing_ != i) e.lines->addWidget(said);
    tested_[s.name] = {said, e.test};
    if (const auto it = tests_.find(s.name); it != tests_.end()) show_test(s.name, it->second);
    if (editing_ == i) {
      auto* form_box = new QWidget(row);
      form_box->setObjectName(QStringLiteral("McpServerForm"));
      form_box->setMaximumWidth(760);
      auto* fv = new QVBoxLayout(form_box);
      fv->setContentsMargins(0, space(Space::S), 0, 0);
      auto* form = new QFormLayout;
      const auto line = [&](const char* object, const QString& hint, const QString& value) {
        auto* edit = new QLineEdit(value, form_box);
        edit->setObjectName(QString::fromLatin1(object));
        edit->setPlaceholderText(hint);
        return edit;
      };
      const auto box = [&](const char* object, const QString& hint, const QString& value) {
        auto* edit = new QPlainTextEdit(value, form_box);
        edit->setObjectName(QString::fromLatin1(object));
        edit->setPlaceholderText(hint);
        fit_lines(edit, 2, 16);
        return edit;
      };
      name_ = line("mcp_name", tr("letters, digits, - and _"), q(s.name));
      name_->setToolTip(tr("Its tools are offered to the model as <name>__<tool>"));
      transport_ = new QComboBox(form_box);
      transport_->setObjectName(QStringLiteral("mcp_transport"));
      transport_->addItem(tr("A program it runs (stdio)"));
      transport_->addItem(tr("A URL (Streamable HTTP)"));
      transport_->setCurrentIndex(s.url.empty() ? 0 : 1);
      command_ = line("mcp_command", tr("the program and its arguments, as a shell would split them"), command_line(s));
      cwd_ = line("mcp_cwd", tr("where it runs; empty for anywhere"), q(s.cwd));
      env_ = box("mcp_env", tr("NAME=value, a line each; a value may be secret:<name> or env:<NAME>"), lines(s.env, QStringLiteral("=")));
      url_ = line("mcp_url", QStringLiteral("https://…/mcp"), q(s.url));
      headers_ = box("mcp_headers", tr("Name: value, a line each (no Authorization: use the bearer)"), lines(s.headers, QStringLiteral(": ")));
      bearer_ = line("mcp_bearer", tr("secret:<name> or env:<NAME>"), q(s.bearer));
      timeout_ = new QSpinBox(form_box);
      timeout_->setObjectName(QStringLiteral("mcp_timeout"));
      timeout_->setRange(1, 3600);
      timeout_->setSuffix(tr(" s"));
      timeout_->setValue(s.timeout);
      QStringList always;
      for (const std::string& t : s.always) always << q(t);
      always_ = line("mcp_always", tr("tools let without asking, comma-separated"), always.join(QStringLiteral(", ")));
      form->addRow(tr("Name"), name_);
      form->addRow(tr("Runs as"), transport_);
      form->addRow(tr("Command"), command_);
      form->addRow(tr("Working directory"), cwd_);
      form->addRow(tr("Environment"), env_);
      form->addRow(tr("URL"), url_);
      form->addRow(tr("Headers"), headers_);
      form->addRow(tr("Bearer token"), bearer_);
      form->addRow(tr("A call may take"), timeout_);
      form->addRow(tr("Always allowed"), always_);
      // Only what the way it runs uses.
      const auto runs = [form, this](int kind) {
        for (QWidget* w : std::initializer_list<QWidget*>{command_, cwd_, env_}) form->setRowVisible(w, kind == 0);
        for (QWidget* w : std::initializer_list<QWidget*>{url_, headers_, bearer_}) form->setRowVisible(w, kind == 1);
      };
      runs(transport_->currentIndex());
      connect(transport_, &QComboBox::currentIndexChanged, form_box, [this, runs](int kind) {
        refuse({});  // it may be of a field that goes
        runs(kind);
      });
      fv->addLayout(form);
      error_ = text_label({}, TextRole::Small, form_box);
      error_->setObjectName(QStringLiteral("McpServerError"));
      error_->setProperty("error", true);
      error_->hide();
      fv->addWidget(error_);
      fv->addWidget(said);  // a test of what's typed, the form as it was
      auto* buttons = new QHBoxLayout;
      buttons->addStretch(1);
      auto* cancel = new QPushButton(tr("Cancel"), form_box);
      cancel->setAutoDefault(false);
      connect(cancel, &QPushButton::clicked, this, &McpServersCard::cancel_edit);
      buttons->addWidget(cancel);
      auto* save = new QPushButton(adding_ ? tr("Add Server") : tr("Save"), form_box);
      save->setObjectName(QStringLiteral("McpServerSave"));
      save->setAutoDefault(false);
      save->setProperty("primary", true);
      connect(save, &QPushButton::clicked, this, [this] { (void)save_edit(); });
      buttons->addWidget(save);
      fv->addLayout(buttons);
      e.lines->addWidget(form_box);
    }
    card->add_widget(row);
  }
  if (shown_.servers.empty() && unread_.isEmpty()) {
    QLabel* none = text_label(tr("None yet: Add Server names a program to run or a URL, off until you switch it on."), TextRole::Small, card, true);
    none->setContentsMargins(space(Space::L), space(Space::S), space(Space::L), space(Space::S));
    card->add_widget(none);
  }
  card->finish();
  v_->addWidget(card);
  card->show();
  if (name_ != nullptr && adding_) name_->selectAll();
}

void McpServersCard::add_server() {
  if (editing_ >= 0) return;
  mcp::ServerConfig s;
  s.name = free_name("server", [this](const std::string& name) { return std::ranges::find(shown_.servers, name, &mcp::ServerConfig::name) != shown_.servers.end(); });
  shown_.servers.push_back(s);
  adding_ = true;
  editing_ = static_cast<int>(shown_.servers.size()) - 1;
  go_to_ = {q(s.name), QStringLiteral("mcp_name")};
  rebuild();
}

void McpServersCard::edit(int at) {
  if (at < 0 || at >= static_cast<int>(shown_.servers.size())) return;
  editing_ = at;
  go_to_ = {q(shown_.servers[static_cast<std::size_t>(at)].name), QStringLiteral("mcp_name")};
  rebuild();
}

void McpServersCard::cancel_edit() {
  if (editing_ >= 0 && editing_ < static_cast<int>(shown_.servers.size())) {
    const std::string name = shown_.servers[static_cast<std::size_t>(editing_)].name;
    forget_test(name);  // it was of what's been given up
    go_to_ = adding_ ? std::pair(QString(), QStringLiteral("McpServerAdd")) : std::pair(q(name), QStringLiteral("McpServerEdit"));
  }
  editing_ = -1;
  adding_ = false;
  shown_ = saved_;
  rebuild();
}

void McpServersCard::refuse(const Fault& fault) {
  if (error_ != nullptr) say_fault(fault, error_->parentWidget(), error_);
}

std::expected<mcp::ServerConfig, Fault> McpServersCard::form_server() const {
  if (name_ == nullptr) return std::unexpected(Fault{tr("No server is open")});
  mcp::ServerConfig s = shown_.servers[static_cast<std::size_t>(editing_)];
  s.name = name_->text().trimmed().toStdString();
  if (!mcp::valid_server_name(s.name)) return std::unexpected(Fault{tr("Its name is up to 32 letters, digits, - and _ (not two _ together)"), name_});
  s.command.clear();
  s.cwd.clear();
  s.env.clear();
  s.url.clear();
  s.headers.clear();
  s.bearer.clear();
  if (transport_->currentIndex() == 0) {
    const QStringList parts = QProcess::splitCommand(command_->text());
    if (parts.isEmpty()) return std::unexpected(Fault{tr("Say which program to run"), command_});
    for (const QString& part : parts) s.command.push_back(part.toStdString());
    s.cwd = cwd_->text().trimmed().toStdString();
    auto env = pairs_in(env_, QLatin1Char('='), tr("A variable is written NAME=value"));
    if (!env) return std::unexpected(env.error());
    s.env = *std::move(env);
  } else {
    if (auto wrong = wrong_address(url_, QStringLiteral("https://example.com/mcp"))) return std::unexpected(*std::move(wrong));
    s.url = url_->text().trimmed().toStdString();
    auto headers = pairs_in(headers_, QLatin1Char(':'), tr("A header is written Name: value"));
    if (!headers) return std::unexpected(headers.error());
    s.headers = *std::move(headers);
    if (std::ranges::any_of(s.headers, [](const auto& h) { return q(h.first).compare(QLatin1String("Authorization"), Qt::CaseInsensitive) == 0; })) {
      return std::unexpected(Fault{tr("Authorization goes in Bearer token"), headers_});
    }
    s.bearer = bearer_->text().trimmed().toStdString();
    if (!s.bearer.empty() && !s.bearer.starts_with("secret:") && !s.bearer.starts_with("env:")) {
      return std::unexpected(Fault{tr("A token isn't kept in a file: say where it is, secret:<name> or env:<NAME>"), bearer_});
    }
  }
  s.timeout = timeout_->value();
  s.always.clear();
  const QStringList always = always_->text().split(QLatin1Char(','), Qt::SkipEmptyParts);
  for (const QString& t : always) s.always.insert(t.trimmed().toStdString());
  return s;
}

bool McpServersCard::keep(const mcp::ServersFile& next, const QString& said, std::function<void(mcp::ServersFile&)> back) {
  const auto show = [this](std::string message) {
    if (message.starts_with("mcp.toml: ")) message.erase(0, 10);
    if (error_ != nullptr) refuse({refusal(message).text});
    else ui::notify_error(this, tr("Couldn't save mcp.toml"), q(message));
  };
  // Through the file's own reading: what it would refuse, the page does.
  auto checked = mcp::parse_servers(mcp::to_toml(next), "mcp.toml");
  if (!checked) {
    show(checked.error().message);
    return false;
  }
  if (auto saved = mcp::save_servers(*checked); !saved) {
    show(saved.error().message);
    return false;
  }
  saved_ = *checked;
  if (!said.isEmpty()) {
    Note note;
    if (back) {
      note.undo = [self = QPointer<McpServersCard>(this), back = std::move(back)] {
        auto now = mcp::load_servers();
        if (!now) return;
        back(*now);
        if (!mcp::save_servers(*now) || self == nullptr) return;
        self->saved_ = *now;
        if (self->editing_ >= 0) return;
        self->shown_ = *now;
        self->rebuild();
      };
    }
    ui::notify(this, said, Tone::Neutral, std::move(note));
  }
  return true;
}

bool McpServersCard::save_edit() {
  if (editing_ < 0) return false;
  auto s = form_server();
  if (!s) return refuse(s.error()), false;
  mcp::ServersFile next = saved_;
  const auto taken = std::ranges::find(next.servers, s->name, &mcp::ServerConfig::name);
  if (taken != next.servers.end() && (adding_ || taken - next.servers.begin() != editing_)) return refuse({tr("Another server is called %1").arg(q(s->name)), name_}), false;
  refuse({});
  const bool added = adding_;
  if (added) next.servers.push_back(*s);
  else if (editing_ < static_cast<int>(next.servers.size())) next.servers[static_cast<std::size_t>(editing_)] = *s;
  const std::string was = shown_.servers[static_cast<std::size_t>(editing_)].name;
  if (!keep(next)) return false;
  // What a test said was of the server as it was.
  forget_test(was);
  forget_test(s->name);
  go_to_ = {q(s->name), QStringLiteral("McpServerEdit")};
  editing_ = -1;
  adding_ = false;
  shown_ = saved_;
  QTimer::singleShot(0, this, [this] { rebuild(); });
  ui::notify(this, added ? tr("Added %1: switch it on to offer its tools to the chat").arg(q(s->name)) : tr("Saved %1").arg(q(s->name)), Tone::Success);
  return true;
}

void McpServersCard::remove(int at) {
  if (editing_ >= 0 || at < 0 || at >= static_cast<int>(saved_.servers.size())) return;
  mcp::ServersFile next = saved_;
  const mcp::ServerConfig gone = next.servers[static_cast<std::size_t>(at)];
  next.servers.erase(next.servers.begin() + at);
  const auto back = [gone, at](mcp::ServersFile& now) {
    if (std::ranges::find(now.servers, gone.name, &mcp::ServerConfig::name) != now.servers.end()) return;
    now.servers.insert(now.servers.begin() + std::min(at, static_cast<int>(now.servers.size())), gone);
  };
  if (!keep(next, tr("Removed %1").arg(q(gone.name)), back)) return;
  forget_test(gone.name);
  shown_ = saved_;
  QTimer::singleShot(0, this, [this] { rebuild(); });
}

void McpServersCard::set_enabled(int at, bool on) {
  if (editing_ >= 0 || at < 0 || at >= static_cast<int>(saved_.servers.size()) || saved_.servers[static_cast<std::size_t>(at)].enabled == on) return;
  mcp::ServersFile next = saved_;
  mcp::ServerConfig& s = next.servers[static_cast<std::size_t>(at)];
  s.enabled = on;
  const auto back = [name = s.name, on](mcp::ServersFile& now) {
    if (const auto it = std::ranges::find(now.servers, name, &mcp::ServerConfig::name); it != now.servers.end()) it->enabled = !on;
  };
  // Not kept, its switch goes back.
  if (keep(next, on ? tr("%1's tools are offered to the chat").arg(q(s.name)) : tr("%1 is off").arg(q(s.name)), back)) shown_ = saved_;
  QTimer::singleShot(0, this, [this] { rebuild(); });
}

void McpServersCard::show_test(const std::string& name, Answer answer) {
  if (const auto it = tested_.find(name); it != tested_.end()) {
    if (it->second.line != nullptr) it->second.line->say(answer);
    if (it->second.button != nullptr) it->second.button->setText(answer.state == Answer::State::Asking ? tr("Stop") : tr("Test"));
  }
  tests_[name] = std::move(answer);
}

void McpServersCard::forget_test(const std::string& name) {
  if (const auto it = going_.find(name); it != going_.end()) {
    it->second->store(true);
    going_.erase(it);
  }
  tests_.erase(name);
}

void McpServersCard::test(int at) {
  if (at < 0 || at >= static_cast<int>(shown_.servers.size())) return;
  // The server as the page has it, saved or not.
  mcp::ServerConfig config = shown_.servers[static_cast<std::size_t>(at)];
  const std::string row = config.name;
  if (going_.contains(row)) {
    forget_test(row);
    Answer stopped;
    stopped.state = Answer::State::Stopped;
    stopped.text = tr("Stopped");
    show_test(row, stopped);
    return;
  }
  if (editing_ == at) {
    auto s = form_server();
    refuse(s ? Fault{} : s.error());
    if (!s) return;
    config = *std::move(s);
  }
  Answer asking;
  asking.text = tr("Connecting to %1…").arg(q(config.name));
  asking.test = ++started_;
  show_test(row, asking);
  const auto stop = std::make_shared<std::atomic<bool>>(false);
  going_[row] = stop;
  QPointer<McpServersCard> self(this);
  ai::KeyStore* keys = &host_.keys();
  std::thread([self, config, keys, row, stop, test = asking.test] {
    const auto post = [&](Answer answer) {
      answer.test = test;
      QMetaObject::invokeMethod(qApp, [self, row, answer] {
        if (self == nullptr) return;
        // Stopped or saved since: it was of something else.
        if (const auto it = self->tests_.find(row); it != self->tests_.end() && it->second.test == answer.test) {
          self->going_.erase(row);
          self->show_test(row, answer);
        }
        Q_EMIT self->tested();
      }, Qt::QueuedConnection);
    };
    const auto failed = [&config](std::string message) {
      // The row says whose it is.
      if (const std::string own = config.name + ": "; message.starts_with(own)) message.erase(0, own.size());
      return failure(message, ai::host_of(config.url), !config.bearer.empty());
    };
    mcp::Client::Options options;
    options.self = {"geryon", "test"};
    options.canceled = [stop] { return stop->load(); };
    auto client = mcp::Client::connect(config, [keys](std::string_view reference) { return ai::resolve_key(reference, *keys); }, std::move(options));
    if (!client) return post(failed(client.error().message));
    const auto tools = (*client)->list_tools();
    if (!tools) return post(failed(tools.error().message));
    Answer works;
    works.state = Answer::State::Works;
    works.text = tools->size() == 1 ? tr("Works: 1 tool") : tr("Works: %1 tools").arg(tools->size());
    for (const nlohmann::json& t : *tools) {
      const bool read_only = json_field(json_object(t, "annotations"), "readOnlyHint", false);
      works.text += QStringLiteral("\n%1%2 — %3").arg(q(json_field(t, "name", "")), read_only ? tr(" (read-only: runs without asking)") : QString(),
                                                      q(json_field(t, "description", "")).section(QLatin1Char('\n'), 0, 0));
    }
    works.more = tr("MCP %1 (%2)").arg(q((*client)->version()), (*client)->modern() ? tr("stateless") : tr("a session"));
    post(std::move(works));
  }).detach();
}

QString McpServersCard::test_text(int at) const {
  if (at < 0 || at >= static_cast<int>(shown_.servers.size())) return {};
  const auto it = tests_.find(shown_.servers[static_cast<std::size_t>(at)].name);
  return it != tests_.end() ? it->second.text : QString();
}

}  // namespace geryon::ui::settings_window
