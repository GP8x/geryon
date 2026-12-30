#include "chat_tools.hh"

#include <QAbstractButton>
#include <QBoxLayout>
#include <QCoreApplication>
#include <QFrame>
#include <QGridLayout>
#include <QLabel>
#include <QLocale>
#include <QPainter>
#include <QPushButton>
#include <QRegularExpression>
#include <QStyle>
#include <QTextLayout>

#include <algorithm>

#include <nlohmann/json.hpp>

#include "geryon/ui/answer_view.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui/icons.hh"
#include "geryon/ui/runs_view.hh"
#include "geryon/ui/shell_style.hh"
#include "geryon/ui_core/design.hh"
#include "geryon/ui_core/runs.hh"

#include "giving_label.hh"
#include "icon_label.hh"
#include "name_chip.hh"

namespace geryon::ui {

namespace {

using json = nlohmann::json;

/// Calls shown before the rest go behind "N more steps": a short run is shown whole.
constexpr std::size_t kShown = 6;
/// A result's lines shown before Show all.
constexpr int kLines = 10;

QString tr_(const char* text) { return QCoreApplication::translate("ChatTranscript", text); }

QLabel* label(const QString& text, QWidget* parent, TextRole role = TextRole::Small, bool quiet = true) {
  auto* l = new QLabel(text, parent);
  l->setTextFormat(Qt::PlainText);
  set_text_role(l, role);
  if (quiet) l->setForegroundRole(QPalette::PlaceholderText);
  return l;
}

void set_icon(QLabel* l, const char* name, const char* token) {
  set_label_icon(l, name, metrics::icon, token);
}

/// Words cut to the room there is, their end last; the whole as a tooltip where they're cut.
class Elided : public QLabel {
 public:
  explicit Elided(QWidget* parent) : QLabel(parent) { setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred); }
  [[nodiscard]] QSize minimumSizeHint() const override { return {0, QLabel::minimumSizeHint().height()}; }

 protected:
  void paintEvent(QPaintEvent*) override {
    QPainter p(this);
    const QString shown = fontMetrics().elidedText(text(), Qt::ElideRight, width());
    setToolTip(shown == text() ? QString() : text());
    p.setPen(palette().color(foregroundRole()));
    p.drawText(rect(), static_cast<int>(alignment() | Qt::AlignVCenter), shown);
  }
};

/// A tool's own name: whole where there's room for it, else not at all.
class WholeOrNone : public QLabel {
 public:
  explicit WholeOrNone(QWidget* parent) : QLabel(parent) { setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred); }
  [[nodiscard]] QSize minimumSizeHint() const override { return {0, QLabel::minimumSizeHint().height()}; }

 protected:
  void paintEvent(QPaintEvent* event) override {
    if (fontMetrics().horizontalAdvance(text()) <= width()) QLabel::paintEvent(event);
  }
};

/// A value as it's written, broken between its words; a name too long for a line of its own ends
/// with an ellipsis, the whole then in the tooltip.
class Value : public QLabel {
 public:
  Value(const QString& value, const QFont& font, QWidget* parent) : QLabel(value, parent), whole_(value) {
    setObjectName(QStringLiteral("AiChatToolValue"));
    setTextFormat(Qt::PlainText);
    setWordWrap(true);
    setTextInteractionFlags(Qt::TextSelectableByMouse);
    setFont(font);
  }
  [[nodiscard]] QSize minimumSizeHint() const override { return {0, QLabel::minimumSizeHint().height()}; }

 protected:
  void resizeEvent(QResizeEvent* event) override {
    QLabel::resizeEvent(event);
    const int room = contentsRect().width();
    QString broken = whole_;
    broken.replace(QLatin1Char('\n'), QChar::LineSeparator);
    QTextLayout layout(broken, font());
    QTextOption option;
    option.setWrapMode(QTextOption::WordWrap);
    layout.setTextOption(option);
    QString shown;
    bool cut = false;
    layout.beginLayout();
    for (QTextLine line = layout.createLine(); line.isValid(); line = layout.createLine()) {
      line.setLineWidth(room);
      const QString text = whole_.mid(line.textStart(), line.textLength());
      const QString words = text.trimmed();
      const bool wide = fontMetrics().horizontalAdvance(words) > room;
      cut = cut || wide;
      shown += wide ? fontMetrics().elidedText(words, Qt::ElideRight, room) + QLatin1Char('\n') : text;
    }
    layout.endLayout();
    if (cut && shown.endsWith(QLatin1Char('\n'))) shown.chop(1);
    setText(cut ? shown : whole_);
    setToolTip(cut ? whole_ : QString());
  }

 private:
  QString whole_;
};

/// What an item of a list names: itself, or the first of these it has.
QString named(const json& item) {
  if (item.is_string()) return QString::fromStdString(item.get<std::string>());
  if (!item.is_object()) return {};
  for (const char* key : {"function", "name", "from", "address", "entry", "to"}) {
    if (const auto it = item.find(key); it != item.end() && it->is_string()) return QString::fromStdString(it->get<std::string>());
  }
  return {};
}

}  // namespace

// --- A fold ---------------------------------------------------------------------------------

FoldBox::FoldBox(std::function<void(bool)> opened, QWidget* parent) : QWidget(parent) {
  auto* col = new QVBoxLayout(this);
  col->setContentsMargins(0, 0, 0, 0);
  col->setSpacing(metrics::tight);
  line_ = new RowButton(this);
  line_->setObjectName(QStringLiteral("AiChatFold"));
  line_->setCheckable(true);
  line_->row()->setContentsMargins(space(Space::S), metrics::tight, space(Space::S), metrics::tight);
  line_->row()->setSpacing(metrics::bar_spacing);
  const auto mark = [this] {
    auto* l = new QLabel(line_);
    l->setAttribute(Qt::WA_TransparentForMouseEvents);
    line_->row()->addWidget(l);
    return l;
  };
  chevron_ = mark();
  set_icon(chevron_, "chevron-right", "ui.secondary_text");
  mark_ = mark();
  words_ = new Elided(line_);
  words_->setTextFormat(Qt::PlainText);
  words_->setAttribute(Qt::WA_TransparentForMouseEvents);
  set_text_role(words_, TextRole::Small);
  words_->setForegroundRole(QPalette::PlaceholderText);
  line_->row()->addWidget(words_, 1);
  right_ = label(QString(), line_);
  right_->setAttribute(Qt::WA_TransparentForMouseEvents);
  right_->hide();
  line_->row()->addWidget(right_);
  col->addWidget(line_);
  // Its content, set in, a rule at its left under the chevron.
  body_ = new QWidget(this);
  auto* in = new QHBoxLayout(body_);
  in->setContentsMargins(0, 0, 0, 0);
  in->setSpacing(0);
  in->addSpacing(line_->row()->contentsMargins().left() + metrics::icon / 2);
  auto* ruled = new QFrame(body_);
  ruled->setObjectName(QStringLiteral("AiChatFoldBody"));
  content_ = new QVBoxLayout(ruled);
  content_->setContentsMargins(space(Space::M), metrics::tight, 0, metrics::tight);
  content_->setSpacing(metrics::bar_spacing);
  in->addWidget(ruled, 1);
  body_->hide();
  col->addWidget(body_);
  connect(line_, &QAbstractButton::toggled, this, [this](bool on) {
    body_->setVisible(on);
    set_icon(chevron_, on ? "chevron-down" : "chevron-right", "ui.secondary_text");
  });
  connect(line_, &QAbstractButton::clicked, this, [opened = std::move(opened)](bool on) {
    if (opened) opened(on);
  });
}

void FoldBox::set_line(const QString& icon_name, const QString& token, const QString& words, const QString& right) {
  if (drawn_ != icon_name + token) {
    drawn_ = icon_name + token;
    set_icon(mark_, icon_name.toLatin1().constData(), token.toLatin1().constData());
  }
  line_->setText(words);
  words_->setText(words);
  right_->setText(right);
  right_->setVisible(!right.isEmpty());
}

void FoldBox::set_open(bool open) { line_->setChecked(open); }
bool FoldBox::is_open() const { return line_->isChecked(); }

// --- What a call came to -------------------------------------------------------------------

QString took_text(qint64 ms) {
  if (ms < 1000) return QStringLiteral("%1 ms").arg(std::max<qint64>(0, ms));
  if (ms < 10000) return QStringLiteral("%1 s").arg(QLocale().toString(static_cast<double>(ms) / 1000.0, 'f', 1));
  const qint64 s = ms / 1000;
  return s < 60 ? QStringLiteral("%1 s").arg(s) : QStringLiteral("%1:%2").arg(s / 60).arg(s % 60, 2, 10, QLatin1Char('0'));
}

namespace {

QString compact(const json& j) { return QString::fromStdString(j.dump(-1, ' ', false, json::error_handler_t::replace)); }

/// A list's names, where every item names something; none where one doesn't.
QStringList names_in(const json& list, const answer::Resolve& resolve) {
  QStringList out;
  if (!resolve) return out;
  for (const json& item : list) {
    const QString name = named(item);
    if (name.isEmpty() || resolve(name, false).entity == answer::Entity::None) return {};
    if (!out.contains(name)) out << name;
    if (out.size() >= kMostNames) break;
  }
  return out;
}

QString in_code(const QString& text) {
  QString fence = QStringLiteral("`");
  while (text.contains(fence)) fence += QLatin1Char('`');
  const QString gap = fence.size() > 1 ? QStringLiteral(" ") : QString();
  return fence + gap + text + gap + fence;
}

QString code_list(const QStringList& names, qsizetype total) {
  QStringList out;
  for (const QString& n : names) out << in_code(n);
  return out.join(QLatin1Char(' ')) + (total > names.size() ? QLatin1Char(' ') + tr_("and %1 more").arg(total - names.size()) : QString());
}

/// A field as its row has it, on a line or a few: names as chips, a list by commas, the rest as
/// it's written. `whole` is false once something is left out.
ToolGave::Field field_of(const std::string& name, const json& value, const answer::Resolve& resolve, bool& whole) {
  constexpr int kMost = 240;
  const QString key = QString::fromStdString(name);
  if (value.is_null() || value.empty() || value == "") return {key, tr_("none")};
  if (value.is_boolean()) return {key, value.get<bool>() ? tr_("yes") : tr_("no")};
  if (value.is_array() || value.is_string()) {
    const json list = value.is_array() ? value : json::array({value});
    if (const QStringList names = names_in(list, resolve); !names.isEmpty()) {
      whole = whole && static_cast<std::size_t>(names.size()) == list.size() && std::ranges::all_of(list, [](const json& x) { return x.is_string(); });
      return {key, code_list(names, static_cast<qsizetype>(list.size())), true};
    }
  }
  QString text;
  if (value.is_array() && std::ranges::all_of(value, [](const json& x) { return x.is_primitive(); })) {
    QStringList items;
    for (const json& x : value) items << (x.is_string() ? QString::fromStdString(x.get<std::string>()).simplified() : compact(x));
    text = items.join(QStringLiteral(", "));
  } else {
    text = value.is_string() ? QString::fromStdString(value.get<std::string>()).trimmed() : compact(value);
    whole = whole && value.is_primitive();
  }
  whole = whole && text.size() <= kMost;
  return {key, text.size() <= kMost ? text : text.left(kMost) + QChar(0x2026)};
}

/// A call in words, from its arguments as JSON.
StepWords step_words_of(const QString& tool, const QString& arguments) {
  const json args = json::parse(arguments.toStdString(), nullptr, false);
  return step_words(tool.toStdString(), [&](std::string_view key) -> std::string {
    if (!args.is_object()) return {};
    // A list's one item, or how many it has.
    const bool count = key.ends_with('#');
    const auto it = args.find(std::string(count ? key.substr(0, key.size() - 1) : key));
    if (it == args.end()) return {};
    if (count) return it->is_array() ? std::to_string(it->size()) : std::string();
    const json& v = it->is_array() && it->size() == 1 ? it->front() : *it;
    return v.is_string() ? v.get<std::string>() : v.is_number() ? v.dump() : std::string();
  });
}

}  // namespace

StepState step_state(bool running, bool failed, bool suggested, bool writes, int staged) {
  if (running) return StepState::Running;
  if (failed) return StepState::Failed;
  if (suggested) return StepState::Suggested;
  if (!writes) return StepState::Done;
  return staged == 0 ? StepState::Nothing : StepState::Staged;
}

QString say_step(GivingRow& row, const StepLine& step, const QFont& code, const answer::Resolve& resolve, const char* name) {
  row.clear();
  const StepWords w = step_words_of(step.tool, step.arguments);
  const auto words = [&](const QString& text, const char* named_as) {
    auto* said = new GivingLabel(text, Qt::ElideRight, &row);
    said->setObjectName(QLatin1String(named_as));
    said->setProperty("staged", step.state == StepState::Staged);
    row.add(said);
  };
  const auto chip = [&](const std::string& text, const NameLook& look) {
    if (text.empty()) return;
    auto* c = new NameChip(QString::fromStdString(text), look, code, &row);
    c->setObjectName(QStringLiteral("RunStepChip"));
    row.add(c);
  };
  // What a name is: as the program has it, else as the tool takes it.
  const auto look = [&](const std::string& text, const std::string& about) {
    using answer::Entity;
    if (const answer::Named n = resolve ? resolve(QString::fromStdString(text), false) : answer::Named{}; n.entity != Entity::None) return name_look(n.entity);
    return name_look(about == "function" ? Entity::Function : about == "address" || about == "ranges" ? Entity::Address : about == "name" ? Entity::Type : Entity::None);
  };
  words(QString::fromStdString(w.said(step.state)), name);
  if (step.state == StepState::Nothing) {
    chip(w.subject.empty() ? w.was : w.subject, look(w.subject.empty() ? w.was : w.subject, w.about));
  } else {
    chip(w.subject, look(w.subject, w.about));
    if (!w.after.empty()) words(QString::fromStdString(w.after).trimmed(), "RunStepAfter");
    // A rename's names: the old one struck once it's staged or done.
    if (step.state == StepState::Staged || step.state == StepState::Done) {
      chip(w.was, {"ui.error", {}, true});
      chip(w.now, {"ui.success"});
    } else {
      chip(w.was, look(w.was, {}));
      if (!w.was.empty()) words(tr_("to"), "RunStepAfter");
      chip(w.now, name_look(answer::Entity::None));
    }
  }
  const QString end = step.state == StepState::Failed ? QLatin1Char(' ') + tr_("failed") : step.state == StepState::Running ? QStringLiteral("…") : QString();
  if (!end.isEmpty()) words(end.trimmed(), "RunStepAfter");
  if (row.isVisible()) {
    for (QWidget* c : row.findChildren<QWidget*>(QString(), Qt::FindDirectChildrenOnly)) c->show();
  }
  return QString::fromStdString(w.line(step.state)) + end;
}

ToolGave tool_gave(const QString& result, const answer::Resolve& resolve) {
  ToolGave out;
  const json j = json::parse(result.toStdString(), nullptr, false);
  // Words: a sentence, or a text of more lines (or JSON cut short, which isn't words).
  if (j.is_discarded() || j.is_primitive()) {
    out.text = j.is_string() ? QString::fromStdString(j.get<std::string>()) : result;
    const bool cut = j.is_discarded() && (result.startsWith(QLatin1Char('{')) || result.startsWith(QLatin1Char('[')));
    if (cut || out.text.trimmed().contains(QLatin1Char('\n'))) {
      out.kind = ToolGave::Kind::Code;
      out.language = QStringLiteral("text");
    }
    return out;
  }
  if (j.is_array()) {
    out.names = names_in(j, resolve);
    if (!out.names.isEmpty()) {
      out.kind = ToolGave::Kind::Names;
      out.total = static_cast<int>(j.size());
      out.whole = false;  // each may say more than its name
      return out;
    }
    if (!j.empty() && std::ranges::all_of(j, [](const json& x) { return x.is_string(); })) {
      QStringList lines;
      for (const json& x : j) lines << QString::fromStdString(x.get<std::string>());
      out.kind = ToolGave::Kind::Code;
      out.text = lines.join(QLatin1Char('\n'));
      out.language = QStringLiteral("text");
      return out;
    }
  }
  // C it gave stands for the whole; another object is its fields.
  if (const auto c = j.is_object() ? j.find("c") : j.end(); c != j.end() && c->is_string()) {
    out.kind = ToolGave::Kind::Code;
    out.text = QString::fromStdString(c->get<std::string>());
    out.language = QStringLiteral("c");
    out.whole = j.size() == 1;
    return out;
  }
  if (j.is_object() && !j.empty()) {
    out.kind = ToolGave::Kind::Fields;
    for (const auto& [key, value] : j.items()) out.fields.push_back(field_of(key, value, resolve, out.whole));
    return out;
  }
  out.kind = ToolGave::Kind::Code;
  out.text = QString::fromStdString(j.dump(2, ' ', false, json::error_handler_t::replace));
  out.language = QStringLiteral("json");
  return out;
}

QString error_words(const QString& error, const QString& tool) {
  // "Conflict: create_data: Could not …": its kind, and what the program calls the change.
  static const QRegularExpression kind(QStringLiteral("^(?:([A-Z][A-Za-z]*)|([a-z][a-z0-9_]*)): (?=\\S)"));
  QString said = error.trimmed();
  for (int i = 0; i < 3; ++i) {
    const QRegularExpressionMatch m = kind.match(said);
    if (!m.hasMatch() || (m.capturedLength(2) > 0 && m.captured(2) != tool && !m.captured(2).contains(QLatin1Char('_')))) break;
    said.remove(0, m.capturedLength());
  }
  if (said.isEmpty()) return error;
  said[0] = said[0].toUpper();
  if (said.back().isLetterOrNumber() || QStringLiteral(")]\"'”`").contains(said.back())) said += QLatin1Char('.');
  return said;
}

QString calls_line(int looked, int staged, int tried) {
  if (looked == 0 && staged == 0) return tried == 1 ? tr_("Tried 1 thing") : tr_("Tried %1 things").arg(tried);
  const QString at = looked == 1 ? tr_("Looked at 1 thing") : tr_("Looked at %1 things").arg(looked);
  if (staged == 0) return at;
  if (looked == 0) return staged == 1 ? tr_("Staged 1 change") : tr_("Staged %1 changes").arg(staged);
  return at + (staged == 1 ? tr_(", staged 1 change") : tr_(", staged %1 changes").arg(staged));
}

// --- A call's card -------------------------------------------------------------------------

/// A call: its state, what it did in words with what it was about, the tool's own name and how
/// long it took; opened, what it was asked and what it gave.
class ToolCalls::Card : public QFrame {
 public:
  Card(const ToolLook& look, std::function<void(bool)> opened, QWidget* parent) : QFrame(parent), look_(look) {
    setObjectName(QStringLiteral("AiChatToolCard"));
    auto* col = new QVBoxLayout(this);
    col->setContentsMargins(0, 0, 0, 0);
    col->setSpacing(0);
    head_ = new RowButton(this);
    head_->setObjectName(QStringLiteral("AiChatToolHead"));
    head_->setCheckable(true);
    head_->row()->setContentsMargins(space(Space::S), metrics::bar_margin, space(Space::S), metrics::bar_margin);
    head_->row()->setSpacing(metrics::bar_spacing);
    chevron_ = new QLabel(head_);
    set_icon(chevron_, "chevron-right", "ui.secondary_text");
    chevron_->setAttribute(Qt::WA_TransparentForMouseEvents);
    head_->row()->addWidget(chevron_);
    mark_ = new QLabel(head_);
    mark_->setAttribute(Qt::WA_TransparentForMouseEvents);
    head_->row()->addWidget(mark_);
    words_ = new GivingRow(space(Space::XS), GivingRow::Cut::Words, head_);
    words_->setAttribute(Qt::WA_TransparentForMouseEvents);
    head_->row()->addWidget(words_);
    tool_ = new WholeOrNone(head_);
    tool_->setObjectName(QStringLiteral("AiChatToolName"));
    tool_->setAttribute(Qt::WA_TransparentForMouseEvents);
    tool_->setAlignment(Qt::AlignRight);
    tool_->setFont(role_font(TextRole::Small, look.code));
    tool_->setForegroundRole(QPalette::PlaceholderText);
    head_->row()->addWidget(tool_, 1);
    took_ = label(QString(), head_);
    took_->setObjectName(QStringLiteral("AiChatToolTook"));
    took_->setAttribute(Qt::WA_TransparentForMouseEvents);
    took_->setAlignment(Qt::AlignRight | Qt::AlignVCenter);
    took_->setMinimumWidth(took_->fontMetrics().horizontalAdvance(QStringLiteral("000 ms")));
    head_->row()->addWidget(took_);
    col->addWidget(head_);
    connect(head_, &QAbstractButton::toggled, this, [this](bool on) { show_body(on); });
    connect(head_, &QAbstractButton::clicked, this, [opened = std::move(opened)](bool on) {
      if (opened) opened(on);
    });
  }

  void set(const ChatPiece& p) {
    if (set_ && p == piece_) return;
    const bool words_same = set_ && p.text == piece_.text && p.arguments == piece_.arguments && state(p) == state(piece_);
    const bool body_same = set_ && p.arguments == piece_.arguments && p.result == piece_.result && p.failed == piece_.failed;
    piece_ = p;
    set_ = true;
    if (!words_same) {
      set_icon(mark_, p.running ? "loader" : p.failed ? "circle-x" : "circle-check", p.running ? "ui.ai" : p.failed ? "ui.error" : "ui.success");
      if (property("failed").toBool() != p.failed) {
        setProperty("failed", p.failed);
        style()->unpolish(this);
        style()->polish(this);
      }
      say();
    }
    tool_->setText(p.text);
    took_->setText(p.ms >= 0 ? took_text(p.ms) : QString());
    took_->setVisible(p.ms >= 0 || p.running);  // its room kept while it's coming
    if (!body_same && body_ != nullptr) {
      delete body_;
      body_ = nullptr;
      if (head_->isChecked()) show_body(true);
    }
  }
  [[nodiscard]] const ChatPiece& piece() const { return piece_; }
  void set_open(bool open) { head_->setChecked(open); }

 private:
  static StepState state(const ChatPiece& p) { return step_state(p.running, p.failed, p.suggested, p.writes, p.staged); }

  /// What it did, in words.
  void say() { head_->setAccessibleName(say_step(*words_, {piece_.text, piece_.arguments, state(piece_)}, look_.code, look_.resolve, "AiChatToolWords")); }

  void show_body(bool on) {
    set_icon(chevron_, on ? "chevron-down" : "chevron-right", "ui.secondary_text");
    if (on && body_ == nullptr) make_body();
    if (body_ != nullptr) body_->setVisible(on);
  }

  /// A row of its arguments, or of what it gave: a name, and its value as it's written.
  QLabel* field_name(const QString& name, QWidget* parent) const {
    QLabel* l = label(name, parent);
    l->setFont(role_font(TextRole::Small, look_.code));
    return l;
  }
  QLabel* field_value(const QString& value, QWidget* parent) const { return new Value(value, role_font(TextRole::Small, look_.code), parent); }

  void make_body() {
    auto* body = new QFrame(this);
    body->setObjectName(QStringLiteral("AiChatToolBody"));
    body_ = body;
    auto* col = new QVBoxLayout(body);
    col->setContentsMargins(space(Space::M), space(Space::S), space(Space::M), space(Space::S));
    col->setSpacing(metrics::bar_spacing);
    const json args = json::parse(piece_.arguments.toStdString(), nullptr, false);
    if (args.is_discarded() ? !piece_.arguments.isEmpty() : !args.empty()) {
      col->addWidget(label(tr_("Arguments"), body, TextRole::Label));
      auto* grid = new QGridLayout;
      grid->setHorizontalSpacing(space(Space::L));
      grid->setVerticalSpacing(metrics::tight);
      grid->setColumnStretch(1, 1);
      int row = 0;
      const auto add = [&](const QString& key, const QString& value) {
        grid->addWidget(field_name(key, body), row, 0, Qt::AlignTop);
        grid->addWidget(field_value(value, body), row++, 1);
      };
      if (args.is_object()) {
        for (const auto& [key, value] : args.items()) {
          add(QString::fromStdString(key), QString::fromStdString(value.is_string() ? value.get<std::string>() : value.dump(-1, ' ', false, json::error_handler_t::replace)));
        }
      } else {
        add(QString(), piece_.arguments);
      }
      col->addLayout(grid);
    }
    if (piece_.result.isEmpty()) {
      static_cast<QVBoxLayout*>(layout())->addWidget(body);
      return;
    }
    col->addWidget(label(piece_.failed ? tr_("Error") : tr_("Result"), body, TextRole::Label));
    if (piece_.failed) {
      auto* why = new QLabel(error_words(piece_.result, piece_.text), body);
      why->setObjectName(QStringLiteral("AiChatToolError"));
      why->setTextFormat(Qt::PlainText);
      why->setWordWrap(true);
      why->setTextInteractionFlags(Qt::TextSelectableByMouse);
      col->addWidget(why);
    } else {
      give(body, col);
    }
    static_cast<QVBoxLayout*>(layout())->addWidget(body);
  }

  /// What it gave: its words, chips where it lists places, a row for each field, or its code in a
  /// frame with Copy; its JSON behind a button where that leaves something out.
  void give(QWidget* body, QVBoxLayout* col) {
    const ToolGave gave = tool_gave(piece_.result, look_.resolve);
    auto* shown = new QWidget(body);
    auto* in = new QVBoxLayout(shown);
    in->setContentsMargins(0, 0, 0, 0);
    in->setSpacing(metrics::bar_spacing);
    col->addWidget(shown);
    const auto view = [&](const QString& markdown, QWidget* parent) {
      auto* v = new AnswerView(parent);
      v->setObjectName(QStringLiteral("AiChatToolResult"));
      v->set_code_font(look_.code);
      v->set_resolver(look_.resolve);
      v->set_markdown(markdown);
      connect(v, &AnswerView::link, this, [this](const QUrl& url) {
        if (look_.link) look_.link(url);
      });
      connect(v, &AnswerView::peek, this, [this](const QUrl& url, QPoint at) {
        if (look_.peek) look_.peek(url, at);
      });
      return v;
    };
    const auto framed = [](const QString& text, const QString& language) {
      // A fence longer than any in the text.
      QString fence = QStringLiteral("```");
      while (text.contains(fence)) fence += QLatin1Char('`');
      return fence + language + QLatin1Char('\n') + text + QLatin1Char('\n') + fence;
    };
    const auto button = [&](const QString& words, const char* name, QWidget* parent, QVBoxLayout* under) {
      auto* b = new QPushButton(words, parent);
      b->setObjectName(QLatin1String(name));
      b->setProperty("quiet", true);
      b->setProperty("flush", true);
      set_text_role(b, TextRole::Small);
      under->addWidget(b, 0, Qt::AlignLeft);
      return b;
    };
    switch (gave.kind) {
      case ToolGave::Kind::Words: {
        auto* said = new QLabel(gave.text.trimmed(), shown);
        said->setObjectName(QStringLiteral("AiChatToolSaid"));
        said->setTextFormat(Qt::PlainText);
        said->setWordWrap(true);
        said->setTextInteractionFlags(Qt::TextSelectableByMouse);
        in->addWidget(said);
        break;
      }
      case ToolGave::Kind::Names: in->addWidget(view(code_list(gave.names, gave.total), shown)); break;
      case ToolGave::Kind::Fields: {
        auto* grid = new QGridLayout;
        grid->setHorizontalSpacing(space(Space::L));
        grid->setVerticalSpacing(space(Space::XS));
        grid->setColumnStretch(1, 1);
        int row = 0;
        for (const ToolGave::Field& f : gave.fields) {
          grid->addWidget(field_name(f.name, shown), row, 0, Qt::AlignTop);
          grid->addWidget(f.chips ? static_cast<QWidget*>(view(f.value, shown)) : field_value(f.value, shown), row++, 1);
        }
        in->addLayout(grid);
        break;
      }
      case ToolGave::Kind::Code: {
        const QStringList lines = gave.text.split(QLatin1Char('\n'));
        const bool all = lines.size() <= kLines;
        AnswerView* code = view(framed(all ? gave.text : lines.mid(0, kLines).join(QLatin1Char('\n')), gave.language), shown);
        in->addWidget(code);
        if (all) break;
        QPushButton* b = button(tr_("Show all %1 lines").arg(lines.size()), "AiChatToolAll", shown, in);
        connect(b, &QPushButton::clicked, code, [code, b, text = framed(gave.text, gave.language)] {
          code->set_markdown(text);
          b->hide();
        });
        break;
      }
    }
    if (gave.whole) return;
    // As the tool gave it, in place of what it's shown as.
    const json j = json::parse(piece_.result.toStdString(), nullptr, false);
    AnswerView* raw = view(framed(QString::fromStdString(j.dump(2, ' ', false, json::error_handler_t::replace)), QStringLiteral("json")), body);
    raw->setObjectName(QStringLiteral("AiChatToolRaw"));
    raw->hide();
    col->addWidget(raw);
    QPushButton* b = button(tr_("Show as JSON"), "AiChatToolJson", body, col);
    connect(b, &QPushButton::clicked, raw, [raw, shown, b] {
      const bool as_json = raw->isHidden();
      raw->setVisible(as_json);
      shown->setVisible(!as_json);
      b->setText(as_json ? tr_("Show as words") : tr_("Show as JSON"));
    });
  }

  const ToolLook& look_;
  ChatPiece piece_;
  bool set_ = false;
  RowButton* head_ = nullptr;
  QLabel* chevron_ = nullptr;
  QLabel* mark_ = nullptr;
  GivingRow* words_ = nullptr;
  QLabel* tool_ = nullptr;
  QLabel* took_ = nullptr;
  QWidget* body_ = nullptr;
};

// --- A run of them -------------------------------------------------------------------------

ToolCalls::ToolCalls(ToolLook look, std::function<void(bool)> opened, std::set<std::size_t>& open, QWidget* parent)
    : FoldBox(std::move(opened), parent), look_(std::move(look)), open_(open) {
  setObjectName(QStringLiteral("AiChatTools"));
  more_ = new RowButton(this);
  more_->setObjectName(QStringLiteral("AiChatToolMore"));
  more_text_ = label(QString(), more_);
  more_text_->setAttribute(Qt::WA_TransparentForMouseEvents);
  more_->row()->addWidget(more_text_);
  more_->row()->addStretch(1);
  more_->hide();
  content()->addWidget(more_);
  connect(more_, &QAbstractButton::clicked, this, [this] {
    all_ = true;
    show_some();
  });
}

void ToolCalls::set(const std::vector<ChatPiece>& pieces, std::size_t from, std::size_t to) {
  const std::size_t n = to - from;
  while (cards_.size() > n) {
    cards_.back()->hide();
    cards_.back()->deleteLater();
    cards_.pop_back();
  }
  while (cards_.size() < n) {
    const std::size_t k = cards_.size();
    auto* card = new Card(look_, [this, k](bool on) {
      if (on) {
        open_.insert(k);
      } else {
        open_.erase(k);
      }
    }, this);
    content()->insertWidget(content()->count() - 1, card);  // above "more"
    cards_.push_back(card);
  }
  int looked = 0, staged = 0, failed = 0;  // what didn't come to anything isn't said it did
  qint64 ms = 0;
  const ChatPiece* running = nullptr;
  for (std::size_t k = 0; k < n; ++k) {
    const ChatPiece& p = pieces[from + k];
    cards_[k]->set(p);
    cards_[k]->set_open(open_.contains(k));
    if (p.failed) ++failed;
    if (p.running) running = &p;
    if (p.ms > 0) ms += p.ms;
    if (p.failed) continue;
    if (p.writes) {
      staged += p.staged >= 0 ? p.staged : p.running ? 0 : 1;
    } else {
      ++looked;
    }
  }
  show_some();
  QStringList right;
  if (failed > 0) right << tr_("%1 failed").arg(failed);
  if (ms > 0 && running == nullptr) right << took_text(ms);
  QString words = calls_line(looked, staged, static_cast<int>(n));
  if (running != nullptr && !running->live) {
    words = QString::fromStdString(step_words_of(running->text, running->arguments).line(StepState::Running)) + QStringLiteral("…");
  }
  set_line(running != nullptr ? QStringLiteral("loader") : QStringLiteral("wrench"),
           running != nullptr ? QStringLiteral("ui.ai") : failed > 0 ? QStringLiteral("ui.error") : QStringLiteral("ui.secondary_text"), words, right.join(QStringLiteral(" · ")));
}

void ToolCalls::show_some() {
  // A long run: its first few, what failed, what it staged, and the last; never one fewer as
  // it grows.
  int left = 0;
  const std::size_t n = cards_.size();
  for (std::size_t k = 0; k < n; ++k) {
    const ChatPiece& p = cards_[k]->piece();
    const bool shown = all_ || n <= kShown || k + 1 < kShown || k + 1 == n || p.failed || p.writes || open_.contains(k);
    cards_[k]->setVisible(shown);
    if (!shown) ++left;
  }
  more_text_->setText(left == 1 ? tr_("1 more step") : tr_("%1 more steps").arg(left));
  more_->setVisible(left > 0);
}

}  // namespace geryon::ui
