#include "geryon/ui/answer_cards.hh"

#include <QBoxLayout>
#include <QGridLayout>
#include <QLabel>
#include <QPushButton>
#include <QToolButton>

#include <tuple>

#include <algorithm>

#include "geryon/ui/answer_view.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui/form_dialog.hh"
#include "geryon/ui/icons.hh"
#include "geryon/ui/review_rows.hh"
#include "geryon/ui/shell_style.hh"
#include "geryon/ui/theme_manager.hh"
#include "geryon/ui_core/design.hh"
#include "icon_label.hh"
#include "giving_label.hh"

namespace geryon::ui {

using nlohmann::json;

namespace {

QString text_of(const json& j, const char* key) { return j.is_object() && j.contains(key) && j[key].is_string() ? QString::fromStdString(j[key].get<std::string>()) : QString(); }

/// How sure, 0 to 100; none where it isn't said (0 to 1 as asked, or a percent).
std::optional<int> percent_of(const json& j) {
  if (!j.is_object() || !j.contains("confidence") || !j["confidence"].is_number()) return std::nullopt;
  const double c = j["confidence"].get<double>();
  return std::clamp(static_cast<int>(std::lround(c <= 1.0 ? c * 100 : c)), 0, 100);
}

QLabel* quiet(const QString& text, QWidget* parent) {
  auto* l = new QLabel(text, parent);
  l->setForegroundRole(QPalette::PlaceholderText);
  return l;
}

int severity_rank(const QString& s) { return s == QLatin1String("high") ? 0 : s == QLatin1String("medium") ? 1 : 2; }

}  // namespace

ActionCard::ActionCard(const QString& kind, const QString& about, const json& answer, Tools tools, int answer_id, QWidget* parent)
    : QFrame(parent), tools_(std::move(tools)), answer_(answer_id) {
  setObjectName(QStringLiteral("AnswerCard"));
  // What each citation rests on.
  if (const auto c = answer.find("citations"); c != answer.end() && c->is_array()) {
    for (const json& cite : *c) {
      if (!cite.is_object() || !cite.contains("n") || !cite["n"].is_number_integer()) continue;
      QStringList at;
      if (const auto a = cite.find("at"); a != cite.end() && a->is_array()) {
        for (const json& x : *a) {
          if (x.is_string()) at << QString::fromStdString(x.get<std::string>());
        }
      }
      cited_[cite["n"].get<int>()] = at;
    }
  }
  auto* col = new QVBoxLayout(this);
  col->setContentsMargins(0, 0, 0, 0);
  col->setSpacing(0);
  // The head: what it is, on what, and how sure.
  auto* head = new QFrame(this);
  head->setObjectName(QStringLiteral("AnswerCardHead"));
  auto* h = new QHBoxLayout(head);
  h->setContentsMargins(space(Space::M), space(Space::S), space(Space::M), space(Space::S));
  h->setSpacing(space(Space::S));
  const bool vulns = kind == QLatin1String("vulnerabilities"), brief = kind == QLatin1String("triage");
  auto* mark = new QLabel(head);
  const int px = icon_px(IconSize::Row);
  set_label_icon(mark, vulns ? "shield-alert" : brief ? "notebook-text" : "book-open", px, "ui.ai");
  h->addWidget(mark);
  QString title;
  if (brief) {
    title = tr("Triage · %1").arg(about);
  } else if (vulns) {
    const auto f = answer.find("findings");
    const int n = f != answer.end() && f->is_array() ? static_cast<int>(f->size()) : 0;
    title = n == 0 ? tr("Vulnerabilities · nothing found") : tr("Vulnerabilities · %n finding(s)", nullptr, static_cast<int>(n));
  } else {
    title = tr("Explain · %1").arg(about);
  }
  auto* named = new GivingLabel(title, Qt::ElideRight, head);
  named->setObjectName(QStringLiteral("AnswerCardTitle"));
  named->setSizePolicy(QSizePolicy::Preferred, QSizePolicy::Preferred);
  set_text_role(named, TextRole::Strong);
  h->addWidget(named, 1);
  if (brief) {
    auto* open = new QPushButton(icon("maximize-2"), tr("Open as a brief"), head);
    open->setObjectName(QStringLiteral("AnswerCardOpenBrief"));
    open->setToolTip(tr("Opens it as a tab that stays with the program"));
    connect(open, &QPushButton::clicked, this, [this] { Q_EMIT link(QUrl(QStringLiteral("geryon-ai:brief"))); });
    h->addWidget(open);
  } else if (vulns) {
    h->addWidget(quiet(tr("advisory"), head));
  } else if (const std::optional<int> sure = percent_of(answer)) {
    h->addWidget(new ConfidenceMark(*sure, head));
  }
  col->addWidget(head);
  auto* body = new QWidget(this);
  auto* b = new QVBoxLayout(body);
  b->setContentsMargins(space(Space::M), space(Space::S), space(Space::M), space(Space::S));
  b->setSpacing(space(Space::S));
  col->addWidget(body);
  if (brief) {
    triage(answer, body);
  } else if (vulns) {
    findings(answer, body);
  } else {
    explain(answer, body);
  }
}

AnswerView* ActionCard::words(const QString& markdown, const QString& name, QWidget* parent) {
  auto* view = new AnswerView(parent);
  view->setObjectName(name);
  view->set_code_font(tools_.code);
  view->set_resolver(tools_.resolve);
  view->set_locator(tools_.locate);
  view->set_markdown(answer::with_citations(markdown, cited_));
  connect(view, &AnswerView::link, this, &ActionCard::link);
  connect(view, &AnswerView::peek, this, &ActionCard::peek);
  return view;
}

void ActionCard::explain(const json& answer, QWidget* body) {
  auto* b = static_cast<QVBoxLayout*>(body->layout());
  b->addWidget(words(text_of(answer, "summary"), QStringLiteral("AnswerCardSummary"), body));
  // The same four rows for every function: what it takes, returns, changes and calls.
  auto* rows = new QGridLayout;
  rows->setHorizontalSpacing(space(Space::M));
  rows->setVerticalSpacing(space(Space::XS));
  int row = 0;
  const auto add = [&](const char* key, const QString& label, const char* a, const char* bb) {
    const auto it = answer.find(key);
    if (it == answer.end() || !it->is_array() || it->empty()) return;
    QStringList parts;
    for (const json& r : *it) {
      if (r.is_string()) {
        parts << QStringLiteral("`%1`").arg(QString::fromStdString(r.get<std::string>()));
      } else {
        const QString first = text_of(r, a), second = text_of(r, bb);
        parts << (first.isEmpty() ? second : QStringLiteral("`%1` %2").arg(first, second));
      }
    }
    auto* l = quiet(label, body);
    rows->addWidget(l, row, 0, Qt::AlignTop);
    rows->addWidget(words(parts.join(QStringLiteral(" · ")), QStringLiteral("AnswerCardRow"), body), row, 1);
    ++row;
  };
  add("takes", tr("Takes"), "name", "what");
  add("returns", tr("Returns"), "value", "means");
  add("changes", tr("Changes"), "what", "how");
  add("calls", tr("Calls"), "", "");
  rows->setColumnStretch(1, 1);
  if (row > 0) b->addLayout(rows);
  if (const QString look = text_of(answer, "worth_a_look"); !look.isEmpty()) {
    b->addWidget(words(QStringLiteral("> [!WARNING]\n> ") + look, QStringLiteral("AnswerCardLook"), body));
  }
  // The rest of it, behind More detail.
  if (const QString detail = text_of(answer, "detail"); !detail.isEmpty()) {
    AnswerView* more = words(detail, QStringLiteral("AnswerCardDetail"), body);
    more->hide();
    auto* toggle = new QToolButton(body);
    toggle->setObjectName(QStringLiteral("AnswerCardMore"));
    toggle->setText(tr("More detail"));
    toggle->setCheckable(true);
    toggle->setAutoRaise(true);
    connect(toggle, &QToolButton::toggled, more, [more, toggle](bool on) {
      more->setVisible(on);
      toggle->setText(on ? tr("Less detail") : tr("More detail"));
    });
    b->addWidget(toggle, 0, Qt::AlignLeft);
    b->addWidget(more);
  }
}

void ActionCard::triage(const json& answer, QWidget* body) {
  auto* b = static_cast<QVBoxLayout*>(body->layout());
  b->addWidget(words(text_of(answer, "summary"), QStringLiteral("AnswerCardSummary"), body));
  // Its traits as chips, toned by what they're about.
  if (const auto t = answer.find("traits"); t != answer.end() && t->is_array() && !t->empty()) {
    auto* traits = new QWidget(body);
    traits->setObjectName(QStringLiteral("AnswerCardTraits"));
    QLayout* flow = flow_layout(traits);
    for (const json& x : *t) {
      const QString kind = text_of(x, "kind");
      const Tone tone = kind == QLatin1String("network") ? Tone::Accent : kind == QLatin1String("risk") ? Tone::Warning : kind == QLatin1String("crypto") ? Tone::Ai : Tone::Neutral;
      flow->addWidget(new Chip(text_of(x, "label"), tone, traits));
    }
    b->addWidget(traits);
  }
  // Where to start, what it says, what's still unnamed.
  auto* rows = new QGridLayout;
  rows->setHorizontalSpacing(space(Space::M));
  rows->setVerticalSpacing(space(Space::XS));
  int row = 0;
  const auto add = [&](const QString& label, const QString& markdown) {
    if (markdown.trimmed().isEmpty()) return;
    rows->addWidget(quiet(label, body), row, 0, Qt::AlignTop);
    rows->addWidget(words(markdown, QStringLiteral("AnswerCardRow"), body), row, 1);
    ++row;
  };
  QStringList start;
  if (const auto w = answer.find("where_to_start"); w != answer.end() && w->is_array()) {
    for (const json& x : *w) {
      if (const QString f = text_of(x, "function"); !f.isEmpty()) start << QStringLiteral("`%1`").arg(f);
    }
  }
  add(tr("Start at"), start.join(QStringLiteral(" → ")));
  QStringList strings;
  if (const auto t = answer.find("talks_to"); t != answer.end() && t->is_object()) {
    if (const auto s = t->find("strings"); s != t->end() && s->is_array()) {
      for (const json& x : *s) {
        if (x.is_string() && strings.size() < 4) strings << QStringLiteral("\"%1\"").arg(QString::fromStdString(x.get<std::string>()));
      }
    }
  }
  add(tr("Strings"), strings.join(QStringLiteral(" ")));
  if (const auto s = answer.find("sources"); s != answer.end() && s->is_object() && s->contains("unnamed") && s->contains("total")) {
    const int unnamed = (*s)["unnamed"].get<int>(), total = (*s)["total"].get<int>();
    add(tr("Unnamed"), unnamed == 1 ? tr("1 of %1 functions still has a default name").arg(total) : tr("%1 of %2 functions still have default names").arg(unnamed).arg(total));
  }
  rows->setColumnStretch(1, 1);
  if (row > 0) b->addLayout(rows);
}

void ActionCard::findings(const json& answer, QWidget* body) {
  auto* b = static_cast<QVBoxLayout*>(body->layout());
  if (const QString summary = text_of(answer, "summary"); !summary.isEmpty()) b->addWidget(words(summary, QStringLiteral("AnswerCardSummary"), body));
  // By severity; each keeps its place in the answer, which its outcomes name.
  std::vector<std::pair<int, json>> found;
  if (const auto f = answer.find("findings"); f != answer.end() && f->is_array()) {
    for (std::size_t k = 0; k < f->size(); ++k) {
      if ((*f)[k].is_object()) found.emplace_back(static_cast<int>(k), (*f)[k]);
    }
  }
  std::ranges::stable_sort(found, {}, [](const auto& x) { return severity_rank(text_of(x.second, "severity")); });
  for (const auto& [place, x] : found) {
    const QString severity = text_of(x, "severity");
    auto* finding = new QWidget(body);
    finding->setObjectName(QStringLiteral("AnswerFinding"));
    auto* fc = new QVBoxLayout(finding);
    fc->setContentsMargins(0, 0, 0, 0);
    fc->setSpacing(space(Space::XS));
    auto* line = new QHBoxLayout;
    line->setSpacing(space(Space::S));
    const Tone tone = severity == QLatin1String("high") ? Tone::Error : severity == QLatin1String("medium") ? Tone::Warning : Tone::Neutral;
    auto* chip = new Chip(severity.toUpper(), tone, finding);
    chip->setObjectName(QStringLiteral("AnswerFindingSeverity"));
    line->addWidget(chip);
    auto* title = new QLabel(text_of(x, "title"), finding);
    title->setObjectName(QStringLiteral("AnswerFindingTitle"));
    title->setWordWrap(true);
    set_text_role(title, TextRole::Strong);
    line->addWidget(title, 1);
    QStringList at;
    if (const auto a = x.find("at"); a != x.end() && a->is_array()) {
      for (const json& s : *a) {
        if (s.is_string()) at << QString::fromStdString(s.get<std::string>());
      }
    }
    if (const std::optional<int> sure = percent_of(x)) line->addWidget(new ConfidenceMark(*sure, finding));
    fc->addLayout(line);
    // A low one is a line; the rest say what's wrong, and show the lines they rest on.
    if (severity != QLatin1String("low")) {
      QString said = text_of(x, "detail");
      if (const std::optional<QString> code = at.isEmpty() || !tools_.excerpt ? std::nullopt : tools_.excerpt(at)) {
        said += QStringLiteral("\n\n```c\n") + *code + QStringLiteral("\n```");
      } else if (!at.isEmpty()) {
        QStringList shown;
        for (const QString& a : at) shown << QStringLiteral("`%1`").arg(a);
        said += QStringLiteral(" (") + tr("at %1").arg(shown.join(QStringLiteral(", "))) + QStringLiteral(")");
      }
      if (!said.trimmed().isEmpty()) fc->addWidget(words(said, QStringLiteral("AnswerFindingDetail"), finding));
      // What it can become, each a proposal: a bookmark, the line's comment.
      if (answer_ != 0) {
        auto* outcomes = new QWidget(finding);  // on two lines where one is too narrow
        QLayout* flow = flow_layout(outcomes);
        for (const auto& [kind, label, mark] : {std::tuple{"bookmark", tr("Bookmark"), "bookmark"}, std::tuple{"comment", tr("Comment the line"), "message-square-text"}}) {
          auto* button = new QPushButton(icon(mark), label, outcomes);
          button->setObjectName(QString::fromLatin1(kind) == QLatin1String("bookmark") ? QStringLiteral("AnswerFindingBookmark") : QStringLiteral("AnswerFindingComment"));
          connect(button, &QPushButton::clicked, this, [this, place, kind = QString::fromLatin1(kind)] {
            Q_EMIT link(QUrl(QStringLiteral("geryon-ai:finding/%1/%2/%3").arg(answer_).arg(place).arg(kind)));
          });
          flow->addWidget(button);
        }
        fc->addWidget(outcomes);
      }
    }
    b->addWidget(finding);
  }
}

}  // namespace geryon::ui
