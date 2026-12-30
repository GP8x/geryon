#include "geryon/ui/welcome_page.hh"
#include "geryon/ui/item_menu.hh"

#include <QKeyEvent>
#include <QAction>
#include <QApplication>
#include <QDir>
#include <QDragEnterEvent>
#include <QDropEvent>
#include <QFile>
#include <QGridLayout>
#include <QHBoxLayout>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QMimeData>
#include <QMouseEvent>
#include <QPushButton>
#include <QResizeEvent>
#include <QRegularExpression>
#include <QSaveFile>
#include <QScrollArea>
#include <QVBoxLayout>

#include <algorithm>
#include <filesystem>

#include "geryon/ui/commands.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui/fonts.hh"
#include "geryon/ui/icons.hh"
#include "geryon/ui/shell_style.hh"
#include "geryon/ui/theme_manager.hh"
#include "geryon/ui/wordmark.hh"
#include "geryon/ui_core/design.hh"
#include "geryon/ui_core/fuzzy.hh"
#include "icon_label.hh"

namespace geryon::ui {

namespace {

constexpr std::size_t kFilterFrom = 5;  ///< as many recent projects as are worth a filter

std::filesystem::path facts_file(const project::Locator& project) { return project.sidecar() / "ui" / "start.json"; }

QJsonArray to_array(const QStringList& list) { return QJsonArray::fromStringList(list); }
QStringList to_list(const QJsonValue& v) {
  QStringList out;
  for (const QJsonValue& item : v.toArray()) out << item.toString();
  return out;
}

/// A line that gives up its width: elided to fit (a path in the middle, a name at the end), whole in its tooltip.
class Elided : public QLabel {
 public:
  Elided(QString text, Qt::TextElideMode mode, QWidget* parent) : QLabel(parent), whole_(std::move(text)), mode_(mode) {
    setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
    setToolTip(whole_);
    setText(whole_);
  }
  [[nodiscard]] QSize minimumSizeHint() const override { return {0, QLabel::minimumSizeHint().height()}; }
  [[nodiscard]] QSize sizeHint() const override { return {fontMetrics().horizontalAdvance(whole_), QLabel::sizeHint().height()}; }

 protected:
  void resizeEvent(QResizeEvent* event) override {
    QLabel::resizeEvent(event);
    setText(fontMetrics().elidedText(whole_, mode_, width()));
  }

 private:
  QString whole_;
  Qt::TextElideMode mode_;
};

/// A label in the section titles' style: small capitals, quiet.
QLabel* section(const QString& text, QWidget* parent) {
  auto* label = new QLabel(text.toUpper(), parent);
  label->setObjectName(QStringLiteral("StartSection"));
  set_text_role(label, TextRole::Label);
  label->setEnabled(false);
  return label;
}

/// A way to start: the command's icon, what it does in words, its keys.
QPushButton* start_row(QAction* action, const QString& text, QWidget* parent) {
  auto* row = new QPushButton(parent);
  row->setObjectName(QStringLiteral("StartRow"));
  row->setFlat(true);
  row->setAccessibleName(text);
  auto* line = new QHBoxLayout(row);
  line->setContentsMargins(space(Space::M), 0, space(Space::M), 0);
  line->setSpacing(space(Space::M));
  auto* glyph = new QLabel(row);
  line->addWidget(glyph);
  line->addWidget(new QLabel(text, row), 1);
  if (!action->shortcut().isEmpty()) line->addWidget(new KeyCaps(action->shortcut(), row));
  for (QWidget* w : row->findChildren<QWidget*>()) w->setAttribute(Qt::WA_TransparentForMouseEvents);
  row->setMinimumHeight(control_height(row->font()) + space(Space::M));
  QObject::connect(row, &QPushButton::clicked, action, &QAction::trigger);
  const auto follow = [row, action, glyph] {
    row->setEnabled(action->isEnabled());
    const int px = icon_px(IconSize::Rail);
    glyph->setPixmap(action->icon().pixmap(QSize(px, px), glyph->devicePixelRatioF(), action->isEnabled() ? QIcon::Normal : QIcon::Disabled));
    row->setToolTip(action->isEnabled() ? QString() : QObject::tr("Open or make a project first"));
  };
  QObject::connect(action, &QAction::changed, row, follow);
  if (ThemeManager* tm = ThemeManager::instance()) QObject::connect(tm, &ThemeManager::changed, row, follow);
  follow();
  return row;
}

}  // namespace

ProjectFacts read_project_facts(const project::Locator& project) {
  ProjectFacts facts;
  QFile in(QString::fromStdString(facts_file(project).string()));
  if (!in.open(QIODevice::ReadOnly)) return facts;
  const QJsonObject o = QJsonDocument::fromJson(in.readAll()).object();
  facts.opened = QDateTime::fromString(o.value(QStringLiteral("opened")).toString(), Qt::ISODate);
  facts.programs = o.value(QStringLiteral("programs")).toInt(-1);
  facts.architectures = to_list(o.value(QStringLiteral("architectures")));
  facts.formats = to_list(o.value(QStringLiteral("formats")));
  facts.recent = to_list(o.value(QStringLiteral("recent")));
  const QJsonObject last = o.value(QStringLiteral("last")).toObject();
  facts.last.program = last.value(QStringLiteral("program")).toString();
  facts.last.name = last.value(QStringLiteral("name")).toString();
  facts.last.where = last.value(QStringLiteral("where")).toString();
  facts.last.address = last.value(QStringLiteral("address")).toString();
  facts.last.at = QDateTime::fromString(last.value(QStringLiteral("at")).toString(), Qt::ISODate);
  facts.settings_told = o.value(QStringLiteral("settings_told")).toBool();
  return facts;
}

void write_project_facts(const project::Locator& project, const ProjectFacts& facts) {
  const std::filesystem::path file = facts_file(project);
  std::error_code ec;
  std::filesystem::create_directories(file.parent_path(), ec);
  QJsonObject o;
  if (facts.opened.isValid()) o[QStringLiteral("opened")] = facts.opened.toString(Qt::ISODate);
  if (facts.programs >= 0) o[QStringLiteral("programs")] = facts.programs;
  o[QStringLiteral("architectures")] = to_array(facts.architectures);
  o[QStringLiteral("formats")] = to_array(facts.formats);
  o[QStringLiteral("recent")] = to_array(facts.recent);
  if (!facts.last.program.isEmpty()) {
    o[QStringLiteral("last")] = QJsonObject{{QStringLiteral("program"), facts.last.program},
                                            {QStringLiteral("name"), facts.last.name},
                                            {QStringLiteral("where"), facts.last.where},
                                            {QStringLiteral("address"), facts.last.address},
                                            {QStringLiteral("at"), facts.last.at.toString(Qt::ISODate)}};
  }
  if (facts.settings_told) o[QStringLiteral("settings_told")] = true;
  QSaveFile out(QString::fromStdString(file.string()));
  if (!out.open(QIODevice::WriteOnly)) return;
  out.write(QJsonDocument(o).toJson(QJsonDocument::Indented));
  (void)out.commit();
}

QString architecture_of(const QString& language_id) {
  const QStringList parts = language_id.split(QLatin1Char(':'));
  if (parts.isEmpty() || parts.front().isEmpty()) return {};
  const QString processor = parts.front();
  if (processor == QLatin1String("x86") && parts.size() > 2 && parts[2] == QLatin1String("64")) return QStringLiteral("x86-64");
  return processor;
}

QString format_of(const QString& executable_format) {
  static const QRegularExpression in_brackets(QStringLiteral("\\(([^)]+)\\)\\s*$"));
  if (const QRegularExpressionMatch m = in_brackets.match(executable_format); m.hasMatch()) return m.captured(1);
  return executable_format.trimmed();
}

QString when_words(const QDateTime& then, const QDateTime& now) {
  if (!then.isValid()) return {};
  const qint64 days = then.date().daysTo(now.date());
  if (days <= 0) return WelcomePage::tr("today");
  if (days == 1) return WelcomePage::tr("yesterday");
  if (days < 7) return WelcomePage::tr("%1 days ago").arg(days);
  if (days < 14) return WelcomePage::tr("last week");
  if (days < 31) return WelcomePage::tr("%1 weeks ago").arg(days / 7);
  if (then.date().year() == now.date().year()) return WelcomePage::tr("in %1").arg(QLocale().monthName(then.date().month()));
  return WelcomePage::tr("in %1 %2").arg(QLocale().monthName(then.date().month())).arg(then.date().year());
}

WelcomePage::WelcomePage(CommandRegistry& commands, RecentProjectsService recent, QWidget* parent)
    : QWidget(parent), commands_(commands), recent_(std::move(recent)) {
  setObjectName(QStringLiteral("WelcomePage"));
  setAcceptDrops(true);
  auto* outer = new QHBoxLayout(this);
  outer->setContentsMargins(0, 0, 0, 0);
  outer->setSpacing(0);

  // At the left: the wordmark, the ways to start, the drop target, where to read more.
  auto* left = new QWidget(this);
  left->setObjectName(QStringLiteral("StartLeft"));
  left->setAttribute(Qt::WA_StyledBackground);
  auto* column = new QVBoxLayout(left);
  column->setContentsMargins(space(Space::XXL), space(Space::XXL), space(Space::XXL), space(Space::XL));
  column->setSpacing(space(Space::S));
  auto* wordmark = new Wordmark(56, left);
  wordmark->set_surface("ui.panel");
  column->addWidget(wordmark, 0, Qt::AlignHCenter);
  column->addSpacing(space(Space::M));
  auto* tagline = new QLabel(tr("Reverse engineering, in Ghidra's projects"), left);
  tagline->setObjectName(QStringLiteral("StartTagline"));
  tagline->setAlignment(Qt::AlignHCenter);
  column->addWidget(tagline);
  auto* version = new QLabel(tr("Version %1").arg(QApplication::applicationVersion()), left);
  version->setAlignment(Qt::AlignHCenter);
  version->setEnabled(false);
  column->addWidget(version);
  column->addSpacing(space(Space::XL));
  column->addWidget(section(tr("Start"), left));
  const std::pair<const char*, QString> starts[] = {
      {"project.new", tr("New project…")},
      {"project.open", tr("Open project…")},
      {"project.import", tr("Import a file into a project…")},
      {"project.open_container", tr("Open a file as a container…")},
      {"project.restore", tr("Restore a Ghidra archive (.gar)…")},
  };
  for (const auto& [id, text] : starts) {
    if (QAction* a = commands_.action(QString::fromLatin1(id))) column->addWidget(start_row(a, text, left));
  }
  column->addStretch(1);
  drop_ = new QWidget(left);
  drop_->setObjectName(QStringLiteral("StartDrop"));
  drop_->setAttribute(Qt::WA_StyledBackground);
  auto* drop = new QVBoxLayout(drop_);
  drop->setContentsMargins(space(Space::L), space(Space::XL), space(Space::L), space(Space::XL));
  drop->setSpacing(space(Space::M));
  drop->addWidget(new Blocks({{0, {{1.6, "ui.motif_2"}, {3.2}}}, {1.1, {{0.8}, {2.4, "ui.motif_1"}, {1.6}}}, {1.1, {{1.6}, {1.6, "ui.motif_3"}}}}, 6, drop_),
                  0, Qt::AlignHCenter);
  auto* drop_text = new QLabel(tr("Drop a binary, a project (.gpr) or an archive here"), drop_);
  drop_text->setEnabled(false);
  drop_text->setAlignment(Qt::AlignCenter);
  drop_text->setWordWrap(true);
  drop->addWidget(drop_text);
  column->addWidget(drop_);
  column->addSpacing(space(Space::M));
  auto* links = new QHBoxLayout;
  links->setSpacing(space(Space::L));
  for (const auto& [id, text] : {std::pair{"help.scripting", tr("Scripting reference")}, std::pair{"help.shortcuts", tr("Shortcut cheatsheet")},
                                 std::pair{"help.about", tr("About")}}) {
    QAction* a = commands_.action(QString::fromLatin1(id));
    if (a == nullptr) continue;
    auto* link = new QPushButton(text, left);
    link->setObjectName(QStringLiteral("StartLink"));
    link->setFlat(true);
    link->setCursor(Qt::PointingHandCursor);
    connect(link, &QPushButton::clicked, a, &QAction::trigger);
    links->addWidget(link);
  }
  links->addStretch(1);
  column->addLayout(links);
  left->setFixedWidth(420);  // lint:allow(raw-size): the start column is a fixed width
  left->installEventFilter(this);  // short of height, the drop target goes: the whole page takes drops
  left_ = left;
  outer->addWidget(left);

  // At the right: where work stopped, the recent projects, the keys worth knowing.
  auto* scroll = new QScrollArea(this);
  scroll->setObjectName(QStringLiteral("StartScroll"));
  scroll->setWidgetResizable(true);
  scroll->setFrameShape(QFrame::NoFrame);
  scroll->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
  auto* right = new QWidget(scroll);
  right->setObjectName(QStringLiteral("StartRight"));
  auto* body = new QVBoxLayout(right);
  body->setContentsMargins(space(Space::XXL), space(Space::XXL), space(Space::XXL), space(Space::XXL));
  body->setSpacing(space(Space::L));
  left_off_ = new QWidget(right);
  left_off_->setObjectName(QStringLiteral("StartLeftOff"));
  left_off_->setAttribute(Qt::WA_StyledBackground);
  auto* resume = new QHBoxLayout(left_off_);
  resume->setContentsMargins(space(Space::L), space(Space::L), space(Space::L), space(Space::L));
  resume->setSpacing(space(Space::L));
  auto* back = new QLabel(left_off_);
  set_label_icon(back, "corner-down-left", icon_px(IconSize::Rail), "ui.accent");
  resume->addWidget(back);
  auto* words = new QVBoxLayout;
  words->setSpacing(space(Space::XS));
  auto* resume_title = new QLabel(tr("Pick up where you left off"), left_off_);
  set_text_role(resume_title, TextRole::Strong);
  words->addWidget(resume_title);
  left_off_text_ = new QLabel(left_off_);
  left_off_text_->setObjectName(QStringLiteral("StartLeftOffText"));
  left_off_text_->setTextFormat(Qt::RichText);
  left_off_text_->setWordWrap(true);
  words->addWidget(left_off_text_);
  resume->addLayout(words, 1);
  continue_ = new QPushButton(tr("Continue"), left_off_);
  continue_->setObjectName(QStringLiteral("StartContinue"));
  continue_->setDefault(true);
  connect(continue_, &QPushButton::clicked, this, [this] {
    if (left_off_project_.isEmpty()) return;
    Q_EMIT continue_requested(left_off_project_, left_off_place_.program, left_off_place_.address);
  });
  resume->addWidget(continue_);
  body->addWidget(left_off_);
  auto* head = new QHBoxLayout;
  head->addWidget(section(tr("Recent projects"), right));
  head->addStretch(1);
  filter_ = panel_filter(right, tr("Filter projects…"));
  filter_->setMaximumWidth(300);  // lint:allow(raw-size): as a filter in a title bar is kept
  connect(filter_, &QLineEdit::textChanged, this, [this] { fill_cards(); });
  head->addWidget(filter_);
  body->addLayout(head);
  cards_ = new QGridLayout;
  cards_->setHorizontalSpacing(space(Space::L));
  cards_->setVerticalSpacing(space(Space::L));
  body->addLayout(cards_);
  none_ = new QLabel(tr("No recent projects. Start one at the left, or drop a binary there."), right);
  none_->setEnabled(false);
  none_->setWordWrap(true);
  body->addWidget(none_);
  // The keys worth knowing, as the keymap binds them.
  auto* keys = new QWidget(right);
  keys->setObjectName(QStringLiteral("StartKeys"));
  keys->setAttribute(Qt::WA_StyledBackground);
  auto* keys_column = new QVBoxLayout(keys);
  keys_column->setContentsMargins(space(Space::L), space(Space::L), space(Space::L), space(Space::L));
  keys_column->setSpacing(space(Space::M));
  keys_title_ = section(tr("Keys worth knowing"), keys);
  keys_column->addWidget(keys_title_);
  keys_ = new QGridLayout;
  keys_->setHorizontalSpacing(space(Space::XL));
  keys_->setVerticalSpacing(space(Space::M));
  keys_column->addLayout(keys_);
  body->addWidget(keys);
  keys_card_ = keys;
  body->addStretch(1);
  scroll->setWidget(right);
  scroll->viewport()->installEventFilter(this);  // two columns of cards where they fit
  scroll_ = scroll;
  outer->addWidget(scroll, 1);
  refresh();
  refresh_keys({});
}

void WelcomePage::refresh() {
  projects_.clear();
  if (recent_.list) {
    for (const project::RecentProject& r : recent_.list()) projects_.emplace_back(r, r.exists ? read_project_facts(r.locator) : ProjectFacts{});
  }
  // Where work stopped: the latest place kept, in a project that's still there.
  left_off_place_ = {};
  left_off_project_.clear();
  for (const auto& [r, facts] : projects_) {
    if (!r.exists || facts.last.program.isEmpty()) continue;
    if (!left_off_place_.at.isValid() || facts.last.at > left_off_place_.at) {
      left_off_place_ = facts.last;
      left_off_project_ = QString::fromStdString(r.locator.marker().string());
      left_off_text_->setText(with_code_font(tr("<code>%1</code> in <b>%2</b> · %3 · %4"))
                                  .arg(left_off_place_.where.toHtmlEscaped(), left_off_place_.name.toHtmlEscaped(),
                                       QString::fromStdString(r.locator.name).toHtmlEscaped(), when_words(facts.last.at, QDateTime::currentDateTime())));
    }
  }
  left_off_->setVisible(!left_off_project_.isEmpty());
  fill_cards();
}

void WelcomePage::fill_cards() {
  while (QLayoutItem* item = cards_->takeAt(0)) {
    if (QWidget* w = item->widget()) {
      w->removeEventFilter(this);  // a click on its way to it opens nothing
      w->hide();
      w->deleteLater();
    }
    delete item;
  }
  filter_->setVisible(projects_.size() >= kFilterFrom || !filter_->text().isEmpty());
  const std::string query = filter_->text().trimmed().toStdString();
  int n = 0;
  for (const auto& [r, facts] : projects_) {
    if (!query.empty() && !fuzzy_match(query, r.locator.name) && !fuzzy_match(query, r.locator.dir.string())) continue;
    cards_->addWidget(card(r, facts), n / columns_, n % columns_);
    ++n;
  }
  none_->setText(projects_.empty() ? tr("No recent projects. Start one at the left, or drop a binary there.")
                                   : tr("No project matches “%1”").arg(filter_->text().trimmed()));
  none_->setVisible(n == 0);
}

QWidget* WelcomePage::card(const project::RecentProject& r, const ProjectFacts& facts) {
  auto* box = new QWidget;
  box->setObjectName(QStringLiteral("ProjectCard"));
  box->setAttribute(Qt::WA_StyledBackground);
  box->setProperty("missing", !r.exists);
  box->setProperty("path", QString::fromStdString(r.locator.marker().string()));
  box->setProperty("ghidra", r.from_ghidra);
  box->setAccessibleName(QString::fromStdString(r.locator.name));
  box->setToolTip(QString::fromStdString(r.locator.marker().string()));
  box->setCursor(r.exists ? Qt::PointingHandCursor : Qt::ArrowCursor);
  box->setEnabled(true);
  box->setFocusPolicy(Qt::StrongFocus);  // Tab to it, Enter opens it
  auto* rows = new QVBoxLayout(box);
  rows->setContentsMargins(space(Space::L), space(Space::L), space(Space::L), space(Space::L));
  rows->setSpacing(space(Space::S));
  auto* top = new QHBoxLayout;
  top->setSpacing(space(Space::S));
  auto* folder = new QLabel(box);
  set_label_icon(folder, "folder", icon_px(IconSize::Rail), r.exists ? "ui.accent" : "ui.disabled_text");
  top->addWidget(folder);
  auto* name = new Elided(QString::fromStdString(r.locator.name), Qt::ElideRight, box);
  set_text_role(name, TextRole::Heading);
  name->setEnabled(r.exists);
  top->addWidget(name, 1);
  if (!r.exists) top->addWidget(new Chip(tr("missing"), Tone::Warning, box));
  if (r.from_ghidra) top->addWidget(new Chip(QStringLiteral("Ghidra"), Tone::Neutral, box));
  if (const QString when = when_words(facts.opened, QDateTime::currentDateTime()); !when.isEmpty()) {
    auto* at = new QLabel(when, box);
    at->setEnabled(false);
    top->addWidget(at);
  }
  rows->addLayout(top);
  QString dir = QString::fromStdString(r.locator.marker().string());
  if (const QString home = QDir::homePath(); dir.startsWith(home + QLatin1Char('/'))) dir = QLatin1Char('~') + dir.mid(home.size());
  auto* path = new Elided(dir, Qt::ElideMiddle, box);
  path->setObjectName(QStringLiteral("ProjectCardPath"));
  path->setEnabled(false);
  rows->addWidget(path);
  // What it holds: its architectures and formats, how many programs, the last ones opened.
  if (!facts.architectures.isEmpty() || !facts.formats.isEmpty() || facts.programs >= 0) {
    auto* chips = new QHBoxLayout;
    chips->setSpacing(space(Space::S));
    for (const QString& a : facts.architectures + facts.formats) chips->addWidget(new Chip(a, Tone::Neutral, box));
    if (facts.programs >= 0) {
      auto* count = new QLabel(tr("%n program(s)", nullptr, static_cast<int>(facts.programs)), box);
      count->setEnabled(false);
      chips->addWidget(count);
    }
    chips->addStretch(1);
    rows->addLayout(chips);
  }
  if (!facts.recent.isEmpty()) {
    auto* last = new Elided(tr("Last opened: %1").arg(facts.recent.mid(0, 3).join(QStringLiteral(", "))), Qt::ElideRight, box);
    last->setObjectName(QStringLiteral("ProjectCardPrograms"));
    rows->addWidget(last);
  }
  rows->addStretch(1);  // beside a taller card, its lines stay at the top
  for (QWidget* w : box->findChildren<QWidget*>()) w->setAttribute(Qt::WA_TransparentForMouseEvents);
  box->installEventFilter(this);
  return box;
}

void WelcomePage::showEvent(QShowEvent* event) {
  QWidget::showEvent(event);
  refresh();  // a place noted as the last program closed
  refresh_keys(keymap_);
  // The keys start at the first row that does something.
  for (QPushButton* row : findChildren<QPushButton*>(QStringLiteral("StartRow"))) {
    if (!row->isEnabled()) continue;
    row->setFocus(Qt::OtherFocusReason);
    break;
  }
}

void WelcomePage::refresh_keys(const QString& keymap) {
  keymap_ = keymap;
  keys_title_->setText(keymap.isEmpty() ? tr("Keys worth knowing").toUpper() : tr("Keys worth knowing · %1 keymap").arg(keymap).toUpper());
  for (const auto& [words, caps] : worth_) {
    for (QWidget* w : {words, caps}) {
      w->hide();
      w->deleteLater();
    }
  }
  worth_.clear();
  const std::pair<QStringList, QString> worth[] = {
      {{QStringLiteral("app.go_to")}, tr("Go to anything")},
      {{QStringLiteral("app.command_palette")}, tr("Every command")},
      {{QStringLiteral("edit.label")}, tr("Rename")},
      {{QStringLiteral("edit.retype")}, tr("Retype")},
      {{QStringLiteral("edit.comment")}, tr("Comment")},
      {{QStringLiteral("nav.show_references")}, tr("References to")},
      {{QStringLiteral("nav.back"), QStringLiteral("nav.forward")}, tr("Back / forward")},
      {{QStringLiteral("help.shortcuts")}, tr("Shortcut cheatsheet")},
  };
  for (const auto& [ids, text] : worth) {
    auto* caps = new QWidget(keys_card_);
    auto* line = new QHBoxLayout(caps);
    line->setContentsMargins(0, 0, 0, 0);
    line->setSpacing(space(Space::XS));
    bool any = false;
    for (const QString& id : ids) {
      QAction* a = commands_.action(id);
      if (a == nullptr || a->shortcut().isEmpty()) continue;
      line->addWidget(new KeyCaps(a->shortcut(), caps));
      any = true;
    }
    if (!any) {
      delete caps;
      continue;
    }
    worth_.emplace_back(new QLabel(text, keys_card_), caps);
  }
  keys_a_row_ = 0;
  place_keys();
}

void WelcomePage::place_keys() {
  // Four in a row, two or one: as many as show whole, each place as wide as its widest.
  const int gap = keys_->horizontalSpacing();
  const int room = scroll_->viewport()->width() - 2 * space(Space::XXL) - 2 * space(Space::L);
  const auto needs = [&](std::size_t a_row) {
    int wide = static_cast<int>(2 * a_row - 1) * gap;
    for (std::size_t place = 0; place < a_row; ++place) {
      int words = 0, caps = 0;
      for (std::size_t i = place; i < worth_.size(); i += a_row) {
        words = std::max(words, worth_[i].first->sizeHint().width());
        caps = std::max(caps, worth_[i].second->sizeHint().width());
      }
      wide += words + caps;
    }
    return wide;
  };
  std::size_t a_row = 4;
  while (a_row > 1 && needs(a_row) > room) a_row /= 2;
  keys_card_->setVisible(!worth_.empty() && needs(a_row) <= room);  // gone rather than cut
  if (a_row == keys_a_row_) return;
  keys_a_row_ = a_row;
  while (QLayoutItem* item = keys_->takeAt(0)) delete item;
  for (std::size_t i = 0; i < worth_.size(); ++i) {
    const auto [words, caps] = worth_[i];
    const int row = static_cast<int>(i / a_row), column = static_cast<int>(i % a_row) * 2;
    keys_->addWidget(words, row, column);
    keys_->addWidget(caps, row, column + 1, Qt::AlignRight);
  }
}

QStringList WelcomePage::cards() const {
  QStringList out;
  for (int i = 0; i < cards_->count(); ++i) {
    if (QWidget* w = cards_->itemAt(i)->widget()) out << w->accessibleName();
  }
  return out;
}

QString WelcomePage::left_off() const { return left_off_->isHidden() ? QString() : left_off_text_->text(); }

bool WelcomePage::eventFilter(QObject* watched, QEvent* event) {
  if (scroll_ != nullptr && watched == scroll_->viewport() && event->type() == QEvent::Resize) {
    constexpr int kCardWidth = 380;
    const int columns = scroll_->viewport()->width() >= 2 * kCardWidth + 2 * space(Space::XXL) + space(Space::L) ? 2 : 1;
    if (columns != columns_) {
      columns_ = columns;
      fill_cards();
    }
    place_keys();
    return false;
  }
  if (watched == left_ && event->type() == QEvent::Resize) {
    auto* column = static_cast<QVBoxLayout*>(left_->layout());
    const int drop = drop_->sizeHint().height() + column->spacing();
    const int needed = column->sizeHint().height() + (drop_->isHidden() ? drop : 0);
    drop_->setVisible(left_->height() >= needed);
    return false;
  }
  auto* box = qobject_cast<QWidget*>(watched);
  if (box != nullptr && box->objectName() == QLatin1String("ProjectCard")) {
    if (event->type() == QEvent::MouseButtonRelease && static_cast<QMouseEvent*>(event)->button() == Qt::LeftButton) {
      if (!box->property("missing").toBool()) Q_EMIT open_requested(box->property("path").toString());
      return true;
    }
    if (event->type() == QEvent::KeyPress) {
      const int key = static_cast<QKeyEvent*>(event)->key();
      if (key == Qt::Key_Return || key == Qt::Key_Enter || key == Qt::Key_Space) {
        if (!box->property("missing").toBool()) Q_EMIT open_requested(box->property("path").toString());
        return true;
      }
    }
    if (event->type() == QEvent::ContextMenu && !box->property("ghidra").toBool()) {
      ItemMenu menu(this);
      const std::filesystem::path marker = box->property("path").toString().toStdString();
      menu.addAction(tr("Remove from Recent Projects"), this, [this, marker] {
        auto loc = project::Locator::from_path(marker);
        if (loc && recent_.forget) recent_.forget(*loc);
        refresh();
      });
      menu.exec(static_cast<QContextMenuEvent*>(event)->globalPos());
      return true;
    }
  }
  return QWidget::eventFilter(watched, event);
}

void WelcomePage::dragEnterEvent(QDragEnterEvent* event) {
  if (event->mimeData()->hasUrls()) {
    event->acceptProposedAction();
    return;
  }
  QWidget::dragEnterEvent(event);
}

void WelcomePage::dropEvent(QDropEvent* event) {
  QStringList paths;
  for (const QUrl& url : event->mimeData()->urls()) {
    if (url.isLocalFile()) paths << url.toLocalFile();
  }
  if (paths.isEmpty()) return QWidget::dropEvent(event);
  event->acceptProposedAction();
  Q_EMIT files_dropped(paths);
}

}  // namespace geryon::ui
