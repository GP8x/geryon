// The Results panel: see sarif_panel.hh.

#include "geryon/ui/panel_keys.hh"
#include "geryon/ui/sarif_panel.hh"

#include <QFile>
#include <QFileDialog>
#include <QFileInfo>
#include <QHBoxLayout>
#include <QLabel>
#include <QSplitter>
#include <QTabBar>
#include <QToolButton>
#include <QTreeWidget>
#include <QVBoxLayout>
#include <algorithm>
#include <string_view>

#include "geryon/changeset/changeset.hh"
#include "geryon/changeset/value.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/symbols.hh"
#include "geryon/settings/store.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui/fonts.hh"
#include "geryon/ui/icons.hh"
#include "geryon/ui/messages.hh"
#include "geryon/ui/overlays.hh"
#include "geryon/ui/panel_bar.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/rows.hh"
#include "geryon/ui/shell_style.hh"
#include "geryon/ui/table_panel.hh"
#include "geryon/ui/words.hh"

namespace geryon::ui {

namespace {

namespace fs = formats::sarif;

constexpr int kPlaceRole = Qt::UserRole + 100;  ///< a place's address, as the program parses it
/// The biggest log read, as Import Coverage bounds a file.
constexpr qint64 kMostBytes = qint64{512} << 20;

QString qs(const std::string& s) { return QString::fromStdString(s); }

QString address_text(const program::AddressSet& set) {
  if (set.empty()) return {};
  return qs(program::ghidra_address_string(set.first()));
}

/// A level's layer: error, warning, or note (for note and none).
std::string level_group(const std::string& level) {
  if (level == "error") return "error";
  if (level == "warning") return "warning";
  return "note";
}

/// The worst first.
int level_rank(std::string_view level) { return level == "error" ? 0 : level == "warning" ? 1 : 2; }

QString level_words(const std::string& level) {
  if (level == "error") return SarifPanel::tr("Error");
  if (level == "warning") return SarifPanel::tr("Warning");
  return level == "none" ? SarifPanel::tr("None") : SarifPanel::tr("Note");
}

}  // namespace

SarifPanel::SarifPanel(settings::Store& store, Overlays& overlays, QWidget* parent) : QWidget(parent), store_(store), overlays_(overlays) {
  setObjectName(QStringLiteral("SarifPanel"));
  auto* layout = new QVBoxLayout(this);
  layout->setContentsMargins(0, 0, 0, 0);
  layout->setSpacing(0);
  stack_ = new EmptyStack(new QWidget, this);
  auto* column = new QVBoxLayout(stack_->content());
  column->setContentsMargins(0, 0, 0, 0);
  column->setSpacing(0);
  tabs_ = new QTabBar(this);
  tabs_->setObjectName(QStringLiteral("SarifTabs"));
  tabs_->setDocumentMode(true);
  tabs_->setExpanding(false);
  column->addWidget(tabs_);
  auto* split = new QSplitter(Qt::Horizontal, this);
  table_ = new TablePanel(store_, "sarif", tr("No results"), split);
  table_->setObjectName(QStringLiteral("SarifResults"));
  table_->set_noun(tr("results"), tr("result"));
  table_->set_empty({tr("No results"), {}, {}}, {tr("No results"), tr("The log has none of this level."), {}});
  // The table's bar is the panel's: there with no log too, and over the detail.
  QHBoxLayout* bar = table_->bar();
  table_->layout()->removeItem(bar);
  bar->setParent(nullptr);
  layout->addLayout(bar);
  layout->addWidget(stack_, 1);
  QToolButton* open = bar_icon("folder-open", tr("Open SARIF Log…"), tr("read a SARIF log (a static analyzer's results) and place it in the program in front"), this);
  open->setObjectName(QStringLiteral("SarifOpen"));
  QToolButton* close = bar_icon("x", tr("Close Log"), tr("close the log, and its layers"), this);
  level_ = new ChoiceChip(tr("The results of one level, or all of them"), this);
  level_->setObjectName(QStringLiteral("SarifLevel"));
  level_->add(tr("All levels"));
  level_->add(tr("Errors"), QStringLiteral("error"));
  level_->add(tr("Warnings"), QStringLiteral("warning"));
  level_->add(tr("Notes"), QStringLiteral("note"));
  level_->set_plain(0);
  QToolButton* select = bar_icon("lasso-select", tr("Select"), tr("select the shown results' addresses in the listing"), this);
  QToolButton* bookmark = bar_icon("bookmark", tr("Bookmark"), tr("set a SARIF bookmark at each shown result, its rule the category: shown first, one step of undo"), this);
  for (QWidget* w : std::initializer_list<QWidget*>{level_, open, select, bookmark, close}) bar->addWidget(w);
  of_a_log_ = {table_->filter_box(), level_, select, bookmark, close};
  // The chosen result.
  auto* chosen = new QWidget;
  auto* about = new QVBoxLayout(chosen);
  about->setContentsMargins(0, 0, 0, 0);
  about->setSpacing(0);
  auto* lines = new QVBoxLayout;
  lines->setContentsMargins(space(Space::M), space(Space::S), space(Space::M), space(Space::S));
  lines->setSpacing(space(Space::XS));
  const auto line = [chosen, lines](const char* name) {
    auto* label = new QLabel(chosen);
    label->setObjectName(QString::fromLatin1(name));
    label->setTextFormat(Qt::PlainText);  // a log's own words
    label->setWordWrap(true);
    label->setTextInteractionFlags(Qt::TextSelectableByMouse);
    lines->addWidget(label);
    return label;
  };
  rule_ = line("SarifRule");
  set_text_role(rule_, TextRole::Title);
  message_ = line("SarifMessage");
  help_ = line("SarifHelp");
  help_->setProperty("quiet", true);
  about->addLayout(lines);
  places_ = new QTreeWidget(chosen);
  places_->setObjectName(QStringLiteral("SarifPlaces"));
  places_->setHeaderHidden(true);
  places_->setColumnCount(2);
  places_->setFrameShape(QFrame::NoFrame);
  places_->setEditTriggers(QAbstractItemView::NoEditTriggers);
  about->addWidget(places_, 1);
  detail_ = new EmptyStack(chosen, split);
  split->addWidget(table_);
  split->addWidget(detail_);
  split->setStretchFactor(0, 3);
  split->setStretchFactor(1, 2);
  column->addWidget(split, 1);

  connect(open, &QAbstractButton::clicked, this, &SarifPanel::open_asked);
  connect(close, &QAbstractButton::clicked, this, &SarifPanel::close_current);
  connect(level_, &ChoiceChip::current_changed, this, &SarifPanel::show_rows);
  connect(tabs_, &QTabBar::currentChanged, this, &SarifPanel::show_rows);
  connect(table_, &TablePanel::chosen_changed, this, &SarifPanel::show_detail);
  connect(table_, &TablePanel::activated, this, &SarifPanel::go_to);
  connect(table_, &TablePanel::picked, this, &SarifPanel::go_to);
  connect(places_, &QTreeWidget::itemActivated, this, [this](const QTreeWidgetItem* item) { go(item); });
  connect(places_, &QTreeWidget::itemClicked, this, [this](const QTreeWidgetItem* item) {
    if (click_goes(store_)) go(item);
  });
  connect(select, &QAbstractButton::clicked, this, [this] { Q_EMIT this->select(shown_addresses()); });
  connect(bookmark, &QAbstractButton::clicked, this, [this] { (void)bookmark_shown(true); });
  show_tabs();
}

void SarifPanel::go(const QTreeWidgetItem* item) {
  // A step's or a location's address.
  const QString at = item != nullptr ? item->data(0, kPlaceRole).toString() : QString();
  const auto doc = document_.lock();
  if (at.isEmpty() || doc == nullptr || !doc->loaded()) return;
  if (const auto a = doc->program().addresses().parse(at.toStdString())) Q_EMIT go_to(*a);
}

SarifPanel::~SarifPanel() = default;

void SarifPanel::set_open_log(QAction* open) {
  open_ = open;
  show_rows();
}

SarifPanel::Logs* SarifPanel::logs_of_current() {
  const auto doc = document_.lock();
  if (doc == nullptr) return nullptr;
  const auto it = by_document_.find(doc.get());
  return it == by_document_.end() ? nullptr : &it->second;
}

SarifPanel::Log* SarifPanel::current_log() {
  Logs* logs = logs_of_current();
  const int i = tabs_->currentIndex();
  if (logs == nullptr || i < 0 || i >= static_cast<int>(logs->logs.size())) return nullptr;
  return logs->logs[static_cast<std::size_t>(i)].get();
}

void SarifPanel::set_document(const std::shared_ptr<ProgramDocument>& document) {
  // Logs of programs since closed go with them.
  for (auto it = by_document_.begin(); it != by_document_.end();) {
    it = it->second.document.expired() ? by_document_.erase(it) : std::next(it);
  }
  document_ = document;
  show_tabs();
}

void SarifPanel::open_asked() {
  const QString path = QFileDialog::getOpenFileName(this, tr("Open SARIF Log"), {}, tr("SARIF logs (*.sarif *.sarif.json *.json);;All files (*)"));
  if (path.isEmpty()) return;
  const QString problem = open_log(path);
  if (!problem.isEmpty()) notify_refusal(this, problem);
}

QString SarifPanel::open_log(const QString& path) {
  const auto doc = document_.lock();
  if (doc == nullptr || !doc->loaded()) return tr("Open a program to place the log's results in");
  QFile file(path);
  if (!file.open(QIODevice::ReadOnly)) return tr("Can't read %1").arg(path);
  if (file.size() > kMostBytes) return tr("%1 is bigger than %2 MB").arg(path).arg(kMostBytes >> 20);
  const QByteArray bytes = file.readAll();
  auto read = fs::read(std::string_view(bytes.constData(), static_cast<std::size_t>(bytes.size())));
  if (!read) return tr("%1: %2").arg(QFileInfo(path).fileName(), qs(read.error().message));
  Logs& logs = by_document_[doc.get()];
  logs.document = doc;
  auto log = std::make_unique<Log>();
  log->file = path;
  log->log = std::move(*read);
  log->placement = analysis::sarif::place(log->log, doc->listing());
  log->number = logs.next++;
  put_layers(*doc, *log);
  const std::size_t placed = log->placement.placed, unplaced = log->placement.unplaced;
  logs.logs.push_back(std::move(log));
  show_tabs();
  tabs_->setCurrentIndex(tabs_->count() - 1);
  Q_EMIT message(tr("%1: %2 results placed, %3 not").arg(QFileInfo(path).fileName()).arg(placed).arg(unplaced));
  return {};
}

void SarifPanel::close_current() {
  Logs* logs = logs_of_current();
  const int i = tabs_->currentIndex();
  if (logs == nullptr || i < 0 || i >= static_cast<int>(logs->logs.size())) return;
  if (const auto doc = document_.lock()) remove_layers(*doc, *logs->logs[static_cast<std::size_t>(i)]);
  logs->logs.erase(logs->logs.begin() + i);
  show_tabs();
}

void SarifPanel::put_layers(ProgramDocument& document, const Log& log) {
  ProgramOverlays* o = overlays_.of(&document);
  if (o == nullptr) return;
  std::map<std::string, program::AddressSet> by_level;
  for (const analysis::sarif::Placed& p : log.placement.results) {
    const fs::Run& run = log.log.runs[p.run];
    by_level[level_group(fs::level_of(run, run.results[p.index]))].add(p.addresses);
  }
  const QString name = QFileInfo(log.file).fileName();
  for (const auto& [level, set] : by_level) {
    if (set.empty()) continue;
    ProgramOverlays::ScriptLayer layer;
    layer.id = "sarif." + std::to_string(log.number) + "." + level;
    layer.name = tr("SARIF %1: %2").arg(name, qs(level)).toStdString();
    layer.token = "overlay.sarif_" + level;
    layer.addresses = set;
    (void)o->put_script_layer(layer);
  }
}

void SarifPanel::remove_layers(ProgramDocument& document, const Log& log) {
  ProgramOverlays* o = overlays_.of(&document);
  if (o == nullptr) return;
  for (const char* level : {"error", "warning", "note"}) o->remove_script_layer("sarif." + std::to_string(log.number) + "." + level);
}

void SarifPanel::show_tabs() {
  const QSignalBlocker block(tabs_);
  while (tabs_->count() > 0) tabs_->removeTab(0);
  if (Logs* logs = logs_of_current()) {
    for (const auto& log : logs->logs) {
      const int t = tabs_->addTab(QFileInfo(log->file).fileName());
      tabs_->setTabToolTip(t, log->file);
    }
  }
  tabs_->setVisible(tabs_->count() > 0);
  for (QWidget* w : of_a_log_) w->setVisible(tabs_->count() > 0);
  show_rows();
}

void SarifPanel::show_rows() {
  const Log* log = current_log();
  shown_.clear();
  if (log == nullptr) {
    table_->clear();
    show_detail();
    const auto doc = document_.lock();
    if (doc == nullptr || !doc->loaded()) {
      stack_->show_empty(EmptyPicture::Table, tr("No program open"),
                         tr("Open a program to see a static analyzer's results on it: each placed in the program, with its rule and its code flows."));
    } else {
      stack_->show_empty(EmptyPicture::Table, tr("No results"), tr("Open a SARIF log from a static analyzer to see its results on this program."),
                         open_ != nullptr ? QList<QAction*>{open_} : QList<QAction*>{});
    }
    return;
  }
  stack_->show_content();
  const std::string wanted = level_->current_data().toString().toStdString();
  bool unplaced = false;
  for (std::size_t i = 0; i < log->placement.results.size(); ++i) {
    const analysis::sarif::Placed& p = log->placement.results[i];
    const fs::Run& run = log->log.runs[p.run];
    if (!wanted.empty() && level_group(fs::level_of(run, run.results[p.index])) != wanted) continue;
    shown_.push_back(i);
    unplaced = unplaced || !p.problem.empty();
  }
  const auto place = [this](int r) -> const analysis::sarif::Placed& { return *result(r); };
  const auto run_of = [log, place](int r) -> const fs::Run& { return log->log.runs[place(r).run]; };
  const auto result_of = [run_of, place](int r) -> const fs::Result& { return run_of(r).results[place(r).index]; };
  const auto level_of = [run_of, result_of](int r) { return level_group(fs::level_of(run_of(r), result_of(r))); };
  const auto address = [place](int r) { return place(r).addresses.empty() ? program::Address{} : place(r).addresses.first(); };
  TableRows t;
  t.count = static_cast<int>(shown_.size());
  t.columns = {
      {"level", tr("Level"), [run_of, result_of](int r) { return level_words(fs::level_of(run_of(r), result_of(r))); },
       [level_of](int a, int b) { return level_rank(level_of(a)) < level_rank(level_of(b)); }},
      {"rule", tr("Rule"), [result_of](int r) { return qs(result_of(r).rule_id.value_or("")); }},
      {"message", tr("Message"), [result_of](int r) { return qs(result_of(r).message).section(QLatin1Char('\n'), 0, 0); }},
      {"location", tr("Address"), [place](int r) { return address_text(place(r).addresses); }, [address](int a, int b) { return address(a) < address(b); }, false, true},
      {"function", tr("Function"), [place](int r) { return qs(place(r).function_name); }, {}, false, true},
      {"placed_by", tr("Placed By"),
       [place](int r) {
         QStringList by;
         for (const auto& l : place(r).locations) {
           if (!l.by.empty() && !by.contains(qs(l.by))) by << qs(l.by);
         }
         return by.join(QStringLiteral(", "));
       }},
      {"tool", tr("Tool"), [run_of](int r) { return qs(run_of(r).tool); }},
  };
  // Why some aren't in the program, only where some aren't.
  if (unplaced) t.columns.push_back({"not_placed", tr("Not Placed"), [place](int r) { return qs(place(r).problem); }});
  t.columns[0].look = CellLook::Chip;
  t.columns[0].tone = [level_of](int r) {
    const std::string level = level_of(r);
    return level == "error" ? Tone::Error : level == "warning" ? Tone::Warning : Tone::Neutral;
  };
  t.columns[2].hint = [result_of](int r) { return qs(result_of(r).message); };
  t.address = [place](int r) { return place(r).address; };
  t.stretch = "message";
  t.identity = [this](int r) { return QString::number(shown_[static_cast<std::size_t>(r)]); };  // several at one address
  t.summary = [missing = log->placement.unplaced] { return missing == 0 ? QStringList{} : QStringList{tr("%1 not placed").arg(number_text(static_cast<std::int64_t>(missing)))}; };
  t.summary_tip = tr("Placed: at an address of this program");
  table_->set_rows(std::move(t));
  show_detail();
}

const analysis::sarif::Placed* SarifPanel::result(int row) const {
  const Log* log = const_cast<SarifPanel*>(this)->current_log();
  if (log == nullptr || row < 0 || row >= static_cast<int>(shown_.size())) return nullptr;
  const std::size_t i = shown_[static_cast<std::size_t>(row)];
  return i < log->placement.results.size() ? &log->placement.results[i] : nullptr;
}

const analysis::sarif::Placed* SarifPanel::placed(int row) const { return result(table_->row_at(row)); }

void SarifPanel::show_detail() {
  const std::vector<int> rows = table_->selected_rows();
  const analysis::sarif::Placed* p = rows.empty() ? nullptr : result(rows.front());
  const Log* log = current_log();
  places_->clear();
  if (p == nullptr || log == nullptr) {
    for (QLabel* label : {rule_, message_, help_}) label->clear();
    detail_->show_empty(EmptyPicture::Table, tr("No result chosen"), tr("Choose one to see its rule, its places in the program and its code flows."));
    return;
  }
  detail_->show_content();
  const fs::Run& run = log->log.runs[p->run];
  const fs::Result& r = run.results[p->index];
  const QString id = qs(r.rule_id.value_or(""));
  rule_->setText(id.isEmpty() ? level_words(fs::level_of(run, r)) : id);
  message_->setText(qs(r.message));
  QStringList help;
  if (const fs::Rule* rule = run.rule_of(r)) {
    help << qs(rule->help.value_or(rule->full_description.value_or(rule->short_description.value_or(""))));
    if (rule->help_uri) help << qs(*rule->help_uri);
    help.removeAll(QString());
  }
  help_->setText(help.join(QLatin1Char('\n')));
  help_->setVisible(!help.isEmpty());
  // A row for each place: its address, which goes there, and what it is.
  const auto add = [](QTreeWidgetItem* under, const program::AddressSet& at, const QString& otherwise, const QString& what) {
    auto* item = new QTreeWidgetItem(under, {at.empty() ? otherwise : address_text(at), what});
    item->setToolTip(1, what);
    if (at.empty()) return item;
    item->setData(0, kPlaceRole, qs(at.first().str()));
    item->setData(0, LookRole, static_cast<int>(CellLook::Address));
    item->setData(0, LinkRole, true);
    item->setFont(0, code_font());
    return item;
  };
  const auto group = [this](const QString& title) {
    auto* item = new QTreeWidgetItem(places_, {title});
    item->setFirstColumnSpanned(true);
    return item;
  };
  if (!p->locations.empty()) {
    QTreeWidgetItem* locations = group(tr("Locations"));
    for (std::size_t i = 0; i < p->locations.size(); ++i) {
      const auto& l = p->locations[i];
      const fs::Location& src = r.locations[i];
      QStringList what;
      if (src.artifact && src.artifact->uri) what << qs(*src.artifact->uri) + (src.region && src.region->start_line ? QStringLiteral(":%1").arg(*src.region->start_line) : QString());
      if (!l.by.empty()) what << tr("by %1").arg(qs(l.by));
      if (l.addresses.empty()) what << qs(l.problem);
      (void)add(locations, l.addresses, tr("Not placed"), what.join(QStringLiteral(" · ")));
    }
  }
  for (std::size_t f = 0; f < p->flows.size(); ++f) {
    QTreeWidgetItem* flow = group(p->flows.size() == 1 ? tr("Code flow") : tr("Code flow %1").arg(f + 1));
    std::vector<QTreeWidgetItem*> at{flow};  // by nesting: what a deeper step goes under
    for (const analysis::sarif::Step& s : p->flows[f]) {
      const auto depth = static_cast<std::size_t>(std::clamp(s.nesting - 1, 0, static_cast<int>(at.size()) - 1));
      at.resize(depth + 1);
      at.push_back(add(at.back(), s.place.addresses, QStringLiteral("—"), qs(s.message)));
    }
  }
  places_->expandAll();
  places_->resizeColumnToContents(0);
}

int SarifPanel::log_count() const {
  auto* self = const_cast<SarifPanel*>(this);
  const Logs* logs = self->logs_of_current();
  return logs == nullptr ? 0 : static_cast<int>(logs->logs.size());
}

int SarifPanel::shown_rows() const { return table_->shown_rows(); }

void SarifPanel::set_level(const QString& level) {
  level_->set_current(std::max(0, level_->find(level)));
}

void SarifPanel::set_filter(const QString& text) { table_->set_filter(text); }

QString SarifPanel::detail() const {
  QStringList lines{rule_->text(), message_->text(), help_->text()};
  for (QTreeWidgetItemIterator it(places_); *it != nullptr; ++it) lines << (*it)->text(0) + QLatin1Char(' ') + (*it)->text(1);
  return lines.join(QLatin1Char('\n'));
}

void SarifPanel::choose(int row) { table_->select_row(table_->row_at(row)); }

program::AddressSet SarifPanel::shown_addresses() const {
  program::AddressSet out;
  for (int row = 0; row < table_->shown_rows(); ++row) {
    if (const analysis::sarif::Placed* p = placed(row)) out.add(p->addresses);
  }
  return out;
}

int SarifPanel::bookmark_shown(bool toast) {
  const auto doc = document_.lock();
  const Log* log = current_log();
  if (doc == nullptr || log == nullptr) return 0;
  changeset::ChangeSet cs;
  cs.label = "Bookmark SARIF Results";
  for (int row = 0; row < table_->shown_rows(); ++row) {
    const analysis::sarif::Placed* p = placed(row);
    if (p == nullptr || !p->address) continue;
    const fs::Run& run = log->log.runs[p->run];
    const fs::Result& r = run.results[p->index];
    // SarifController.handleListingAction's bookmark: type "Sarif", the rule its category.
    changeset::Item item;
    item.op = "bookmark";
    std::string comment = r.message.substr(0, r.message.find('\n'));
    item.fields = {{"address", changeset::Value::text(p->address->str())},
                   {"type", changeset::Value::text("Sarif")},
                   {"category", changeset::Value::text(r.rule_id.value_or(""))},
                   {"comment", changeset::Value::text(comment)}};
    cs.items.push_back(std::move(item));
  }
  if (cs.items.empty()) {
    notify_refusal(this, tr("No shown result is in the program"));
    return 0;
  }
  if (auto r = doc->apply_changeset(cs); !r) {
    notify_refusal(this, tr("Couldn't set the bookmarks: %1").arg(qs(r.error().message)));
    return 0;
  }
  // One step: Undo takes them off again, so it's done without a question.
  if (toast) {
    Note note;
    note.undo = undo_last(this, doc.get());
    notify(this, tr("Set %n SARIF bookmark(s) in %1", nullptr, static_cast<int>(cs.items.size())).arg(doc->name()), Tone::Success,
           std::move(note));
  } else {
    Q_EMIT message(tr("Set %n SARIF bookmark(s)", nullptr, static_cast<int>(cs.items.size())));
  }
  return static_cast<int>(cs.items.size());
}

}  // namespace geryon::ui
