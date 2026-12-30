#include "geryon/ui_core/ui_settings.hh"
#include "geryon/ui/messages.hh"
#include "geryon/ui/ai_changes_panel.hh"
#include "geryon/ui/ai_host.hh"
#include "geryon/ui/ai_work.hh"
#include "geryon/ui/review_rows.hh"
#include "geryon/ui/workspace.hh"
#include "geryon/ui/fonts.hh"

#include <set>
#include <QScrollBar>
#include <QScopeGuard>
#include <QLocale>
#include <QDateTime>
#include <QApplication>
#include <QBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QTreeWidget>

#include "geryon/ai/actions.hh"
#include "geryon/changeset/changeset.hh"
#include "geryon/listing/model.hh"
#include "geryon/listing/provenance.hh"
#include "geryon/program/program.hh"
#include "geryon/program/provenance_records.hh"
#include "geryon/program/symbols.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui/editor_area.hh"
#include "geryon/ui/listing_view.hh"
#include "geryon/ui/main_window.hh"
#include "geryon/ui/shell_style.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/program_tab.hh"
#include "geryon/ui/theme_manager.hh"
#include "geryon/ui/words.hh"
#include "change_text.hh"
#include "rows_filter.hh"

namespace geryon::ui {

namespace {

constexpr int kAddressRole = Qt::UserRole + 1;
constexpr int kAboutRole = Qt::UserRole + 2;

QString q(const std::string& s) { return QString::fromStdString(s); }

QString what_of(const std::string& about) {
  if (about.starts_with("name:")) return QObject::tr("Name");
  if (about.starts_with("var:")) return QObject::tr("Variable");
  if (about.starts_with("vartype:")) return QObject::tr("Type");
  if (about == "signature") return QObject::tr("Signature");
  if (about == "data") return QObject::tr("Data");
  if (about.starts_with("comment:")) return QObject::tr("Comment (%1)").arg(q(about.substr(8)));
  return q(about);
}

}  // namespace

AiChangesPanel::AiChangesPanel(MainWindow& window, QWidget* parent) : QWidget(parent), window_(window) {
  setObjectName(QStringLiteral("AiChangesPanel"));
  auto* layout = new QVBoxLayout(this);
  layout->setContentsMargins(0, 0, 0, 0);
  layout->setSpacing(0);
  QHBoxLayout* bar = bar_layout();
  filter_ = panel_filter(this, tr("Filter…"));
  bar->addWidget(filter_, 1);
  layout->addLayout(bar);
  // What acts on the rows chosen, under the list: a sidebar's width holds it.
  reviewed_ = new QPushButton(tr("Mark reviewed"), this);
  mine_ = new QPushButton(tr("Mark as mine"), this);
  revert_ = new QPushButton(tr("Revert"), this);
  transcript_ = new QPushButton(tr("Transcript"), this);
  transcript_->setObjectName(QStringLiteral("AiChangesTranscript"));
  transcript_->setToolTip(tr("What the AI was asked and answered, for the first change chosen"));
  auto* acts = new QHBoxLayout;
  set_bar_metrics(acts);
  for (QPushButton* b : {reviewed_, mine_, revert_, transcript_}) acts->addWidget(b);
  acts->addStretch(1);
  tree_ = new QTreeWidget(this);
  tree_->setObjectName(QStringLiteral("AiChangesTree"));
  tree_->setSelectionMode(QAbstractItemView::ExtendedSelection);
  tree_->setHeaderLabels({tr("State"), tr("What"), tr("Where"), tr("Now"), tr("Before"), tr("Model"), tr("Confidence"), tr("Why"), tr("When")});
  tree_->setFrameShape(QFrame::NoFrame);
  // Drawn as Review's rows: what it was → what it is, and its state.
  auto* rows = new ReviewRows(tree_);
  rows->set_columns(4, 3);
  rows->set_code_font(code_font(window_.workspace().store()));
  stack_ = new EmptyStack(tree_, this);
  layout->addWidget(stack_, 1);
  layout->addLayout(acts);
  status_ = new QLabel(this);
  status_->setContentsMargins(metrics::bar_margin, metrics::bar_margin, metrics::bar_margin, metrics::bar_margin);
  layout->addWidget(status_);
  filtering_ = new RowsFilter(window_.workspace().store(), filter_, nullptr, [this](const TextFilter&) {
    refresh();
    return 0;
  });
  connect(reviewed_, &QPushButton::clicked, this, [this] { mark(true); });
  connect(mine_, &QPushButton::clicked, this, [this] { mark(false); });
  connect(revert_, &QPushButton::clicked, this, &AiChangesPanel::revert);
  connect(transcript_, &QPushButton::clicked, this, [this] {
    const auto doc = document_.lock();
    const auto picked = chosen();
    if (doc == nullptr || picked.empty()) return notify_refusal(this, tr("Choose a change first"));
    const program::ProvenanceRecord* record = doc->listing().provenance_records().find(picked.front().first, picked.front().second);
    if (record == nullptr || record->run.empty()) return notify_refusal(this, tr("It has no transcript"));
    if (auto opened = window_.workspace().ai().work().open_transcript(QString::fromStdString(record->run)); !opened) window_.refuse(tr("open the transcript"), opened.error());
  });
  connect(tree_, &QTreeWidget::itemSelectionChanged, this, &AiChangesPanel::update_acts);
  const auto go = [this](QTreeWidgetItem* item) {
    const auto doc = document_.lock();
    ProgramTab* tab = window_.editor().current_tab();
    if (doc == nullptr || tab == nullptr || tab->view() == nullptr) return;
    if (auto a = changeset::parse_address(doc->program(), item->data(0, kAddressRole).toString().toStdString())) tab->view()->go_to(*a);
  };
  connect(tree_, &QTreeWidget::itemActivated, this, go);
  connect(tree_, &QTreeWidget::itemClicked, this, [this, go](QTreeWidgetItem* item) {
    if (QApplication::keyboardModifiers() == Qt::NoModifier && window_.workspace().store().get(keys::panel_single_click)) go(item);
  });
  connect(&window_.editor(), &EditorArea::current_changed, this, &AiChangesPanel::follow_document);
  follow_document();
}

void AiChangesPanel::follow_document() {
  ProgramTab* tab = window_.editor().current_tab();
  std::shared_ptr<ProgramDocument> doc = tab != nullptr ? tab->document() : nullptr;
  if (doc == document_.lock() && doc != nullptr) return;
  disconnect(edited_);
  disconnect(ready_);
  document_ = doc;
  if (doc != nullptr) {
    edited_ = connect(doc.get(), &ProgramDocument::edited, this, [this] { refresh(); });
    ready_ = connect(doc.get(), &ProgramDocument::ready, this, [this] { refresh(); });  // opened: its records
  }
  refresh();
}

void AiChangesPanel::update_acts() {
  const auto n = tree_->selectedItems().size();
  for (QPushButton* b : {reviewed_, mine_, revert_}) b->setEnabled(n > 0);
  transcript_->setEnabled(n == 1);
}

void AiChangesPanel::refresh() {
  // What's chosen stays chosen, and the list where it was scrolled to.
  std::set<std::pair<QString, QString>> were;
  for (const QTreeWidgetItem* item : tree_->selectedItems()) were.emplace(item->data(0, kAddressRole).toString(), item->data(0, kAboutRole).toString());
  const int scrolled = tree_->verticalScrollBar()->value();
  const auto again = qScopeGuard([&] {
    for (int i = 0; i < tree_->topLevelItemCount(); ++i) {
      QTreeWidgetItem* item = tree_->topLevelItem(i);
      if (were.contains({item->data(0, kAddressRole).toString(), item->data(0, kAboutRole).toString()})) item->setSelected(true);
    }
    tree_->verticalScrollBar()->setValue(scrolled);
    update_acts();
  });
  tree_->clear();
  const auto doc = document_.lock();
  // With nothing to list the empty state says why, and the count goes with the rows. It's made
  // again only when it says something else: this runs at every edit.
  const auto empty = [this](const QString& title, const QString& text) {
    status_->clear();
    status_->hide();
    if (stack_->showing_content() || stack_->state()->working() || stack_->state()->title() != title) stack_->show_empty(EmptyPicture::Table, title, text);
  };
  if (doc == nullptr) {
    return empty(tr("No program open"), tr("Open a program to see what the Assistant changed in it, to review or revert."));
  }
  if (!doc->loaded()) {
    status_->clear();
    status_->hide();
    return stack_->show_working(tr("Opening %1").arg(doc->name()), tr("Reading the program"));
  }
  const listing::ListingModel& model = doc->listing();
  const TextFilter filter = filtering_->filter();
  int unreviewed = 0, shown = 0, recorded = 0;
  for (const auto& [at, records] : model.provenance_records().all()) {
    for (const auto& [about, r] : records) {
      if (!r.ai) continue;
      ++recorded;
      const std::optional<program::Provenance> state = listing::recorded_provenance(model, at, about);
      const QString state_text = !state ? tr("edited since") : *state == program::Provenance::AiReviewed ? tr("AI · reviewed") : tr("AI · unreviewed");
      QString where = q(program::ghidra_address_string(at));
      if (about.starts_with("name:")) {
        if (const program::Symbol* s = model.symbols().find(std::strtoll(about.c_str() + 5, nullptr, 10))) where += QStringLiteral("  ") + q(model.symbols().name(*s));
      } else if (about.starts_with("var:") || about.starts_with("vartype:")) {
        where += QStringLiteral("  ") + q(about.substr(about.find(':') + 1));
      }
      QString now = q(listing::provenance_content(model, at, about).value_or("")), before = q(r.previous);
      if (about.starts_with("vartype:")) {
        // With its variable's name: a type alone doesn't say what it's for.
        const QString name = q(listing::provenance_content(model, at, "var:" + about.substr(8)).value_or(""));
        now = typed_name(now, name);
        if (!before.isEmpty()) before = typed_name(before, name);
      }
      const QStringList cells{state_text, what_of(about), where, now, before, q(r.model),
                              r.confidence >= 0 ? QStringLiteral("%1%").arg(r.confidence) : QString(), q(r.reason), date_text(r.time)};
      if (!filter.empty() && std::ranges::none_of(cells, [&filter](const QString& cell) { return filter.matches(cell); })) continue;
      auto* item = new QTreeWidgetItem(tree_, cells);
      item->setData(0, kAddressRole, q(at.str()));
      item->setData(0, kAboutRole, q(about));
      item->setData(0, kRowIconRole, QString::fromLatin1(change_icon(cells[1])));
      item->setData(0, kRowConfidenceRole, r.confidence);
      item->setData(0, kRowStateRole, !state ? tr("edited") : *state == program::Provenance::AiReviewed ? tr("reviewed") : tr("unreviewed"));
      item->setData(0, kRowStateToneRole, static_cast<int>(!state ? Tone::Warning : *state == program::Provenance::AiReviewed ? Tone::Success : Tone::Ai));
      QStringList tip{state_text + QStringLiteral(" · ") + cells[1] + QStringLiteral(" · ") + where};
      if (!r.model.empty()) tip << q(r.model) + (r.time.empty() ? QString() : QStringLiteral(", ") + date_text(r.time));
      if (!r.reason.empty()) tip << q(r.reason);
      item->setToolTip(0, tip.join(QLatin1Char('\n')));
      ++shown;
      if (state == program::Provenance::AiUnreviewed) ++unreviewed;
    }
  }
  if (recorded == 0) {
    return empty(tr("No AI changes"), tr("Names, types and comments the Assistant changes in this program are listed here, to review or revert."));
  }
  if (shown == 0) return empty(tr("No AI change matches “%1”").arg(filter_->text()), {});
  stack_->show_content();
  status_->setText((tr("%n AI change(s)", nullptr, static_cast<int>(shown))) + (unreviewed > 0 ? tr(", %1 unreviewed").arg(unreviewed) : tr(", all reviewed")));
  status_->show();
}

std::vector<std::pair<program::Address, std::string>> AiChangesPanel::chosen() const {
  std::vector<std::pair<program::Address, std::string>> out;
  const auto doc = document_.lock();
  if (doc == nullptr) return out;
  for (const QTreeWidgetItem* item : tree_->selectedItems()) {
    if (auto a = changeset::parse_address(doc->program(), item->data(0, kAddressRole).toString().toStdString())) out.emplace_back(*a, item->data(0, kAboutRole).toString().toStdString());
  }
  return out;
}

void AiChangesPanel::say(const QString& text) {
  status_->setText(text);
  status_->show();
}

void AiChangesPanel::mark(bool reviewed) {
  const auto doc = document_.lock();
  const auto rows = chosen();
  if (doc == nullptr || rows.empty()) return notify_refusal(this, tr("Choose the changes first"));
  if (auto r = doc->apply_changeset(ai::review_changeset(doc->listing(), rows, reviewed, {}, reviewed ? "Mark AI Changes Reviewed" : "Mark AI Changes as Mine")); !r) {
    notify_error(this, tr("Couldn't mark them"), q(r.error().message));
  }
}

void AiChangesPanel::revert() {
  const auto doc = document_.lock();
  const auto rows = chosen();
  if (doc == nullptr || rows.empty()) return notify_refusal(this, tr("Choose the changes first"));
  const changeset::ChangeSet cs = ai::revert_changeset(doc->listing(), rows, "Revert AI Changes");
  if (cs.items.empty()) return notify_refusal(this, tr("There's nothing kept to put back"));
  if (auto r = doc->apply_changeset(cs); !r) notify_error(this, tr("Couldn't revert them"), q(r.error().message));
}

}  // namespace geryon::ui
