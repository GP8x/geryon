#include "geryon/ui/review_list.hh"

#include <QScopedValueRollback>
#include <QScrollBar>

#include <algorithm>
#include <memory>
#include <numeric>
#include <set>

#include "geryon/ai/actions.hh"
#include "geryon/changeset/changeset.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/symbols.hh"
#include "geryon/ui/ai_facts.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui/fonts.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/review_rows.hh"
#include "geryon/ui/workspace.hh"

namespace geryon::ui {

namespace {

constexpr int kRunRole = Qt::UserRole + 1;    ///< a row's run; a group's key
constexpr int kIndexRole = Qt::UserRole + 2;  ///< a row's place in its run

QString q(const std::string& s) { return QString::fromStdString(s); }

/// The function a proposal is listed under: its own in a run of many functions', else the run's.
QString entry_of(const ReviewRun& run, const ReviewRun::Item& item) { return !item.entry.isEmpty() ? item.entry : run.entry; }

/// A function's name, where its program is open; else its entry.
QString function_name(const Workspace& workspace, const QString& program, const QString& entry) {
  for (const auto& d : workspace.open_documents()) {
    if (d->path() != program || !d->loaded()) continue;
    if (const auto at = changeset::parse_address(d->program(), entry.toStdString())) {
      const listing::ListingModel& model = d->listing();
      if (const program::Function* f = model.function_at(*at); f != nullptr && f->symbol != nullptr) return q(model.symbols().name(*f->symbol));
    }
  }
  return entry;
}

struct Group {
  QString key, name, mark;
};

Group group_of(const Workspace& workspace, const ReviewRun& run, const ReviewRun::Item& item) {
  if (run.type) return {QStringLiteral("type:") + q(run.type->path), q(run.type->path), QStringLiteral("braces")};
  const QString entry = entry_of(run, item);
  if (entry.isEmpty()) return {QStringLiteral("run:") + run.id, run.title, QStringLiteral("sparkles")};
  return {run.program + QLatin1Char('|') + entry, function_name(workspace, run.program, entry), {}};
}

}  // namespace

ReviewKind review_kind(const std::string& kind) {
  const QString k = q(kind).toLower();
  const auto has = [&k](const char* word) { return k.contains(QLatin1String(word)); };
  if (has("comment")) return ReviewKind::Comment;
  if (k.startsWith(QLatin1String("rename")) || has("label")) return ReviewKind::Name;
  if (has("type") || has("signature") || has("struct") || has("field") || has("enum")) return ReviewKind::Type;
  return ReviewKind::Other;
}

bool ReviewFilter::shows(const ReviewRun& of, const ReviewRun::Item& item) const {
  if (!run.isEmpty() && of.id != run) return false;
  if (!program.isEmpty() && of.program != program) return false;
  if (!entry.isEmpty() && entry_of(of, item) != entry) return false;
  if (sure >= 0 && item.proposal.confidence < sure) return false;
  return kind == ReviewKind::All || review_kind(item.proposal.kind) == kind;
}

QString filter_words(const ReviewFilter& filter, const QString& run, const Workspace& workspace) {
  QStringList said;
  if (!filter.run.isEmpty()) said << run;
  if (!filter.entry.isEmpty()) {
    said << function_name(workspace, filter.program, filter.entry);
  } else if (!filter.program.isEmpty()) {
    said << filter.program.section(QLatin1Char('/'), -1);
  }
  switch (filter.kind) {
    case ReviewKind::All:
      break;
    case ReviewKind::Name:
      said << ReviewList::tr("Names");
      break;
    case ReviewKind::Type:
      said << ReviewList::tr("Types");
      break;
    case ReviewKind::Comment:
      said << ReviewList::tr("Comments");
      break;
    case ReviewKind::Other:
      said << ReviewList::tr("Other");
      break;
  }
  if (filter.sure >= 0) said << QStringLiteral("≥ %1%").arg(filter.sure);
  return said.join(QStringLiteral(" · "));
}

QString flag_word(const ai::Proposal& p) {
  if (p.warning.empty()) return {};
  if (p.previous_source == "user") return ReviewList::tr("human");
  if (p.previous_source == "imported") return ReviewList::tr("imported");
  if (p.previous_source == "ai") return ReviewList::tr("AI's");
  return ReviewList::tr("kept");
}

QString unticked_words(const ReviewRun& run, int sure_from) {
  int replacing = 0, unsure = 0;
  for (const ReviewRun::Item& i : run.items) {
    if (!i.proposal.warning.empty()) {
      ++replacing;
    } else if (i.proposal.confidence >= 0 && i.proposal.confidence < sure_from) {
      ++unsure;
    }
  }
  QStringList said;
  if (replacing > 0) said << (replacing == 1 ? ReviewList::tr("1 replaces what you or an import gave") : ReviewList::tr("%1 replace what you or an import gave").arg(replacing));
  if (unsure > 0) said << (unsure == 1 ? ReviewList::tr("1 is less than %1% sure").arg(sure_from) : ReviewList::tr("%1 are less than %2% sure").arg(unsure).arg(sure_from));
  if (said.isEmpty()) return {};
  return replacing + unsure == 1 ? ReviewList::tr("%1: it arrives unticked.").arg(said.front()) : ReviewList::tr("%1: they arrive unticked.").arg(said.join(QStringLiteral(", ")));
}

void fill_review_row(QTreeWidgetItem* row, const ai::Proposal& p) {
  const QString kind = q(p.kind), where = q(p.where), why = q(p.reason), warning = q(ai::caution(p));
  const ChangeWords change = change_words(p);
  const QStringList cells{kind, where, change.was, change.becomes, p.confidence >= 0 ? QStringLiteral("%1%").arg(p.confidence) : QString(),
                          warning.isEmpty() ? why : QStringLiteral("⚠ ") + warning + (why.isEmpty() ? QString() : QStringLiteral(" · ") + why)};
  for (int c = 0; c < cells.size(); ++c) row->setText(c, cells[c]);
  row->setData(0, kRowConfidenceRole, p.confidence);
  row->setData(0, kRowIconRole, QString::fromLatin1(change_icon(kind)));
  row->setData(0, kRowFlagRole, flag_word(p));
  // It can't be accepted till the program has its type.
  row->setData(0, kRowStateRole, p.missing_type.empty() ? QString() : ReviewList::tr("type missing"));
  row->setData(0, kRowStateToneRole, static_cast<int>(Tone::Warning));
  // Its tooltip has all of it: the row is one line, whatever it proposes.
  QStringList tip{kind + QStringLiteral(" · ") + where};
  if (p.now.find('\n') != std::string::npos || p.proposed.find('\n') != std::string::npos) tip << q(p.proposed);
  if (!why.isEmpty()) tip << why;
  if (!warning.isEmpty()) tip << QStringLiteral("⚠ ") + warning;
  row->setToolTip(0, tip.join(QLatin1Char('\n')));
}

ReviewList::ReviewList(AiWork& work, Workspace& workspace, QWidget* parent) : QTreeWidget(parent), work_(work), workspace_(workspace) {
  setColumnCount(6);
  setHeaderLabels({tr("Proposal"), tr("Where"), tr("Now"), tr("Proposed"), tr("Confidence"), tr("Why")});
  setFrameShape(QFrame::NoFrame);
  look_ = new ReviewRows(this);
  look_->set_code_font(code_font(workspace.store()));
  connect(this, &QTreeWidget::itemChanged, this, [this](QTreeWidgetItem* row, int column) {
    if (filling_ || column != 0 || row->parent() == nullptr) return;
    // The queue has it at once, for Accept and Reject; the list is filled again once Qt is done
    // with the row, which filling it deletes.
    just_ticked_ = row;
    const QScopedValueRollback ticking(ticking_, true);
    work_.set_checked(run_of(row), item_of(row), row->checkState(0) == Qt::Checked);
  });
  connect(&work_, &AiWork::review_changed, this, [this] {
    if (ticking_) {
      QMetaObject::invokeMethod(this, &ReviewList::refresh, Qt::QueuedConnection);
    } else {
      refresh();
    }
  });
  // A group is named by its function once its program is read.
  connect(&workspace_, &Workspace::document_ready, this, &ReviewList::refresh);
  refresh();
}

void ReviewList::set_filter(const ReviewFilter& filter) {
  filter_ = filter;
  refresh();
}

QString ReviewList::run_of(const QTreeWidgetItem* row) { return row != nullptr && row->parent() != nullptr ? row->data(0, kRunRole).toString() : QString(); }

int ReviewList::item_of(const QTreeWidgetItem* row) { return row != nullptr && row->parent() != nullptr ? row->data(0, kIndexRole).toInt() : -1; }

std::pair<const ReviewRun*, const ReviewRun::Item*> ReviewList::of(const QTreeWidgetItem* row) const {
  const QString id = run_of(row);
  const int item = item_of(row);
  const auto run = std::ranges::find(work_.review(), id, &ReviewRun::id);
  if (item < 0 || run == work_.review().end() || item >= static_cast<int>(run->items.size())) return {nullptr, nullptr};
  return {&*run, &run->items[static_cast<std::size_t>(item)]};
}

std::vector<QTreeWidgetItem*> ReviewList::rows() const {
  std::vector<QTreeWidgetItem*> out;
  for (int g = 0; g < topLevelItemCount(); ++g) {
    for (int c = 0; c < topLevelItem(g)->childCount(); ++c) out.push_back(topLevelItem(g)->child(c));
  }
  return out;
}

int ReviewList::shown() const {
  return std::accumulate(work_.review().begin(), work_.review().end(), 0, [this](int n, const ReviewRun& run) {
    return n + static_cast<int>(std::ranges::count_if(run.items, [&](const ReviewRun::Item& i) { return filter_.shows(run, i); }));
  });
}

std::map<QString, std::vector<int>> ReviewList::ticked() const {
  std::map<QString, std::vector<int>> out;
  for (const ReviewRun& run : work_.review()) {
    for (std::size_t i = 0; i < run.items.size(); ++i) {
      if (run.items[i].proposal.checked && filter_.shows(run, run.items[i])) out[run.id].push_back(static_cast<int>(i));
    }
  }
  return out;
}

bool ReviewList::take_box_click(const QTreeWidgetItem* row) { return std::exchange(just_ticked_, nullptr) == row; }

void ReviewList::refresh() {
  const QScopedValueRollback filling(filling_, true);
  const std::vector<ReviewRun>& runs = work_.review();
  // The same rows as are listed, with other ticks: those alone change.
  std::vector<std::pair<QString, int>> now;
  std::map<std::pair<QString, int>, bool> ticks;
  QString words;
  for (const ReviewRun& run : runs) {
    for (std::size_t i = 0; i < run.items.size(); ++i) {
      if (!filter_.shows(run, run.items[i])) continue;
      const ai::Proposal& p = run.items[i].proposal;
      now.emplace_back(run.id, static_cast<int>(i));
      ticks[now.back()] = p.checked;
      words += q(p.where) + QLatin1Char('|') + q(p.now) + QLatin1Char('|') + q(p.proposed) + QLatin1Char('\n');
    }
  }
  for (const auto& d : workspace_.open_documents()) words += QLatin1Char('|') + d->path() + (d->loaded() ? QStringLiteral("+") + QString::number(d->content_generation()) : QString());
  if (!now.empty() && now == listed_ && words == listed_words_) {
    for (QTreeWidgetItem* row : rows()) row->setCheckState(0, ticks[{run_of(row), item_of(row)}] ? Qt::Checked : Qt::Unchecked);
    Q_EMIT refreshed();
    return;
  }
  listed_ = std::move(now);
  listed_words_ = words;
  // Where it's scrolled to, what's folded, and the row in front.
  const int scrolled = verticalScrollBar()->value();
  const std::vector<QTreeWidgetItem*> before = rows();
  const auto front = std::ranges::find(before, currentItem());
  const std::pair<QString, int> front_is{run_of(currentItem()), item_of(currentItem())};
  const auto front_at = static_cast<std::size_t>(front - before.begin());
  std::set<QString> folded;
  for (int g = 0; g < topLevelItemCount(); ++g) {
    if (!topLevelItem(g)->isExpanded()) folded.insert(topLevelItem(g)->data(0, kRunRole).toString());
  }
  clear();
  std::map<QString, QTreeWidgetItem*> groups;
  QTreeWidgetItem* current = nullptr;
  for (const ReviewRun& run : runs) {
    for (std::size_t i = 0; i < run.items.size(); ++i) {
      if (!filter_.shows(run, run.items[i])) continue;
      const Group of = group_of(workspace_, run, run.items[i]);
      QTreeWidgetItem*& group = groups[of.key];
      if (group == nullptr) {
        group = new QTreeWidgetItem(this, {of.name});
        group->setData(0, kRunRole, of.key);
        group->setData(0, kRowGroupRole, true);
        group->setData(0, kRowIconRole, of.mark);
        group->setFirstColumnSpanned(true);
        group->setToolTip(0, run.program);
      }
      auto* row = new QTreeWidgetItem(group);
      fill_review_row(row, run.items[i].proposal);
      row->setData(0, kRunRole, run.id);
      row->setData(0, kIndexRole, static_cast<int>(i));
      row->setFlags(row->flags() | Qt::ItemIsUserCheckable);
      row->setCheckState(0, run.items[i].proposal.checked ? Qt::Checked : Qt::Unchecked);
      if (front_is == std::pair{run.id, static_cast<int>(i)}) current = row;
    }
  }
  for (auto& [key, group] : groups) group->setExpanded(!folded.contains(key));
  // Decided, its row is gone: what took its place is next.
  if (current == nullptr && front != before.end()) {
    if (const std::vector<QTreeWidgetItem*> after = rows(); !after.empty()) current = after[std::min(front_at, after.size() - 1)];
  }
  if (current != nullptr) setCurrentItem(current);
  verticalScrollBar()->setValue(scrolled);
  if (current != nullptr) scrollToItem(current);  // only as far as shows it
  for (auto& [key, group] : groups) {
    if (folded.contains(key)) group->setExpanded(false);  // showing the row opened it
  }
  Q_EMIT refreshed();
}

}  // namespace geryon::ui
