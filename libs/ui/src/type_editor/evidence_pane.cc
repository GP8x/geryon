// A type editor's evidence pane.

#include "type_editor/evidence_pane.hh"

#include <QComboBox>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QPushButton>
#include <QSortFilterProxyModel>
#include <QStandardItemModel>
#include <QTabWidget>
#include <QTableView>
#include <QTableWidget>
#include <QToolButton>
#include <QVBoxLayout>

#include "geryon/ui/icons.hh"
#include "geryon/ui/shell_style.hh"
#include "geryon/ui/theme_manager.hh"
#include "type_editor/editor_tools.hh"

namespace geryon::ui {

namespace {

constexpr int kAccessRole = Qt::UserRole + 1;  ///< the access's index in what's shown
constexpr int kSortRole = Qt::UserRole + 2;

QString number(std::int64_t n, bool hex) { return hex ? QStringLiteral("0x%1").arg(n, 0, 16) : QString::number(n); }

QColor theme_color(std::string_view token, const QColor& fallback) {
  auto* themes = ThemeManager::instance();
  return themes != nullptr ? themes->color(token) : fallback;
}

QString kind_text(edit::TypeAccess::Kind k) {
  switch (k) {
    case edit::TypeAccess::Kind::Read: return EvidencePane::tr("Read");
    case edit::TypeAccess::Kind::Write: return EvidencePane::tr("Write");
    case edit::TypeAccess::Kind::Reference: return EvidencePane::tr("Address");
    case edit::TypeAccess::Kind::Compare: return EvidencePane::tr("Compared");
    case edit::TypeAccess::Kind::Assign: return EvidencePane::tr("Assigned");
    case edit::TypeAccess::Kind::Case: return EvidencePane::tr("Case");
  }
  return {};
}

/// What a conflict is, in words.
QString conflict_text(const edit::AccessVerdict& v) {
  QStringList why;
  if (v.straddles) why << EvidencePane::tr("crosses a member's end");
  if (v.past_end) why << EvidencePane::tr("goes past the end of the type");
  if (v.kind_differs) why << EvidencePane::tr("isn't the kind of value the member is (integer, float or pointer)");
  if (v.no_member) why << EvidencePane::tr("no member is its size");
  return why.join(QStringLiteral("; "));
}

QStandardItem* cell(const QString& text, const QVariant& sort = {}) {
  auto* item = new QStandardItem(text);
  item->setEditable(false);
  item->setData(sort.isValid() ? sort : QVariant(text), kSortRole);
  return item;
}

}  // namespace

EvidencePane::EvidencePane(bool enum_mode, QWidget* parent) : QWidget(parent), enum_(enum_mode) {
  setObjectName(QStringLiteral("EvidencePane"));
  auto* layout = new QVBoxLayout(this);
  layout->setContentsMargins(0, metrics::bar_margin, 0, 0);
  layout->setSpacing(metrics::bar_margin);
  auto* head = new QHBoxLayout;
  head->setContentsMargins(metrics::bar_margin, 0, metrics::bar_margin, 0);
  head->setSpacing(metrics::bar_spacing);
  status_ = new CutLabel(this);
  status_->setObjectName(QStringLiteral("EvidenceStatus"));
  head->addWidget(status_, 1);
  programs_ = new QComboBox(this);
  programs_->setObjectName(QStringLiteral("EvidencePrograms"));
  programs_->setToolTip(tr("The program the evidence is taken from: an open one holding this archive's type"));
  programs_->setMinimumWidth(60);
  programs_->hide();
  head->addWidget(programs_);
  more_ = new QPushButton(tr("More"), this);
  more_->setObjectName(QStringLiteral("EvidenceMore"));
  more_->setToolTip(tr("Search the next functions past the number data_types.evidence.functions gives"));
  more_->hide();
  head->addWidget(more_);
  take_all_ = new QPushButton(icon("list-plus"), enum_ ? tr("Add All Values") : tr("Add All"), this);
  take_all_->setObjectName(QStringLiteral("EvidenceTakeAll"));
  take_all_->setToolTip(enum_ ? tr("Add every value seen that the enum doesn't have") : tr("Stage every suggested field that doesn't overlap another"));
  take_all_->setEnabled(false);
  head->addWidget(take_all_);
  // Ask AI: what's found to the model, its proposals to review.
  ask_ai_ = new QPushButton(icon("sparkles"), tr("Ask AI"), this);
  ask_ai_->setObjectName(QStringLiteral("EvidenceAskAi"));
  ask_ai_->setToolTip(enum_ ? tr("Ask the AI for names of the values the code uses, from what's found: its proposals go to review")
                            : tr("Ask the AI for names, types and comments of the members, from what's found: its proposals go to review"));
  head->addWidget(ask_ai_);
  layout->addLayout(head);

  tabs_ = new QTabWidget(this);
  tabs_->setObjectName(QStringLiteral("EvidenceTabs"));
  tabs_->setDocumentMode(true);
  accesses_ = new QStandardItemModel(this);
  sorted_ = new QSortFilterProxyModel(this);
  sorted_->setSourceModel(accesses_);
  sorted_->setSortRole(kSortRole);
  access_view_ = new QTableView(this);
  access_view_->setObjectName(QStringLiteral("EvidenceAccesses"));
  access_view_->setModel(sorted_);
  access_view_->setSortingEnabled(true);
  access_view_->setSelectionBehavior(QAbstractItemView::SelectRows);
  access_view_->setEditTriggers(QAbstractItemView::NoEditTriggers);
  access_view_->verticalHeader()->hide();
  access_view_->verticalHeader()->setDefaultSectionSize(access_view_->fontMetrics().height() + 6);
  access_view_->horizontalHeader()->setStretchLastSection(true);
  access_view_->setShowGrid(false);
  access_view_->setAlternatingRowColors(true);
  tabs_->addTab(access_view_, enum_ ? tr("Uses") : tr("Accesses"));
  suggestions_ = new QTableWidget(this);
  suggestions_->setObjectName(QStringLiteral("EvidenceSuggestions"));
  suggestions_->setSelectionBehavior(QAbstractItemView::SelectRows);
  suggestions_->setEditTriggers(QAbstractItemView::NoEditTriggers);
  suggestions_->verticalHeader()->hide();
  suggestions_->horizontalHeader()->setStretchLastSection(true);
  suggestions_->setShowGrid(false);
  tabs_->addTab(suggestions_, icon("lightbulb", "ui.icon", "ui.icon"), enum_ ? tr("New Values") : tr("Suggestions"));
  auto* values = new QWidget(this);
  auto* values_layout = new QVBoxLayout(values);
  values_layout->setContentsMargins(0, 0, 0, 0);
  auto* values_head = new QHBoxLayout;
  values_note_ = new CutLabel(values);
  values_head->addWidget(values_note_, 1);
  auto* pick = new QPushButton(tr("Instances…"), values);
  pick->setObjectName(QStringLiteral("EvidenceInstances"));
  pick->setToolTip(tr("Choose the instances shown, a column each"));
  values_head->addWidget(pick);
  values_layout->addLayout(values_head);
  values_ = new QTableWidget(values);
  values_->setObjectName(QStringLiteral("EvidenceValues"));
  values_->setEditTriggers(QAbstractItemView::NoEditTriggers);
  values_->setShowGrid(false);
  values_layout->addWidget(values_, 1);
  tabs_->addTab(values, tr("Values"));
  layout->addWidget(tabs_, 1);

  connect(access_view_, &QTableView::doubleClicked, this, [this](const QModelIndex& at) {
    const int i = sorted_->mapToSource(at).siblingAtColumn(0).data(kAccessRole).toInt();
    if (at.isValid()) Q_EMIT open_access(i);
  });
  connect(suggestions_, &QTableWidget::cellDoubleClicked, this, [this](int row, int) {
    if (row >= 0) Q_EMIT take_suggestion(suggestions_->item(row, 0)->data(kAccessRole).toInt());
  });
  connect(take_all_, &QPushButton::clicked, this, &EvidencePane::take_all);
  connect(ask_ai_, &QPushButton::clicked, this, &EvidencePane::ask_ai);
  connect(more_, &QPushButton::clicked, this, &EvidencePane::more_wanted);
  connect(programs_, &QComboBox::activated, this, &EvidencePane::program_chosen);
  connect(pick, &QPushButton::clicked, this, &EvidencePane::instances_wanted);
  connect(tabs_, &QTabWidget::currentChanged, this, [this](int at) {
    if (at == 2) Q_EMIT values_wanted();
  });
}

bool EvidencePane::values_shown() const { return isVisible() && tabs_->currentIndex() == 2; }

int EvidencePane::current_access() const {
  const QModelIndex at = access_view_->currentIndex();
  return at.isValid() ? sorted_->mapToSource(at).siblingAtColumn(0).data(kAccessRole).toInt() : -1;
}

void EvidencePane::set_programs(const QStringList& names, int current) {
  programs_->clear();
  programs_->addItems(names);
  programs_->setCurrentIndex(current);
  programs_->setVisible(!names.isEmpty());
}

void EvidencePane::set_ai_available(bool on) { ask_ai_->setVisible(on); }

void EvidencePane::show_evidence(Shown shown) {
  shown_ = std::move(shown);
  status_->setText(shown_.status);
  status_->setToolTip(shown_.status);
  more_->setVisible(shown_.more);
  // Once the search has settled: what's sent is what's found.
  ask_ai_->setEnabled(!shown_.running);
  fill_accesses();
  fill_suggestions();
}

void EvidencePane::set_filter(std::vector<std::pair<std::int64_t, std::int64_t>> ranges, std::set<int> members) {
  ranges_ = std::move(ranges);
  members_ = std::move(members);
  fill_accesses();
}

void EvidencePane::fill_accesses() {
  // The current row kept, by the access it is.
  const int was = current_access();
  accesses_->clear();
  const QStringList heads = enum_ ? QStringList{tr("Value"), tr("Name"), tr("Use"), tr("Function"), tr("Line"), tr("C")}
                                  : QStringList{tr("Offset"), tr("Member"), tr("Access"), tr("Size"), tr("As"), tr("Function"), tr("Line"), tr("C")};
  accesses_->setHorizontalHeaderLabels(heads);
  const QColor warning = theme_color("types.conflict", QColor());
  const QColor muted = theme_color("ui.placeholder_text", palette().color(QPalette::PlaceholderText));
  for (std::size_t i = 0; i < shown_.accesses.size(); ++i) {
    const edit::TypeAccess& a = shown_.accesses[i];
    if (!enum_ && (!ranges_.empty() || !members_.empty())) {
      bool in = false;
      for (const auto& [from, to] : ranges_) in = in || (a.offset >= from && a.offset < to);
      in = in || (a.member >= 0 && members_.contains(a.member));
      if (!in) continue;
    }
    const edit::AccessVerdict v = i < shown_.reading.verdicts.size() ? shown_.reading.verdicts[i] : edit::AccessVerdict{};
    const QString function = shown_.function_name ? shown_.function_name(a.function) : QString::number(a.function.offset, 16);
    QList<QStandardItem*> row;
    if (enum_) {
      row << cell(number(a.value, shown_.hex), QVariant::fromValue<qlonglong>(a.value));
      row << cell(shown_.value_name ? shown_.value_name(a.value) : QString());
      row << cell(kind_text(a.kind));
    } else {
      row << cell(number(a.offset, shown_.hex), QVariant::fromValue<qlonglong>(a.offset));
      row << cell(i < shown_.member.size() ? shown_.member[i] : QString());
      row << cell(kind_text(a.kind));
      row << cell(a.size > 0 ? QString::number(a.size) : QString(), a.size);
      row << cell(a.type && shown_.type_name ? shown_.type_name(*a.type) : QString());
    }
    QString where = function;
    if (a.depth > 0) where += tr(" (passed %n call(s) down)", nullptr, a.depth);
    row << cell(where);
    row << cell(a.line >= 0 ? QString::number(a.line + 1) : QString(), a.line);
    row << cell(QString::fromStdString(a.text));
    row.front()->setData(static_cast<int>(i), kAccessRole);
    QStringList tip;
    if (v.conflicts()) {
      row.front()->setIcon(icon("triangle-alert", "types.conflict"));
      for (QStandardItem* c : row) c->setForeground(warning);
      tip << tr("Conflicts with the layout: %1").arg(conflict_text(v));
    }
    const int origin = i < shown_.origin.size() ? shown_.origin[i] : 1;
    if ((origin & 2) != 0) tip << tr("Auto Create Structure made a field from this");
    if (a.depth > 0) tip << tr("Found in a function the pointer is passed to, whose parameter isn't typed");
    if (!a.via.empty()) tip << tr("Through %1").arg(QString::fromStdString(a.via));
    if (a.from_tokens) {
      tip << tr("A member the decompiler printed");
    }
    if (!tip.isEmpty()) {
      for (QStandardItem* c : row) c->setToolTip(tip.join(QStringLiteral("\n")));
    }
    if (a.depth > 0) row[row.size() - 3]->setForeground(muted);
    accesses_->appendRow(row);
  }
  access_view_->resizeColumnsToContents();
  if (was >= 0) {
    for (int r = 0; r < sorted_->rowCount(); ++r) {
      if (sorted_->index(r, 0).data(kAccessRole).toInt() == was) access_view_->setCurrentIndex(sorted_->index(r, 0));
    }
  }
}

void EvidencePane::fill_suggestions() {
  suggestions_->clear();
  if (enum_) {
    suggestions_->setColumnCount(3);
    suggestions_->setHorizontalHeaderLabels({tr("Value"), tr("Uses"), tr("Functions")});
    suggestions_->setRowCount(static_cast<int>(shown_.reading.enum_values.size()));
    for (int r = 0; r < suggestions_->rowCount(); ++r) {
      const edit::EnumSuggestion& s = shown_.reading.enum_values[static_cast<std::size_t>(r)];
      auto* first = new QTableWidgetItem(icon("lightbulb"), number(s.value, shown_.hex));
      first->setData(kAccessRole, r);
      first->setToolTip(tr("Seen in the code, not a value of the enum: double-click to add it"));
      suggestions_->setItem(r, 0, first);
      suggestions_->setItem(r, 1, new QTableWidgetItem(QString::number(s.uses)));
      suggestions_->setItem(r, 2, new QTableWidgetItem(QString::number(s.functions.size())));
    }
    take_all_->setEnabled(!shown_.reading.enum_values.empty());
  } else {
    suggestions_->setColumnCount(6);
    suggestions_->setHorizontalHeaderLabels({tr("Offset"), tr("Type"), tr("Length"), tr("Reads"), tr("Writes"), tr("Also seen")});
    suggestions_->setRowCount(static_cast<int>(shown_.reading.suggestions.size()));
    for (int r = 0; r < suggestions_->rowCount(); ++r) {
      const edit::EvidenceSuggestion& s = shown_.reading.suggestions[static_cast<std::size_t>(r)];
      auto* first = new QTableWidgetItem(icon("lightbulb"), number(s.offset, shown_.hex));
      first->setData(kAccessRole, r);
      first->setToolTip(tr("Read or written in %n function(s): double-click to stage it", nullptr, static_cast<int>(s.functions.size())));
      suggestions_->setItem(r, 0, first);
      suggestions_->setItem(r, 1, new QTableWidgetItem(shown_.type_name ? shown_.type_name(s.type) : QString()));
      suggestions_->setItem(r, 2, new QTableWidgetItem(QString::number(s.length)));
      suggestions_->setItem(r, 3, new QTableWidgetItem(QString::number(s.reads)));
      suggestions_->setItem(r, 4, new QTableWidgetItem(QString::number(s.writes)));
      QStringList others;
      for (std::size_t k = 0; k < s.shapes.size(); ++k) {
        if (shown_.type_name) others << QStringLiteral("%1 ×%2").arg(shown_.type_name(s.shapes[k].type)).arg(s.shapes[k].count);
      }
      suggestions_->setItem(r, 5, new QTableWidgetItem(others.join(QStringLiteral(", "))));
    }
    take_all_->setEnabled(!shown_.reading.suggestions.empty());
  }
  suggestions_->resizeColumnsToContents();
  const int n = suggestions_->rowCount();
  tabs_->setTabText(1, (enum_ ? tr("New Values") : tr("Suggestions")) + (n > 0 ? QStringLiteral(" (%1)").arg(n) : QString()));
}

void EvidencePane::show_values(Values values) {
  values_->clear();
  values_note_->setText(values.note);
  values_note_->setToolTip(values.note);
  values_->setColumnCount(static_cast<int>(values.instances.size()));
  values_->setRowCount(static_cast<int>(values.members.size()));
  values_->setHorizontalHeaderLabels(values.instances);
  values_->setVerticalHeaderLabels(values.members);
  for (std::size_t m = 0; m < values.cells.size(); ++m) {
    for (std::size_t i = 0; i < values.cells[m].size(); ++i) {
      values_->setItem(static_cast<int>(m), static_cast<int>(i), new QTableWidgetItem(values.cells[m][i]));
    }
  }
  values_->resizeColumnsToContents();
}

}  // namespace geryon::ui
