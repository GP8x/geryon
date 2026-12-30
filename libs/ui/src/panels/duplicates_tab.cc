// The Duplicates view.

#include "geryon/ui/duplicates_tab.hh"

#include <QCheckBox>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QPushButton>
#include <QSplitter>
#include <QTreeWidget>
#include <QVBoxLayout>

#include "geryon/changeset/value.hh"
#include "geryon/edit/editor.hh"
#include "geryon/program/data_types.hh"
#include "geryon/settings/store.hh"
#include "geryon/ui/archive_document.hh"
#include "geryon/ui/icons.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/shell_style.hh"
#include "geryon/ui/type_compare.hh"
#include "geryon/ui_core/ui_settings.hh"

namespace geryon::ui {

namespace {

constexpr int kGroupRole = Qt::UserRole + 1;
constexpr int kTypeRole = Qt::UserRole + 2;

QString qs(const std::string& s) { return QString::fromStdString(s); }

changeset::Item item(std::string op, changeset::Value::Object fields) {
  changeset::Item out;
  out.op = std::move(op);
  out.fields = std::move(fields);
  return out;
}

}  // namespace

DuplicatesTab::DuplicatesTab(TypeEditorTab::Target target, std::string category, settings::Store& store, const QFont& code_font, QWidget* parent)
    : EditorTab(parent), target_(std::move(target)), category_(std::move(category)), store_(store) {
  setObjectName(QStringLiteral("DuplicatesTab"));
  auto* layout = new QVBoxLayout(this);
  set_bar_metrics(layout);
  auto* head = new QHBoxLayout;
  head->setSpacing(metrics::bar_spacing);
  across_ = new QCheckBox(tr("Same name in other categories"), this);
  across_->setObjectName(QStringLiteral("DuplicatesAcross"));
  across_->setChecked(store_.get(keys::duplicates_across_categories));
  across_->setToolTip(tr("Also list types of one name in different categories as copies of each other"));
  head->addWidget(across_);
  fill_ = new QCheckBox(tr("Take names and comments from the others"), this);
  fill_->setObjectName(QStringLiteral("DuplicatesFill"));
  fill_->setChecked(store_.get(keys::duplicates_fill_names));
  fill_->setToolTip(tr("Before a merge, the type kept takes the others' member names and comments where it has defaults or none"));
  head->addWidget(fill_);
  plain_ = new QCheckBox(tr("Kept copy takes the plain name"), this);
  plain_->setObjectName(QStringLiteral("DuplicatesPlainName"));
  plain_->setChecked(store_.get(keys::duplicates_plain_name));
  plain_->setToolTip(tr("A .conflict copy kept takes the name without the suffix when the type of that name is merged into it"));
  head->addWidget(plain_);
  head->addStretch(1);
  keep_ = new QPushButton(icon("merge"), tr("Keep This One"), this);
  keep_->setObjectName(QStringLiteral("DuplicatesKeep"));
  keep_->setToolTip(tr("Merge the group's other types into the one chosen: their uses take it, and they go"));
  head->addWidget(keep_);
  all_ = new QPushButton(tr("Merge all equivalent"), this);
  all_->setObjectName(QStringLiteral("DuplicatesMergeAll"));
  all_->setToolTip(tr("Merge every group whose copies are all equivalent into its first, as one step"));
  head->addWidget(all_);
  layout->addLayout(head);
  auto* split = new QSplitter(Qt::Horizontal, this);
  tree_ = new QTreeWidget(split);
  tree_->setObjectName(QStringLiteral("DuplicatesTree"));
  tree_->setHeaderLabels({tr("Type"), tr("Copies")});
  tree_->header()->setStretchLastSection(false);
  tree_->header()->setSectionResizeMode(0, QHeaderView::Stretch);
  compare_ = new TypeCompareView(code_font, split);
  split->addWidget(tree_);
  split->addWidget(compare_);
  split->setStretchFactor(0, 1);
  split->setStretchFactor(1, 2);
  layout->addWidget(split, 1);
  status_ = new QLabel(this);
  status_->setObjectName(QStringLiteral("DuplicatesStatus"));
  layout->addWidget(status_);
  connect(across_, &QCheckBox::toggled, this, [this](bool on) {
    (void)store_.set(keys::duplicates_across_categories.name, settings::Value(on), settings::Scope::User);
    refresh();
  });
  connect(fill_, &QCheckBox::toggled, this, [this](bool on) { (void)store_.set(keys::duplicates_fill_names.name, settings::Value(on), settings::Scope::User); });
  connect(plain_, &QCheckBox::toggled, this, [this](bool on) { (void)store_.set(keys::duplicates_plain_name.name, settings::Value(on), settings::Scope::User); });
  connect(keep_, &QPushButton::clicked, this, &DuplicatesTab::keep_current);
  connect(all_, &QPushButton::clicked, this, &DuplicatesTab::merge_all_equivalent);
  connect(tree_, &QTreeWidget::currentItemChanged, this, [this] { show_current(); });
  if (target_.program != nullptr) {
    connect(target_.program.get(), &ProgramDocument::edited, this, [this](ProgramDocument::Touched touched) {
      if (touched.types) refresh();
    });
  }
  if (target_.archive != nullptr) connect(target_.archive, &ArchiveDocument::changed, this, &DuplicatesTab::refresh);
  refresh();
}

QString DuplicatesTab::title() const { return tr("Duplicates in %1").arg(target_.name()); }
QString DuplicatesTab::short_title() const { return target_.name(); }
QString DuplicatesTab::kind_word() const { return tr("duplicates"); }

QString DuplicatesTab::tip() const { return tr("Types with copies under %1 in %2").arg(qs(category_), target_.name()); }

void DuplicatesTab::refresh() {
  edit::Editor* e = target_.editor();
  groups_.clear();
  tree_->clear();
  if (e == nullptr) {
    status_->setText(tr("It's closed."));
    return;
  }
  auto found = edit::find_duplicates(*e, category_, across_->isChecked());
  if (!found) {
    status_->setText(qs(found.error().message));
    return;
  }
  groups_ = std::move(*found);
  const program::DataTypeManager& types = e->types();
  int equivalent = 0;
  for (std::size_t g = 0; g < groups_.size(); ++g) {
    const edit::DuplicateGroup& group = groups_[g];
    auto* top = new QTreeWidgetItem(tree_);
    top->setText(0, qs(group.name));
    top->setText(1, group.all_equivalent() ? tr("%1, equivalent").arg(group.types.size()) : tr("%1, differing").arg(group.types.size()));
    top->setData(0, kGroupRole, static_cast<int>(g));
    top->setData(0, kTypeRole, -1);
    equivalent += group.all_equivalent() ? 1 : 0;
    for (std::size_t t = 0; t < group.types.size(); ++t) {
      auto* child = new QTreeWidgetItem(top);
      child->setText(0, qs(types.path(group.types[t])));
      child->setText(1, t == 0 ? tr("first") : group.equivalent[t] ? tr("equivalent") : tr("differs"));
      child->setData(0, kGroupRole, static_cast<int>(g));
      child->setData(0, kTypeRole, static_cast<int>(t));
    }
  }
  tree_->expandAll();
  all_->setEnabled(equivalent > 0);
  status_->setText(groups_.empty() ? tr("No type here has copies.") : tr("%n type(s) with copies, %1 of them equivalent throughout", nullptr, static_cast<int>(groups_.size())).arg(equivalent));
  show_current();
}

void DuplicatesTab::choose(std::size_t group, std::size_t type) {
  if (group >= static_cast<std::size_t>(tree_->topLevelItemCount())) return;
  QTreeWidgetItem* top = tree_->topLevelItem(static_cast<int>(group));
  if (type < static_cast<std::size_t>(top->childCount())) tree_->setCurrentItem(top->child(static_cast<int>(type)));
}

void DuplicatesTab::show_current() {
  QTreeWidgetItem* at = tree_->currentItem();
  edit::Editor* e = target_.editor();
  keep_->setEnabled(at != nullptr && at->data(0, kTypeRole).toInt() >= 0);
  if (at == nullptr || e == nullptr) {
    compare_->clear(target_.name(), target_.name());
    return;
  }
  const edit::DuplicateGroup& group = groups_[static_cast<std::size_t>(at->data(0, kGroupRole).toInt())];
  const int t = at->data(0, kTypeRole).toInt();
  // The first beside the one chosen (beside the second, for the group's own row).
  const std::size_t right = t > 0 ? static_cast<std::size_t>(t) : std::min<std::size_t>(1, group.types.size() - 1);
  TypeCompareView::Side l{target_.name(), &e->types(), group.types.front(), {}};
  TypeCompareView::Side r{target_.name(), &e->types(), group.types[right], {}};
  compare_->set_types(l, r);
}

Result<std::vector<changeset::Item>> DuplicatesTab::merge_items(const edit::DuplicateGroup& group, std::size_t kept) {
  edit::Editor* e = target_.editor();
  if (e == nullptr) return fail(Errc::NotFound, "it's closed");
  const program::DataTypeManager& types = e->types();
  std::vector<std::int64_t> others;
  for (std::size_t i = 0; i < group.types.size(); ++i) {
    if (i != kept) others.push_back(group.types[i]);
  }
  const std::string path = types.path(group.types[kept]);
  std::vector<changeset::Item> items;
  if (fill_->isChecked()) {
    auto take = edit::names_to_take(*e, group.types[kept], others);
    if (!take) return std::unexpected(take.error());
    for (const edit::MemberText& m : *take) {
      changeset::Value::Object fields{{"type", changeset::Value::text(path)}, {"ordinal", changeset::Value::integer(m.ordinal)}};
      if (m.name) fields.emplace_back("name", changeset::Value::text(*m.name));
      if (m.comment) fields.emplace_back("comment", changeset::Value::text(*m.comment));
      items.push_back(item("type_member_edit", std::move(fields)));
    }
  }
  // DataTypeManager.replaceDataType: each other's uses take the one kept, and it goes.
  for (const std::int64_t other : others) items.push_back(item("type_replace", {{"type", changeset::Value::text(types.path(other))}, {"with", changeset::Value::text(path)}}));
  // A .conflict copy kept takes the plain name the merge frees.
  if (plain_->isChecked()) {
    if (auto name = edit::plain_name_after_merge(types, group.types[kept], others)) items.push_back(item("type_rename", {{"type", changeset::Value::text(path)}, {"name", changeset::Value::text(*name)}}));
  }
  return items;
}

Result<void> DuplicatesTab::apply(const std::string& label, std::vector<changeset::Item> items) {
  if (const QString why = target_.read_only_reason(); !why.isEmpty()) return fail(Errc::PermissionDenied, why.toStdString());
  changeset::ChangeSet changes;
  changes.label = label;
  changes.origin = "duplicates";
  changes.items = std::move(items);
  return target_.apply(changes, {});
}

void DuplicatesTab::keep_current() {
  QTreeWidgetItem* at = tree_->currentItem();
  if (at == nullptr || at->data(0, kTypeRole).toInt() < 0) return;
  const std::size_t g = static_cast<std::size_t>(at->data(0, kGroupRole).toInt());
  const std::size_t kept = static_cast<std::size_t>(at->data(0, kTypeRole).toInt());
  const edit::DuplicateGroup group = groups_[g];
  auto items = merge_items(group, kept);
  Result<void> done = items ? apply("Merge Duplicates of " + group.name, std::move(*items)) : Result<void>(std::unexpected(items.error()));
  if (!done) {
    status_->setText(qs(done.error().message));
    return;
  }
  refresh();
  Q_EMIT message(tr("Merged the copies of %1").arg(qs(group.name)));
}

void DuplicatesTab::merge_all_equivalent() {
  std::vector<changeset::Item> items;
  int merged = 0;
  for (const edit::DuplicateGroup& group : groups_) {
    if (!group.all_equivalent()) continue;
    auto more = merge_items(group, 0);
    if (!more) {
      status_->setText(qs(more.error().message));
      return;
    }
    items.insert(items.end(), more->begin(), more->end());
    ++merged;
  }
  if (items.empty()) return;
  if (auto done = apply("Merge Equivalent Duplicates", std::move(items)); !done) {
    status_->setText(qs(done.error().message));
    return;
  }
  refresh();
  Q_EMIT message(tr("Merged %n group(s) of equivalent copies", nullptr, merged));
}

}  // namespace geryon::ui
