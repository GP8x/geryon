// The bar offering a field's rename in its type's copies.

#include "geryon/ui/copies_bar.hh"

#include <QHBoxLayout>
#include <QLabel>
#include <QListWidget>
#include <QPushButton>
#include <QVBoxLayout>

#include "geryon/changeset/changeset.hh"
#include "geryon/changeset/value.hh"
#include "geryon/edit/duplicates.hh"
#include "geryon/edit/editor.hh"
#include "geryon/program/data_types.hh"
#include "geryon/ui/shell_style.hh"

namespace geryon::ui {

CopiesBar::CopiesBar(QWidget* parent) : QFrame(parent) {
  setObjectName(QStringLiteral("CopiesBar"));
  setFrameShape(QFrame::StyledPanel);
  auto* layout = new QVBoxLayout(this);
  set_bar_metrics(layout);
  auto* head = new QHBoxLayout;
  text_ = new QLabel(this);
  text_->setWordWrap(true);
  head->addWidget(text_, 1);
  rename_ = new QPushButton(tr("Rename there"), this);
  rename_->setObjectName(QStringLiteral("CopiesBarRename"));
  rename_->setToolTip(tr("Rename the field in each copy ticked, a step of undo in each"));
  head->addWidget(rename_);
  auto* dismiss = new QPushButton(tr("Dismiss"), this);
  dismiss->setObjectName(QStringLiteral("CopiesBarDismiss"));
  head->addWidget(dismiss);
  layout->addLayout(head);
  list_ = new QListWidget(this);
  list_->setObjectName(QStringLiteral("CopiesBarList"));
  list_->setMaximumHeight(110);
  layout->addWidget(list_);
  connect(rename_, &QPushButton::clicked, this, &CopiesBar::rename_ticked);
  connect(dismiss, &QPushButton::clicked, this, [this] {
    copies_.clear();
    hide();
  });
  connect(list_, &QListWidget::itemChanged, this, [this](QListWidgetItem* item) {
    const int i = list_->row(item);
    if (i >= 0 && i < static_cast<int>(copies_.size())) copies_[static_cast<std::size_t>(i)].ticked = item->checkState() == Qt::Checked;
  });
  hide();
}

std::vector<CopiesBar::Copy> CopiesBar::find(const TypeEditorTab::Target& where, std::int64_t type, const std::vector<TypeEditorTab::FieldRename>& renames,
                                             const std::vector<TypeEditorTab::Target>& open) {
  std::vector<Copy> out;
  edit::Editor* e = where.editor();
  if (e == nullptr || renames.empty()) return out;
  const program::DataTypeRecord* me = e->types().find(type);
  if (me == nullptr || me->kind != program::TypeKind::Composite) return out;
  // The copies: (target, id).
  std::vector<std::pair<TypeEditorTab::Target, std::int64_t>> copies;
  for (const std::int64_t id : edit::conflict_copies(e->types(), type)) copies.emplace_back(where, id);
  for (const TypeEditorTab::Target& t : open) {
    if (t.same(where) || t.editor() == nullptr) continue;
    if (auto id = edit::same_type_in(t.editor()->types(), me->universal_id, me->kind)) copies.emplace_back(t, *id);
  }
  for (const auto& [target, id] : copies) {
    const program::DataTypeManager& types = target.editor()->types();
    const program::DataTypeRecord* copy = types.find(id);
    if (copy == nullptr || copy->kind != program::TypeKind::Composite) continue;
    const QString blocked = target.read_only_reason();
    for (const TypeEditorTab::FieldRename& r : renames) {
      const program::TypeComponent* field = nullptr;
      for (const program::TypeComponent& c : copy->components) {
        if (copy->is_union ? c.ordinal == r.ordinal : c.offset == r.offset) field = &c;
      }
      if (field == nullptr || field->type == 0) continue;
      const QString now = QString::fromStdString(field->name.value_or(std::string()));
      if (now == r.to) continue;
      Copy c;
      c.target = target;
      c.type = types.path(id);
      c.ordinal = field->ordinal;
      c.where = target.name();
      c.now = now;
      c.from = r.from;
      c.to = r.to;
      c.blocked = blocked;
      c.ticked = blocked.isEmpty() && now == r.from;
      out.push_back(std::move(c));
    }
  }
  return out;
}

void CopiesBar::offer(std::vector<Copy> copies) {
  copies_ = std::move(copies);
  list_->clear();
  if (copies_.empty()) {
    hide();
    return;
  }
  const QSignalBlocker quiet(list_);
  bool one_rename = true;
  for (const Copy& c : copies_) {
    one_rename = one_rename && c.from == copies_.front().from && c.to == copies_.front().to;
    QString text = tr("%1 in %2: field %3 (now %4)")
                       .arg(QString::fromStdString(c.type), c.where, c.to, c.now.isEmpty() ? tr("unnamed") : c.now);
    if (!c.blocked.isEmpty()) text += tr(" — %1").arg(c.blocked);
    auto* item = new QListWidgetItem(text, list_);
    if (c.blocked.isEmpty()) {
      item->setFlags(item->flags() | Qt::ItemIsUserCheckable);
      item->setCheckState(c.ticked ? Qt::Checked : Qt::Unchecked);
    } else {
      item->setFlags(item->flags() & ~Qt::ItemIsEnabled);
    }
  }
  const Copy& first = copies_.front();
  if (one_rename) {
    text_->setText(tr("%1 renamed %2: the type has %n copy (copies) with a field there. Rename it there too?", nullptr, static_cast<int>(copies_.size()))
                       .arg(first.from.isEmpty() ? tr("A field") : first.from, first.to));
  } else {
    text_->setText(tr("Fields renamed: the type has copies with fields there. Rename them there too?"));
  }
  show();
}

void CopiesBar::tick(int index, bool on) {
  if (index < 0 || index >= list_->count() || (list_->item(index)->flags() & Qt::ItemIsUserCheckable) == 0) return;
  list_->item(index)->setCheckState(on ? Qt::Checked : Qt::Unchecked);
}

QString CopiesBar::rename(const std::vector<Copy>& copies) {
  // A step in each copy, its ticked fields together.
  std::vector<std::vector<const Copy*>> steps;
  for (const Copy& c : copies) {
    if (!c.ticked || !c.blocked.isEmpty()) continue;
    auto same = std::ranges::find_if(steps, [&](const auto& s) { return s.front()->target.same(c.target) && s.front()->type == c.type; });
    if (same == steps.end()) {
      steps.push_back({&c});
    } else {
      same->push_back(&c);
    }
  }
  int done = 0;
  QStringList failed;
  for (const auto& step : steps) {
    changeset::ChangeSet changes;
    changes.label = step.size() == 1 ? "Rename Field in a Copy" : "Rename Fields in a Copy";
    changes.origin = "rename in copies";
    for (const Copy* c : step) {
      changeset::Item item;
      item.op = "type_member_edit";
      item.fields = {{"type", changeset::Value::text(c->type)}, {"ordinal", changeset::Value::integer(c->ordinal)}, {"name", changeset::Value::text(c->to.toStdString())}};
      changes.items.push_back(std::move(item));
    }
    const Copy& c = *step.front();
    if (auto r = c.target.apply(changes, {}); r) {
      ++done;
    } else {
      failed << QStringLiteral("%1 in %2: %3").arg(QString::fromStdString(c.type), c.where, QString::fromStdString(r.error().message));
    }
  }
  if (!failed.isEmpty()) return tr("Renamed in %n copy (copies); not in %1", nullptr, done).arg(failed.join(QStringLiteral("; ")));
  return tr("Renamed in %n copy (copies)", nullptr, done);
}

void CopiesBar::rename_ticked() {
  const QString said = rename(copies_);
  copies_.clear();
  hide();
  Q_EMIT message(said);
}

}  // namespace geryon::ui
