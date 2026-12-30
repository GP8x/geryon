#include "offset_table_dialog.hh"

#include <QCheckBox>
#include <QComboBox>
#include <QFormLayout>
#include <QHeaderView>
#include <QLineEdit>
#include <QPushButton>
#include <QSpinBox>
#include <QTreeWidget>
#include <QVBoxLayout>

#include "geryon/listing/model.hh"
#include "geryon/program/program.hh"
#include "geryon/program/symbols.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/fonts.hh"

namespace geryon::ui {

namespace {

QString shown(program::Address a) { return QString::fromStdString(program::ghidra_address_string(a)); }

/// An error's message as a dialog says it: without the period.
QString sentence_end(QString message) {
  if (message.endsWith(QLatin1Char('.'))) message.chop(1);
  return message;
}

}  // namespace

OffsetTableDialog::OffsetTableDialog(std::shared_ptr<ProgramDocument> document, program::AddressSet selection, QWidget* parent)
    : FormDialog(parent, QStringLiteral("offset_table"), QSize(640, 560)), document_(std::move(document)), selection_(std::move(selection)) {
  set_title(tr("Create an offset table"));
  if (!selection_.empty()) set_state(tr("Of the selection, %1 to %2").arg(shown(selection_.first()), shown(selection_.last())));
  set_icon("list-ordered");
  base_ = new QLineEdit(this);
  if (!selection_.empty()) base_->setText(shown(selection_.first()));
  base_kind_ = new QComboBox(this);
  base_kind_->addItem(tr("This address"));
  base_kind_->addItem(tr("Each entry's own address"));
  base_kind_->addItem(tr("The image base"));
  size_ = new QComboBox(this);
  for (const auto& [label, bytes] : std::vector<std::pair<QString, int>>{{tr("byte"), 1}, {tr("word"), 2}, {tr("dword"), 4}, {tr("qword"), 8}}) size_->addItem(label, bytes);
  size_->setCurrentIndex(2);
  signed_ = new QCheckBox(tr("Signed"), this);
  signed_->setChecked(true);
  scale_ = new QSpinBox(this);
  scale_->setRange(1, 64);
  scale_->setToolTip(tr("What each value is multiplied by first: 2 for ARM's TBH halfwords"));
  disassemble_ = new QCheckBox(tr("Disassemble the targets (a switch table's cases)"), this);
  preview_ = new QTreeWidget(this);
  preview_->setRootIsDecorated(false);
  preview_->setHeaderLabels({tr("Entry"), tr("Value"), tr("Target"), tr("There")});
  preview_->header()->setSectionResizeMode(3, QHeaderView::Stretch);
  QFormLayout* form = form_rows(body());
  form->addRow(tr("Base"), base_);
  form->addRow(tr("Base is"), base_kind_);
  form->addRow(tr("Entries are"), size_);
  form->addRow(QString(), signed_);
  form->addRow(tr("Scale"), scale_);
  form->addRow(QString(), disassemble_);
  body()->addWidget(preview_, 1);
  set_accept(tr("Create"));
  set_accept_check([this] {
    const QString problem = apply();
    set_problem(problem);
    return problem.isEmpty();
  });
  connect(base_, &QLineEdit::textChanged, this, &OffsetTableDialog::update_preview);
  connect(base_kind_, &QComboBox::currentIndexChanged, this, [this](int kind) {
    base_->setEnabled(kind == 0);
    update_preview();
  });
  connect(size_, &QComboBox::currentIndexChanged, this, &OffsetTableDialog::update_preview);
  connect(signed_, &QCheckBox::toggled, this, &OffsetTableDialog::update_preview);
  connect(scale_, &QSpinBox::valueChanged, this, &OffsetTableDialog::update_preview);
  update_preview();
}

void OffsetTableDialog::set_base(const QString& text) { base_->setText(text); }

void OffsetTableDialog::set_size(int bytes) {
  const int i = size_->findData(bytes);
  if (i >= 0) size_->setCurrentIndex(i);
}

int OffsetTableDialog::preview_rows() const { return preview_->topLevelItemCount(); }

Result<changeset::OffsetTableQuery> OffsetTableDialog::query() const {
  if (document_ == nullptr || !document_->loaded()) return fail(Errc::InvalidArgument, "No program is open");
  changeset::OffsetTableQuery q;
  q.within = selection_;
  q.size = size_->currentData().toInt();
  q.is_signed = signed_->isChecked();
  q.scale = scale_->value();
  q.disassemble_targets = disassemble_->isChecked();
  q.base_kind = base_kind_->currentIndex() == 1 ? changeset::OffsetTableQuery::Base::Entry
                : base_kind_->currentIndex() == 2 ? changeset::OffsetTableQuery::Base::ImageBase
                                                  : changeset::OffsetTableQuery::Base::Address;
  if (q.base_kind == changeset::OffsetTableQuery::Base::Address) {
    const std::optional<program::Address> base = document_->listing().find(base_->text().trimmed().toStdString());
    if (!base) return fail(Errc::InvalidArgument, "The base isn't an address or a name: " + base_->text().toStdString());
    q.base = *base;
  }
  return q;
}

void OffsetTableDialog::update_preview() {
  preview_->clear();
  set_check({});
  set_note({});
  set_field_problem(base_, {});
  auto q = query();
  if (!q) {
    // The base is all of it that's typed: what's wrong is said under it.
    set_field_problem(base_, sentence_end(QString::fromStdString(q.error().message)));
    accept_button()->setEnabled(false);
    return;
  }
  listing::ListingModel& m = document_->listing();
  auto entries = changeset::offset_entries(m, *q);
  if (!entries) {
    set_check(sentence_end(QString::fromStdString(entries.error().message)));
    return;
  }
  int outside = 0;
  for (const changeset::OffsetEntry& e : *entries) {
    QString there;
    if (!e.target) {
      there = tr("past the address space");
    } else if (!e.in_memory) {
      there = tr("not in memory");
    } else {
      const program::Symbol* s = m.primary_symbol(*e.target);
      there = s != nullptr ? QString::fromStdString(m.symbols().name(*s)) : QString::fromStdString(m.code_unit_text(*e.target));
    }
    if (!e.target || !e.in_memory) ++outside;
    auto* row = new QTreeWidgetItem(preview_, {shown(e.at), QString::number(e.value), e.target ? shown(*e.target) : QString(), there});
    if (preview_->topLevelItemCount() >= 4096) break;
  }
  const auto n = static_cast<int>(entries->size());
  set_note(outside == 0 ? tr("%Ln entr(ies)", nullptr, n) : tr("%Ln entr(ies), %1 pointing outside memory", nullptr, n).arg(outside));
}

QString OffsetTableDialog::apply() {
  auto q = query();
  if (!q) return QString::fromStdString(q.error().message);
  auto cs = changeset::offset_table_changeset(document_->listing(), *q);
  if (!cs) return QString::fromStdString(cs.error().message);
  if (auto done = document_->apply_changeset(*cs); !done) return QString::fromStdString(done.error().message);
  return {};
}

}  // namespace geryon::ui
