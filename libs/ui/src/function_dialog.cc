#include "geryon/ui/function_dialog.hh"

#include <QComboBox>
#include <QFormLayout>
#include <QGuiApplication>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QPainter>
#include <QPushButton>
#include <QTableWidget>
#include <QTabWidget>
#include <QTextDocumentFragment>
#include <QVBoxLayout>

#include <algorithm>
#include <map>
#include <set>
#include <charconv>
#include <utility>

#include "geryon/edit/editor.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/prototype.hh"
#include "geryon/program/symbols.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/function_stack_tab.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui/fonts.hh"
#include "geryon/ui/rows.hh"
#include "geryon/ui/shell_style.hh"
#include "geryon/ui/signature.hh"
#include "geryon/ui/theme_manager.hh"
#include "geryon/ui_core/design.hh"
#include "refusal.hh"

namespace geryon::ui {

namespace {

constexpr int kUnknownStackChange = 0x7fffffff;  // Function.UNKNOWN_STACK_DEPTH_CHANGE

constexpr int kRefusedRole = Qt::UserRole + 1;    ///< a cell whose text was refused

QString qs(const std::string& text) { return QString::fromStdString(text); }

/// Draws a red frame round a cell that was refused; its tooltip says why.
class CellDelegate final : public RowDelegate {
 public:
  using RowDelegate::RowDelegate;
  void paint(QPainter* p, const QStyleOptionViewItem& option, const QModelIndex& index) const override {
    RowDelegate::paint(p, option, index);
    if (!index.data(kRefusedRole).toBool()) return;
    p->save();
    p->setPen(look("ui.error"));
    p->setBrush(Qt::NoBrush);
    p->drawRect(option.rect.adjusted(0, 0, -1, -1));
    p->restore();
  }
};

QTableWidgetItem* cell(const QString& text, bool editable) {
  auto* item = new QTableWidgetItem(text);
  item->setFont(code_face(QGuiApplication::font()));  // a name, a type, a place: the program's
  if (!editable) item->setFlags(item->flags() & ~Qt::ItemIsEditable);
  return item;
}

QTableWidget* make_table(const QStringList& columns, QWidget* parent) {
  auto* table = new QTableWidget(0, static_cast<int>(columns.size()), parent);
  table->setHorizontalHeaderLabels(columns);
  table->verticalHeader()->hide();
  table->setSelectionBehavior(QAbstractItemView::SelectRows);
  table->setSelectionMode(QAbstractItemView::SingleSelection);
  table->horizontalHeader()->setStretchLastSection(true);
  use_row_design(table, new CellDelegate(table));
  table->setEditTriggers(QAbstractItemView::DoubleClicked | QAbstractItemView::EditKeyPressed | QAbstractItemView::AnyKeyPressed);
  return table;
}

/// Widens a table's columns to their texts (a long one to forty characters), the last taking the
/// rest. The first time they're narrowed to them too; from then on a width set by hand stays.
void fit_columns(QTableWidget* table) {
  const int most = 40 * table->fontMetrics().averageCharWidth();
  const bool first = !table->property("fitted").toBool();
  for (int k = 0; k + 1 < table->columnCount(); ++k) {
    const int wide = std::min(std::max(static_cast<const QAbstractItemView*>(table)->sizeHintForColumn(k), table->horizontalHeader()->sectionSizeHint(k)) + space(Space::S), most);
    table->setColumnWidth(k, first ? wide : std::max(wide, table->columnWidth(k)));
  }
  if (table->rowCount() > 0) table->setProperty("fitted", true);
}

/// What was typed in each cell that was refused, by row and column.
using Refused = std::map<std::pair<int, int>, QString>;
Refused refused_in(const QTableWidget* table, const std::function<int(int)>& moved) {
  Refused out;
  for (int row = 0; row < table->rowCount(); ++row) {
    const int now = moved ? moved(row) : row;
    for (int k = 0; k < table->columnCount() && now >= 0; ++k) {
      if (const QTableWidgetItem* item = table->item(row, k); item != nullptr && item->data(kRefusedRole).toBool()) out[{now, k}] = item->text();
    }
  }
  return out;
}
void put_back(QTableWidget* table, const Refused& refused) {
  for (const auto& [at, text] : refused) {
    if (QTableWidgetItem* item = table->item(at.first, at.second)) item->setText(text);
  }
}

QPushButton* button(const QString& text, QHBoxLayout* row, QWidget* parent) {
  auto* b = new QPushButton(text, parent);
  b->setAutoDefault(false);
  row->addWidget(b);
  return b;
}

std::optional<std::int64_t> number_in(const QString& text) {
  bool ok = false;
  const qlonglong value = text.trimmed().toLongLong(&ok, 0);
  return ok ? std::optional<std::int64_t>(value) : std::nullopt;
}

/// `purge` as a person reads it: an unknown one is blank.
QString purge_text(int purge) { return purge == kUnknownStackChange ? QString() : QString::number(purge); }

}  // namespace

FunctionDialog::FunctionDialog(std::shared_ptr<ProgramDocument> document, edit::Editor& editor, const program::Function& function, QWidget* parent)
    : FormDialog(parent, QStringLiteral("edit_function"), QSize(780, 600)), document_(std::move(document)), editor_(editor), function_(function.symbol->id) {
  setObjectName(QStringLiteral("FunctionDialog"));
  set_beside();
  set_title(tr("Edit function %1").arg(qs(function.symbol->stored_name)));
  set_icon("square-function");
  if (auto read = editor_.function_edit(function_)) edit_ = std::move(*read);
  listing::ListingModel& model = document_->listing();
  const program::RegisterModel& registers = model.program().registers();
  for (const program::Variable& v : function.locals) {
    const program::Symbol* symbol = model.symbols().find(v.symbol);
    Local local;
    local.symbol = v.symbol;
    local.name = v.name;
    local.type = v.type.kind == program::VarType::Kind::Stored ? edit::TypeSpec::stored(v.type.id) : edit::TypeSpec::stored(0);
    local.storage = program::storage_string(v.storage, registers);
    local.first_use = v.first_use;
    if (symbol != nullptr) local.comment = symbol->comment.value_or(std::string());
    local.stack_only = v.storage.is_stack();
    locals_.push_back(std::move(local));
  }
  tags_.insert(function.tags.begin(), function.tags.end());

  tabs_ = new QTabWidget(this);
  body()->addWidget(tabs_, 1);
  build_signature_page(tabs_);
  build_variables_page(tabs_);
  build_stack_page(tabs_);
  set_accept(tr("Apply changes"));
  set_accept_check([this] { return apply(); });
  connect(tabs_, &QTabWidget::currentChanged, this, [this] { look_again(); });

  for (QLineEdit* field : {stack_tab_->return_offset_field(), stack_tab_->purge_field()}) connect(field, &QLineEdit::textEdited, this, [this] { look_again(); });
  stack_tab_->return_offset_field()->setText(QString::number(function.return_offset));
  stack_tab_->purge_field()->setText(purge_text(function.purge));
  show_edit();
  show_locals();
  signature_->setFocus();  // where most edits start
}

void FunctionDialog::build_signature_page(QTabWidget* tabs) {
  auto* page = new QWidget(tabs);
  auto* column = new QVBoxLayout(page);
  column->setContentsMargins(0, space(Space::L), 0, 0);
  column->setSpacing(space(Space::M));
  QFormLayout* form = form_rows(column);
  // What was wrong is forgotten as any of it is edited: it's all looked at again.
  const auto forgets = [this](QLineEdit* field) { connect(field, &QLineEdit::textEdited, this, [this] { look_again(); }); };
  signature_ = new QLineEdit(page);
  signature_->setObjectName(QStringLiteral("FunctionSignature"));
  signature_->setFont(code_face(signature_->font()));
  form->addRow(tr("Signature"), signature_);
  connect(signature_, &QLineEdit::textEdited, this, [this] {
    signature_fault_.clear();
    look_again();
  });
  connect(signature_, &QLineEdit::editingFinished, this, &FunctionDialog::take_signature);
  name_ = new QLineEdit(page);
  name_->setFont(code_face(name_->font()));
  form->addRow(tr("Name"), name_);
  connect(name_, &QLineEdit::textEdited, this, [this](const QString& text) {
    edit_.name = text.trimmed().toStdString();
    show_signature();
    look_again();
  });
  convention_ = new QComboBox(page);
  convention_->addItem(QStringLiteral("unknown"));
  convention_->addItem(QStringLiteral("default"));
  for (const std::string& name : document_->listing().functions().conventions().names()) convention_->addItem(qs(name));
  form->addRow(tr("Calling convention"), convention_);
  connect(convention_, &QComboBox::currentTextChanged, this, [this](const QString& text) {
    if (filling_) return;
    edit_.convention = text.toStdString();
    look_again();
  });
  fixup_ = new QLineEdit(page);
  fixup_->setPlaceholderText(tr("None"));
  form->addRow(tr("Call fixup"), fixup_);
  forgets(fixup_);
  tags_field_ = new QLineEdit(page);
  tags_field_->setObjectName(QStringLiteral("FunctionTags"));
  tags_field_->setPlaceholderText(tr("Separated by commas"));
  form->addRow(tr("Tags"), tags_field_);
  forgets(tags_field_);
  const auto flag_row = [&](const QString& text, const QString& about, bool edit::FunctionEdit::*flag) {
    auto* box = new Switch(page);
    box->setAccessibleName(text);
    column->addWidget(option_row(text, about, box, page));
    connect(box, &QAbstractButton::toggled, this, [this, flag](bool on) {
      if (filling_) return;
      edit_.*flag = on;
      show_edit();
    });
    return box;
  };
  varargs_ = flag_row(tr("Takes variable arguments"), tr("More arguments may follow its parameters, as printf's do"), &edit::FunctionEdit::varargs);
  inline_ = flag_row(tr("Inline"), tr("Its code is shown in its callers' decompiled C"), &edit::FunctionEdit::is_inline);
  noreturn_ = flag_row(tr("No return"), tr("The code after a call to it isn't reached"), &edit::FunctionEdit::noreturn);
  custom_ = flag_row(tr("Custom storage"), tr("Each parameter's register or stack place is set by hand, not by the calling convention"), &edit::FunctionEdit::custom_storage);
  connect(custom_, &QAbstractButton::toggled, this, [this](bool on) {
    if (filling_ || !on) return;
    // setUseCustomizeStorage: the auto-parameters are ordinary ones from here.
    for (edit::EditedVariable& p : edit_.params) p.automatic = false;
    show_edit();
  });
  column->addStretch(1);
  tabs->addTab(page, tr("Signature"));
}

void FunctionDialog::build_variables_page(QTabWidget* tabs) {
  auto* page = new QWidget(tabs);
  auto* layout = new QVBoxLayout(page);
  layout->setContentsMargins(0, space(Space::L), 0, 0);
  layout->setSpacing(space(Space::S));
  // A heading with the table's buttons at its right, then the table.
  const auto heading = [&](const QString& text) {
    auto* row = new QHBoxLayout;
    row->setSpacing(space(Space::S));
    row->addWidget(form_heading(text, page));
    row->addStretch(1);
    layout->addLayout(row);
    return row;
  };
  QHBoxLayout* param_row = heading(tr("Parameters"));
  params_ = make_table({tr("Name"), tr("Type"), tr("Storage")}, page);
  params_->setObjectName(QStringLiteral("FunctionParameters"));
  layout->addWidget(params_, 1);
  connect(params_, &QTableWidget::itemChanged, this, &FunctionDialog::param_changed);
  connect(button(tr("Add"), param_row, page), &QPushButton::clicked, this, &FunctionDialog::add_param);
  param_remove_ = button(tr("Remove"), param_row, page);
  param_up_ = button(tr("Up"), param_row, page);
  param_down_ = button(tr("Down"), param_row, page);
  connect(param_remove_, &QPushButton::clicked, this, &FunctionDialog::remove_param);
  connect(param_up_, &QPushButton::clicked, this, [this] { move_param(-1); });
  connect(param_down_, &QPushButton::clicked, this, [this] { move_param(1); });
  QHBoxLayout* local_row = heading(tr("Locals"));
  locals_table_ = make_table({tr("Name"), tr("Type"), tr("Storage"), tr("First use"), tr("Comment")}, page);
  locals_table_->setObjectName(QStringLiteral("FunctionLocals"));
  layout->addWidget(locals_table_, 1);
  connect(locals_table_, &QTableWidget::itemChanged, this, &FunctionDialog::local_changed);
  connect(button(tr("Add"), local_row, page), &QPushButton::clicked, this, &FunctionDialog::add_local);
  local_remove_ = button(tr("Remove"), local_row, page);
  connect(local_remove_, &QPushButton::clicked, this, &FunctionDialog::remove_local);
  for (QTableWidget* table : {params_, locals_table_}) connect(table, &QTableWidget::itemSelectionChanged, this, &FunctionDialog::update_buttons);
  update_buttons();
  tabs->addTab(page, tr("Parameters and locals"));
}

void FunctionDialog::build_stack_page(QTabWidget* tabs) {
  // The stack editor over the variables here.
  FunctionStackTab::Host host;
  host.frame = [this] { return build_frame(); };
  host.take = [this](const QString& name, const edit::StackFrame& frame) { return take_frame(name, frame); };
  host.measure = [this](const QString& typed) { return measure(typed); };
  host.taken = [this](std::string_view name) {
    // symbolTable.getSymbols(name, function): any symbol in the function's namespace.
    const program::SymbolTable& symbols = document_->listing().symbols();
    return std::ranges::any_of(symbols.all(), [&](const program::Symbol& sym) { return sym.parent == function_ && symbols.name(sym) == name; });
  };
  host.can_undo = [this] { return !stack_undo_.empty(); };
  host.can_redo = [this] { return !stack_redo_.empty(); };
  host.undo_name = [this] { return stack_undo_.empty() ? QString() : stack_undo_.back().name; };
  host.redo_name = [this] { return stack_redo_.empty() ? QString() : stack_redo_.back().name; };
  host.undo = [this] {
    if (stack_undo_.empty()) return;
    Snapshot back = std::move(stack_undo_.back());
    stack_undo_.pop_back();
    stack_redo_.push_back(snapshot(back.name));
    restore(back);
  };
  host.redo = [this] {
    if (stack_redo_.empty()) return;
    Snapshot forward = std::move(stack_redo_.back());
    stack_redo_.pop_back();
    stack_undo_.push_back(snapshot(forward.name));
    restore(forward);
  };
  host.types = [this]() -> const program::DataTypeManager* { return &document_->listing().types(); };
  host.type_id = [this](const edit::TypeSpec& type) { return type_id(type); };
  host.edit_type = [this](const QString& path) { Q_EMIT edit_type_requested(path); };
  host.type_names = [this] {
    QStringList names;
    const program::DataTypeManager& types = document_->listing().types();
    for (const program::DataTypeRecord* t : types.listed()) names << qs(types.path(t->id));
    for (const char* b : {"byte", "word", "dword", "qword", "char", "uchar", "short", "ushort", "int", "uint", "long", "ulong", "longlong", "ulonglong", "float",
                          "double", "longdouble", "bool", "pointer", "string", "unicode", "undefined", "undefined1", "undefined2", "undefined4", "undefined8"}) {
      names << QString::fromLatin1(b);
    }
    names.removeDuplicates();
    return names;
  };
  stack_tab_ = new FunctionStackTab(std::move(host), true, true, 64, tabs);
  tabs->addTab(stack_tab_, tr("Stack frame"));
}

void FunctionDialog::show_page(Page page) {
  tabs_->setCurrentIndex(static_cast<int>(page));
  if (page == Page::Variables) params_->setFocus();
  if (page == Page::Stack) stack_tab_->table()->setFocus();
}

void FunctionDialog::set_signature(const QString& text) {
  signature_->setText(text);
  take_signature();
}

QString FunctionDialog::signature() const { return signature_->text(); }

void FunctionDialog::problem(const QString& text) { set_problem(text); }

void FunctionDialog::update_buttons() {
  const int count = static_cast<int>(edit_.params.size());
  const int row = params_->currentRow();
  const bool own = row >= 1 && row <= count && !edit_.params[static_cast<std::size_t>(row) - 1].automatic;
  param_remove_->setEnabled(own);
  param_up_->setEnabled(row > 1 && row <= count);
  param_down_->setEnabled(row >= 1 && row < count);
  local_remove_->setEnabled(locals_table_->currentRow() >= 0 && locals_table_->currentRow() < static_cast<int>(locals_.size()));
}

void FunctionDialog::show_edit(const Moved& moved) {
  filling_ = true;
  show_signature();
  name_->setText(qs(edit_.name));
  convention_->setCurrentText(qs(edit_.convention));
  fixup_->setText(qs(edit_.call_fixup.value_or(std::string())));
  QStringList tags;
  for (const std::string& tag : tags_) tags << qs(tag);
  tags_field_->setText(tags.join(QStringLiteral(", ")));
  varargs_->setChecked(edit_.varargs);
  inline_->setChecked(edit_.is_inline);
  noreturn_->setChecked(edit_.noreturn);
  custom_->setChecked(edit_.custom_storage);
  filling_ = false;
  show_parameters(moved);
}

void FunctionDialog::show_parameters(const Moved& moved) {
  filling_ = true;
  const Refused refused = refused_in(params_, moved);
  const program::RegisterModel& registers = document_->listing().program().registers();
  const auto storage_text = [&](const program::VariableStorage& s) { return qs(program::storage_string(s, registers)); };
  params_->setRowCount(static_cast<int>(edit_.params.size()) + 1);
  params_->setItem(0, 0, cell(tr("(return)"), false));
  params_->setItem(0, 1, cell(qs(editor_.type_text(edit_.result.type)), true));
  params_->setItem(0, 2, cell(storage_text(edit_.result.storage), edit_.custom_storage));
  int row = 1;
  int ordinal = 1;
  for (const edit::EditedVariable& p : edit_.params) {
    const QString name = p.name.empty() ? QStringLiteral("param_%1").arg(ordinal) : qs(p.name);
    params_->setItem(row, 0, cell(name, !p.automatic));
    params_->setItem(row, 1, cell(qs(editor_.type_text(p.type)), !p.automatic));
    params_->setItem(row, 2, cell(storage_text(p.storage), edit_.custom_storage));
    if (!p.automatic) ++ordinal;
    ++row;
  }
  put_back(params_, refused);
  filling_ = false;
  fit_columns(params_);
  look_again();
  update_buttons();
  show_stack();
}

void FunctionDialog::show_locals(const Moved& moved) {
  filling_ = true;
  const Refused refused = refused_in(locals_table_, moved);
  locals_table_->setRowCount(static_cast<int>(locals_.size()));
  int row = 0;
  for (const Local& l : locals_) {
    locals_table_->setItem(row, 0, cell(qs(l.name), true));
    locals_table_->setItem(row, 1, cell(qs(editor_.type_text(l.type)), true));
    locals_table_->setItem(row, 2, cell(qs(l.storage), l.symbol == 0));
    locals_table_->setItem(row, 3, cell(QString::number(l.first_use), l.symbol == 0));
    locals_table_->setItem(row, 4, cell(qs(l.comment), true));
    ++row;
  }
  put_back(locals_table_, refused);
  filling_ = false;
  fit_columns(locals_table_);
  look_again();
  update_buttons();
  show_stack();
}

void FunctionDialog::show_stack() {
  if (stack_tab_ != nullptr) stack_tab_->refresh();
}

void FunctionDialog::show_signature() {
  if (signature_fault_.isEmpty()) signature_->setText(signature_text(editor_.signature_text(edit_)));
}

bool FunctionDialog::take_signature() {
  if (filling_) return true;
  if (signature_->text() == signature_text(editor_.signature_text(edit_))) {
    // Back to what the rest makes it: nothing's wrong with it anymore.
    if (!std::exchange(signature_fault_, QString()).isEmpty()) look_again();
    return true;
  }
  edit::FunctionEdit next = edit_;
  if (auto parsed = editor_.parse_signature(next, signature_->text().toStdString()); !parsed) {
    signature_fault_ = refusal_text(parsed.error());
    look_again();
    return false;
  }
  signature_fault_.clear();
  edit_ = std::move(next);
  forget_stack_undo();
  show_edit([](int) { return -1; });  // it says every parameter's type
  return true;
}

bool FunctionDialog::look_again() {
  if (stack_tab_ == nullptr) return true;  // still being made
  QString cells;
  const auto mark = [&](QTableWidgetItem* cell, const QString& why) {
    if (cell == nullptr) return;
    if (cell->toolTip() != why) {
      cell->setData(kRefusedRole, !why.isEmpty());
      cell->setToolTip(why);
    }
    if (cells.isEmpty()) cells = why;
  };
  // A cell refused as it was typed still says what was typed: it isn't what the variable has.
  const auto type_fault = [this](const QTableWidgetItem* cell, const edit::TypeSpec& has) -> QString {
    if (cell == nullptr || cell->text() == qs(editor_.type_text(has))) return {};
    const QString typed = cell->text().trimmed();
    const auto type = editor_.parse_type(typed.toStdString());
    return type ? QString() : type_refusal(typed, type.error());
  };
  const auto storage_fault = [this](const QTableWidgetItem* cell) -> QString {
    if (cell == nullptr) return {};
    const auto storage = program::parse_storage_text(document_->listing().program(), cell->text().toStdString());
    return storage ? QString() : refusal_text(storage.error());
  };
  const bool filling = std::exchange(filling_, true);
  for (int row = 0; row < params_->rowCount(); ++row) {
    const edit::EditedVariable& p = row == 0 ? edit_.result : edit_.params[static_cast<std::size_t>(row) - 1];
    mark(params_->item(row, 1), type_fault(params_->item(row, 1), p.type));
    mark(params_->item(row, 2), edit_.custom_storage ? storage_fault(params_->item(row, 2)) : QString());
  }
  for (int row = 0; row < locals_table_->rowCount() && row < static_cast<int>(locals_.size()); ++row) {
    const Local& l = locals_[static_cast<std::size_t>(row)];
    mark(locals_table_->item(row, 1), type_fault(locals_table_->item(row, 1), l.type));
  }
  filling_ = filling;
  // The fields say theirs right under them; seen from another page, the footer does.
  // The name it has is one it can have.
  const program::Function* function = document_->listing().functions().find(function_);
  const QString typed_name = name_->text().trimmed();
  const QString name = function != nullptr && typed_name == qs(function->symbol->stored_name)
                           ? QString()
                           : QTextDocumentFragment::fromHtml(name_problem(document_->listing().program().profile(), typed_name)).toPlainText();
  set_field_problem(signature_, signature_fault_);
  set_field_problem(name_, name);
  const QString fields = signature_fault_.isEmpty() ? name : signature_fault_;
  set_check(cells.isEmpty() && tabs_->currentIndex() != static_cast<int>(Page::Signature) ? fields : cells);
  const bool right = cells.isEmpty() && fields.isEmpty();
  if (accept_button() != nullptr) accept_button()->setEnabled(right);
  return right;
}

void FunctionDialog::param_changed(QTableWidgetItem* item) {
  if (filling_) return;
  const int row = item->row();
  edit::EditedVariable& p = row == 0 ? edit_.result : edit_.params[static_cast<std::size_t>(row) - 1];
  switch (item->column()) {
    case 0: p.name = program::is_default_parameter_name(item->text().trimmed().toStdString()) ? std::string() : item->text().trimmed().toStdString(); break;
    case 1:
      if (auto type = editor_.parse_type(item->text().trimmed().toStdString())) p.type = std::move(*type);
      break;
    default:
      if (auto storage = program::parse_storage_text(document_->listing().program(), item->text().toStdString())) p.storage = std::move(*storage);
  }
  show_signature();
  forget_stack_undo();
  show_stack();
  look_again();
}

void FunctionDialog::local_changed(QTableWidgetItem* item) {
  if (filling_) return;
  Local& l = locals_[static_cast<std::size_t>(item->row())];
  switch (item->column()) {
    case 0: l.name = item->text().trimmed().toStdString(); break;
    case 1:
      if (auto type = editor_.parse_type(item->text().trimmed().toStdString())) l.type = std::move(*type);
      break;
    case 2: l.storage = item->text().trimmed().toStdString(); break;
    case 3: l.first_use = item->text().toInt(); break;
    default: l.comment = item->text().toStdString();
  }
  forget_stack_undo();
  show_stack();
  look_again();
}

void FunctionDialog::add_param() {
  forget_stack_undo();
  edit::EditedVariable p;
  p.type = edit::TypeSpec::stored(0);
  edit_.params.push_back(std::move(p));
  show_edit();
}

void FunctionDialog::remove_param() {
  forget_stack_undo();
  const int row = params_->currentRow();
  if (row < 1 || edit_.params[static_cast<std::size_t>(row) - 1].automatic) return;
  edit_.params.erase(edit_.params.begin() + row - 1);
  show_edit([row](int r) { return r == row ? -1 : r > row ? r - 1 : r; });
}

void FunctionDialog::move_param(int by) {
  forget_stack_undo();
  const int row = params_->currentRow();
  const int count = static_cast<int>(edit_.params.size());
  if (row < 1 || row - 1 + by < 0 || row - 1 + by >= count) return;
  std::swap(edit_.params[static_cast<std::size_t>(row) - 1], edit_.params[static_cast<std::size_t>(row - 1 + by)]);
  show_edit([row, by](int r) { return r == row ? row + by : r == row + by ? row : r; });
  params_->setCurrentCell(row + by, 0);
}

void FunctionDialog::add_local() {
  forget_stack_undo();
  Local local;
  local.name = tr("local_new_%1").arg(locals_.size()).toStdString();
  local.type = edit::TypeSpec::stored(0);
  locals_.push_back(std::move(local));
  show_locals();
  locals_table_->setCurrentCell(static_cast<int>(locals_.size()) - 1, 2);
}

void FunctionDialog::remove_local() {
  forget_stack_undo();
  const int row = locals_table_->currentRow();
  if (row < 0) return;
  if (locals_[static_cast<std::size_t>(row)].symbol != 0) removed_locals_.push_back(locals_[static_cast<std::size_t>(row)].symbol);
  locals_.erase(locals_.begin() + row);
  show_locals([row](int r) { return r == row ? -1 : r > row ? r - 1 : r; });
}

bool FunctionDialog::apply() {
  // What stopped it before is forgotten, and everything looked at again.
  if (!take_signature() || !look_again()) return false;
  edit_.call_fixup = fixup_->text().trimmed().isEmpty() ? std::nullopt : std::optional(fixup_->text().trimmed().toStdString());
  std::set<std::string> tags;
  for (const QString& tag : tags_field_->text().split(QLatin1Char(','), Qt::SkipEmptyParts)) {
    if (!tag.trimmed().isEmpty()) tags.insert(tag.trimmed().toStdString());
  }
  // StackEditorModel.apply's frame.setLocalSize: the frame's, as the stack tab has it.
  const std::optional<std::int64_t> local_size = stack_tab_->frame().local_size();
  const std::optional<std::int64_t> return_offset = number_in(stack_tab_->return_offset_field()->text());
  const QString purge_text_now = stack_tab_->purge_field()->text();
  const std::optional<std::int64_t> purge = purge_text_now.trimmed().isEmpty() ? std::optional<std::int64_t>(kUnknownStackChange) : number_in(purge_text_now);
  if (!local_size || !return_offset || !purge) {
    problem(tr("Stack sizes and offsets are numbers"));
    return false;
  }
  const program::Program& program = document_->listing().program();
  const program::Function* function = document_->listing().functions().find(function_);
  if (function == nullptr) {
    problem(tr("This function has gone"));
    return false;
  }
  const int was_size = function->local_size, was_offset = function->return_offset, was_purge = function->purge;
  std::map<std::int64_t, program::Variable> was_locals;
  for (const program::Variable& v : function->locals) was_locals[v.symbol] = v;

  auto done = document_->edit(tr("Edit Function"), [&](edit::Editor& e) -> Result<void> {
    for (const std::int64_t symbol : removed_locals_) {
      if (auto r = e.remove_variable(symbol); !r) return r;
    }
    if (auto r = e.apply_function_edit(function_, edit_); !r) return r;
    for (const std::string& tag : tags) {
      if (!tags_.contains(tag)) {
        if (auto r = e.add_function_tag(function_, tag); !r) return r;
      }
    }
    for (const std::string& tag : tags_) {
      if (!tags.contains(tag)) {
        if (auto r = e.remove_function_tag(function_, tag); !r) return r;
      }
    }
    for (const Local& l : locals_) {
      if (l.symbol == 0) {
        auto storage = program::parse_storage_text(program, l.storage);
        if (!storage) return std::unexpected(storage.error());
        edit::NewVariable v;
        v.name = l.name;
        v.type = l.type;
        v.storage = *storage;
        v.first_use = l.first_use;
        if (!l.comment.empty()) v.comment = l.comment;
        auto made = e.add_local(function_, v, e.user_source());
        if (!made) return std::unexpected(made.error());
        continue;
      }
      const auto was = was_locals.find(l.symbol);
      if (was == was_locals.end()) continue;
      if (was->second.name != l.name) {
        if (auto r = e.rename_symbol(l.symbol, l.name, e.user_source()); !r) return r;
      }
      // Moved or resized on the stack tab: its storage with its type (Variable.setDataType).
      if (program::storage_string(was->second.storage, program.registers()) != l.storage) {
        auto storage = program::parse_storage_text(program, l.storage);
        if (!storage) return std::unexpected(storage.error());
        if (auto r = e.retype_variable(l.symbol, l.type, *storage, true, e.user_source()); !r) return r;
      } else if (was->second.type.kind != program::VarType::Kind::Stored || e.type_text(l.type) != e.type_text(edit::TypeSpec::stored(was->second.type.id))) {
        if (auto r = e.retype_variable(l.symbol, l.type, true, e.user_source()); !r) return r;
      }
      auto old_comment = e.variable_comment(l.symbol);
      if (!old_comment) return std::unexpected(old_comment.error());
      if (old_comment->value_or(std::string()) != l.comment) {
        if (auto r = e.set_variable_comment(l.symbol, l.comment.empty() ? std::nullopt : std::optional(l.comment)); !r) return r;
      }
    }
    if (*local_size != was_size) {
      if (auto r = e.set_local_size(function_, static_cast<int>(*local_size)); !r) return r;
    }
    if (*return_offset != was_offset) {
      if (auto r = e.set_return_offset(function_, static_cast<int>(*return_offset)); !r) return r;
    }
    if (*purge != was_purge) {
      if (auto r = e.set_stack_purge(function_, static_cast<int>(*purge)); !r) return r;
    }
    return {};
  });
  if (!done) {
    problem(refusal_text(done.error()));
    return false;
  }
  return true;
}

// --- The stack tab's frame ----------------------------------------------------------------

namespace {

/// A stack variable's storage as written: Stack[-0x10]:4.
std::string stack_storage_text(int offset, int length) { return "Stack[" + edit::StackFrame::hex(offset) + "]:" + std::to_string(length); }

}  // namespace

void FunctionDialog::set_command_keys(const std::function<QList<QKeySequence>(const QString& id)>& keys) {
  if (stack_tab_ != nullptr) stack_tab_->set_keys(keys);
}

std::optional<std::int64_t> FunctionDialog::type_id(const edit::TypeSpec& type) {
  if (type.kind == edit::TypeSpec::Kind::Stored) return type.id == 0 ? std::nullopt : std::optional<std::int64_t>(type.id);
  const program::DataTypeManager& types = document_->listing().types();
  if (const program::DataTypeRecord* t = types.listed_named(editor_.type_text(type))) return t->id;
  return std::nullopt;
}

Result<edit::StackVariable> FunctionDialog::measure(const QString& typed) {
  // DataTypeHelper.parseDataType, then checkIsAllowableDataType's refusals in its words.
  auto spec = editor_.parse_type(typed.trimmed().toStdString());
  if (!spec) return fail(Errc::InvalidArgument, "Unrecognized data type of \"" + typed.trimmed().toStdString() + "\" entered.");
  edit::StackVariable v;
  const program::DataTypeManager& types = document_->listing().types();
  if (spec->kind == edit::TypeSpec::Kind::Stored && spec->id == 0) {
    // DEFAULT: undefined, kept only for a name or comment.
    v.type_name = "undefined";
    v.type_length = 1;
    v.length = 1;
    return v;
  }
  std::optional<std::int64_t> id = type_id(*spec);
  if (id && types.bitfield(*id)) return fail(Errc::InvalidArgument, "Bitfield not permitted: " + types.display_name(*id));
  if (id && program::type_kind(*id) == program::TypeKind::FunctionDef) {
    // A function definition is never placed itself: a pointer to it.
    spec = edit::TypeSpec::pointer(*spec);
    id = type_id(*spec);
  }
  v.type = *spec;
  v.type_name = id ? types.display_name(*id) : editor_.type_text(*spec);
  v.type_length = editor_.type_length(*spec);
  if (v.type_length == 0) return fail(Errc::InvalidArgument, "Zero-length datatype not permitted: " + v.type_name);
  if (v.type_length < 0) {
    // A sizable dynamic type (a string) is asked its length; others aren't allowed.
    const bool sizable = spec->kind == edit::TypeSpec::Kind::Builtin && spec->builtin != nullptr &&
                         (spec->builtin->class_name.find("String") != std::string_view::npos || spec->builtin->class_name.find("Unicode") != std::string_view::npos);
    if (!sizable) return fail(Errc::InvalidArgument, "Non-sizable Dynamic data types are not allowed in a composite data type.");
  }
  v.length = v.type_length;
  return v;
}

edit::StackFrame FunctionDialog::build_frame() {
  // StackEditorModel.load: the stack variables here, the frame's sizes worked out from them.
  const program::Program& program = document_->listing().program();
  const program::CallingConventions& conventions = document_->listing().functions().conventions();
  const program::PrototypeModel* model = conventions.find(edit_.convention);
  if (model == nullptr) model = conventions.default_model();
  std::optional<int> base;
  if (model != nullptr) base = static_cast<int>(model->stack_parameter_offset().value_or(model->stackshift()));
  std::vector<edit::StackVariable> variables;
  const auto add = [&](const program::VariableStorage& storage, const edit::TypeSpec& type, const std::string& name, const std::string& comment, std::int64_t key,
                       bool parameter) {
    if (!storage.is_stack() || !storage.stack_offset()) return;
    edit::StackVariable v;
    v.offset = static_cast<int>(*storage.stack_offset());
    v.length = std::max(1, storage.size());
    const bool undefined = type.kind == edit::TypeSpec::Kind::Stored && type.id == 0;
    if (!undefined) v.type = type;
    const std::optional<std::int64_t> id = type_id(type);
    v.type_name = undefined ? "undefined" : id ? document_->listing().types().display_name(*id) : editor_.type_text(type);
    v.type_length = undefined ? 1 : editor_.type_length(type);
    if (!name.empty() && !edit::StackFrame::is_default_name(name)) v.name = name;
    if (!comment.empty()) v.comment = comment;
    v.key = key;
    v.parameter = parameter;
    variables.push_back(std::move(v));
  };
  for (std::size_t i = 0; i < locals_.size(); ++i) {
    const Local& l = locals_[i];
    auto storage = program::parse_storage_text(program, l.storage);
    if (storage) add(*storage, l.type, l.name, l.comment, static_cast<std::int64_t>(i) + 1, false);
  }
  for (std::size_t j = 0; j < edit_.params.size(); ++j) {
    const edit::EditedVariable& p = edit_.params[j];
    add(p.storage, p.type, p.name, {}, -(static_cast<std::int64_t>(j) + 1), true);
  }
  const std::optional<std::int64_t> return_offset = stack_tab_ != nullptr ? number_in(stack_tab_->return_offset_field()->text()) : std::nullopt;
  const program::Function* function = document_->listing().functions().find(function_);
  const int ret = static_cast<int>(return_offset.value_or(function != nullptr ? function->return_offset : 0));
  edit::StackFrame frame = edit::StackFrame::of_function(program.stack_grows_negative(), ret, base, std::move(variables));
  // Space the tab grew with nothing in it, shown while the dialog is open.
  if (local_extent_ && *local_extent_ > frame.local_size()) (void)frame.set_local_size(*local_extent_);
  if (parameter_extent_ && *parameter_extent_ > frame.parameter_size()) (void)frame.set_parameter_size(*parameter_extent_);
  return frame;
}

FunctionDialog::Snapshot FunctionDialog::snapshot(const QString& name) const { return Snapshot{name, edit_, locals_, removed_locals_, local_extent_, parameter_extent_}; }

void FunctionDialog::restore(const Snapshot& s) {
  edit_ = s.edit;
  locals_ = s.locals;
  removed_locals_ = s.removed;
  local_extent_ = s.local_extent;
  parameter_extent_ = s.parameter_extent;
  show_edit();
  show_locals();
}

void FunctionDialog::forget_stack_undo() {
  stack_undo_.clear();
  stack_redo_.clear();
}

Result<void> FunctionDialog::take_frame(const QString& name, const edit::StackFrame& frame) {
  Snapshot before = snapshot(name);
  if (auto r = apply_frame(build_frame(), frame); !r) {
    restore(before);
    return r;
  }
  local_extent_ = frame.local_size();
  parameter_extent_ = frame.parameter_size();
  stack_undo_.push_back(std::move(before));
  stack_redo_.clear();
  show_edit();
  show_locals();
  return {};
}

Result<void> FunctionDialog::apply_frame(const edit::StackFrame& before, const edit::StackFrame& after) {
  // What StackEditorModel.apply would make of the frame, made of the variables here: those
  // gone removed (trailing parameters without custom storage, others with it), those changed
  // renamed, retyped or moved (a parameter that moves or changes size taking custom storage), and
  // those made added as locals or, among the parameters, as parameters with custom storage.
  const program::Program& program = document_->listing().program();
  std::map<std::int64_t, const edit::StackVariable*> now;
  for (const edit::StackVariable& v : after.variables()) {
    if (v.key != 0) now.emplace(v.key, &v);
  }
  const auto custom = [&] {
    if (edit_.custom_storage) return;
    // setCustomVariableStorage(true): the parameters keep the storage they have.
    edit_.custom_storage = true;
    for (edit::EditedVariable& p : edit_.params) p.automatic = false;
  };
  const auto stack_storage = [&](int offset, int length) -> Result<program::VariableStorage> {
    return program::parse_storage_text(program, stack_storage_text(offset, length));
  };
  // Gone: parameters from the last back while they're stack ones gone go without custom storage.
  std::set<std::size_t> gone_params, gone_locals;
  for (const edit::StackVariable& v : before.variables()) {
    if (now.contains(v.key)) continue;
    if (v.key < 0) gone_params.insert(static_cast<std::size_t>(-v.key - 1));
    if (v.key > 0) gone_locals.insert(static_cast<std::size_t>(v.key - 1));
  }
  std::set<std::size_t> trailing;
  for (std::size_t j = edit_.params.size(); j-- > 0;) {
    const edit::EditedVariable& p = edit_.params[j];
    if (!p.storage.is_stack() || p.automatic || !gone_params.contains(j)) break;
    trailing.insert(j);
  }
  if (std::ranges::any_of(gone_params, [&](std::size_t j) { return !trailing.contains(j); })) custom();
  // Changed.
  for (const edit::StackVariable& v : before.variables()) {
    const auto it = now.find(v.key);
    if (it == now.end()) continue;
    const edit::StackVariable& w = *it->second;
    const std::string name = w.name.value_or(std::string());
    const edit::TypeSpec type = w.type.value_or(edit::TypeSpec::stored(0));
    if (v.key > 0) {
      Local& l = locals_[static_cast<std::size_t>(v.key - 1)];
      // A local named its default: the name the frame shows for it (a default name, so the
      // default source).
      if (w.name != v.name) l.name = w.name ? *w.name : after.shown_name(after.at(w.offset));
      if (w.type_name != v.type_name || w.type.has_value() != v.type.has_value()) l.type = type;
      if (w.comment != v.comment) l.comment = w.comment.value_or(std::string());
      if (w.offset != v.offset || w.length != v.length) l.storage = stack_storage_text(w.offset, w.length);
      continue;
    }
    edit::EditedVariable& p = edit_.params[static_cast<std::size_t>(-v.key - 1)];
    if (w.name != v.name) p.name = name;
    if (w.type_name != v.type_name || w.type.has_value() != v.type.has_value()) p.type = type;
    if (w.offset != v.offset || w.length != v.length) {
      custom();
      auto storage = stack_storage(w.offset, w.length);
      if (!storage) return std::unexpected(storage.error());
      p.storage = *storage;
    }
  }
  // Made.
  std::vector<edit::EditedVariable> new_params;
  for (const edit::StackVariable& w : after.variables()) {
    if (w.key != 0) continue;
    const edit::TypeSpec type = w.type.value_or(edit::TypeSpec::stored(0));
    if (!after.is_parameter_offset(w.offset)) {
      Local l;
      l.name = w.name.value_or(std::string());
      l.type = type;
      l.storage = stack_storage_text(w.offset, w.length);
      l.comment = w.comment.value_or(std::string());
      l.stack_only = true;
      locals_.push_back(std::move(l));
      continue;
    }
    // FunctionStackFrame.createVariable: a parameter where its offset puts it among the stack
    // ones, with custom storage.
    custom();
    edit::EditedVariable p;
    p.name = w.name.value_or(std::string());
    p.type = type;
    auto storage = stack_storage(w.offset, w.length);
    if (!storage) return std::unexpected(storage.error());
    p.storage = *storage;
    new_params.push_back(std::move(p));
  }
  // The gone ones taken away, last first, so the indexes hold.
  for (auto it = gone_locals.rbegin(); it != gone_locals.rend(); ++it) {
    if (locals_[*it].symbol != 0) removed_locals_.push_back(locals_[*it].symbol);
    locals_.erase(locals_.begin() + static_cast<std::ptrdiff_t>(*it));
  }
  for (auto it = gone_params.rbegin(); it != gone_params.rend(); ++it) edit_.params.erase(edit_.params.begin() + static_cast<std::ptrdiff_t>(*it));
  const bool grows_negative = program.stack_grows_negative();
  for (edit::EditedVariable& p : new_params) {
    const std::int64_t offset = *p.storage.stack_offset();
    std::size_t at = edit_.params.size();
    for (std::size_t j = 0; j < edit_.params.size(); ++j) {
      const auto theirs = edit_.params[j].storage.is_stack() ? edit_.params[j].storage.stack_offset() : std::nullopt;
      if (theirs && (grows_negative ? *theirs > offset : *theirs < offset)) {
        at = j;
        break;
      }
    }
    edit_.params.insert(edit_.params.begin() + static_cast<std::ptrdiff_t>(at), std::move(p));
  }
  return {};
}

}  // namespace geryon::ui
