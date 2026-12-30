// The enum editor tab: Ghidra's EnumEditorPanel as a tab, a
// header of the enum's name, where it is and its size; a table of its values (Name, Value,
// Comment), sorted by value as Ghidra's is and by any column; its C beside it; its own undo; Apply.

#include "geryon/ui/enum_editor_tab.hh"

#include <QAbstractTableModel>
#include <QApplication>
#include <QComboBox>
#include <QFrame>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QJsonObject>
#include <QLabel>
#include <QLineEdit>
#include <QPointer>
#include <QPushButton>
#include <QSortFilterProxyModel>
#include <QSplitter>
#include <QStyledItemDelegate>
#include <QTableView>
#include <QTimer>
#include <QToolButton>
#include <QVBoxLayout>
#include <algorithm>

#include "geryon/changeset/changeset.hh"
#include "geryon/changeset/enum_session.hh"
#include "geryon/edit/editor.hh"
#include "geryon/program/data_types.hh"
#include "geryon/settings/files.hh"
#include "geryon/settings/store.hh"
#include "geryon/ui/archive_document.hh"
#include "geryon/ui/icons.hh"
#include "geryon/ui/messages.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/rows.hh"
#include "geryon/ui/theme_manager.hh"
#include "geryon/ui_core/ui_settings.hh"
#include "type_editor/before_after.hh"
#include "type_editor/c_view.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/symbols.hh"
#include "geryon/program/functions.hh"
#include "geryon/ui/shell_style.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui/fonts.hh"
#include "geryon/ui_core/design.hh"
#include "type_editor/evidence_search.hh"
#include "type_editor/evidence_pane.hh"
#include "editor_tools.hh"
#include "folding_row.hh"
#include "refusal.hh"

namespace geryon::ui {

using changeset::EnumEntry;
using changeset::EnumSession;

namespace {

QString qs(const std::string& s) { return QString::fromStdString(s); }

QColor theme_color(std::string_view token, const QColor& fallback) {
  auto* themes = ThemeManager::instance();
  return themes != nullptr ? themes->color(token) : fallback;
}

/// The column a sort reads: each column's own value (a value as the number it is).
constexpr int kSortRole = Qt::UserRole + 1;

}  // namespace

/// The table's rows: the session's values, in its order (by value, then name); the view sorts.
class EnumTableModel : public QAbstractTableModel {
 public:
  enum Column { Name, Value, Comment, Count };

  EnumTableModel(std::function<EnumSession*()> session, QObject* parent) : QAbstractTableModel(parent), get_(std::move(session)) {}

  void set_hex(bool hex) { hex_ = hex; }
  /// What setData does: the edit, made by the tab (its status and selection after).
  /// `edit` takes a cell's new text, or says why it can't be; empty where it's taken.
  void set_editor(std::function<QString(int row, int column, const QString& text)> edit) { edit_ = std::move(edit); }
  void reload() {
    beginResetModel();
    endResetModel();
  }

  int rowCount(const QModelIndex& parent) const override {
    const EnumSession* s = get_();
    return parent.isValid() || s == nullptr ? 0 : static_cast<int>(s->values().size());
  }
  int columnCount(const QModelIndex& parent) const override { return parent.isValid() ? 0 : Count; }

  QVariant data(const QModelIndex& at, int role) const override {
    const EnumSession* s = get_();
    if (s == nullptr || !at.isValid() || at.row() >= static_cast<int>(s->values().size())) return {};
    if (role == kRefusedRole) return refused_;
    const EnumEntry& e = s->values()[static_cast<std::size_t>(at.row())];
    switch (role) {
      case Qt::DisplayRole:
      case Qt::EditRole:
        if (at.column() == Name) return qs(e.name);
        if (at.column() == Value) return qs(s->shown(e.value, hex_));
        return qs(e.comment.value_or(""));
      case kSortRole:
        if (at.column() == Value) return QVariant::fromValue<qlonglong>(e.value);
        if (at.column() == Name) return qs(e.name);
        return qs(e.comment.value_or(""));
      case Qt::TextAlignmentRole:
        if (at.column() == Value) return QVariant(Qt::AlignRight | Qt::AlignVCenter);
        return {};
      case Qt::FontRole:
        if (at.column() == Value) return code_font();
        return {};
      default: return {};
    }
  }

  QVariant headerData(int section, Qt::Orientation orientation, int role) const override {
    if (orientation != Qt::Horizontal || role != Qt::DisplayRole) return {};
    switch (section) {
      case Name: return QObject::tr("Name");
      case Value: return QObject::tr("Value");
      case Comment: return QObject::tr("Comment");
      default: return {};
    }
  }

  Qt::ItemFlags flags(const QModelIndex& at) const override {
    if (!at.isValid()) return Qt::NoItemFlags;
    return Qt::ItemIsSelectable | Qt::ItemIsEnabled | Qt::ItemIsEditable;
  }

  bool setData(const QModelIndex& at, const QVariant& value, int role) override {
    if (role != Qt::EditRole || !at.isValid() || !edit_) return false;
    refused_ = edit_(at.row(), at.column(), value.toString());
    return refused_.isEmpty();
  }

 private:
  std::function<EnumSession*()> get_;
  std::function<QString(int, int, const QString&)> edit_;
  QString refused_;  ///< why the last edit was
  bool hex_ = true;
};

namespace {

/// A value as it's told in words: in the table's base, its sign kept.
QString signed_number(std::int64_t v, bool hex) {
  if (!hex) return QString::number(v);
  const std::uint64_t magnitude = v < 0 ? ~static_cast<std::uint64_t>(v) + 1 : static_cast<std::uint64_t>(v);
  return (v < 0 ? QStringLiteral("-0x") : QStringLiteral("0x")) + QString::number(static_cast<qulonglong>(magnitude), 16);
}

/// Why `typed` can't be the value called `name`: no number, or out of the range the others leave it
/// (RangeValidator: as if this value weren't there). Empty where it can.
QString value_problem(const EnumSession& s, const std::string& name, const QString& typed, bool hex) {
  const QString t = typed.trimmed();
  const bool negative = t.startsWith(QLatin1Char('-'));
  QString digits = negative || t.startsWith(QLatin1Char('+')) ? t.mid(1) : t;
  bool ok = true;
  qulonglong v = 0;
  if (digits.startsWith(QStringLiteral("0x"), Qt::CaseInsensitive)) {
    digits = digits.mid(2);
    if (!digits.isEmpty()) v = digits.toULongLong(&ok, 16);
  } else if (!digits.isEmpty()) {
    v = digits.toULongLong(&ok, 10);
  }
  const auto [lo, hi] = s.range(name);
  const auto value = static_cast<std::int64_t>(negative ? ~v + 1 : v);
  if (ok && (s.length() >= 8 || (value >= lo && value <= hi))) return {};
  if (s.length() >= 8) return QObject::tr("It's a number, as 12 or 0xc");
  return QObject::tr("It can be %1 to %2").arg(signed_number(lo, hex), signed_number(hi, hex));
}

/// The cells' editor; a value's says as it's typed what it can be.
class ValueDelegate : public ui::CellDelegate {
 public:
  ValueDelegate(std::function<EnumSession*()> session, std::function<bool()> hex, QAbstractItemView* view)
      : CellDelegate(view), session_(std::move(session)), hex_(std::move(hex)) {}

  /// stopCellEditing: what's in the open cell editor taken, the editor closed.
  void finish() {
    if (editor_ == nullptr) return;
    QWidget* w = editor_;
    editor_ = nullptr;
    Q_EMIT commitData(w);
    Q_EMIT closeEditor(w, QAbstractItemDelegate::NoHint);
  }

 protected:
  QWidget* make_editor(QWidget* parent, const QStyleOptionViewItem& option, const QModelIndex& at) const override {
    QWidget* w = CellDelegate::make_editor(parent, option, at);
    editor_ = w;
    if (auto* line = qobject_cast<QLineEdit*>(w); line != nullptr && at.column() == EnumTableModel::Value) {
      line->setFont(code_font());
      line->setAlignment(Qt::AlignRight);
    }
    return w;
  }
  [[nodiscard]] QString wrong_with(const QModelIndex& at, const QString& text) const override {
    const EnumSession* s = session_();
    if (s == nullptr || at.column() != EnumTableModel::Value) return {};
    return value_problem(*s, at.sibling(at.row(), EnumTableModel::Name).data(Qt::DisplayRole).toString().toStdString(), text, hex_());
  }

 private:
  std::function<EnumSession*()> session_;
  std::function<bool()> hex_;
  mutable QPointer<QWidget> editor_;
};

/// A sort that's case-sensitive on names and comments and numeric on values, stable on ties.
class EnumSort : public QSortFilterProxyModel {
 public:
  using QSortFilterProxyModel::QSortFilterProxyModel;

 protected:
  bool lessThan(const QModelIndex& a, const QModelIndex& b) const override {
    const QVariant x = a.data(kSortRole), y = b.data(kSortRole);
    if (a.column() == EnumTableModel::Value) return x.toLongLong() < y.toLongLong();
    return x.toString().compare(y.toString(), Qt::CaseSensitive) < 0;
  }
};

}  // namespace

// --- The tab ------------------------------------------------------------------------------------

EnumEditorTab::EnumEditorTab(Target target, std::unique_ptr<EnumSession> session, settings::Store& store, QWidget* parent)
    : EditorTab(parent), target_(std::move(target)), store_(store) {
  hex_ = store_.get(keys::type_editor_hex);
  build();
  open_session(std::move(session));
}

EnumEditorTab::~EnumEditorTab() = default;

std::optional<std::int64_t> EnumEditorTab::original() const { return session_ ? session_->original() : std::nullopt; }

std::string EnumEditorTab::path() const { return session_ ? session_->path() : std::string(); }

bool EnumEditorTab::has_changes() const { return session_ && session_->has_changes(); }

QString EnumEditorTab::title() const {
  if (!session_) return tr("Enum");
  return qs(session_->name());
}

QString EnumEditorTab::tip() const {
  if (!session_) return {};
  return tr("Enum %1 in %2").arg(qs(session_->path()), target_.name());
}

QJsonObject EnumEditorTab::save() const {
  QJsonObject o{{QStringLiteral("kind"), QStringLiteral("enum_editor")}, {QStringLiteral("path"), qs(path())}};
  if (target_.program != nullptr) o.insert(QStringLiteral("program"), target_.program->path());
  if (target_.archive != nullptr) o.insert(QStringLiteral("archive"), target_.archive->name());
  return o;
}

void EnumEditorTab::set_commands(const std::function<QAction*(const char*)>& find) {
  add_editor_tools(static_cast<QHBoxLayout*>(tools_->layout()), table_, {"enum_editor.add", "enum_editor.edit", "enum_editor.delete", "-", "enum_editor.hex"},
                   {"enum_editor.show_in_manager", "enum_editor.ask_ai", "-", "enum_editor.reload"}, find);
  // With no values there's one thing to do.
  auto* add = new QAction(icon("plus"), tr("Add Value"), this);
  connect(add, &QAction::triggered, this, &EnumEditorTab::add_value);
  no_values_ = new OverRows(table_);
  no_values_->setObjectName(QStringLiteral("EnumEditorEmpty"));
  no_values_->set_empty(EmptyPicture::Table, tr("No values yet"), tr("An enum names numbers: give it its first."), {add});
  no_values_->setGeometry(table_->viewport()->rect());
  no_values_->setVisible(session_ != nullptr && session_->values().empty());
}

void EnumEditorTab::build() {
  auto* layout = new QVBoxLayout(this);
  set_bar_metrics(layout);
  layout->setSpacing(metrics::bar_margin);

  // The header: kind, name, where it is; size and signedness; undo, redo, C, Apply.
  auto* head = new QHBoxLayout;
  head->setSpacing(metrics::bar_spacing);
  kind_ = new QLabel(tr("enum"), this);
  kind_->setObjectName(QStringLiteral("EnumEditorKind"));
  head->addWidget(new KindMark(ui::Kind::Enum, this));
  head->addWidget(kind_);
  name_ = new QLineEdit(this);
  name_->setObjectName(QStringLiteral("EnumEditorName"));
  name_->setFrame(false);
  set_text_role(name_, TextRole::Heading);
  name_->setToolTip(tr("The enum's name: Enter takes it"));
  name_->setMinimumWidth(80);
  name_->setStyleSheet(QStringLiteral("QLineEdit { background: transparent; }"));
  head->addWidget(name_, 2);
  category_ = new CutLabel(this);
  category_->setObjectName(QStringLiteral("EnumEditorCategory"));
  head->addWidget(category_, 1);
  head->addStretch(1);
  auto* second = new FoldingRow(this);
  size_ = new QComboBox(this);
  size_->setObjectName(QStringLiteral("EnumEditorSize"));
  for (const int n : {1, 2, 4, 8}) size_->addItem(QString::number(n), n);
  size_->setToolTip(tr("Its size in bytes: no smaller than its values need"));
  second->add(tr("Size"), {size_});
  signedness_ = new QLabel(this);
  signedness_->setObjectName(QStringLiteral("EnumEditorSigned"));
  signedness_->setToolTip(tr("Whether its values are read as signed (a negative one) or unsigned (one past the signed range)"));
  second->add(signedness_);
  undo_button_ = new QToolButton(this);
  undo_button_->setIcon(icon("undo-2"));
  undo_button_->setAutoRaise(true);
  head->addWidget(undo_button_);
  redo_button_ = new QToolButton(this);
  redo_button_->setIcon(icon("redo-2"));
  redo_button_->setAutoRaise(true);
  head->addWidget(redo_button_);
  c_toggle_ = new QToolButton(this);
  c_toggle_->setObjectName(QStringLiteral("EnumEditorCToggle"));
  c_toggle_->setText(tr("C"));
  c_toggle_->setCheckable(true);
  c_toggle_->setChecked(store_.get(keys::type_editor_c_view));
  c_toggle_->setToolTip(tr("The enum as C, to edit as text"));
  second->add_right(c_toggle_);
  evidence_toggle_ = new QToolButton(this);
  evidence_toggle_->setObjectName(QStringLiteral("EnumEditorEvidenceToggle"));
  evidence_toggle_->setText(tr("Evidence"));
  evidence_toggle_->setIcon(icon("microscope"));
  evidence_toggle_->setToolButtonStyle(Qt::ToolButtonTextBesideIcon);
  evidence_toggle_->setCheckable(true);
  evidence_toggle_->setChecked(store_.get(keys::type_editor_evidence));
  evidence_toggle_->setToolTip(tr("The program's evidence: the constants its code compares the enum with, assigns and switches on, "
                                  "and those that aren't values of it"));
  second->add_right(evidence_toggle_);
  second->add_step([this](bool given_up) { evidence_toggle_->setToolButtonStyle(given_up ? Qt::ToolButtonIconOnly : Qt::ToolButtonTextBesideIcon); });
  apply_button_ = new QPushButton(tr("Apply"), this);
  apply_button_->setObjectName(QStringLiteral("EnumEditorApply"));
  head->addWidget(apply_button_);
  layout->addLayout(head);
  layout->addWidget(second);

  description_ = new QLineEdit(this);
  description_->setObjectName(QStringLiteral("EnumEditorDescription"));
  description_->setPlaceholderText(tr("Description"));
  description_->setFrame(false);
  layout->addWidget(description_);
  tools_ = new QWidget(this);
  auto* tools = new QHBoxLayout(tools_);
  tools->setContentsMargins(0, 0, 0, 0);
  tools->setSpacing(metrics::tight);
  layout->addWidget(tools_);

  // Changed elsewhere while edits are staged.
  bar_ = new QFrame(this);
  bar_->setObjectName(QStringLiteral("EnumEditorChangedBar"));
  bar_->setFrameShape(QFrame::StyledPanel);
  QHBoxLayout* bar = bar_layout(bar_);
  bar_text_ = new QLabel(bar_);
  bar_text_->setWordWrap(true);
  bar->addWidget(bar_text_, 1);
  auto* bar_reload = new QPushButton(tr("Reload"), bar_);
  bar_reload->setToolTip(tr("Drop the edits here and show the enum as it is now"));
  bar->addWidget(bar_reload);
  bar_keep_ = new QPushButton(tr("Keep mine"), bar_);
  bar->addWidget(bar_keep_);
  bar_->hide();
  layout->addWidget(bar_);
  connect(bar_reload, &QPushButton::clicked, this, &EnumEditorTab::reload);
  connect(bar_keep_, &QPushButton::clicked, this, [this] {
    keep_mine_ = true;
    seen_ = target_fingerprint();
    bar_->hide();
  });

  table_ = new QTableView(this);
  table_->setObjectName(QStringLiteral("EnumEditorTable"));
  model_ = new EnumTableModel([this] { return session_.get(); }, this);
  sorted_ = new EnumSort(this);
  sorted_->setSourceModel(model_);
  sorted_->setDynamicSortFilter(false);
  table_->setModel(sorted_);
  table_->setSortingEnabled(true);
  table_->sortByColumn(EnumTableModel::Value, Qt::AscendingOrder);  // super(VALUE_COL)
  table_->setSelectionBehavior(QAbstractItemView::SelectRows);
  table_->setSelectionMode(QAbstractItemView::ExtendedSelection);
  table_->setEditTriggers(QAbstractItemView::EditKeyPressed | QAbstractItemView::AnyKeyPressed | QAbstractItemView::DoubleClicked);
  table_->setShowGrid(false);
  table_->verticalHeader()->hide();
  table_->horizontalHeader()->setStretchLastSection(true);
  table_->horizontalHeader()->setSectionResizeMode(EnumTableModel::Name, QHeaderView::Interactive);
  table_->horizontalHeader()->setSectionResizeMode(EnumTableModel::Value, QHeaderView::Interactive);
  new FittingColumns(table_, {{EnumTableModel::Name, 200, 110}, {EnumTableModel::Value, table_->fontMetrics().horizontalAdvance(QStringLiteral("-0x8000000000000000")) + 16, 80}});
  auto* delegate = new ValueDelegate([this] { return session_.get(); }, [this] { return hex_; }, table_);
  delegate->said_there = [this] { say({}); };
  ui::use_row_design(table_, delegate);
  stop_editing_ = [delegate] { delegate->finish(); };
  model_->set_editor([this](int row, int column, const QString& text) -> QString {
    if (session_ == nullptr || row >= static_cast<int>(session_->values().size())) return {};
    const std::string name = session_->values()[static_cast<std::size_t>(row)].name;
    const std::string typed = text.toStdString();
    bool taken = true;
    if (column == EnumTableModel::Name) {
      taken = act([this, row, typed] { return session_->set_entry_name(row, typed); }, typed);
    } else if (column == EnumTableModel::Value) {
      if (const QString why = value_problem(*session_, name, text, hex_); !why.isEmpty()) {
        say(why, true);
        return why;
      }
      taken = act([this, row, typed] { return session_->set_entry_value(row, typed); }, name);
    } else {
      taken = act([this, row, typed] { return session_->set_entry_comment(row, typed); }, name);
    }
    return taken ? QString() : status_->text();
  });

  c_view_ = new CView(this);
  c_view_->set_gutter(false);
  auto* beside = new QSplitter(Qt::Horizontal, this);
  beside->setObjectName(QStringLiteral("EnumEditorBeside"));
  beside->setChildrenCollapsible(false);
  beside->addWidget(table_);
  beside->addWidget(c_view_);
  beside->setStretchFactor(0, 1);
  beside->setStretchFactor(1, 1);
  c_view_->setMinimumWidth(140);
  table_->setMinimumWidth(140);
  c_view_->setVisible(c_toggle_->isChecked());
  evidence_ = new EvidencePane(true, this);
  auto* under = new QSplitter(Qt::Vertical, this);
  under->setObjectName(QStringLiteral("EnumEditorUnder"));
  under->setChildrenCollapsible(false);
  under->addWidget(beside);
  under->addWidget(evidence_);
  under->setStretchFactor(0, 1);
  under->setStretchFactor(1, 1);
  evidence_->setVisible(evidence_toggle_->isChecked());
  layout->addWidget(under, 1);
  connect(evidence_toggle_, &QToolButton::toggled, this, [this](bool on) {
    if (!evidence_quiet_) (void)store_.set(keys::type_editor_evidence.name, settings::Value(on), settings::Scope::User);
    evidence_->setVisible(on);
    if (on) {
      start_evidence();
    } else if (search_ != nullptr) {
      search_->stop();
    }
  });
  connect(evidence_, &EvidencePane::open_access, this, [this](int i) {
    if (i < 0 || i >= static_cast<int>(shown_accesses_.size()) || search_ == nullptr) return;
    Q_EMIT open_location(search_->document().get(), shown_accesses_[static_cast<std::size_t>(i)].function, shown_accesses_[static_cast<std::size_t>(i)].address);
  });
  connect(evidence_, &EvidencePane::take_suggestion, this, &EnumEditorTab::take_value);
  connect(evidence_, &EvidencePane::take_all, this, &EnumEditorTab::take_all_values);
  connect(evidence_, &EvidencePane::ask_ai, this, &EnumEditorTab::ask_ai);
  connect(evidence_, &EvidencePane::more_wanted, this, [this] {
    if (search_ != nullptr) search_->more();
  });
  connect(evidence_, &EvidencePane::program_chosen, this, [this](int i) {
    evidence_program_ = i;
    start_evidence();
  });
  connect(evidence_, &EvidencePane::values_wanted, this, &EnumEditorTab::update_evidence);

  status_ = new QLabel(this);
  status_->setObjectName(QStringLiteral("EnumEditorStatus"));
  status_->setWordWrap(true);
  status_->setMinimumHeight(status_->fontMetrics().height());  // the rows don't move as it comes and goes
  layout->addWidget(status_);

  connect(c_toggle_, &QToolButton::toggled, this, [this](bool on) {
    if (!on && c_view_->dirty() && !take_c()) {
      c_toggle_->setChecked(true);
      return;
    }
    c_view_->setVisible(on);
    (void)store_.set(keys::type_editor_c_view.name, settings::Value(on), settings::Scope::User);
    if (on) refresh();
  });
  connect(c_view_, &CView::typed, this, [this] {
    if (session_ == nullptr) return;
    // Read into a copy of the session, to show a problem without taking it.
    EnumSession trial = *session_;
    auto read = trial.from_c(c_view_->text().toStdString());
    c_view_->show_problem(read ? std::nullopt : std::optional<changeset::CProblem>(read.error()));
  });
  connect(c_view_, &CView::take_wanted, this, [this] { (void)take_c(); });
  connect(apply_button_, &QPushButton::clicked, this, &EnumEditorTab::apply);
  connect(undo_button_, &QToolButton::clicked, this, &EnumEditorTab::undo);
  connect(redo_button_, &QToolButton::clicked, this, &EnumEditorTab::redo);
  connect(name_, &QLineEdit::editingFinished, this, [this] {
    if (session_ == nullptr) return;
    // The name field's listener: trimmed, an empty one ignored, one another type has refused.
    const std::string wanted = name_->text().trimmed().toStdString();
    if (wanted.empty() || wanted == session_->name()) return;
    if (const QString why = name_taken(wanted); !why.isEmpty()) {
      say(why, true);
      category_->setText(why);
      category_->setToolTip(why);
      QPalette p = category_->palette();
      if (const ThemeManager* themes = ThemeManager::instance()) p.setColor(category_->foregroundRole(), themes->color("ui.error"));
      category_->setPalette(p);
      return;
    }
    act([this, wanted] { return session_->set_name(wanted); });
  });
  connect(description_, &QLineEdit::editingFinished, this, [this] {
    if (session_ == nullptr) return;
    const QString text = description_->text();
    if (text.trimmed().toStdString() == session_->description().value_or("")) return;
    act([this, text] { return session_->set_description(text.isEmpty() ? std::nullopt : std::optional<std::string>(text.toStdString())); });
  });
  connect(size_, &QComboBox::activated, this, [this](int choice) {
    if (session_ == nullptr) return;
    const int length = size_->itemData(choice).toInt();
    if (length == session_->length()) return;
    // validateNewLength: vetoed, the size put back.
    act([this, length] { return session_->set_length(length); });
  });
}

void EnumEditorTab::open_session(std::unique_ptr<EnumSession> session) {
  session_ = std::move(session);
  keep_mine_ = false;
  seen_ = target_fingerprint();
  bar_->hide();
  c_view_->settle();
  if (evidence_toggle_->isChecked() && (search_ == nullptr || !original() || (target_.program != nullptr && search_->type() != *original()))) start_evidence();
  refresh();
  if (session_ != nullptr && !session_->values().empty()) select_name(session_->values().front().name);
}

std::string EnumEditorTab::target_fingerprint() const {
  // The original as the target has it.
  edit::Editor* e = target_.editor();
  if (e == nullptr || !original()) return {};
  const program::DataTypeManager& types = e->types();
  const program::DataTypeRecord* t = types.find(*original());
  if (t == nullptr) return std::string("\x01gone");
  std::string out = types.path(t->id) + "|" + std::to_string(t->length) + "|" + t->description.value_or("") + "|" + std::to_string(t->last_change);
  for (std::size_t i = 0; i < t->values.size(); ++i) {
    out += "\n" + t->values[i].first + "=" + std::to_string(t->values[i].second) + (i < t->value_comments.size() ? t->value_comments[i].value_or("") : std::string());
  }
  return out;
}

void EnumEditorTab::focus_view() {
  if (session_ == nullptr || !session_->is_new() || !session_->values().empty()) return table_->setFocus();
  // A new enum: its name first.
  name_->setFocus();
  name_->selectAll();
}

void EnumEditorTab::refresh() {
  const KeepKeyboard keep_keyboard(table_, {apply_button_, undo_button_, redo_button_});
  // The cell it was in, over the rows read again.
  if (table_->currentIndex().isValid()) column_ = table_->currentIndex().column();
  const std::optional<std::string> keep = [&]() -> std::optional<std::string> {
    const std::vector<int> rows = selected();
    if (session_ == nullptr || rows.empty() || rows.front() >= static_cast<int>(session_->values().size())) return std::nullopt;
    return session_->values()[static_cast<std::size_t>(rows.front())].name;
  }();
  model_->set_hex(hex_);
  model_->reload();
  sorted_->sort(sorted_->sortColumn() < 0 ? EnumTableModel::Value : sorted_->sortColumn(), sorted_->sortOrder());
  if (session_ != nullptr && !c_view_->isHidden()) c_view_->show_c(session_->as_c(hex_), hex_);
  refresh_header();
  if (keep) select_name(*keep);
  update_evidence();
  Q_EMIT title_changed();
}

void EnumEditorTab::refresh_header() {
  if (session_ == nullptr) return;
  if (!name_->hasFocus()) name_->setText(qs(session_->name()));
  category_->setText(tr("in %1 · %2").arg(qs(session_->category()), target_.name()));
  category_->setToolTip(category_->text());
  category_->setPalette(palette());
  if (no_values_ != nullptr) no_values_->setVisible(session_->values().empty());
  if (!description_->hasFocus()) description_->setText(qs(session_->description().value_or("")));
  size_->setCurrentIndex(size_->findData(session_->length()));
  switch (session_->signedness()) {
    case EnumSession::Signedness::Signed: signedness_->setText(tr("signed")); break;
    case EnumSession::Signedness::Unsigned: signedness_->setText(tr("unsigned")); break;
    case EnumSession::Signedness::Invalid: signedness_->setText(tr("mixed")); break;
    case EnumSession::Signedness::None: signedness_->setText(QString()); break;
  }
  const QString read_only = target_.read_only_reason();
  apply_button_->setEnabled(read_only.isEmpty() && session_->has_changes());
  apply_button_->setToolTip(read_only.isEmpty() ? tr("Apply the edits as one step of undo") : read_only);
  undo_button_->setEnabled(session_->can_undo());
  undo_button_->setToolTip(session_->can_undo() ? tr("Undo") : tr("Nothing to undo"));
  redo_button_->setEnabled(session_->can_redo());
  redo_button_->setToolTip(session_->can_redo() ? tr("Redo") : tr("Nothing to redo"));
}

void EnumEditorTab::say(const QString& text, bool error) {
  status_->setText(text);
  QPalette p = status_->palette();
  p.setColor(QPalette::WindowText, error ? theme_color("ui.error", palette().color(QPalette::WindowText)) : palette().color(QPalette::WindowText));
  status_->setPalette(p);
  if (error) QApplication::beep();
}

bool EnumEditorTab::act(const std::function<Result<void>()>& action, const std::optional<std::string>& focus) {
  if (session_ == nullptr) return false;
  say({});
  auto done = action();
  if (!done) {
    say(refusal_text(done.error()), true);
    refresh_header();
    return false;
  }
  refresh();
  if (focus) select_name(*focus);
  if (store_.get(keys::type_editor_apply_as_you_type)) apply();
  return true;
}

std::vector<int> EnumEditorTab::selected() const {
  // The session's indexes of the rows selected, in the table's order.
  std::vector<int> out;
  QModelIndexList rows = table_->selectionModel()->selectedRows();
  std::ranges::sort(rows, {}, &QModelIndex::row);
  for (const QModelIndex& i : rows) out.push_back(sorted_->mapToSource(i).row());
  if (out.empty() && table_->currentIndex().isValid()) out.push_back(sorted_->mapToSource(table_->currentIndex()).row());
  return out;
}

void EnumEditorTab::select_name(const std::string& name) {
  if (session_ == nullptr) return;
  const auto& values = session_->values();
  const auto it = std::ranges::find(values, name, &EnumEntry::name);
  if (it == values.end()) return;
  const QModelIndex at = sorted_->mapFromSource(model_->index(static_cast<int>(it - values.begin()), column_));
  table_->selectionModel()->setCurrentIndex(at, QItemSelectionModel::ClearAndSelect | QItemSelectionModel::Rows);
  table_->scrollTo(at);
}

// --- The actions ----------------------------------------------------------------------------------

void EnumEditorTab::stop_editing() {
  if (stop_editing_) stop_editing_();
}

void EnumEditorTab::add_value() {
  if (session_ == nullptr) return;
  const std::vector<int> rows = selected();
  stop_editing();
  say({});
  auto index = session_->add(rows.empty() ? std::nullopt : std::optional<int>(rows.front()));
  if (!index) {
    // Said in the status line: every value of the enum's size is taken.
    say(tr("%1 is full: every %2-byte value is used").arg(qs(session_->name())).arg(session_->length()), true);
    return;
  }
  const std::string name = session_->values()[static_cast<std::size_t>(*index)].name;
  refresh();
  select_name(name);
  // The new row's Name cell starts editing.
  table_->edit(table_->currentIndex().siblingAtColumn(EnumTableModel::Name));
  if (store_.get(keys::type_editor_apply_as_you_type)) apply();
}

void EnumEditorTab::delete_values() {
  if (session_ == nullptr) return;
  const std::vector<int> rows = selected();
  if (rows.empty()) return;
  // The row at lastSelected + 1 - count is selected after, in the table's order.
  QModelIndexList shown = table_->selectionModel()->selectedRows();
  int last = 0;
  for (const QModelIndex& i : shown) last = std::max(last, i.row());
  const int next = last + 1 - static_cast<int>(rows.size());
  act([this, rows] { return session_->remove(rows); });
  const int count = sorted_->rowCount();
  const int row = std::min(next, count - 1);
  if (row >= 0) {
    const QModelIndex at = sorted_->index(row, EnumTableModel::Name);
    table_->selectionModel()->setCurrentIndex(at, QItemSelectionModel::ClearAndSelect | QItemSelectionModel::Rows);
  }
}

void EnumEditorTab::edit_value() {
  const QModelIndex at = table_->currentIndex();
  if (at.isValid()) table_->edit(at);
}

void EnumEditorTab::toggle_hex() {
  hex_ = !hex_;
  (void)store_.set(keys::type_editor_hex.name, settings::Value(hex_), settings::Scope::User);
  refresh();
}

void EnumEditorTab::undo() {
  if (session_ == nullptr || !session_->can_undo()) return;
  session_->undo();
  c_view_->settle();
  refresh();
}

void EnumEditorTab::redo() {
  if (session_ == nullptr || !session_->can_redo()) return;
  session_->redo();
  c_view_->settle();
  refresh();
}

bool EnumEditorTab::take_c() {
  // The C view's text into the edits, as one step; a problem stops it, shown at its line.
  if (session_ == nullptr || !c_view_->dirty()) return true;
  auto read = session_->from_c(c_view_->text().toStdString());
  if (!read) {
    c_view_->show_problem(read.error());
    return false;
  }
  c_view_->settle();
  refresh();
  if (store_.get(keys::type_editor_apply_as_you_type)) apply();
  return true;
}

bool EnumEditorTab::equate_conflicts(bool& remove) {
  // resolveEquateConflicts: equates made from the enum whose values it no longer names.
  remove = false;
  auto conflicts = session_->equate_conflicts();
  if (!conflicts) {
    say(qs(conflicts.error().message), true);
    return false;
  }
  if (conflicts->empty()) return true;
  // The first few, and how many more.
  constexpr std::size_t kShown = 3;
  QStringList lines;
  for (std::size_t i = 0; i < conflicts->size() && i < kShown; ++i) {
    const EnumSession::EquateConflict& c = (*conflicts)[i];
    const QString now = c.now ? QStringLiteral("0x%1").arg(QString::number(static_cast<qulonglong>(*c.now), 16)) : tr("removed");
    lines << QStringLiteral("<b>%1</b> 0x%2 → %3").arg(qs(c.field).toHtmlEscaped(), QString::number(static_cast<qulonglong>(c.value), 16), now);
  }
  const int count = static_cast<int>(conflicts->size());
  if (count > static_cast<int>(kShown)) lines.back() += tr(" … (+%1 more)").arg(count - static_cast<int>(kShown));
  Ask a;
  a.kind = AskKind::Warning;
  a.title = count == 1 ? tr("Remove the equate %1's changes break?").arg(qs(session_->name()))
                       : tr("Remove the %1 equates %2's changes break?").arg(count).arg(qs(session_->name()));
  a.body = lines.join(QStringLiteral("<br>"));
  a.rows = {{count == 1 ? tr("Apply and remove it") : tr("Apply and remove them"),
             count == 1 ? tr("The equate goes; undo brings it back") : tr("The equates go; undo brings them back")},
            {count == 1 ? tr("Apply and keep it") : tr("Apply and keep them"),
             count == 1 ? tr("Fix it later in the Equates panel") : tr("Fix them later in the Equates panel")}};
  a.accept = tr("Apply");
  a.width = AskWidth::Medium;
  const Answered answered = ui::ask(this, a);
  if (!answered.accepted()) return false;
  remove = answered.row == 0;
  return true;
}

bool EnumEditorTab::review() {
  // Apply shows the enum before and after.
  auto* panes = new QWidget;
  panes->setObjectName(QStringLiteral("EnumEditorReview"));
  auto* sides = new QHBoxLayout(panes);
  sides->setContentsMargins(0, 0, 0, 0);
  QString before = tr("(a new enum)");
  edit::Editor* e = target_.editor();
  if (e != nullptr && original() && e->types().find(*original()) != nullptr) {
    if (auto stored = EnumSession::open(*e, *original())) before = qs((*stored)->as_c(hex_).text);
  }
  add_before_after(sides, before, qs(session_->as_c(hex_).text), {260, 240}, true, panes);
  Ask a;
  a.title = tr("Apply the changes to %1?").arg(qs(session_->name()));
  a.accept = tr("Apply");
  a.tick = tr("Don't show this review before Apply");
  a.tick_setting = QStringLiteral("data_types.editor.review_apply");
  a.width = AskWidth::Large;
  a.content = panes;
  if (closing_) a.lose = tr("Don't apply");  // the one question closing it asks
  const Answered answered = ui::ask(this, a);
  asked_ = true;
  dropped_ = answered.answer == Answer::Lose;
  if (answered.ticked && store_.set(keys::type_editor_review.name, settings::Value(false), settings::Scope::User)) {
    (void)settings::save_scope(store_, settings::Scope::User, settings::standard_dirs().user);
  }
  return answered.accepted();
}

void EnumEditorTab::apply() {
  if (session_ == nullptr) return;
  stop_editing();
  if (c_view_->dirty() && !take_c()) return;
  if (!session_->has_changes()) return;
  if (const QString why = target_.read_only_reason(); !why.isEmpty()) return say(why, true);
  if (session_->values().empty()) return say(tr("An enum needs at least one value: add one first"), true);
  edit::Editor* e = target_.editor();
  if (e == nullptr) return;
  const bool exists = original() && e->types().find(*original()) != nullptr;
  // A name another type has (staged from the C view, or taken since): said, and Apply waits.
  if (exists && session_->name() != e->types().name(*original())) {
    if (const QString why = name_taken(session_->name()); !why.isEmpty()) return say(why, true);
  }
  bool remove_equates = false;
  if (!equate_conflicts(remove_equates)) return;
  if (store_.get(keys::type_editor_review) && !store_.get(keys::type_editor_apply_as_you_type) && !review()) return;
  const bool renamed = exists && session_->name() != e->types().name(*original());
  auto items = session_->apply_items(remove_equates);
  if (!items) return say(qs(items.error().message), true);
  changeset::ChangeSet changes;
  changes.label = (exists ? tr("Edit") : tr("Create")).toStdString() + (renamed ? "/Rename" : "") + " Enum " + session_->name();
  changes.origin = "enum editor";
  changes.items = std::move(*items);
  const std::string path = session_->path();
  auto done = target_.apply(changes, {});
  if (!done) return say(qs(done.error().message), true);
  // Applied: the editor goes on with the enum as it is now.
  const program::DataTypeRecord* now = e->types().listed_named(path);
  if (now == nullptr) return say(tr("Applied, but the enum isn't where it was put"), true);
  auto session = EnumSession::open(*e, now->id);
  if (!session) return say(qs(session.error().message), true);
  open_session(std::move(*session));
  say(tr("Applied."));
  Q_EMIT applied(qs(path));
}

void EnumEditorTab::reload() {
  edit::Editor* e = target_.editor();
  if (e == nullptr || !original()) return;
  if (e->types().find(*original()) == nullptr) return show_bar(tr("%1 was deleted.").arg(qs(path())), true);
  auto session = EnumSession::open(*e, *original());
  if (!session) return say(qs(session.error().message), true);
  open_session(std::move(*session));
}

void EnumEditorTab::show_in_manager() { Q_EMIT show_type_requested(qs(path())); }

void EnumEditorTab::show_bar(const QString& text, bool deleted) {
  bar_text_->setText(text);
  bar_keep_->setText(deleted ? tr("Keep editing") : tr("Keep mine"));
  bar_keep_->setToolTip(deleted ? tr("Go on with these edits; Apply makes the enum again") : tr("Go on with these edits; Apply replaces the other change"));
  bar_->show();
}

void EnumEditorTab::target_changed() {
  // Nothing staged, the tab follows quietly; else a bar offers Reload or Keep Mine.
  if (session_ == nullptr || !original()) return;
  const std::string now = target_fingerprint();
  if (now == seen_) return;
  if (now == "\x01gone") {
    show_bar(tr("%1 was deleted elsewhere.").arg(qs(path())), true);
    seen_ = now;
    return;
  }
  if (!session_->has_changes()) {
    reload();
    return;
  }
  if (keep_mine_) {
    seen_ = now;
    return;
  }
  show_bar(tr("%1 was changed elsewhere. Reload drops the edits here; Keep Mine goes on, and Apply replaces that change.").arg(qs(path())), false);
}

bool EnumEditorTab::settle() {
  if (!has_changes()) return true;
  if (store_.get(keys::type_editor_review)) {
    // Apply's own review, with Don't Apply on it; the plain question where it never got that far.
    closing_ = true;
    asked_ = dropped_ = false;
    apply();
    closing_ = false;
    if (asked_) return dropped_ || !has_changes();
  }
  Ask a;
  a.title = tr("Apply the changes to %1?").arg(qs(session_->name()));
  a.body = tr("Your edits aren't applied yet; closing without applying drops them.");
  a.accept = tr("Apply");
  a.lose = tr("Don't apply");
  const Answered answered = ui::ask(this, a);
  if (answered.answer == Answer::Lose) return true;
  if (!answered.accepted()) return false;
  apply();
  return !has_changes();
}

QString EnumEditorTab::name_taken(const std::string& name) const {
  // Another type of the enum's category by that name (the structure editor's check).
  edit::Editor* e = target_.editor();
  if (session_ == nullptr || e == nullptr) return {};
  const std::string category = session_->category();
  const program::DataTypeRecord* there = e->types().listed_named((category == "/" ? std::string() : category) + "/" + name);
  if (there == nullptr || (original() && there->id == *original())) return {};
  return tr("A type named %1 already exists in %2").arg(qs(name), qs(category));
}

}  // namespace geryon::ui

namespace geryon::ui {

// --- The evidence view -----------------------------------------------------------------------

void EnumEditorTab::set_evidence_programs(TypeEditorTab::ProgramList programs) {
  evidence_programs_ = std::move(programs);
  if (evidence_toggle_->isChecked() && target_.archive != nullptr) start_evidence();
}

void EnumEditorTab::toggle_evidence() { evidence_toggle_->toggle(); }

bool EnumEditorTab::evidence_running() const { return search_ != nullptr && !search_->settled(); }

void EnumEditorTab::start_evidence() {
  if (search_ != nullptr) {
    search_->stop();
    search_->deleteLater();
    search_ = nullptr;
  }
  if (!evidence_toggle_->isChecked() || session_ == nullptr || !original()) return update_evidence();
  std::shared_ptr<ProgramDocument> program;
  std::optional<std::int64_t> id;
  if (target_.program != nullptr) {
    program = target_.program;
    id = original();
  } else if (target_.archive != nullptr) {
    evidence_candidates_.clear();
    QStringList names;
    if (evidence_programs_) {
      for (const std::shared_ptr<ProgramDocument>& p : evidence_programs_()) {
        if (p != nullptr && archive_type_in(*target_.archive, *original(), *p)) {
          evidence_candidates_.push_back(p);
          names << p->name();
        }
      }
    }
    evidence_program_ = std::clamp(evidence_program_, 0, std::max(0, static_cast<int>(names.size()) - 1));
    evidence_->set_programs(names, evidence_program_);
    if (!evidence_candidates_.empty()) {
      program = evidence_candidates_[static_cast<std::size_t>(evidence_program_)];
      id = archive_type_in(*target_.archive, *original(), *program);
    }
  }
  if (program != nullptr && id) {
    EvidenceSearch::Options options;
    options.functions = static_cast<int>(store_.get(keys::evidence_functions));
    options.evidence.call_depth = 0;  // an enum isn't followed through pointers
    search_ = new EvidenceSearch(program, *id, options, this);
    connect(search_, &EvidenceSearch::changed, this, &EnumEditorTab::update_evidence);
    search_->run();
  }
  update_evidence();
}

void EnumEditorTab::update_evidence() {
  if (evidence_ == nullptr || !evidence_toggle_->isChecked() || session_ == nullptr) return;
  shown_accesses_ = search_ != nullptr ? search_->accesses() : std::vector<edit::TypeAccess>{};
  std::vector<std::int64_t> values;
  for (const changeset::EnumEntry& e : session_->values()) values.push_back(e.value);
  seen_values_ = edit::enum_values_seen(values, session_->length(), shown_accesses_);
  EvidencePane::Shown shown;
  shown.accesses = shown_accesses_;
  shown.origin.assign(shown_accesses_.size(), 1);
  shown.reading.enum_values = seen_values_;
  shown.reading.verdicts.resize(shown_accesses_.size());
  shown.hex = hex_;
  ProgramDocument* program = search_ != nullptr ? search_->document().get() : nullptr;
  shown.function_name = [program](program::Address entry) -> QString {
    if (program == nullptr || !program->loaded()) return {};
    const listing::ListingModel& m = program->listing();
    const program::Function* f = m.function_at(entry);
    return f != nullptr && f->symbol != nullptr ? qs(m.symbols().shown_name(*f->symbol)) : QString::number(entry.offset, 16);
  };
  shown.value_name = [this](std::int64_t value) -> QString {
    if (session_ == nullptr) return {};
    const int bytes = std::clamp(session_->length(), 1, 8);
    const std::uint64_t mask = bytes >= 8 ? ~std::uint64_t{0} : (std::uint64_t{1} << (8 * bytes)) - 1;
    for (const changeset::EnumEntry& e : session_->values()) {
      if ((static_cast<std::uint64_t>(e.value) & mask) == (static_cast<std::uint64_t>(value) & mask)) return qs(e.name);
    }
    return {};
  };
  if (!original()) {
    shown.status = tr("Apply the enum first: its uses are searched for once it's in the program.");
  } else if (target_.archive != nullptr && evidence_candidates_.empty()) {
    shown.status = tr("No open program holds this archive's enum: open one that has it to see its evidence.");
  } else if (search_ == nullptr || !search_->problem().isEmpty()) {
    shown.status = search_ != nullptr ? search_->problem() : tr("Nothing to search.");
  } else {
    shown.running = search_->running();
    shown.more = search_->searching() < search_->listed();
    QString text = shown.running ? tr("Decompiling: %1 of %2 functions searched").arg(search_->done()).arg(search_->searching())
                                 : tr("%n function(s) searched", nullptr, search_->done());
    text += tr("; %n use(s) of its constants", nullptr, static_cast<int>(shown_accesses_.size()));
    if (!seen_values_.empty()) text += tr("; %n value(s) it doesn't have", nullptr, static_cast<int>(seen_values_.size()));
    shown.status = text;
  }
  evidence_->show_evidence(std::move(shown));
}

void EnumEditorTab::take_value(int index) {
  if (session_ == nullptr || index < 0 || index >= static_cast<int>(seen_values_.size())) return;
  const std::int64_t value = seen_values_[static_cast<std::size_t>(index)].value;
  // Named for the enum and the value: an identifier, unique in the enum.
  std::string base = session_->name() + "_" + session_->shown(value, hex_);
  for (char& c : base) {
    if (!std::isalnum(static_cast<unsigned char>(c)) && c != '_') c = '_';
  }
  std::string name = base;
  for (int n = 2; std::ranges::any_of(session_->values(), [&](const changeset::EnumEntry& e) { return e.name == name; }); ++n) name = base + "_" + std::to_string(n);
  stop_editing();
  act(
      [this, value, name]() -> Result<void> {
        auto at = session_->add(std::nullopt);
        if (!at) return std::unexpected(at.error());
        // Named first: the values are kept in order, so setting one moves its entry.
        if (auto r = session_->set_entry_name(*at, name); !r) return r;
        for (int i = 0; i < static_cast<int>(session_->values().size()); ++i) {
          if (session_->values()[static_cast<std::size_t>(i)].name == name) return session_->set_entry_value(i, std::to_string(value));
        }
        return fail(Errc::Internal, "the value added isn't there");
      },
      name);
}

// --- Ask AI -------------------------------------------------------------

void EnumEditorTab::ask_ai() { Q_EMIT ai_requested(); }

void EnumEditorTab::set_ai_available(bool on) {
  if (evidence_ != nullptr) evidence_->set_ai_available(on);
}

Result<AiTypeSubject> EnumEditorTab::ai_subject() {
  if (session_ == nullptr) return fail(Errc::InvalidArgument, "there's no enum here");
  if (!original()) return fail(Errc::InvalidArgument, "apply the enum first: Ask AI sends the code using it, found once it's applied");
  if (evidence_toggle_ == nullptr || !evidence_toggle_->isChecked() || search_ == nullptr || !search_->problem().isEmpty()) {
    return fail(Errc::InvalidArgument, "show the evidence view first: Ask AI sends what it finds");
  }
  if (!search_->settled()) return fail(Errc::InvalidArgument, "the evidence search is still running: Ask AI once it's done");
  ProgramDocument* program = search_->document().get();
  if (program == nullptr || !program->loaded()) return fail(Errc::InvalidArgument, "the program the evidence is from isn't open");
  edit::Editor* own = target_.editor();
  if (own == nullptr || own->types().find(*original()) == nullptr) return fail(Errc::InvalidArgument, "it's closed");
  AiTypeSubject out;
  out.target.program = target_.program != nullptr ? target_.program->path() : QString();
  out.target.archive = target_.archive != nullptr ? target_.archive->location() : QString();
  out.target.path = own->types().path(*original());
  out.target.universal_id = own->types().find(*original())->universal_id;
  out.target.is_enum = true;
  out.title = tr("Enum %1").arg(qs(session_->name()));
  ai::TypeSubject& subject = out.subject;
  subject.types = &own->types();
  subject.id = *original();
  subject.path = out.target.path;
  subject.name = session_->name();
  std::vector<ai::TypeSubject::EnumValue> values;
  for (const changeset::EnumEntry& e : session_->values()) values.push_back({e.name, e.value, e.comment.value_or(std::string())});
  subject.values = std::move(values);
  subject.accesses = shown_accesses_;
  subject.code = search_->code();
  for (const edit::EnumSuggestion& v : seen_values_) subject.unseen_values.push_back(v.value);
  const listing::ListingModel& m = program->listing();
  for (const edit::TypeAccess& a : subject.accesses) {
    if (subject.names.contains(a.function)) continue;
    const program::Function* f = m.function_at(a.function);
    subject.names[a.function] = f != nullptr && f->symbol != nullptr ? m.symbols().shown_name(*f->symbol) : a.function.str();
  }
  subject.model = &m;
  return out;
}

Result<int> EnumEditorTab::stage_proposals(const std::vector<ai::Proposal>& proposals) {
  if (session_ == nullptr) return fail(Errc::InvalidArgument, "there's no enum here");
  stop_editing();
  const auto index_of = [this](const std::string& name) {
    for (int i = 0; i < static_cast<int>(session_->values().size()); ++i) {
      if (session_->values()[static_cast<std::size_t>(i)].name == name) return i;
    }
    return -1;
  };
  const auto text_field = [](const changeset::Item& item, const char* key) -> std::optional<std::string> {
    const changeset::Value* v = item.get(key);
    return v != nullptr && v->as_text() != nullptr ? std::optional(*v->as_text()) : std::nullopt;
  };
  int staged = 0;
  QStringList failed;
  for (const ai::Proposal& p : proposals) {
    const auto stage = [&]() -> Result<void> {
      if (p.item.op == "type_rename") {
        const auto name = text_field(p.item, "name");
        if (!name) return fail(Errc::InvalidArgument, "no name");
        return session_->set_name(*name);
      }
      if (p.item.op != "type_enum_add") return fail(Errc::InvalidArgument, "not an enum's change: " + p.item.op);
      const auto name = text_field(p.item, "name");
      const changeset::Value* value = p.item.get("value");
      if (!name || value == nullptr || !value->as_int()) return fail(Errc::InvalidArgument, "no name or value");
      const std::optional<std::string> comment = text_field(p.item, "comment");
      // A value renamed: its entry, by its old name.
      std::optional<std::string> old;
      for (const changeset::Item& b : p.before) {
        if (b.op == "type_enum_remove") old = text_field(b, "name");
      }
      int at = old ? index_of(*old) : -1;
      if (at < 0) {
        auto added = session_->add(std::nullopt);
        if (!added) return std::unexpected(added.error());
        // Named first: the values are kept in order, so setting one moves its entry.
        if (auto r = session_->set_entry_name(*added, *name); !r) return r;
        at = index_of(*name);
        if (auto r = session_->set_entry_value(at, std::to_string(*value->as_int())); !r) return r;
        at = index_of(*name);
      } else if (session_->values()[static_cast<std::size_t>(at)].name != *name) {
        if (auto r = session_->set_entry_name(at, *name); !r) return r;
        at = index_of(*name);
      }
      if (comment && at >= 0) return session_->set_entry_comment(at, comment);
      return {};
    };
    if (auto done = stage(); done) {
      ++staged;
    } else {
      failed << QStringLiteral("%1: %2").arg(qs(p.where), qs(done.error().message));
    }
  }
  refresh();
  if (!failed.isEmpty()) {
    say(tr("Staged %n AI proposal(s); not: %1", nullptr, staged).arg(failed.join(QStringLiteral("; "))), true);
    if (staged == 0) return fail(Errc::InvalidArgument, failed.join(QStringLiteral("; ")).toStdString());
  } else {
    say(tr("Staged %n AI proposal(s): Apply keeps them", nullptr, staged));
  }
  return staged;
}

void EnumEditorTab::take_all_values() {
  const std::vector<edit::EnumSuggestion> all = seen_values_;
  for (std::size_t i = all.size(); i-- > 0;) {
    // Each taken makes the list shorter: the one at i is still the i-th.
    if (i < seen_values_.size()) take_value(static_cast<int>(i));
  }
}

}  // namespace geryon::ui
