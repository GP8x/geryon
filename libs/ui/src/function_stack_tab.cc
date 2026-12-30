// The Function dialog's Stack frame tab: Ghidra's stack editor (StackEditorProvider,
// StackEditorModel, StackEditorPanel) over the dialog's variables.

#include "geryon/ui/function_stack_tab.hh"

#include <QAbstractTableModel>
#include <QAction>
#include <QApplication>
#include <QFormLayout>
#include <QGridLayout>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QPainter>
#include <QPointer>
#include <QSplitter>
#include <QStyledItemDelegate>
#include <QTableView>
#include <QToolButton>
#include <QVBoxLayout>
#include <algorithm>
#include <limits>

#include "geryon/program/data_types.hh"
#include "geryon/ui/drop_down.hh"
#include "geryon/ui/icons.hh"
#include "geryon/ui/item_menu.hh"
#include "geryon/ui/messages.hh"
#include "geryon/ui/rows.hh"
#include "geryon/ui/theme_manager.hh"
#include "geryon/ui/words.hh"
#include "type_editor/layout_map.hh"
#include "type_editor/type_colors.hh"
#include "theme/tips.hh"

namespace geryon::ui {

using program::TypeKind;

namespace {

QString qs(const std::string& s) { return QString::fromStdString(s); }

QColor theme_color(std::string_view token, const QColor& fallback) {
  auto* themes = ThemeManager::instance();
  return themes != nullptr ? themes->color(token) : fallback;
}

QString number(int n, bool hex) { return hex ? qs(edit::StackFrame::hex(n)) : QString::number(n); }

/// Integer.decode: a sign, then 0x, 0X or # for hex, a leading 0 for octal, else decimal.
std::optional<int> decode(const QString& text) {
  QString t = text.trimmed();
  bool negative = false;
  if (t.startsWith(QLatin1Char('-')) || t.startsWith(QLatin1Char('+'))) {
    negative = t.startsWith(QLatin1Char('-'));
    t.remove(0, 1);
  }
  int base = 10;
  if (t.startsWith(QStringLiteral("0x"), Qt::CaseInsensitive)) {
    base = 16;
    t.remove(0, 2);
  } else if (t.startsWith(QLatin1Char('#'))) {
    base = 16;
    t.remove(0, 1);
  } else if (t.size() > 1 && t.startsWith(QLatin1Char('0'))) {
    base = 8;
    t.remove(0, 1);
  }
  if (t.isEmpty() || t.startsWith(QLatin1Char('-')) || t.startsWith(QLatin1Char('+'))) return std::nullopt;
  bool ok = false;
  const qlonglong v = t.toLongLong(&ok, base);
  if (!ok) return std::nullopt;
  const qlonglong signed_value = negative ? -v : v;
  if (signed_value < std::numeric_limits<int>::min() || signed_value > std::numeric_limits<int>::max()) return std::nullopt;
  return static_cast<int>(signed_value);
}

/// A count in a compact prompt: any number can be typed, and one below `low` or above `high` is
/// refused under the field in the words given rather than changed without a word.
std::optional<int> ask_count(QWidget* parent, Prompt p, int value, int low, int high, const QString& too_few, const QString& too_many) {
  p.check = [low, high, too_few, too_many](const QString& text) -> QString {
    const qlonglong n = text.toLongLong();
    if (n < low) return too_few;
    if (n > high) return too_many;
    return {};
  };
  const auto n = ui::prompt_number(parent, p, std::clamp(value, low, high), 0, std::numeric_limits<int>::max());
  if (!n) return std::nullopt;
  return static_cast<int>(std::clamp<std::int64_t>(*n, low, high));
}

/// The bytes of a type of no fixed length (a string) at an offset: 1 to `room`.
std::optional<int> ask_bytes(QWidget* parent, const QString& type, const QString& at, int room) {
  Prompt p;
  p.title = QObject::tr("How many bytes of %1 at %2?").arg(type, at);
  p.hint = room == 1 ? QObject::tr("At most 1 byte fits here") : QObject::tr("At most %1 bytes fit here").arg(room);
  p.accept = QObject::tr("Set type");
  return ask_count(parent, std::move(p), 1, 1, room, QObject::tr("At least 1 byte"),
                   room == 1 ? QObject::tr("Up to 1 byte fits here") : QObject::tr("Up to %1 bytes fit here").arg(room));
}

}  // namespace

/// The tab's table: a row a variable, a run of undefined bytes one gap row, and what a
/// variable that's a structure, union or array holds under it, read only.
class StackTableModel : public QAbstractTableModel {
 public:
  enum Column { Offset, Length, Type, Name, Comment, Count };
  static constexpr int kDepthRole = ui::DepthRole;   ///< the Offset cell's: how deep a row is
  static constexpr int kArrowRole = ui::ExpandRole;  ///< 0 none, 1 expandable, 2 expanded
  struct Shown {
    int offset = 0;      ///< the row's stack offset (a gap's first byte)
    int last = 0;        ///< its last byte's
    int variable = -1;   ///< the frame's, for a variable's row
    bool gap = false;
    int depth = 0;
    std::string key;     ///< what its expansion is remembered by
    bool expandable = false;
    // A row of what a variable holds.
    bool nested = false;
    std::int64_t type = 0;
    QString type_name, name;
    int more = 0;  ///< > 0: the row standing for that many more elements
  };

  explicit StackTableModel(FunctionStackTab& tab) : QAbstractTableModel(&tab), tab_(tab) {}

  void set_options(bool hex, bool gaps, int array_rows) {
    hex_ = hex;
    gaps_ = gaps;
    array_rows_ = std::max(1, array_rows);
  }
  [[nodiscard]] bool hex() const { return hex_; }

  void reload(const edit::StackFrame& frame) {
    beginResetModel();
    frame_ = &frame;
    shown_.clear();
    for (const edit::StackRow& r : frame.rows()) {
      if (r.variable < 0) {
        if (gaps_ && !shown_.empty() && shown_.back().gap && shown_.back().depth == 0 && shown_.back().last == r.offset - 1) {
          shown_.back().last = r.offset;
          continue;
        }
        Shown s;
        s.offset = s.last = r.offset;
        s.gap = gaps_;
        shown_.push_back(s);
        continue;
      }
      const edit::StackVariable& v = frame.variables()[static_cast<std::size_t>(r.variable)];
      Shown s;
      s.offset = r.offset;
      s.last = r.offset + r.length - 1;
      s.variable = r.variable;
      s.key = "v" + std::to_string(r.offset);
      const std::optional<std::int64_t> id = v.type ? tab_.host().type_id(*v.type) : std::nullopt;
      s.type = id.value_or(0);
      s.expandable = id && expands(*id);
      shown_.push_back(s);
      if (s.expandable && expanded_.contains(s.key)) expand(s.key, *id, r.offset, r.length, 1);
    }
    endResetModel();
  }

  [[nodiscard]] const Shown& shown(int row) const { return shown_[static_cast<std::size_t>(row)]; }
  [[nodiscard]] int shown_count() const { return static_cast<int>(shown_.size()); }
  /// The top-level row at a stack offset (or holding it).
  [[nodiscard]] int row_of(int offset) const {
    for (int i = 0; i < static_cast<int>(shown_.size()); ++i) {
      const Shown& s = shown_[static_cast<std::size_t>(i)];
      if (!s.nested && s.more == 0 && offset >= s.offset && offset <= s.last) return i;
    }
    return -1;
  }
  [[nodiscard]] bool expanded(const std::string& key) const { return expanded_.contains(key); }
  void set_expanded(const std::string& key, bool on) {
    if (on) {
      expanded_.insert(key);
    } else {
      std::erase_if(expanded_, [&](const std::string& k) { return k == key || k.starts_with(key + "/"); });
    }
  }

  int rowCount(const QModelIndex& parent) const override { return parent.isValid() ? 0 : static_cast<int>(shown_.size()); }
  int columnCount(const QModelIndex& parent) const override { return parent.isValid() ? 0 : Count; }

  QVariant headerData(int section, Qt::Orientation orientation, int role) const override {
    if (orientation != Qt::Horizontal || role != Qt::DisplayRole) return {};
    switch (section) {
      case Offset: return QObject::tr("Offset");
      case Length: return QObject::tr("Length");
      case Type: return QObject::tr("Data type");
      case Name: return QObject::tr("Name");
      case Comment: return QObject::tr("Comment");
      default: return {};
    }
  }

  QVariant data(const QModelIndex& index, int role) const override {
    if (!index.isValid() || frame_ == nullptr || index.row() >= static_cast<int>(shown_.size())) return {};
    const Shown& s = shown_[static_cast<std::size_t>(index.row())];
    if (role == kDepthRole) return index.column() == Offset ? QVariant(s.depth) : QVariant();
    if (role == kArrowRole) return index.column() == Offset && s.expandable ? (expanded_.contains(s.key) ? 2 : 1) : 0;
    if (role == Qt::BackgroundRole && s.depth % 2 == 1) return QApplication::palette().color(QPalette::AlternateBase);
    if (s.more > 0) {
      if (role == Qt::DisplayRole && index.column() == Type) return QObject::tr("… %1 more elements").arg(s.more);
      return {};
    }
    const program::DataTypeManager* types = tab_.host().types ? tab_.host().types() : nullptr;
    if (s.nested) {
      if (role == Qt::DisplayRole) {
        switch (index.column()) {
          case Offset: return number(s.offset, hex_);
          case Length: return number(s.last - s.offset + 1, hex_);
          case Type: return s.type_name;
          case Name: return s.name;
          default: return {};
        }
      }
      if (role == Qt::ForegroundRole && index.column() == Type && types != nullptr) return theme_color(kind_token(*types, s.type), QColor());
      if (role == Qt::ToolTipRole) return QObject::tr("What the variable holds, to look at: its own type is edited in its own editor");
      return {};
    }
    if (s.variable < 0) {
      // An undefined byte, or a run of them.
      if (role == Qt::DisplayRole || role == Qt::EditRole) {
        switch (index.column()) {
          case Offset: return number(s.offset, hex_);
          case Length: return number(s.last - s.offset + 1, hex_);
          case Type: {
            if (role == Qt::EditRole) return QString();
            const int n = s.last - s.offset + 1;
            return n == 1 ? QStringLiteral("undefined") : QObject::tr("%1 undefined bytes").arg(n);
          }
          default: return {};
        }
      }
      if (role == Qt::ForegroundRole && index.column() == Type) return theme_color("types.undefined", QColor());
      if (role == Qt::FontRole) {
        QFont f;
        f.setItalic(true);
        return f;
      }
      if (role == Qt::ToolTipRole) {
        return frame_->is_parameter_offset(s.offset) ? QObject::tr("Undefined bytes among the parameters") : QObject::tr("Undefined bytes among the locals");
      }
      return {};
    }
    const edit::StackVariable& v = frame_->variables()[static_cast<std::size_t>(s.variable)];
    if (role == Qt::DisplayRole || role == Qt::EditRole) {
      switch (index.column()) {
        case Offset: return number(v.offset, hex_);
        case Length:
          // "<length> (needs <its type's>)" where they differ.
          if (role == Qt::DisplayRole && v.type && v.type_length >= 0 && v.type_length != v.length) {
            return QObject::tr("%1 (needs %2)").arg(number(v.length, hex_), number(v.type_length, hex_));
          }
          return number(v.length, hex_);
        case Type: return v.type ? qs(v.type_name) : QStringLiteral("undefined");
        case Name: return qs(frame_->shown_name(s.variable));
        case Comment: return v.comment ? qs(*v.comment) : QString();
        default: return {};
      }
    }
    if (role == Qt::ForegroundRole) {
      if (index.column() == Type && types != nullptr) return theme_color(v.type ? kind_token(*types, s.type) : "types.undefined", QColor());
      if (index.column() == Name && !v.name) return theme_color("types.undefined", QColor());
    }
    if (role == Qt::ToolTipRole) {
      const QString what = frame_->is_parameter_offset(v.offset) ? QObject::tr("A parameter") : QObject::tr("A local");
      if (index.column() == Name && !v.name) return QObject::tr("%1, its default name").arg(what);
      return what;
    }
    return {};
  }

  Qt::ItemFlags flags(const QModelIndex& index) const override {
    if (!index.isValid() || index.row() >= static_cast<int>(shown_.size())) return Qt::NoItemFlags;
    const Shown& s = shown_[static_cast<std::size_t>(index.row())];
    Qt::ItemFlags f = Qt::ItemIsEnabled | Qt::ItemIsSelectable;
    if (s.nested || s.more > 0) return f;
    // isCellEditable: Offset on a variable; DataType, Name and Comment on every row.
    if (index.column() == Offset && s.variable >= 0) f |= Qt::ItemIsEditable;
    if (index.column() == Type || index.column() == Name || index.column() == Comment) f |= Qt::ItemIsEditable;
    return f;
  }

  bool setData(const QModelIndex& index, const QVariant& value, int role) override {
    if (role != Qt::EditRole || frame_ == nullptr || !index.isValid()) return false;
    const Shown s = shown_[static_cast<std::size_t>(index.row())];
    if (s.nested || s.more > 0) return false;
    const QString text = value.toString();
    const int at = s.offset;
    switch (index.column()) {
      case Offset: {
        // validateComponentOffset's first checks, in its words, then the move.
        const std::optional<int> to = decode(text);
        if (!to) {
          tab_.say(QObject::tr("\"%1\" is not a valid offset.").arg(text), true);
          return false;
        }
        if (*to < frame_->min_offset() || *to > frame_->max_offset()) {
          tab_.say(QObject::tr("%1 is not an offset in this stack frame.").arg(text), true);
          return false;
        }
        return tab_.change(QObject::tr("Move"), [&](edit::StackFrame& f) { return f.move(at, *to); });
      }
      case Type: {
        const QString typed = text.trimmed();
        if (typed.isEmpty()) return false;
        if (s.variable >= 0) {
          const edit::StackVariable& v = frame_->variables()[static_cast<std::size_t>(s.variable)];
          if (typed == qs(v.type ? v.type_name : std::string("undefined"))) return false;
        }
        auto typed_var = tab_.host().measure(typed);
        if (!typed_var) {
          tab_.say(qs(typed_var.error().message), true);
          return false;
        }
        edit::StackVariable v = *typed_var;
        if (v.type && v.length <= 0) {
          // A type of no fixed length: its bytes asked for, at most what fits.
          const int room = std::max(1, frame_->max_length(at));
          const std::optional<int> n = ask_bytes(&tab_, typed, number(at, hex_), room);
          if (!n) return false;
          v.length = *n;
        }
        return tab_.change(QObject::tr("Set Datatype"), [&](edit::StackFrame& f) { return f.set_type(at, v); });
      }
      case Name:
        return tab_.change(QObject::tr("Rename"), [&](edit::StackFrame& f) {
          return f.set_name(at, text.isEmpty() ? std::nullopt : std::optional<std::string>(text.toStdString()), tab_.host().taken);
        });
      case Comment:
        return tab_.change(QObject::tr("Comment"), [&](edit::StackFrame& f) {
          return f.set_comment(at, text.isEmpty() ? std::nullopt : std::optional<std::string>(text.toStdString()));
        });
      default: return false;
    }
  }

 private:
  [[nodiscard]] bool expands(std::int64_t id) const {
    const program::DataTypeManager* types = tab_.host().types ? tab_.host().types() : nullptr;
    if (types == nullptr) return false;
    const program::DataTypeRecord* r = types->find(id);
    while (r != nullptr && r->kind == TypeKind::Typedef) r = types->find(r->target);
    return r != nullptr && (r->kind == TypeKind::Composite || (r->kind == TypeKind::Array && r->count > 0));
  }

  void expand(const std::string& key, std::int64_t id, int offset, int length, int depth) {
    const program::DataTypeManager* types = tab_.host().types ? tab_.host().types() : nullptr;
    if (types == nullptr || depth > 16) return;
    const program::DataTypeRecord* r = types->find(id);
    while (r != nullptr && r->kind == TypeKind::Typedef) r = types->find(r->target);
    if (r == nullptr) return;
    const auto add = [&](int at, int bytes, std::int64_t type, const QString& name, const std::string& sub) {
      Shown s;
      s.nested = true;
      s.offset = at;
      s.last = at + std::max(bytes, 1) - 1;
      s.depth = depth;
      s.type = type;
      s.type_name = type == 0 ? QStringLiteral("undefined") : qs(types->display_name(type));
      s.name = name;
      s.key = key + sub;
      s.expandable = expands(type);
      shown_.push_back(s);
      if (s.expandable && expanded_.contains(s.key)) expand(s.key, type, at, bytes, depth + 1);
    };
    if (r->kind == TypeKind::Composite) {
      std::vector<program::TypeComponent> parts = r->components;
      std::ranges::sort(parts, {}, &program::TypeComponent::ordinal);
      for (const program::TypeComponent& c : parts) {
        add(offset + (r->is_union ? 0 : c.offset), c.length, c.type, c.name ? qs(*c.name) : QString(), "/m" + std::to_string(c.ordinal));
      }
      return;
    }
    if (r->kind != TypeKind::Array || r->count <= 0) return;
    const int element = length > 0 ? length / r->count : std::max(1, types->length(r->target));
    const int shown = std::min(r->count, array_rows_);
    for (int i = 0; i < shown; ++i) add(offset + i * element, element, r->target, QStringLiteral("[%1]").arg(i), "/e" + std::to_string(i));
    if (r->count > shown) {
      Shown more;
      more.more = r->count - shown;
      more.depth = depth;
      shown_.push_back(more);
    }
  }

  FunctionStackTab& tab_;
  const edit::StackFrame* frame_ = nullptr;
  std::vector<Shown> shown_;
  std::set<std::string> expanded_;
  bool hex_ = true, gaps_ = true;
  int array_rows_ = 64;
};

namespace {

/// The Offset column with a tree's arrow on a row that shows more under it; the DataType column
/// completed as the type editors complete it.
/// The row design, with the type's cell edited against the known type names.
class StackDelegate : public ui::RowDelegate {
 public:
  StackDelegate(std::function<QStringList()> names, QAbstractItemView* view) : RowDelegate(view), names_(std::move(names)) {}

  QWidget* createEditor(QWidget* parent, const QStyleOptionViewItem& option, const QModelIndex& index) const override {
    if (index.column() != StackTableModel::Type) return QStyledItemDelegate::createEditor(parent, option, index);
    auto* line = new QLineEdit(parent);
    new Completions(line, names_ ? names_() : QStringList());
    return line;
  }

 private:
  std::function<QStringList()> names_;
};

}  // namespace

FunctionStackTab::FunctionStackTab(Host host, bool hex, bool gaps, int array_rows, QWidget* parent)
    : QWidget(parent), host_(std::move(host)), hex_(hex), gaps_(gaps), array_rows_(array_rows) {
  setObjectName(QStringLiteral("FunctionStackTab"));
  auto* layout = new QVBoxLayout(this);
  layout->setContentsMargins(0, 0, 0, 0);
  layout->setSpacing(space(Space::S));
  // StackEditorPanel's two rows, with the function's purge beside them: a label stands by its own
  // field, further from the one before it.
  auto* fields = new QGridLayout;
  fields->setHorizontalSpacing(space(Space::S));
  fields->setVerticalSpacing(space(Space::S));
  const auto field = [&](const QString& label, const char* name, bool editable, int row, int column) {
    auto* edit = new QLineEdit(this);
    edit->setObjectName(QString::fromLatin1(name));
    edit->setReadOnly(!editable);
    edit->setMaximumWidth(120);
    auto* words = new QLabel(label, this);
    if (column > 0) words->setContentsMargins(space(Space::S), 0, 0, 0);
    fields->addWidget(words, row, column * 2);
    fields->addWidget(edit, row, column * 2 + 1);
    return edit;
  };
  frame_size_ = field(tr("Frame size"), "StackFrameSize", false, 0, 0);
  return_offset_ = field(tr("Return address offset"), "StackReturnOffset", true, 0, 1);
  local_size_ = field(tr("Local size"), "StackLocalSize", true, 0, 2);
  parameter_offset_ = field(tr("Parameter offset"), "StackParameterOffset", false, 1, 0);
  parameter_size_ = field(tr("Parameter size"), "StackParameterSize", true, 1, 1);
  purge_ = field(tr("Bytes purged"), "StackPurge", true, 1, 2);
  purge_->setPlaceholderText(tr("unknown"));
  purge_->setMinimumWidth(words_width(purge_->placeholderText(), font()) + 3 * space(Space::S));
  local_size_->setToolTip(tr("Grows the frame below its locals, or trims it there (asking first when that takes variables). Space with no variables "
                             "isn't kept: a function's sizes are worked out from its variables."));
  parameter_size_->setToolTip(tr("Grows the frame past its parameters, or trims it there (asking first when that takes variables). Space with no "
                                 "variables isn't kept: a function's sizes are worked out from its variables."));
  fields->setColumnStretch(6, 1);
  layout->addLayout(fields);
  connect(local_size_, &QLineEdit::editingFinished, this, [this] { set_local_size(local_size_->text()); });
  connect(parameter_size_, &QLineEdit::editingFinished, this, [this] { set_parameter_size(parameter_size_->text()); });

  // The actions, as buttons; their keys (the keymaps', set_keys) on the table.
  auto* tools = new QHBoxLayout;
  const auto tool = [&](const char* glyph, const QString& tip, const char* name, const char* id, void (FunctionStackTab::*run)()) {
    auto* b = new QToolButton(this);
    b->setObjectName(QString::fromLatin1(name));
    b->setIcon(icon(glyph));
    b->setAutoRaise(true);
    b->setToolTip(tip);
    buttons_[QString::fromLatin1(id)] = {b, tip};
    tools->addWidget(b);
    connect(b, &QToolButton::clicked, this, run);
    return b;
  };
  undo_button_ = tool("undo-2", tr("Undo"), "StackUndo", "stack_editor.undo", &FunctionStackTab::undo);
  redo_button_ = tool("redo-2", tr("Redo"), "StackRedo", "stack_editor.redo", &FunctionStackTab::redo);
  tool("eraser", tr("Clear Components"), "StackClear", "stack_editor.clear", &FunctionStackTab::clear);
  tool("x", tr("Delete Components"), "StackDelete", "stack_editor.delete", &FunctionStackTab::remove);
  tool("asterisk", tr("Create Pointer"), "StackPointer", "stack_editor.pointer", &FunctionStackTab::create_pointer);
  tool("brackets", tr("Create Array…"), "StackArray", "stack_editor.array", &FunctionStackTab::create_array);
  tool("square-pen", tr("Edit Component"), "StackEditComponent", "stack_editor.edit_component", &FunctionStackTab::edit_component);
  tool("hash", tr("Show Numbers in Hexadecimal"), "StackHex", "stack_editor.hex", &FunctionStackTab::toggle_hex);
  tools->addStretch(1);
  layout->addLayout(tools);

  map_ = new LayoutMap(this);
  map_->setObjectName(QStringLiteral("StackMap"));
  table_ = new QTableView(this);
  table_->setObjectName(QStringLiteral("StackTable"));
  model_ = new StackTableModel(*this);
  model_->set_options(hex, gaps, array_rows);
  table_->setModel(model_);
  ui::use_row_design(table_, new StackDelegate(host_.type_names, table_));
  table_->setSelectionBehavior(QAbstractItemView::SelectRows);
  table_->setSelectionMode(QAbstractItemView::ExtendedSelection);
  // Keys are the actions'; a cell is edited with F2 or a double-click.
  table_->setEditTriggers(QAbstractItemView::EditKeyPressed | QAbstractItemView::DoubleClicked);
  table_->setShowGrid(false);
  table_->verticalHeader()->hide();
  table_->horizontalHeader()->setStretchLastSection(true);
  table_->setColumnWidth(StackTableModel::Offset, 110);
  table_->setColumnWidth(StackTableModel::Length, 90);
  table_->setColumnWidth(StackTableModel::Type, 200);
  table_->setColumnWidth(StackTableModel::Name, 160);
  // The map and the table share the height; the table always shows a few rows.
  auto* split = new QSplitter(Qt::Vertical, this);
  split->setChildrenCollapsible(false);
  split->addWidget(map_);
  split->addWidget(table_);
  split->setStretchFactor(0, 1);
  split->setStretchFactor(1, 1);
  constexpr int kLeastRows = 4;
  table_->setMinimumHeight(table_->horizontalHeader()->sizeHint().height() + kLeastRows * ui::design_row_height(table_->font()));
  layout->addWidget(split, 1);
  status_ = new QLabel(this);
  status_->setObjectName(QStringLiteral("StackStatus"));
  status_->setWordWrap(true);
  status_->hide();
  layout->addWidget(status_);

  table_->setContextMenuPolicy(Qt::CustomContextMenu);
  connect(table_, &QTableView::customContextMenuRequested, this, [this](const QPoint& at) {
    ItemMenu menu(this);
    menu.addAction(tr("Clear Components"), this, &FunctionStackTab::clear);
    menu.addAction(tr("Delete Components"), this, &FunctionStackTab::remove);
    menu.addAction(tr("Create Pointer"), this, &FunctionStackTab::create_pointer);
    menu.addAction(tr("Create Array…"), this, &FunctionStackTab::create_array);
    menu.addAction(tr("Edit Component"), this, &FunctionStackTab::edit_component);
    menu.addSeparator();
    menu.addAction(tr("Show or Hide What It Holds"), this, &FunctionStackTab::toggle_expanded);
    menu.exec(table_->viewport()->mapToGlobal(at));
  });
  connect(table_, &QTableView::doubleClicked, this, [this](const QModelIndex& at) {
    if (at.isValid() && at.column() == StackTableModel::Offset && model_->shown(at.row()).expandable) toggle_expanded();
  });
  connect(table_->selectionModel(), &QItemSelectionModel::selectionChanged, this, [this] {
    // The map's blocks of the rows chosen.
    std::set<int> chosen;
    const std::vector<edit::StackRow> rows = frame_.rows();
    const Picked p = picked();
    for (int i = 0; i < static_cast<int>(rows.size()); ++i) {
      if (p.runs > 0 && rows[static_cast<std::size_t>(i)].offset >= p.from && rows[static_cast<std::size_t>(i)].offset <= p.to) chosen.insert(i);
    }
    map_->set_selected(chosen);
  });
  connect(map_, &LayoutMap::row_clicked, this, [this](int row, bool) {
    const std::vector<edit::StackRow> rows = frame_.rows();
    if (row >= 0 && row < static_cast<int>(rows.size())) select_offset(rows[static_cast<std::size_t>(row)].offset);
  });
  connect(map_, &LayoutMap::moved, this, [this](int row, int offset, bool) {
    // A variable dragged: as its Offset cell moves it.
    const std::vector<edit::StackRow> rows = frame_.rows();
    if (row < 0 || row >= static_cast<int>(rows.size())) return;
    const int from = rows[static_cast<std::size_t>(row)].offset, to = frame_.min_offset() + offset;
    if (change(tr("Move"), [&](edit::StackFrame& f) { return f.move(from, to); })) select_offset(to);
  });
  connect(map_, &LayoutMap::type_wanted, this, [this](int first, int, const QString& typed) {
    const std::vector<edit::StackRow> rows = frame_.rows();
    if (first < 0 || first >= static_cast<int>(rows.size())) return;
    const int at = rows[static_cast<std::size_t>(first)].offset;
    auto v = host_.measure(typed);
    if (!v) return say(qs(v.error().message), true);
    if (change(tr("Set Datatype"), [&](edit::StackFrame& f) { return f.set_type(at, *v); })) select_offset(at);
  });
  refresh();
}

void FunctionStackTab::set_keys(const std::function<QList<QKeySequence>(const QString& id)>& keys) {
  // The stack editor's commands' keys, from the keymaps: on the table, and in the buttons' tips.
  for (QAction* a : key_actions_) delete a;
  key_actions_.clear();
  const std::pair<const char*, void (FunctionStackTab::*)()> kCommands[] = {
      {"stack_editor.undo", &FunctionStackTab::undo},          {"stack_editor.redo", &FunctionStackTab::redo},
      {"stack_editor.clear", &FunctionStackTab::clear},        {"stack_editor.delete", &FunctionStackTab::remove},
      {"stack_editor.pointer", &FunctionStackTab::create_pointer}, {"stack_editor.array", &FunctionStackTab::create_array},
      {"stack_editor.edit_component", &FunctionStackTab::edit_component}, {"stack_editor.hex", &FunctionStackTab::toggle_hex},
      {"stack_editor.expand", &FunctionStackTab::toggle_expanded}, {"stack_editor.cycle_integer", &FunctionStackTab::cycle_integer},
      {"stack_editor.cycle_float", &FunctionStackTab::cycle_float}, {"stack_editor.cycle_char", &FunctionStackTab::cycle_char},
  };
  for (const auto& [id, run] : kCommands) {
    const QString name = QString::fromLatin1(id);
    const QList<QKeySequence> sequences = keys ? keys(name) : QList<QKeySequence>{};
    if (const auto b = buttons_.find(name); b != buttons_.end()) {
      set_tip_keys(b->second.first, sequences.isEmpty() ? QKeySequence() : sequences.front());
    }
    if (sequences.isEmpty()) continue;
    auto* a = new QAction(table_);
    a->setObjectName(name);
    a->setShortcuts(sequences);
    a->setShortcutContext(Qt::WidgetWithChildrenShortcut);
    table_->addAction(a);
    connect(a, &QAction::triggered, this, run);
    key_actions_.push_back(a);
  }
}

void FunctionStackTab::refresh() {
  frame_ = host_.frame ? host_.frame() : edit::StackFrame();
  show_frame();
}

void FunctionStackTab::show_frame() {
  const Picked before = picked();
  model_->set_options(hex_, gaps_, array_rows_);
  model_->reload(frame_);
  frame_size_->setText(number(frame_.frame_size(), hex_));
  if (!local_size_->hasFocus()) local_size_->setText(number(frame_.local_size(), hex_));
  if (!parameter_size_->hasFocus()) parameter_size_->setText(number(frame_.parameter_size(), hex_));
  parameter_offset_->setText(number(frame_.parameter_offset(), hex_));
  // The map: the frame's rows from its lowest offset, the return address and parameters marked.
  std::vector<changeset::EditorRow> rows;
  int ordinal = 0;
  const program::DataTypeManager* types = host_.types ? host_.types() : nullptr;
  for (const edit::StackRow& r : frame_.rows()) {
    changeset::EditorRow e;
    e.ordinal = ordinal++;
    e.offset = r.offset - frame_.min_offset();
    e.length = r.length;
    e.undefined = r.variable < 0;
    if (r.variable >= 0) {
      const edit::StackVariable& v = frame_.variables()[static_cast<std::size_t>(r.variable)];
      e.type = v.type ? host_.type_id(*v.type).value_or(0) : 0;
      e.type_name = v.type ? v.type_name : "undefined";
      e.name = frame_.shown_name(r.variable);
    }
    rows.push_back(std::move(e));
  }
  LayoutMap::Look look;
  look.hex = hex_;
  look.movable = true;
  look.resizable = false;
  look.base = frame_.min_offset();
  look.color = [this, types](std::int64_t type) {
    const QColor plain = palette().color(QPalette::Text);
    return types != nullptr ? theme_color(kind_token(*types, type), plain) : plain;
  };
  look.alignment = [](std::int64_t) { return 1; };
  look.marks = {{frame_.parameter_offset() - frame_.min_offset(), tr("params")}};
  if (frame_.return_offset() >= frame_.min_offset() && frame_.return_offset() <= frame_.max_offset()) {
    look.marks.emplace_back(frame_.return_offset() - frame_.min_offset(), tr("return"));
  }
  map_->show_rows(std::move(rows), frame_.frame_size(), look);
  map_->setVisible(frame_.frame_size() > 0);
  // Room for a few of its lines, however the splitter first shared the space.
  map_->setMinimumHeight(std::min(map_->sizeHint().height(), 150));
  map_->setMaximumHeight(map_->sizeHint().height());  // what it doesn't need is the table's
  undo_button_->setEnabled(host_.can_undo && host_.can_undo());
  undo_button_->setToolTip(undo_button_->isEnabled() ? tr("Undo %1").arg(host_.undo_name()) : tr("Nothing to undo"));
  redo_button_->setEnabled(host_.can_redo && host_.can_redo());
  redo_button_->setToolTip(redo_button_->isEnabled() ? tr("Redo %1").arg(host_.redo_name()) : tr("Nothing to redo"));
  if (before.runs > 0) select_offset(before.from);
}

void FunctionStackTab::say(const QString& text, bool error) {
  status_->setText(text);
  status_->setVisible(!text.isEmpty());
  QPalette p = status_->palette();
  p.setColor(QPalette::WindowText, error ? theme_color("ui.error", palette().color(QPalette::WindowText)) : palette().color(QPalette::WindowText));
  status_->setPalette(p);
  if (error) QApplication::beep();
}

bool FunctionStackTab::change(const QString& name, const std::function<Result<void>(edit::StackFrame&)>& edit) {
  edit::StackFrame next = frame_;
  if (auto r = edit(next); !r) {
    say(qs(r.error().message), true);
    return false;
  }
  if (auto r = host_.take(name, next); !r) {
    say(qs(r.error().message), true);
    return false;
  }
  say({});
  refresh();
  return true;
}

FunctionStackTab::Picked FunctionStackTab::picked() const {
  Picked p;
  if (table_ == nullptr) return p;
  QModelIndexList rows = table_->selectionModel()->selectedRows();
  std::ranges::sort(rows, {}, &QModelIndex::row);
  int last_row = -2;
  for (const QModelIndex& i : rows) {
    if (i.row() >= model_->shown_count()) continue;
    const StackTableModel::Shown& s = model_->shown(i.row());
    if (s.nested || s.more > 0) continue;
    if (p.runs == 0) {
      p.from = s.offset;
      p.first_row = i.row();
      p.runs = 1;
    } else if (i.row() != last_row + 1) {
      ++p.runs;
    }
    p.to = s.last;
    last_row = i.row();
  }
  if (p.runs == 0 && table_->currentIndex().isValid() && table_->currentIndex().row() < model_->shown_count()) {
    const StackTableModel::Shown& s = model_->shown(table_->currentIndex().row());
    if (!s.nested && s.more == 0) {
      p.from = s.offset;
      p.to = s.last;
      p.first_row = table_->currentIndex().row();
      p.runs = 1;
    }
  }
  return p;
}

void FunctionStackTab::select_offset(int offset) {
  const int row = model_->row_of(offset);
  if (row < 0) return;
  const QModelIndex at = model_->index(row, StackTableModel::Type);
  table_->setCurrentIndex(at);
  table_->selectionModel()->select(QItemSelection(model_->index(row, 0), model_->index(row, StackTableModel::Count - 1)), QItemSelectionModel::ClearAndSelect);
  table_->scrollTo(at);
}

void FunctionStackTab::clear() {
  // ClearAction: the variables in the selection made undefined bytes.
  const Picked p = picked();
  if (p.runs == 0) return say(tr("Clearing is not allowed."), true);
  QModelIndexList rows = table_->selectionModel()->selectedRows();
  if (change(tr("Clear"), [&](edit::StackFrame& f) {
        for (const QModelIndex& i : rows) {
          const StackTableModel::Shown& s = model_->shown(i.row());
          if (!s.nested && s.more == 0) f.clear(s.offset, s.last);
        }
        if (rows.isEmpty()) f.clear(p.from, p.to);
        return Result<void>{};
      })) {
    select_offset(p.from);
  }
}

void FunctionStackTab::remove() {
  // DeleteAction: one range at an end of the frame.
  const Picked p = picked();
  if (p.runs != 1) return say(tr("Deleting is not allowed."), true);
  const int from = p.from, to = p.to;
  if (change(tr("Delete"), [&](edit::StackFrame& f) { return f.remove(from, to); })) select_offset(std::max(from, frame_.min_offset()));
}

void FunctionStackTab::create_pointer() {
  // PointerAction: a pointer at the first row, to what's there (pointers stack).
  const Picked p = picked();
  if (p.runs == 0) return say(tr("A component must be selected."), true);
  const int at = p.from;
  const int v = frame_.at(at);
  const QString typed = v >= 0 && frame_.variables()[static_cast<std::size_t>(v)].type ? qs(frame_.variables()[static_cast<std::size_t>(v)].type_name) + QStringLiteral(" *")
                                                                                       : QStringLiteral("pointer");
  auto measured = host_.measure(typed);
  if (!measured) return say(qs(measured.error().message), true);
  if (change(tr("Create Pointer"), [&](edit::StackFrame& f) { return f.set_type(at, *measured); })) select_offset(at);
}

void FunctionStackTab::create_array() {
  // ArrayAction: one defined variable, as many elements as fit.
  const Picked p = picked();
  if (p.runs != 1) return say(tr("Can only create arrays on a contiguous selection."), true);
  const int v = frame_.at(p.from);
  if (v < 0 || !frame_.variables()[static_cast<std::size_t>(v)].type) return say(tr("Can only create arrays on a defined stack variable."), true);
  const edit::StackVariable& var = frame_.variables()[static_cast<std::size_t>(v)];
  const int element = std::max(1, var.type_length > 0 ? var.type_length : var.length);
  const int max = std::max(1, frame_.max_length(var.offset) / element);
  Prompt how_many;
  how_many.title = tr("Make %1 an array of how many %2?").arg(qs(frame_.shown_name(v)), qs(var.type_name));
  how_many.hint = tr("At most %1 fit before the next variable").arg(max);
  how_many.accept = tr("Create array");
  const std::optional<int> n = ask_count(this, std::move(how_many), 1, 1, max, tr("At least 1"), tr("Up to %1 fit here").arg(max));
  if (!n) return;
  auto measured = host_.measure(qs(var.type_name) + QStringLiteral("[%1]").arg(*n));
  if (!measured) return say(qs(measured.error().message), true);
  const int at = var.offset;
  if (change(tr("Create Array"), [&](edit::StackFrame& f) { return f.set_type(at, *measured); })) select_offset(at);
}

void FunctionStackTab::edit_component() {
  // EditComponentAction: the base type, pointers, arrays and typedefs taken off.
  const Picked p = picked();
  const int v = p.runs > 0 ? frame_.at(p.from) : -1;
  const program::DataTypeManager* types = host_.types ? host_.types() : nullptr;
  if (v < 0 || types == nullptr || !frame_.variables()[static_cast<std::size_t>(v)].type) return say(tr("Can only edit a structure, union, enum or function-definition."), true);
  std::optional<std::int64_t> at = host_.type_id(*frame_.variables()[static_cast<std::size_t>(v)].type);
  for (int guard = 0; at && guard < 64; ++guard) {
    const program::DataTypeRecord* r = types->find(*at);
    if (r == nullptr) break;
    if (r->kind == TypeKind::Pointer || r->kind == TypeKind::Array || r->kind == TypeKind::Typedef) {
      at = r->target;
      continue;
    }
    if (r->kind == TypeKind::Composite || r->kind == TypeKind::Enum || r->kind == TypeKind::FunctionDef) {
      if (host_.edit_type) host_.edit_type(qs(types->path(*at)));
      return;
    }
    break;
  }
  say(tr("Can only edit a structure, union, enum or function-definition."), true);
}

void FunctionStackTab::toggle_hex() {
  hex_ = !hex_;
  show_frame();
}

void FunctionStackTab::cycle(int group) {
  // CycleGroupAction: the group's next type that fits the row.
  static const std::vector<std::vector<QString>> kGroups = {{QStringLiteral("byte"), QStringLiteral("word"), QStringLiteral("dword"), QStringLiteral("qword")},
                                                            {QStringLiteral("float"), QStringLiteral("double"), QStringLiteral("longdouble")},
                                                            {QStringLiteral("char"), QStringLiteral("string")}};
  const Picked p = picked();
  if (p.runs != 1 || group < 0 || group >= static_cast<int>(kGroups.size())) return say(tr("Can only cycle when a single row is selected."), true);
  const auto& names = kGroups[static_cast<std::size_t>(group)];
  const int at = p.from;
  const int v = frame_.at(at);
  const QString now = v >= 0 && frame_.variables()[static_cast<std::size_t>(v)].type ? qs(frame_.variables()[static_cast<std::size_t>(v)].type_name) : QString();
  const auto here = std::ranges::find(names, now);
  const std::size_t start = here == names.end() ? 0 : static_cast<std::size_t>(here - names.begin()) + 1;
  const int room = frame_.max_length(at);
  for (std::size_t i = 0; i < names.size(); ++i) {
    const QString& next = names[(start + i) % names.size()];
    auto measured = host_.measure(next);
    if (!measured) continue;
    edit::StackVariable m = *measured;
    if (m.length <= 0) {
      const std::optional<int> n = ask_bytes(this, next, number(at, hex_), std::max(1, room));
      if (!n) return;
      m.length = *n;
    }
    if (m.length > room) continue;
    if (change(tr("Cycle"), [&](edit::StackFrame& f) { return f.set_type(at, m); })) select_offset(at);
    return;
  }
  say(tr("No data type in the cycle group fits."), true);
}

void FunctionStackTab::undo() {
  if (!host_.can_undo || !host_.can_undo()) return;
  host_.undo();
  refresh();
}

void FunctionStackTab::redo() {
  if (!host_.can_redo || !host_.can_redo()) return;
  host_.redo();
  refresh();
}

void FunctionStackTab::toggle_expanded() {
  const QModelIndex at = table_->currentIndex();
  if (!at.isValid() || at.row() >= model_->shown_count()) return;
  const StackTableModel::Shown s = model_->shown(at.row());
  if (!s.expandable) return say(tr("Only a structure, union or array shows more under its row."), true);
  model_->set_expanded(s.key, !model_->expanded(s.key));
  model_->reload(frame_);
  for (int i = 0; i < model_->shown_count(); ++i) {
    if (model_->shown(i).key == s.key) {
      table_->setCurrentIndex(model_->index(i, StackTableModel::Offset));
      table_->selectionModel()->select(QItemSelection(model_->index(i, 0), model_->index(i, StackTableModel::Count - 1)), QItemSelectionModel::ClearAndSelect);
      break;
    }
  }
}

QStringList FunctionStackTab::trimmed_names(const std::vector<int>& removed) const {
  QStringList names;
  for (const int i : removed) names << qs(frame_.shown_name(i));
  return names;
}

void FunctionStackTab::trimmed(const QStringList& names, const QString& what) {
  // A trim that took variables names them, with the tab's own undo to bring them back.
  if (names.isEmpty()) return;
  Note note;
  const QString step = host_.undo_name ? host_.undo_name() : QString();
  note.undo = [tab = QPointer<FunctionStackTab>(this), step] {
    if (tab == nullptr) return;
    const Host& host = tab->host_;
    if (!host.can_undo || !host.can_undo() || (host.undo_name && host.undo_name() != step)) {
      notify_refusal(tab, tr("%1 isn't the last change any more: undo it with the tab's Undo").arg(step));
      return;
    }
    tab->undo();
  };
  ui::notify(this, tr("Removed %1 with the smaller %2").arg(names.join(QStringLiteral(", ")), what), Tone::Neutral, std::move(note));
}

void FunctionStackTab::set_local_size(const QString& text) {
  // StackEditorPanel's Local Size: Integer.decode; not below 0.
  const std::optional<int> size = decode(text);
  if (!size) {
    say(tr("Invalid local size \"%1\".").arg(text), true);
    return show_frame();
  }
  if (*size < 0) {
    say(tr("Local size cannot be negative."), true);
    return show_frame();
  }
  if (*size == frame_.local_size()) return;
  const QStringList removed = trimmed_names(frame_.removed_by_local_size(*size));
  const int n = *size;
  if (change(tr("Set Local Size"), [n](edit::StackFrame& f) { return f.set_local_size(n); })) trimmed(removed, tr("local size"));
}

void FunctionStackTab::set_parameter_size(const QString& text) {
  // Parameter Size: a negative one changes nothing, as Ghidra's doesn't.
  const std::optional<int> size = decode(text);
  if (!size) {
    say(tr("Invalid parameter size \"%1\".").arg(text), true);
    return show_frame();
  }
  if (*size < 0 || *size == frame_.parameter_size()) return show_frame();
  const QStringList removed = trimmed_names(frame_.removed_by_parameter_size(*size));
  const int n = *size;
  if (change(tr("Set Parameter Size"), [n](edit::StackFrame& f) { return f.set_parameter_size(n); })) trimmed(removed, tr("parameter size"));
}

}  // namespace geryon::ui
