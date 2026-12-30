// The structure and union editor tab: a header of the type's name, description, size, alignment
// and packing; a table of its members (a run of undefined bytes one gap row); Ghidra's editor
// actions on the selection; its own undo; Apply.

#include "geryon/ui/type_editor_tab.hh"

#include <QAbstractTableModel>
#include <QApplication>
#include <QComboBox>
#include <QGuiApplication>
#include <QScopeGuard>
#include <QSplitter>
#include <QMimeData>
#include <set>
#include <QPainter>
#include <QTabWidget>
#include <QCursor>
#include <QListWidget>
#include <QDialog>
#include <QFrame>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QJsonObject>
#include <QKeyEvent>
#include <QLabel>
#include <QLineEdit>
#include <QPointer>
#include <QPushButton>
#include <QRegularExpression>
#include <QScrollBar>
#include <QSpinBox>
#include <QStringListModel>
#include <QStyledItemDelegate>
#include <QTableView>
#include <QToolButton>
#include <QVBoxLayout>
#include <algorithm>
#include <limits>

#include "geryon/changeset/apply.hh"
#include "geryon/changeset/changeset.hh"
#include "geryon/changeset/type_session.hh"
#include "geryon/changeset/type_c.hh"
#include "geryon/edit/editor.hh"
#include "geryon/edit/evidence.hh"
#include "geryon/edit/type_view.hh"
#include "geryon/edit/value_preview.hh"
#include "geryon/program/data_types.hh"
#include "geryon/program/type_text.hh"
#include "geryon/settings/files.hh"
#include "geryon/settings/store.hh"
#include "geryon/ui/archive_document.hh"
#include "geryon/ui/drop_down.hh"
#include "geryon/ui/icons.hh"
#include "geryon/ui/messages.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/rows.hh"
#include "geryon/ui/theme_manager.hh"
#include "geryon/ui_core/ui_settings.hh"
#include "type_editor/evidence_pane.hh"
#include "type_editor/evidence_search.hh"
#include "type_editor/layout_map.hh"
#include "type_editor/type_colors.hh"
#include "type_editor/before_after.hh"
#include "type_editor/c_view.hh"
#include "type_editor/bitfield_dialog.hh"
#include "type_editor/settings_dialog.hh"
#include "geryon/program/data.hh"
#include "geryon/program/settings.hh"
#include "geryon/program/symbols.hh"
#include "geryon/listing/model.hh"
#include "geryon/ui/shell_style.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui/fonts.hh"
#include "geryon/ui_core/design.hh"
#include "editor_tools.hh"
#include "folding_row.hh"
#include "refusal.hh"

namespace geryon::ui {


using changeset::EditorRow;
using changeset::RowSelection;
using program::TypeKind;

namespace {

QString qs(const std::string& s) { return QString::fromStdString(s); }

QColor theme_color(std::string_view token, const QColor& fallback) {
  auto* themes = ThemeManager::instance();
  return themes != nullptr ? themes->color(token) : fallback;
}

QString number(int n, bool hex) { return hex ? QStringLiteral("0x%1").arg(n, 0, 16) : QString::number(n); }

/// A member as the table names it: its name, else its default name (an undefined byte by its type).
QString member_name(const EditorRow& r) { return r.name ? qs(*r.name) : r.undefined ? qs(r.type_name) : qs(r.default_name); }

/// What to select, where an act on fields has none among the rows chosen of `here`; empty where it has.
QString no_field(bool on_element, const RowSelection& chosen, const std::vector<EditorRow>& here, const QString& wanted = TypeEditorTab::tr("Select a field")) {
  if (on_element) return TypeEditorTab::tr("An array's elements change with the array: select the array's row.");
  const std::vector<int> rows = chosen.rows();
  const bool any = std::ranges::any_of(rows, [&here](int r) { return r >= 0 && r < static_cast<int>(here.size()) && !here[static_cast<std::size_t>(r)].blank; });
  return any ? QString() : wanted;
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

}  // namespace

/// The table's rows: the session's, a run of undefined bytes folded into one gap row; a
/// member that's a structure or union (or a typedef of one), or an array, expanded in place under
/// its row.
class TypeTableModel : public QAbstractTableModel {
 public:
  /// Uses last, and not selectable: a row is selected by the columns it had before.
  enum Column { Offset, Length, Type, Name, Comment, Uses, Count };
  static constexpr int kDepthRole = ui::DepthRole;   ///< the Offset cell's: how deep a row is
  static constexpr int kArrowRole = ui::ExpandRole;  ///< 0 none, 1 expandable, 2 expanded
  /// A structure or union shown: the edited one, or one expanded in place under a row.
  struct Level {
    std::int64_t composite = 0;  ///< the copy's id
    std::string key;             ///< the row it's under: "" for the edited type
    int base = 0;                ///< its offset in the edited type
    int depth = 0;
    bool is_union = false, packed = false;
    std::vector<EditorRow> rows;
  };
  struct Shown {
    int level = 0;
    int first = 0, last = 0;  ///< the level's rows [first, last]
    bool gap = false;
    int depth = 0;
    std::string key;  ///< what its expansion is remembered by
    bool expandable = false;
    /// An array's element, of no level's rows: changed through the array.
    bool element = false;
    int index = 0;
    std::int64_t type = 0;
    int offset = 0, length = 0;
    int more = 0;  ///< > 0: the row standing for that many more elements
    int suggestion = -1;  ///< a field the evidence suggests for these undefined bytes
  };
  /// What the evidence view says: the accesses read against the staged type.
  struct Evidence {
    bool on = false;
    std::vector<edit::TypeAccess> accesses;
    std::vector<edit::AccessVerdict> verdicts;
    std::vector<edit::EvidenceSuggestion> suggestions;
    bool rows = true;  ///< suggestions are rows in the gaps they'd fill
    std::function<QString(const edit::TypeSpec&)> type_name;
  };
  /// Gives the evidence; true if the rows change with it (a suggestion added or gone), when the
  /// model's to be reloaded, else only the Uses column is told.
  bool set_evidence(Evidence evidence) {
    const auto spots = [](const Evidence& e) {
      std::vector<std::pair<std::int64_t, int>> out;
      if (e.on && e.rows) {
        for (const edit::EvidenceSuggestion& s : e.suggestions) out.emplace_back(s.offset, s.length);
      }
      return out;
    };
    const bool rows = spots(evidence) != spots(evidence_) || evidence.on != evidence_.on;
    evidence_ = std::move(evidence);
    if (!rows && !shown_.empty()) Q_EMIT dataChanged(index(0, Uses), index(static_cast<int>(shown_.size()) - 1, Uses));
    return rows;
  }
  [[nodiscard]] const Evidence& evidence() const { return evidence_; }
  /// The byte range a shown row covers in the edited type, and a union member's ordinal (-1).
  [[nodiscard]] std::pair<std::pair<std::int64_t, std::int64_t>, int> span(int row) const {
    const Shown& s = shown_[static_cast<std::size_t>(row)];
    if (s.more > 0) return {{0, 0}, -1};
    if (s.element) return {{s.offset, s.offset + std::max(1, s.length)}, -1};
    const Level& level = levels_[static_cast<std::size_t>(s.level)];
    const EditorRow& first = level.rows[static_cast<std::size_t>(s.first)];
    if (first.blank) return {{0, 0}, -1};
    if (level.is_union) return {{level.base, level.base + std::max(1, first.length)}, level.depth == 0 ? first.ordinal : -1};
    const EditorRow& last = level.rows[static_cast<std::size_t>(s.last)];
    return {{level.base + first.offset, level.base + last.offset + std::max(1, last.length)}, -1};
  }

  TypeTableModel(std::function<changeset::TypeSession*()> session, QObject* parent) : QAbstractTableModel(parent), get_(std::move(session)) {}

  void set_options(bool hex, bool gaps, bool colors, int array_rows) {
    hex_ = hex;
    gaps_ = gaps;
    colors_ = colors;
    array_rows_ = std::max(1, array_rows);
  }
  void set_report(std::function<void(const QString&, bool)> report) { report_ = std::move(report); }
  void set_after(std::function<void(const RowSelection&, const std::string&)> after) { after_ = std::move(after); }
  /// A dynamic type's length asked for: the type, at most what fits, and the offset as shown.
  void set_length_asker(std::function<std::optional<int>(const QString&, int, const QString&)> ask) { ask_ = std::move(ask); }
  /// Rows dragged within the table: the shown rows moved before `to`; Alt swaps two.
  void set_mover(std::function<void(int from, int to, bool swap)> move) { move_ = std::move(move); }

  Qt::DropActions supportedDropActions() const override { return Qt::MoveAction; }
  QStringList mimeTypes() const override { return {QStringLiteral("application/x-geryon-member-rows")}; }
  QMimeData* mimeData(const QModelIndexList& indexes) const override {
    int first = std::numeric_limits<int>::max();
    for (const QModelIndex& i : indexes) first = std::min(first, i.row());
    auto* data = new QMimeData;
    data->setData(QStringLiteral("application/x-geryon-member-rows"), QByteArray::number(first));
    return data;
  }
  bool dropMimeData(const QMimeData* data, Qt::DropAction, int row, int, const QModelIndex& parent) override {
    if (data == nullptr || !move_) return false;
    const int from = data->data(QStringLiteral("application/x-geryon-member-rows")).toInt();
    const int to = parent.isValid() ? parent.row() : row >= 0 ? row : static_cast<int>(shown_.size()) - 1;
    const bool swapping = (QGuiApplication::keyboardModifiers() & Qt::AltModifier) != 0;
    // Later, once the drag is done with the rows it's moving.
    QMetaObject::invokeMethod(this, [this, from, to, swapping] { move_(from, to, swapping); }, Qt::QueuedConnection);
    return false;
  }

  void reload() {
    beginResetModel();
    levels_.clear();
    shown_.clear();
    if (changeset::TypeSession* session = get_()) {
      const std::optional<std::int64_t> was = session->focus();
      add_level(*session, session->outer(), {}, 0, 0);
      session->set_focus(was);
    }
    endResetModel();
  }

  /// The edited type's rows.
  [[nodiscard]] const std::vector<EditorRow>& rows() const {
    static const std::vector<EditorRow> kNone;
    return levels_.empty() ? kNone : levels_.front().rows;
  }
  [[nodiscard]] const Level& level(int i) const { return levels_[static_cast<std::size_t>(i)]; }
  [[nodiscard]] int level_count() const { return static_cast<int>(levels_.size()); }
  /// The level of that key, or -1.
  [[nodiscard]] int level_of(const std::string& key) const {
    for (int i = 0; i < static_cast<int>(levels_.size()); ++i) {
      if (levels_[static_cast<std::size_t>(i)].key == key) return i;
    }
    return -1;
  }
  /// What the session's focus is for a level's actions.
  [[nodiscard]] std::optional<std::int64_t> focus_of(int level) const {
    if (level <= 0 || level >= static_cast<int>(levels_.size())) return std::nullopt;
    return levels_[static_cast<std::size_t>(level)].composite;
  }
  [[nodiscard]] const Shown& shown(int row) const { return shown_[static_cast<std::size_t>(row)]; }
  [[nodiscard]] int shown_count() const { return static_cast<int>(shown_.size()); }
  /// The shown row holding a level's row.
  [[nodiscard]] int shown_of(int session_row, int level = 0) const {
    int last = -1;
    for (int i = 0; i < static_cast<int>(shown_.size()); ++i) {
      const Shown& s = shown_[static_cast<std::size_t>(i)];
      if (s.element || s.more > 0 || s.level != level) continue;
      last = i;
      if (session_row >= s.first && session_row <= s.last) return i;
    }
    return std::max(0, last);
  }
  [[nodiscard]] bool expanded(const std::string& key) const { return expanded_.contains(key); }
  void set_expanded(const std::string& key, bool on) {
    if (on) {
      expanded_.insert(key);
    } else {
      // What's under it closes with it.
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
      case Type: return QObject::tr("Type");
      case Name: return QObject::tr("Name");
      case Comment: return QObject::tr("Comment");
      case Uses: return QObject::tr("Uses");
      default: return {};
    }
  }

  QVariant data(const QModelIndex& index, int role) const override {
    if (!index.isValid() || index.row() >= static_cast<int>(shown_.size())) return {};
    const Shown& s = shown_[static_cast<std::size_t>(index.row())];
    if (role == kRefusedRole) return refused_;
    if (role == kDepthRole) return index.column() == Offset ? QVariant(s.depth) : QVariant();
    if (role == kArrowRole) return index.column() == Offset && s.expandable ? (expanded_.contains(s.key) ? 2 : 1) : 0;
    if (role == Qt::BackgroundRole && s.depth % 2 == 1) return QApplication::palette().color(QPalette::AlternateBase);
    if (s.more > 0) {
      if (role == Qt::DisplayRole && index.column() == Type) {
        return QObject::tr("… %n more element(s)", nullptr, static_cast<int>(s.more));
      }
      if (role == Qt::FontRole) {
        QFont f;
        f.setItalic(true);
        return f;
      }
      return {};
    }
    if (index.column() == Uses) return uses_data(index.row(), role);
    if (s.suggestion >= 0) return suggestion_data(s, index.column(), role);
    if (s.element) return element_data(s, index.column(), role);
    const Level& level = levels_[static_cast<std::size_t>(s.level)];
    const EditorRow& r = level.rows[static_cast<std::size_t>(s.first)];
    const bool unioned = level.is_union;
    if (role == Qt::DisplayRole || role == Qt::EditRole) {
      switch (index.column()) {
        case Offset:
          if (r.blank || (unioned && level.depth == 0)) return {};
          return number(level.base + (unioned ? 0 : r.offset), hex_);
        case Length: {
          if (r.blank) return {};
          if (s.gap) return number(s.last - s.first + 1, hex_);
          return number(r.length, hex_);
        }
        case Type:
          if (r.blank) return role == Qt::EditRole ? QString() : QVariant();
          if (s.gap) {
            if (role == Qt::EditRole) return QString();
            const int n = s.last - s.first + 1;
            return QObject::tr("%n undefined byte(s)", nullptr, static_cast<int>(n));
          }
          if (r.too_big && role == Qt::DisplayRole) return QObject::tr("%1 doesn't fit: it needs %2 bytes and has %3").arg(qs(r.type_name)).arg(r.type_length).arg(r.length);
          return qs(r.type_name);
        case Name:
          if (r.blank || r.undefined) return {};
          return r.name ? qs(*r.name) : QVariant();
        case Comment:
          if (r.blank || r.undefined) return {};
          return r.comment ? qs(*r.comment) : QVariant();
        default: return {};
      }
    }
    if (role == Qt::ForegroundRole && colors_ && get_() != nullptr) {
      if (index.column() == Type && !r.blank) return theme_color(s.gap || r.undefined ? "types.undefined" : kind_token(get_()->types(), r.type), QColor());
      if (index.column() == Name && !r.name && !r.undefined) return theme_color("types.undefined", QColor());
    }
    if (role == Qt::FontRole && (s.gap || (r.undefined && !r.blank))) {
      QFont f;
      f.setItalic(true);
      return f;
    }
    if (role == Qt::ToolTipRole && !r.blank) {
      if (index.column() == Offset && level.depth > 0) {
        return QObject::tr("Offset %1 in %2, %3 in the edited type").arg(number(unioned ? 0 : r.offset, hex_), qs(get_() != nullptr ? get_()->types().name(level.composite) : std::string()),
                                                                          number(level.base + (unioned ? 0 : r.offset), hex_));
      }
      if (index.column() == Offset && s.expandable) return QObject::tr("Click the arrow (or Ctrl+Right) to show its members here, edited in place");
      if (r.bitfield) return QObject::tr("A bit-field of %1 bits at bit %2 of its %3 bytes").arg(r.bit_size).arg(r.bit_offset).arg(r.length);
      if (s.gap) return QObject::tr("Undefined bytes: type a type to place one here");
      if (index.column() == Name && !r.name && !r.undefined) return QObject::tr("Default name: %1").arg(qs(r.default_name));
    }
    if (role == Qt::DisplayRole + 100 && index.column() == Name && !r.name && !r.undefined) return qs(r.default_name);
    return {};
  }

  Qt::ItemFlags flags(const QModelIndex& index) const override {
    if (!index.isValid()) return Qt::NoItemFlags;
    if (index.column() == Uses) return Qt::ItemIsEnabled;
    const Shown& s = shown_[static_cast<std::size_t>(index.row())];
    if (s.element || s.more > 0) return Qt::ItemIsEnabled | Qt::ItemIsSelectable;
    Qt::ItemFlags f = Qt::ItemIsEnabled | Qt::ItemIsSelectable | Qt::ItemIsDropEnabled;
    const EditorRow& r = levels_[static_cast<std::size_t>(s.level)].rows[static_cast<std::size_t>(s.first)];
    if (!r.blank && !s.gap) f |= Qt::ItemIsDragEnabled;
    if (index.column() == Type) f |= Qt::ItemIsEditable;
    if ((index.column() == Name || index.column() == Comment) && !r.undefined && !r.blank) f |= Qt::ItemIsEditable;
    return f;
  }

  bool setData(const QModelIndex& index, const QVariant& value, int role) override {
    changeset::TypeSession* session = get_();
    if (role != Qt::EditRole || session == nullptr || !index.isValid()) return false;
    refused_.clear();
    const Shown s = shown_[static_cast<std::size_t>(index.row())];
    if (s.element || s.more > 0) return false;
    const std::string key = levels_[static_cast<std::size_t>(s.level)].key;
    const EditorRow r = levels_[static_cast<std::size_t>(s.level)].rows[static_cast<std::size_t>(s.first)];
    const QString text = value.toString();
    // The level's own structure or union, in focus while it's edited.
    const std::optional<std::int64_t> was = session->focus();
    session->set_focus(focus_of(s.level));
    Result<RowSelection> done = RowSelection::row(s.first);
    if (index.column() == Type) {
      if (text.trimmed().isEmpty() || (!r.blank && !s.gap && text.trimmed() == qs(r.type_name))) {
        session->set_focus(was);
        return false;
      }
      done = session->set_type(s.first, text.trimmed().toStdString());
      if (!done && done.error().message == "Can't currently add this data type." && ask_) {
        // A dynamic type: its length asked for, at most what fits (getSizedDataType).
        const int max = session->max_replace_length(s.first);
        const Level& level = levels_[static_cast<std::size_t>(s.level)];
        const std::optional<int> length = ask_(text.trimmed(), max, number(level.base + (level.is_union ? 0 : r.offset), hex_));
        if (!length) {
          session->set_focus(was);
          return false;
        }
        done = session->set_type(s.first, text.trimmed().toStdString(), *length);
      }
    } else if (index.column() == Name) {
      auto r2 = session->set_field_name(s.first, text.isEmpty() ? std::nullopt : std::optional<std::string>(text.toStdString()));
      if (!r2) done = std::unexpected(r2.error());
    } else if (index.column() == Comment) {
      auto r2 = session->set_field_comment(s.first, text.isEmpty() ? std::nullopt : std::optional<std::string>(text.toStdString()));
      if (!r2) done = std::unexpected(r2.error());
    } else {
      session->set_focus(was);
      return false;
    }
    session->set_focus(was);
    if (!done) {
      refused_ = index.column() == Type ? type_refusal(text.trimmed(), done.error()) : refusal_text(done.error());
      if (report_) report_(refused_, true);
      return false;
    }
    if (after_) after_(*done, key);
    return true;
  }

 private:
  /// Whether a member of this type shows more under it: a structure or union, or an array of
  /// elements (through typedefs).
  [[nodiscard]] static bool expands(changeset::TypeSession& session, std::int64_t type) {
    if (type <= 0) return false;
    if (session.nested_of(type)) return true;
    const program::DataTypeManager& t = session.types();
    std::int64_t at = type;
    for (int depth = 0; depth < 64 && at > 0; ++depth) {
      const program::DataTypeRecord* r = t.find(at);
      if (r == nullptr) return false;
      if (r->kind == TypeKind::Array) return r->count > 0;
      if (r->kind != TypeKind::Typedef) return false;
      at = r->target;
    }
    return false;
  }

  void add_level(changeset::TypeSession& session, std::int64_t composite, const std::string& key, int base, int depth) {
    session.set_focus(composite == session.outer() ? std::nullopt : std::optional<std::int64_t>(composite));
    Level made;
    made.composite = composite;
    made.key = key;
    made.base = base;
    made.depth = depth;
    made.is_union = session.is_union();
    made.packed = session.packed();
    made.rows = session.rows();
    const int at = static_cast<int>(levels_.size());
    levels_.push_back(std::move(made));
    const bool fold = gaps_ && !levels_.back().is_union && !levels_.back().packed;
    const int count = static_cast<int>(levels_.back().rows.size());
    // The fields the evidence suggests, where they'd go (the edited type's undefined bytes).
    std::map<int, int> suggested;
    if (depth == 0 && evidence_.on && evidence_.rows && !levels_.back().is_union) {
      for (std::size_t k = 0; k < evidence_.suggestions.size(); ++k) suggested.emplace(static_cast<int>(evidence_.suggestions[k].offset), static_cast<int>(k));
    }
    for (int i = 0; i < count; ++i) {
      const EditorRow r = levels_[static_cast<std::size_t>(at)].rows[static_cast<std::size_t>(i)];
      // A nested one has no blank row: what's added goes to the edited type, or in its own tab.
      if (r.blank && depth > 0) continue;
      if (const auto k = suggested.find(r.offset); k != suggested.end() && r.undefined && !r.blank) {
        // The undefined bytes it'd take, a row of their own.
        Shown hint;
        hint.level = at;
        hint.first = hint.last = i;
        hint.gap = true;
        hint.depth = depth;
        hint.key = key + "/s" + std::to_string(r.offset);
        hint.suggestion = k->second;
        const int end = r.offset + evidence_.suggestions[static_cast<std::size_t>(k->second)].length;
        while (hint.last + 1 < count) {
          const EditorRow& next = levels_[static_cast<std::size_t>(at)].rows[static_cast<std::size_t>(hint.last + 1)];
          if (!next.undefined || next.blank || next.offset >= end) break;
          ++hint.last;
        }
        shown_.push_back(hint);
        i = hint.last;
        continue;
      }
      if (fold && r.undefined && !r.blank && !shown_.empty() && shown_.back().level == at && !shown_.back().element && shown_.back().more == 0 &&
          shown_.back().gap && shown_.back().suggestion < 0 && shown_.back().last == i - 1) {
        shown_.back().last = i;
        continue;
      }
      Shown s;
      s.level = at;
      s.first = s.last = i;
      s.gap = fold && r.undefined && !r.blank;
      s.depth = depth;
      s.key = key + "/m" + std::to_string(r.ordinal);
      s.expandable = !r.undefined && !r.blank && !r.bitfield && expands(session, r.type);
      shown_.push_back(s);
      if (s.expandable && expanded_.contains(s.key)) expand(session, s.key, r.type, base + (levels_[static_cast<std::size_t>(at)].is_union ? 0 : r.offset), r.length, depth + 1);
    }
  }

  void expand(changeset::TypeSession& session, const std::string& key, std::int64_t type, int offset, int length, int depth) {
    if (depth > 32) return;
    if (const std::optional<std::int64_t> nested = session.nested_of(type)) {
      add_level(session, *nested, key, offset, depth);
      return;
    }
    const program::DataTypeManager& t = session.types();
    const program::DataTypeRecord* r = t.find(type);
    while (r != nullptr && r->kind == TypeKind::Typedef) r = t.find(r->target);
    if (r == nullptr || r->kind != TypeKind::Array || r->count <= 0) return;
    const std::int64_t element = r->target;
    const int element_length = length > 0 ? length / r->count : std::max(0, t.length(element));
    const int shown = std::min(r->count, array_rows_);
    for (int i = 0; i < shown; ++i) {
      Shown s;
      s.element = true;
      s.index = i;
      s.type = element;
      s.offset = offset + i * element_length;
      s.length = element_length;
      s.depth = depth;
      s.key = key + "/e" + std::to_string(i);
      s.expandable = expands(session, element);
      shown_.push_back(s);
      if (s.expandable && expanded_.contains(s.key)) expand(session, s.key, element, s.offset, element_length, depth + 1);
    }
    if (r->count > shown) {
      Shown more;
      more.more = r->count - shown;
      more.depth = depth;
      shown_.push_back(more);
    }
  }

  /// The Uses column: the reads and writes of a row's bytes, a mark where one conflicts.
  [[nodiscard]] QVariant uses_data(int row, int role) const {
    if (!evidence_.on) return {};
    const auto [range, member] = span(row);
    if (range.second <= range.first) return {};
    int reads = 0, writes = 0, refs = 0;
    QStringList conflicts;
    for (std::size_t i = 0; i < evidence_.accesses.size(); ++i) {
      const edit::TypeAccess& a = evidence_.accesses[i];
      bool in = false;
      if (member >= 0) {
        // A union's member: the one the decompiler chose, else the one of its size.
        in = a.member == member;
        if (!in && a.member < 0 && i < evidence_.verdicts.size()) {
          const int c = evidence_.verdicts[i].component;
          in = c >= 0 && static_cast<std::size_t>(c) < levels_.front().rows.size() && levels_.front().rows[static_cast<std::size_t>(c)].ordinal == member;
        }
      } else {
        in = a.offset >= range.first && a.offset < range.second;
      }
      if (!in) continue;
      reads += a.kind == edit::TypeAccess::Kind::Read ? 1 : 0;
      writes += a.kind == edit::TypeAccess::Kind::Write ? 1 : 0;
      refs += a.kind == edit::TypeAccess::Kind::Reference ? 1 : 0;
      if (i < evidence_.verdicts.size() && evidence_.verdicts[i].conflicts()) conflicts << qs(a.text);
    }
    if (role == Qt::DisplayRole) {
      QStringList parts;
      if (reads > 0) parts << QObject::tr("%1R").arg(reads);
      if (writes > 0) parts << QObject::tr("%1W").arg(writes);
      if (refs > 0) parts << QObject::tr("%1&").arg(refs);
      return parts.join(QLatin1Char(' '));
    }
    if (role == Qt::DecorationRole && !conflicts.isEmpty()) return icon("triangle-alert", "types.conflict");
    if (role == Qt::ToolTipRole) {
      QString tip = QObject::tr("%n read(s), %1 write(s), %2 address(es) taken, in the functions searched", nullptr, reads).arg(writes).arg(refs);
      if (!conflicts.isEmpty()) {
        tip += QStringLiteral("\n") + QObject::tr("%n access(es) conflict with the layout:", nullptr, static_cast<int>(conflicts.size()));
        for (int k = 0; k < std::min<int>(5, static_cast<int>(conflicts.size())); ++k) tip += QStringLiteral("\n  ") + conflicts[k];
      }
      return tip;
    }
    return {};
  }

  /// A suggested field's row: what it would be, taken with a double-click.
  [[nodiscard]] QVariant suggestion_data(const Shown& s, int column, int role) const {
    const edit::EvidenceSuggestion& g = evidence_.suggestions[static_cast<std::size_t>(s.suggestion)];
    const Level& level = levels_[static_cast<std::size_t>(s.level)];
    if (role == Qt::DisplayRole) {
      switch (column) {
        case Offset: return number(level.base + static_cast<int>(g.offset), hex_);
        case Length: return number(g.length, hex_);
        case Type: return QStringLiteral("+ ") + (evidence_.type_name ? evidence_.type_name(g.type) : QString());
        case Name: return QObject::tr("suggested");
        case Comment: return QObject::tr("in %n function(s)", nullptr, static_cast<int>(g.functions.size()));
        default: return {};
      }
    }
    if (role == Qt::EditRole) return column == Type ? QVariant(QString()) : QVariant();
    if (role == Qt::ForegroundRole) return theme_color(column == Type ? "types.suggestion" : "ui.placeholder_text", QColor());
    if (role == Qt::FontRole) {
      QFont f;
      f.setItalic(true);
      return f;
    }
    if (role == Qt::DecorationRole && column == Type) return icon("lightbulb", "types.suggestion");
    if (role == Qt::ToolTipRole) {
      return QObject::tr("Undefined bytes the code reads %1 times and writes %2 times, in %3 functions: double-click to make this field, or type another type")
          .arg(g.reads)
          .arg(g.writes)
          .arg(g.functions.size());
    }
    return {};
  }

  [[nodiscard]] QVariant element_data(const Shown& s, int column, int role) const {
    changeset::TypeSession* session = get_();
    if (role == Qt::DisplayRole) {
      switch (column) {
        case Offset: return number(s.offset, hex_);
        case Length: return number(s.length, hex_);
        case Type: return session != nullptr ? qs(session->types().display_name(s.type)) : QString();
        case Name: return QStringLiteral("[%1]").arg(s.index);
        default: return {};
      }
    }
    if (role == Qt::ForegroundRole && colors_ && session != nullptr) {
      if (column == Type) return theme_color(kind_token(session->types(), s.type), QColor());
      if (column == Name) return theme_color("types.undefined", QColor());
    }
    if (role == Qt::ToolTipRole) return QObject::tr("Element %1 of the array: its type is the array's, changed on the array's row").arg(s.index);
    return {};
  }

  std::function<changeset::TypeSession*()> get_;
  std::vector<Level> levels_;
  std::vector<Shown> shown_;
  std::set<std::string> expanded_;
  bool hex_ = true, gaps_ = true, colors_ = true;
  int array_rows_ = 64;
  std::function<void(const QString&, bool)> report_;
  QString refused_;  ///< why the last cell's edit was
  std::function<void(const RowSelection&, const std::string&)> after_;
  std::function<std::optional<int>(const QString&, int, const QString&)> ask_;
  std::function<void(int, int, bool)> move_;
  Evidence evidence_;
};

namespace {

/// The Type column's editor: a line with the types it could be completed from, matched anywhere
/// in their names.
/// The row design, with the type's cell edited against the known type names.
class TypeDelegate : public ui::CellDelegate {
 public:
  TypeDelegate(std::function<QStringList()> names, QAbstractItemView* view) : CellDelegate(view), names_(std::move(names)) {}

 protected:
  QWidget* make_editor(QWidget* parent, const QStyleOptionViewItem& option, const QModelIndex& index) const override {
    if (index.column() != TypeTableModel::Type) return CellDelegate::make_editor(parent, option, index);
    auto* line = new QLineEdit(parent);
    new Completions(line, names_());
    return line;
  }

 private:
  std::function<QStringList()> names_;
};

}  // namespace

namespace {

/// The structure or union a type lays out where it's used: through typedefs and arrays.
std::optional<std::int64_t> laid_out_composite(const program::DataTypeManager& types, std::int64_t type) {
  std::int64_t at = type;
  for (int depth = 0; depth < 64 && at > 0; ++depth) {
    const program::DataTypeRecord* r = types.find(at);
    if (r == nullptr) return std::nullopt;
    if (r->kind == TypeKind::Composite) return at;
    if (r->kind != TypeKind::Typedef && r->kind != TypeKind::Array) return std::nullopt;
    at = r->target;
  }
  return std::nullopt;
}

}  // namespace

/// The session's focus on the level the selection is in, while an action runs.
class TypeEditorTab::Focus {
 public:
  explicit Focus(TypeEditorTab& tab) : tab_(tab) {
    if (tab_.session_ != nullptr) tab_.session_->set_focus(tab_.model_->focus_of(tab_.level()));
  }
  ~Focus() {
    if (tab_.session_ != nullptr) tab_.session_->set_focus(std::nullopt);
  }
  Focus(const Focus&) = delete;
  Focus& operator=(const Focus&) = delete;

 private:
  TypeEditorTab& tab_;
};

// --- The target ---------------------------------------------------------------------------------

edit::Editor* TypeEditorTab::Target::editor() const {
  if (program != nullptr) {
    auto e = program->editor();
    return e ? *e : nullptr;
  }
  if (archive != nullptr) return &archive->editor();
  return nullptr;
}

QString TypeEditorTab::Target::name() const {
  if (program != nullptr) return program->name();
  if (archive != nullptr) return archive->name();
  return {};
}

QString TypeEditorTab::Target::read_only_reason() const {
  if (program != nullptr) return program->read_only_reason();
  if (archive != nullptr) {
    if (archive->editable()) return {};
    return archive->read_only_reason().isEmpty() ? QObject::tr("The archive isn't open for editing.") : archive->read_only_reason();
  }
  return QObject::tr("It's closed.");
}

Result<void> TypeEditorTab::Target::apply(const changeset::ChangeSet& changes,
                                          const std::function<const program::DataTypeManager*(const std::string&)>& sources) const {
  if (program != nullptr) return program->apply_changeset(changes, sources);
  if (archive != nullptr) {
    auto r = archive->apply(changes, sources);
    if (!r) return std::unexpected(r.error());
    return {};
  }
  return fail(Errc::NotFound, "it's closed");
}

// --- The tab ------------------------------------------------------------------------------------

TypeEditorTab::TypeEditorTab(Target target, std::unique_ptr<changeset::TypeSession> session, settings::Store& store, QWidget* parent)
    : EditorTab(parent), target_(std::move(target)), session_(std::move(session)), store_(store) {
  hex_ = store_.get(keys::type_editor_hex);
  build();
  open_session(std::move(session_));
}

TypeEditorTab::~TypeEditorTab() = default;

void TypeEditorTab::set_type_sources(std::function<const program::DataTypeManager*(const std::string&)> sources) {
  sources_ = std::move(sources);
  if (session_) session_->set_type_sources(sources_);
}

std::optional<std::int64_t> TypeEditorTab::original() const { return session_ ? session_->original() : std::nullopt; }

std::string TypeEditorTab::path() const { return session_ ? session_->path() : std::string(); }

bool TypeEditorTab::has_changes() const { return session_ && session_->has_changes(); }

QString TypeEditorTab::title() const {
  if (!session_) return tr("Type");
  return qs(session_->name());
}

QString TypeEditorTab::tip() const {
  if (!session_) return {};
  return tr("%1 %2 in %3").arg(session_->is_union() ? tr("Union") : tr("Structure"), qs(session_->path()), target_.name());
}

QJsonObject TypeEditorTab::save() const {
  QJsonObject o{{QStringLiteral("kind"), QStringLiteral("type_editor")}, {QStringLiteral("path"), qs(path())}};
  if (target_.program != nullptr) o.insert(QStringLiteral("program"), target_.program->path());
  if (target_.archive != nullptr) o.insert(QStringLiteral("archive"), target_.archive->name());
  return o;
}

void TypeEditorTab::refuse(const QString& why) {
  say(why, true);
  // Beside the field too, where it's being looked at.
  category_->setText(why);
  category_->setToolTip(why);
  QPalette p = category_->palette();
  if (const ThemeManager* themes = ThemeManager::instance()) p.setColor(category_->foregroundRole(), themes->color("ui.error"));
  category_->setPalette(p);
}

void TypeEditorTab::set_commands(const std::function<QAction*(const char*)>& find) {
  add_editor_tools(static_cast<QHBoxLayout*>(tools_->layout()), table_,
                   {"type_editor.insert_undefined", "type_editor.duplicate", "type_editor.delete", "-", "type_editor.move_up", "type_editor.move_down", "-", "type_editor.array",
                    "type_editor.pointer", "type_editor.add_bitfield"},
                   {"type_editor.edit_field", "type_editor.edit_component", "type_editor.field_settings", "type_editor.edit_bitfield", "-", "type_editor.clear",
                    "type_editor.duplicate_multiple", "type_editor.unpackage", "type_editor.create_structure", "type_editor.split_union", "type_editor.private_copy", "-",
                    "type_editor.expand", "type_editor.collapse", "type_editor.hex", "-", "type_editor.next_defined", "type_editor.previous_defined", "type_editor.jump_to_offset", "-",
                    "type_editor.take_suggestion", "type_editor.take_all_suggestions", "type_editor.ask_ai", "-", "type_editor.reload"},
                   find, [this](std::string_view id) { return why_not(id); });
  // With no fields there's one thing to do.
  auto* add = new QAction(icon("plus"), tr("Add Field"), this);
  connect(add, &QAction::triggered, this, [this] {
    select(RowSelection::row(0));
    table_->edit(model_->index(0, TypeTableModel::Type));
  });
  no_fields_ = new OverRows(table_);
  no_fields_->setObjectName(QStringLiteral("TypeEditorEmpty"));
  no_fields_->set_empty(EmptyPicture::Table, tr("No fields yet"), tr("%1 is a list of fields: give it its first.").arg(session_ != nullptr && session_->is_union() ? tr("A union") : tr("A structure")), {add});
  no_fields_->setGeometry(table_->viewport()->rect());
  show_empty();
  update_editor_tools(tools_, [this](std::string_view id) { return why_not(id); });
}

QString TypeEditorTab::why_not(std::string_view id) const {
  if (id != "type_editor.add_bitfield" || session_ == nullptr || model_->level_count() == 0) return {};
  const TypeTableModel::Level& at = model_->level(level());
  if (!at.is_union && !at.packed) return {};
  return at.is_union ? tr("In a union a bit-field is typed as a type: int:3") : tr("In a packed structure a bit-field is typed as a type: int:3");
}

bool TypeEditorTab::no_fields() const {
  return session_ != nullptr && std::ranges::all_of(model_->rows(), &EditorRow::blank);
}

void TypeEditorTab::show_empty() {
  const bool empty = no_fields();
  if (no_fields_ != nullptr) no_fields_->setVisible(empty);
  map_->setVisible(map_toggle_->isChecked() && !empty);
}

void TypeEditorTab::focus_view() {
  if (session_ == nullptr || !session_->is_new() || !no_fields()) return table_->setFocus();
  // A new type: its name first.
  name_->setFocus();
  name_->selectAll();
}

void TypeEditorTab::build() {
  auto* layout = new QVBoxLayout(this);
  set_bar_metrics(layout);
  layout->setSpacing(metrics::bar_margin);

  // The slim header: kind, name, where it is; size, alignment, packing; undo, redo, Apply.
  auto* head = new QHBoxLayout;
  head->setSpacing(metrics::bar_spacing);
  kind_ = new QLabel(this);
  kind_->setObjectName(QStringLiteral("TypeEditorKind"));
  head->addWidget(new KindMark(ui::Kind::Struct, this));
  head->addWidget(kind_);
  name_ = new QLineEdit(this);
  name_->setObjectName(QStringLiteral("TypeEditorName"));
  name_->setFrame(false);
  set_text_role(name_, TextRole::Heading);
  name_->setToolTip(tr("The type's name: Enter takes it"));
  name_->setMinimumWidth(80);
  name_->setStyleSheet(QStringLiteral("QLineEdit { background: transparent; }"));
  head->addWidget(name_, 2);
  category_ = new CutLabel(this);
  category_->setObjectName(QStringLiteral("TypeEditorCategory"));
  head->addWidget(category_, 1);
  head->addStretch(1);
  // Its size, alignment and packing, and what else is shown, on a row of their own.
  auto* second = new FoldingRow(this);
  size_ = new QLineEdit(this);
  size_->setObjectName(QStringLiteral("TypeEditorSize"));
  size_->ensurePolished();
  size_->setFixedWidth(std::max(80, size_->fontMetrics().horizontalAdvance(QStringLiteral("0x00000000")) + 3 * space(Space::S)));
  size_->setToolTip(tr("The current size in bytes: a structure that isn't packed takes another"));
  second->add(tr("Size"), {size_});
  align_ = new QComboBox(this);
  align_->setObjectName(QStringLiteral("TypeEditorAlign"));
  align_->addItems({tr("default"), tr("machine"), tr("explicit")});
  align_value_ = new QSpinBox(this);
  align_value_->setRange(1, 1 << 20);
  align_value_->setObjectName(QStringLiteral("TypeEditorAlignValue"));
  second->add(tr("Align"), {align_, align_value_});
  pack_ = new QComboBox(this);
  pack_->setObjectName(QStringLiteral("TypeEditorPack"));
  pack_->addItems({tr("off"), tr("default"), tr("explicit")});
  pack_->setToolTip(tr("Packing: off lays members out at their offsets; on lays them out as the compiler would"));
  pack_value_ = new QSpinBox(this);
  pack_value_->setRange(1, 1 << 20);
  pack_value_->setObjectName(QStringLiteral("TypeEditorPackValue"));
  second->add(tr("Pack"), {pack_, pack_value_});
  actual_ = new QLabel(this);
  actual_->setToolTip(tr("The alignment it has"));
  second->add(actual_);
  undo_button_ = new QToolButton(this);
  undo_button_->setIcon(icon("undo-2"));
  undo_button_->setAutoRaise(true);
  head->addWidget(undo_button_);
  redo_button_ = new QToolButton(this);
  redo_button_->setIcon(icon("redo-2"));
  redo_button_->setAutoRaise(true);
  head->addWidget(redo_button_);
  map_toggle_ = new QToolButton(this);
  map_toggle_->setObjectName(QStringLiteral("TypeEditorMapToggle"));
  map_toggle_->setText(tr("Map"));
  map_toggle_->setCheckable(true);
  map_toggle_->setChecked(store_.get(keys::type_editor_map));
  map_toggle_->setToolTip(tr("The layout map: the members as blocks over their bytes"));
  second->add_right(map_toggle_);
  c_toggle_ = new QToolButton(this);
  c_toggle_->setObjectName(QStringLiteral("TypeEditorCToggle"));
  c_toggle_->setText(tr("C"));
  c_toggle_->setCheckable(true);
  c_toggle_->setChecked(store_.get(keys::type_editor_c_view));
  c_toggle_->setToolTip(tr("The type as C, to edit as text"));
  second->add_right(c_toggle_);
  evidence_toggle_ = new QToolButton(this);
  evidence_toggle_->setObjectName(QStringLiteral("TypeEditorEvidenceToggle"));
  evidence_toggle_->setText(tr("Evidence"));
  evidence_toggle_->setIcon(icon("microscope"));
  evidence_toggle_->setToolButtonStyle(Qt::ToolButtonTextBesideIcon);
  evidence_toggle_->setCheckable(true);
  evidence_toggle_->setChecked(store_.get(keys::type_editor_evidence));
  evidence_toggle_->setToolTip(tr("The program's evidence: what its code reads and writes at each offset, fields for the undefined bytes, "
                                  "conflicts, and the values of its instances"));
  second->add_right(evidence_toggle_);
  // With less room Evidence is its icon, and the alignment is told by Align's tip alone.
  second->add_step([this](bool given_up) { evidence_toggle_->setToolButtonStyle(given_up ? Qt::ToolButtonIconOnly : Qt::ToolButtonTextBesideIcon); });
  second->add_step([this](bool given_up) { actual_->setHidden(given_up); });
  apply_button_ = new QPushButton(tr("Apply"), this);
  apply_button_->setObjectName(QStringLiteral("TypeEditorApply"));
  apply_button_->setDefault(false);
  head->addWidget(apply_button_);
  layout->addLayout(head);
  layout->addWidget(second);

  description_ = new QLineEdit(this);
  description_->setObjectName(QStringLiteral("TypeEditorDescription"));
  description_->setPlaceholderText(tr("Description"));
  description_->setFrame(false);
  layout->addWidget(description_);
  // The table's acts (set_commands fills it).
  tools_ = new QWidget(this);
  auto* tools = new QHBoxLayout(tools_);
  tools->setContentsMargins(0, 0, 0, 0);
  tools->setSpacing(metrics::tight);
  layout->addWidget(tools_);

  // Changed elsewhere while edits are staged.
  bar_ = new QFrame(this);
  bar_->setObjectName(QStringLiteral("TypeEditorChangedBar"));
  bar_->setFrameShape(QFrame::StyledPanel);
  QHBoxLayout* bar = bar_layout(bar_);
  bar_text_ = new QLabel(bar_);
  bar_text_->setWordWrap(true);
  bar->addWidget(bar_text_, 1);
  auto* bar_reload = new QPushButton(tr("Reload"), bar_);
  bar_reload->setToolTip(tr("Drop the edits here and show the type as it is now"));
  bar->addWidget(bar_reload);
  bar_keep_ = new QPushButton(tr("Keep mine"), bar_);
  bar_keep_->setToolTip(tr("Go on with these edits; Apply replaces the other change"));
  bar->addWidget(bar_keep_);
  bar_->hide();
  layout->addWidget(bar_);

  // A shared structure or union at hand, edited in place: where else it's used.
  shared_bar_ = new QFrame(this);
  shared_bar_->setObjectName(QStringLiteral("TypeEditorSharedBar"));
  shared_bar_->setFrameShape(QFrame::StyledPanel);
  QHBoxLayout* shared = bar_layout(shared_bar_);
  shared_text_ = new QLabel(shared_bar_);
  shared_text_->setObjectName(QStringLiteral("TypeEditorSharedText"));
  shared_text_->setWordWrap(true);
  shared->addWidget(shared_text_, 1);
  shared_copy_ = new QPushButton(tr("Make a private copy here"), shared_bar_);
  shared_copy_->setObjectName(QStringLiteral("TypeEditorPrivateCopy"));
  shared_copy_->setToolTip(tr("Copy it for this field alone, named for the type and the field, and edit the copy here"));
  shared->addWidget(shared_copy_);
  shared_bar_->hide();
  connect(shared_copy_, &QPushButton::clicked, this, &TypeEditorTab::private_copy);
  connect(bar_reload, &QPushButton::clicked, this, &TypeEditorTab::reload);
  connect(bar_keep_, &QPushButton::clicked, this, [this] {
    keep_mine_ = true;
    seen_ = target_fingerprint();
    if (edit::Editor* e = target_.editor()) {
      for (auto& [id, when] : seen_times_) {
        if (const program::DataTypeRecord* t = e->types().find(id)) when = t->last_change;
      }
    }
    bar_->hide();
  });

  table_ = new QTableView(this);
  table_->setObjectName(QStringLiteral("TypeEditorTable"));
  model_ = new TypeTableModel([this] { return session_.get(); }, this);
  table_->setModel(model_);
  table_->setSelectionBehavior(QAbstractItemView::SelectRows);
  table_->setSelectionMode(QAbstractItemView::ExtendedSelection);
  table_->setEditTriggers(QAbstractItemView::EditKeyPressed | QAbstractItemView::AnyKeyPressed);
  connect(table_, &QTableView::doubleClicked, this, [this](const QModelIndex& at) {
    if (session_ == nullptr || !at.isValid()) return;
    const TypeTableModel::Shown s = model_->shown(at.row());
    if (at.column() == TypeTableModel::Offset && s.expandable) return toggle_row(at.row());
    if (s.suggestion >= 0) return take_suggestion_at(s.suggestion);
    if (s.element || s.more > 0) return;
    const TypeTableModel::Level& lv = model_->level(s.level);
    const auto& r = lv.rows[static_cast<std::size_t>(s.first)];
    if (at.column() == TypeTableModel::Type && r.bitfield && !lv.is_union && !lv.packed) return edit_bitfield();
    if (model_->flags(at) & Qt::ItemIsEditable) table_->edit(at);
  });
  connect(table_, &QTableView::clicked, this, [this](const QModelIndex& at) {
    // The arrow of a row that expands in place.
    if (!at.isValid() || at.column() != TypeTableModel::Offset || !model_->shown(at.row()).expandable) return;
    const QPoint pos = table_->viewport()->mapFromGlobal(QCursor::pos());
    const auto* rows = qobject_cast<const ui::RowDelegate*>(table_->itemDelegate());
    if (rows != nullptr && rows->chevron_rect(at).adjusted(-2, 0, 2, 0).contains(pos)) toggle_row(at.row());
  });
  table_->setShowGrid(false);
  table_->verticalHeader()->hide();
  table_->horizontalHeader()->setStretchLastSection(false);
  table_->horizontalHeader()->setSectionResizeMode(TypeTableModel::Type, QHeaderView::Interactive);
  table_->horizontalHeader()->setSectionResizeMode(TypeTableModel::Comment, QHeaderView::Stretch);
  table_->setColumnWidth(TypeTableModel::Uses, 90);
  new FittingColumns(table_, {{TypeTableModel::Offset, 110, 76}, {TypeTableModel::Length, 70, 62}, {TypeTableModel::Type, 220, 90}, {TypeTableModel::Name, 180, 70}});
  auto* cells = new TypeDelegate([this]() { return type_names(); }, table_);
  ui::use_row_design(table_, cells);
  cells->said_there = [this] { say({}); };
  cells->opened = [this] {
    if (no_fields_ != nullptr) no_fields_->hide();  // its first field is being typed
  };
  connect(cells, &QAbstractItemDelegate::closeEditor, this, &TypeEditorTab::show_empty, Qt::QueuedConnection);
  map_ = new LayoutMap(this);
  auto* split = new QSplitter(Qt::Vertical, this);
  split->setObjectName(QStringLiteral("TypeEditorSplit"));
  split->setChildrenCollapsible(false);
  split->addWidget(map_);
  split->addWidget(table_);
  evidence_ = new EvidencePane(false, this);
  split->addWidget(evidence_);
  split->setStretchFactor(0, 0);
  split->setStretchFactor(1, 1);
  split->setStretchFactor(2, 1);
  evidence_->setVisible(evidence_toggle_->isChecked());
  c_view_ = new CView(this);
  auto* beside = new QSplitter(Qt::Horizontal, this);
  beside->setObjectName(QStringLiteral("TypeEditorBeside"));
  beside->setChildrenCollapsible(false);
  beside->addWidget(split);
  beside->addWidget(c_view_);
  beside->setStretchFactor(0, 1);
  beside->setStretchFactor(1, 1);
  c_view_->setMinimumWidth(140);
  table_->setMinimumWidth(140);
  c_view_->setVisible(c_toggle_->isChecked());
  layout->addWidget(beside, 1);
  table_->setDragEnabled(true);
  table_->setAcceptDrops(true);
  table_->setDropIndicatorShown(true);
  table_->setDragDropMode(QAbstractItemView::InternalMove);
  table_->setDefaultDropAction(Qt::MoveAction);

  status_ = new QLabel(this);
  status_->setObjectName(QStringLiteral("TypeEditorStatus"));
  status_->setWordWrap(true);
  status_->setMinimumHeight(status_->fontMetrics().height());  // the rows don't move as it comes and goes
  layout->addWidget(shared_bar_);  // under the rows: it comes and goes as the cursor moves, and they stay
  layout->addWidget(status_);

  model_->set_report([this](const QString& text, bool error) { say(text, error); });
  model_->set_after([this](const RowSelection& rows, const std::string& key) {
    level_key_ = key;
    say({});  // what was refused before it has been put right
    refresh();
    select(rows);
    if (store_.get(keys::type_editor_apply_as_you_type)) apply();
  });
  model_->set_length_asker([this](const QString& name, int max, const QString& at) { return ask_length(name, max, at); });
  model_->set_mover([this](int from, int to, bool swapping) {
    if (session_ == nullptr || from < 0 || from >= model_->shown_count()) return;
    const TypeTableModel::Shown f = model_->shown(from);
    if (f.element || f.more > 0) return;
    // Within the structure holding them.
    int b = static_cast<int>(model_->rows().size()) - 1;
    if (to < model_->shown_count()) {
      const TypeTableModel::Shown& t = model_->shown(to);
      if (t.element || t.more > 0 || t.level != f.level) return say(tr("Members move within the structure holding them."), true);
      b = t.first;
    } else if (f.level != 0) {
      return say(tr("Members move within the structure holding them."), true);
    }
    level_key_ = model_->level(f.level).key;
    const int a = f.first;
    if (swapping) {
      act([this, a, b] { return session_->swap(a, b); });
    } else {
      const RowSelection block = RowSelection::span(a, f.last + 1);
      act([this, block, b] { return session_->move_to(block, b); });
    }
  });
  connect(c_toggle_, &QToolButton::toggled, this, [this](bool on) {
    if (!on && c_view_->dirty() && !take_c()) {
      c_toggle_->setChecked(true);
      return;
    }
    c_view_->setVisible(on);
    (void)store_.set(keys::type_editor_c_view.name, settings::Value(on), settings::Scope::User);
    if (on) show_map();
  });
  connect(c_view_, &CView::typed, this, [this] {
    if (session_ == nullptr) return;
    auto read = changeset::items_from_c(*session_, c_view_->text().toStdString());
    c_view_->show_problem(read ? std::nullopt : std::optional<changeset::CProblem>(read.error()));
  });
  connect(c_view_, &CView::take_wanted, this, [this] { (void)take_c(); });
  connect(map_toggle_, &QToolButton::toggled, this, [this](bool on) {
    show_empty();
    (void)store_.set(keys::type_editor_map.name, settings::Value(on), settings::Scope::User);
  });
  connect(evidence_toggle_, &QToolButton::toggled, this, [this](bool on) {
    const RowSelection chosen = selection();
    if (!evidence_quiet_) (void)store_.set(keys::type_editor_evidence.name, settings::Value(on), settings::Scope::User);
    evidence_->setVisible(on);
    if (on) {
      start_evidence();
    } else if (search_ != nullptr) {
      search_->stop();
    }
    refresh();
    select(chosen);
  });
  connect(evidence_, &EvidencePane::open_access, this, [this](int i) {
    if (i < 0 || i >= static_cast<int>(shown_accesses_.size())) return;
    ProgramDocument* program = search_ != nullptr ? search_->document().get() : target_.program.get();
    if (program != nullptr) Q_EMIT open_location(program, shown_accesses_[static_cast<std::size_t>(i)].function, shown_accesses_[static_cast<std::size_t>(i)].address);
  });
  connect(evidence_, &EvidencePane::take_suggestion, this, &TypeEditorTab::take_suggestion_at);
  connect(evidence_, &EvidencePane::take_all, this, &TypeEditorTab::take_all_suggestions);
  connect(evidence_, &EvidencePane::ask_ai, this, &TypeEditorTab::ask_ai);
  connect(evidence_, &EvidencePane::more_wanted, this, [this] {
    if (search_ != nullptr) search_->more();
  });
  connect(evidence_, &EvidencePane::program_chosen, this, [this](int i) {
    evidence_program_ = i;
    start_evidence();
  });
  connect(evidence_, &EvidencePane::values_wanted, this, &TypeEditorTab::read_values);
  connect(evidence_, &EvidencePane::instances_wanted, this, &TypeEditorTab::pick_instances);
  connect(table_->selectionModel(), &QItemSelectionModel::currentRowChanged, this, [this](const QModelIndex& now) {
    // The level the selection is in: an action acts on its structure.
    if (now.isValid() && now.row() < model_->shown_count()) {
      const TypeTableModel::Shown& s = model_->shown(now.row());
      if (!s.element && s.more == 0) level_key_ = model_->level(s.level).key;
    }
    update_shared();
    update_editor_tools(tools_, [this](std::string_view id) { return why_not(id); });
  });
  connect(table_->selectionModel(), &QItemSelectionModel::currentChanged, this, [this](const QModelIndex& now) {
    if (now.isValid()) column_ = now.column();
  });
  connect(table_->selectionModel(), &QItemSelectionModel::selectionChanged, this, [this] {
    std::set<int> chosen;
    if (level() == 0) {
      for (const auto& [from, to] : selection().ranges) {
        for (int r = from; r < to; ++r) chosen.insert(r);
      }
    } else if (level_key_.starts_with("/m")) {
      // In the map, the edited type's member it's in.
      const int ordinal = std::atoi(level_key_.c_str() + 2);
      const auto& rows = model_->rows();
      for (int i = 0; i < static_cast<int>(rows.size()); ++i) {
        if (rows[static_cast<std::size_t>(i)].ordinal == ordinal) chosen.insert(i);
      }
    }
    map_->set_selected(chosen);
    evidence_filter();
  });
  connect(map_, &LayoutMap::row_clicked, this, [this](int row, bool extend) {
    if (level() != 0) extend = false;
    level_key_.clear();
    RowSelection rows = extend ? selection() : RowSelection{};
    rows.ranges.emplace_back(row, row + 1);
    select(rows);
  });
  connect(map_, &LayoutMap::type_wanted, this, [this](int first, int bytes, const QString& typed) {
    level_key_.clear();
    type_over_range(first, bytes, typed);
  });
  connect(map_, &LayoutMap::moved, this, [this](int row, int offset, bool push) {
    level_key_.clear();
    act([this, row, offset, push] { return session_->place_at(row, offset, push); });
  });
  connect(map_, &LayoutMap::resized, this, [this](int row, int bytes) {
    level_key_.clear();
    resize_member(row, bytes);
  });

  connect(apply_button_, &QPushButton::clicked, this, &TypeEditorTab::apply);
  connect(undo_button_, &QToolButton::clicked, this, &TypeEditorTab::undo);
  connect(redo_button_, &QToolButton::clicked, this, &TypeEditorTab::redo);
  connect(name_, &QLineEdit::editingFinished, this, [this] {
    if (session_ == nullptr || name_->text().toStdString() == session_->name()) return;
    const std::string wanted = name_->text().trimmed().toStdString();
    // The name field's checks (CompEditorPanel's verifier and checkName).
    if (wanted.empty()) return refuse(tr("Name is required."));
    if (edit::Editor* e = target_.editor()) {
      const std::string category = session_->category();
      const std::string at = (category == "/" ? std::string() : category) + "/" + wanted;
      const program::DataTypeRecord* there = e->types().listed_named(at);
      if (there != nullptr && (!original() || there->id != *original())) return refuse(tr("A data type named %1 already exists.").arg(qs(wanted)));
    }
    act_void([this, wanted] { return session_->set_name(wanted); });
  });
  // Escape takes back what was typed, and what was said of it.
  const auto undone = [this] {
    say({}, false);
    refresh_header();
  };
  new EscapeRestores(name_, [this] { return session_ != nullptr ? qs(session_->name()) : QString(); }, undone);
  new EscapeRestores(size_, [this] { return session_ != nullptr ? QString::number(session_->length()) : QString(); }, undone);
  connect(description_, &QLineEdit::editingFinished, this, [this] {
    if (session_ == nullptr) return;
    const QString text = description_->text().trimmed();
    if (text.toStdString() == session_->description().value_or("")) return;
    act_void([this, text] { return session_->set_description(text.isEmpty() ? std::nullopt : std::optional<std::string>(text.toStdString())); });
  });
  connect(size_, &QLineEdit::editingFinished, this, [this] {
    if (session_ == nullptr || session_->is_union() || session_->packed()) return;
    bool ok = false;
    const QString text = size_->text().trimmed();
    const int size = text.startsWith(QStringLiteral("0x"), Qt::CaseInsensitive) ? text.mid(2).toInt(&ok, 16) : text.toInt(&ok, 10);
    if (!ok || size < 0) return refuse(tr("Invalid structure size \"%1\".").arg(text));
    if (size == session_->length()) return;
    // Smaller: done at once, and said with Undo, which brings back what it cut off.
    const bool truncating = size < session_->length();
    const auto members = [this] {
      return static_cast<int>(std::ranges::count_if(session_->rows(), [](const EditorRow& r) { return !r.undefined && !r.blank; }));
    };
    const int before = truncating ? members() : 0;
    act_void([this, size] { return session_->set_length(size); });
    if (!truncating || session_ == nullptr || session_->length() != size) return;
    const int removed = before - members();
    const QString name = qs(session_->name());
    const QString what = removed <= 0 ? tr("Truncated %1 to %2 bytes").arg(name).arg(size)
                         : removed == 1 ? tr("Truncated %1 to %2 bytes (1 member removed)").arg(name).arg(size)
                                        : tr("Truncated %1 to %2 bytes (%3 members removed)").arg(name).arg(size).arg(removed);
    Note note;
    // Applied as it was typed: the program's or archive's step.
    const bool applied = store_.get(keys::type_editor_apply_as_you_type) && !session_->has_changes();
    if (applied && target_.program != nullptr) {
      note.undo = ui::undo_last(this, target_.program.get());
    } else if (applied && target_.archive != nullptr) {
      note.undo = ui::undo_last(this, target_.archive.data());
    } else {
      // The editor's own step, while it's still the last one.
      note.undo = [tab = QPointer<TypeEditorTab>(this), session = session_.get(), step = session_->undo_name()] {
        if (tab == nullptr) return;
        if (tab->session_.get() != session || !session->can_undo() || session->undo_name() != step) {
          notify_refusal(tab, tr("%1 isn't the last change any more: undo it with the editor's Undo").arg(qs(step)));
          return;
        }
        tab->undo();
      };
    }
    ui::notify(this, what, Tone::Neutral, std::move(note));
  });
  connect(align_, &QComboBox::activated, this, [this](int choice) {
    if (session_ == nullptr) return;
    if (choice == 2) {
      align_value_->show();
      align_value_->setFocus();
    }
    const int value = choice == 0 ? 0 : choice == 1 ? -1 : align_value_->value();
    act_void([this, value] { return session_->set_alignment(value); });
  });
  connect(align_value_, &QSpinBox::editingFinished, this, [this] {
    if (session_ == nullptr || align_->currentIndex() != 2) return;
    const int value = align_value_->value();
    act_void([this, value] { return session_->set_alignment(value); });
  });
  connect(pack_, &QComboBox::activated, this, [this](int choice) {
    if (session_ == nullptr) return;
    if (choice == 2) {
      pack_value_->show();
      pack_value_->setFocus();
    }
    const int value = choice == 0 ? -1 : choice == 1 ? 0 : pack_value_->value();
    act_void([this, value] { return session_->set_packing(value); });
  });
  connect(pack_value_, &QSpinBox::editingFinished, this, [this] {
    if (session_ == nullptr || pack_->currentIndex() != 2) return;
    const int value = pack_value_->value();
    act_void([this, value] { return session_->set_packing(value); });
  });
}

void TypeEditorTab::open_session(std::unique_ptr<changeset::TypeSession> session) {
  session_ = std::move(session);
  if (session_) session_->set_type_sources(sources_);
  keep_mine_ = false;
  seen_ = target_fingerprint();
  holders_.clear();
  seen_times_.clear();
  if (edit::Editor* e = target_.editor(); e != nullptr && session_ != nullptr) {
    for (const auto& [mine, theirs] : session_->view().original_ids()) {
      if (const program::DataTypeRecord* t = e->types().find(theirs)) seen_times_[theirs] = t->last_change;
    }
  }
  bar_->hide();
  // A type applied anew (made, or renamed to a .conflict) is searched for anew.
  if (evidence_toggle_->isChecked() && (search_ == nullptr || !original() || (target_.program != nullptr && search_->type() != *original()))) start_evidence();
  refresh();
  select(RowSelection::row(0));
}

std::string TypeEditorTab::target_fingerprint() const {
  // The original as the target has it: what a change elsewhere would change.
  edit::Editor* e = target_.editor();
  if (e == nullptr || !original()) return {};
  const program::DataTypeManager& types = e->types();
  const program::DataTypeRecord* t = types.find(*original());
  if (t == nullptr) return std::string("\x01gone");
  std::string out = types.path(t->id) + "|" + std::to_string(t->length) + "|" + std::to_string(t->packing) + "|" + std::to_string(t->min_alignment) + "|" +
                    t->description.value_or("") + "|" + std::to_string(t->last_change);
  for (const program::TypeComponent& c : t->components) {
    out += "\n" + std::to_string(c.ordinal) + ":" + std::to_string(c.offset) + ":" + std::to_string(c.length) + ":" + types.path(c.type) + ":" +
           c.name.value_or("") + ":" + c.comment.value_or("");
  }
  return out;
}

void TypeEditorTab::refresh() {
  // Getting the keyboard back over rows read again, the table takes a cell of its own: select() goes
  // by the one it was in.
  const auto keep_column = qScopeGuard([this, column = column_] { column_ = column; });
  const KeepKeyboard keep(table_, {apply_button_, undo_button_, redo_button_});
  // The edited type's, whatever an action had in focus.
  const std::optional<std::int64_t> was = session_ != nullptr ? session_->focus() : std::nullopt;
  if (session_ != nullptr) session_->set_focus(std::nullopt);
  model_->set_options(hex_, store_.get(keys::type_editor_gaps), store_.get(keys::type_editor_colors),
                      static_cast<int>(store_.get(keys::type_editor_array_rows)));
  update_evidence();
  model_->reload();
  table_->setColumnHidden(TypeTableModel::Uses, !model_->evidence().on);
  show_map();
  refresh_header();
  if (session_ != nullptr) session_->set_focus(was);
  Q_EMIT title_changed();
}

void TypeEditorTab::show_map() {
  if (session_ != nullptr) {
    const std::optional<std::int64_t> was = session_->focus();
    session_->set_focus(std::nullopt);
    const auto restore = qScopeGuard([this, was] {
      if (session_ != nullptr) session_->set_focus(was);
    });
    LayoutMap::Look look;
    look.hex = hex_;
    look.laned = session_->is_union();
    look.movable = !session_->is_union() && !session_->packed();
    const bool colors = store_.get(keys::type_editor_colors);
    look.color = [this, colors](std::int64_t type) {
      const QColor plain = palette().color(QPalette::Text);
      return colors && session_ != nullptr ? theme_color(kind_token(session_->types(), type), plain) : plain;
    };
    look.alignment = [this](std::int64_t type) { return session_ != nullptr && type > 0 ? session_->types().alignment(type) : 1; };
    if (model_->evidence().on && store_.get(keys::evidence_in_map) && !session_->is_union()) {
      // The bytes the code reads and writes, and where an access conflicts.
      for (std::size_t i = 0; i < shown_accesses_.size(); ++i) {
        const edit::TypeAccess& a = shown_accesses_[i];
        const int from = static_cast<int>(a.offset), to = from + std::max(1, a.size);
        if (i < reading_.verdicts.size() && reading_.verdicts[i].conflicts()) {
          look.conflicts.emplace_back(from, to);
        } else {
          look.accessed.emplace_back(from, to);
        }
      }
    }
    map_->show_rows(model_->rows(), session_->length(), look);
    if (!c_view_->isHidden()) c_view_->show_c(changeset::editable_c(*session_, hex_), hex_);
  }
}

void TypeEditorTab::refresh_header() {
  if (session_ == nullptr) return;
  const bool is_union = session_->is_union();
  kind_->setText(is_union ? tr("union") : tr("struct"));
  if (!name_->hasFocus()) name_->setText(qs(session_->name()));
  category_->setText(tr("in %1 · %2").arg(qs(session_->category()), target_.name()));
  category_->setToolTip(category_->text());
  category_->setPalette(palette());
  if (!description_->hasFocus()) description_->setText(qs(session_->description().value_or("")));
  const bool sized = !is_union && !session_->packed();
  size_->setReadOnly(!sized);
  size_->setEnabled(sized || true);
  if (!size_->hasFocus()) size_->setText(number(session_->length(), hex_));
  const int min = session_->min_alignment();
  align_->setCurrentIndex(min == 0 ? 0 : min < 0 ? 1 : 2);
  align_value_->setVisible(min > 0);
  if (min > 0) align_value_->setValue(min);
  const int pack = session_->packing();
  pack_->setCurrentIndex(pack < 0 ? 0 : pack == 0 ? 1 : 2);
  pack_value_->setVisible(pack > 0);
  if (pack > 0) pack_value_->setValue(pack);
  actual_->setText(tr("aligned %1").arg(number(session_->alignment(), hex_)));
  align_->setToolTip(tr("The minimum alignment. It's aligned at %1 now.").arg(number(session_->alignment(), hex_)));
  const QString read_only = target_.read_only_reason();
  apply_button_->setEnabled(read_only.isEmpty() && session_->has_changes());
  apply_button_->setToolTip(read_only.isEmpty() ? tr("Apply the edits as one step of undo") : read_only);
  undo_button_->setEnabled(session_->can_undo());
  undo_button_->setToolTip(session_->can_undo() ? tr("Undo %1").arg(qs(session_->undo_name())) : tr("Nothing to undo"));
  redo_button_->setEnabled(session_->can_redo());
  redo_button_->setToolTip(session_->can_redo() ? tr("Redo %1").arg(qs(session_->redo_name())) : tr("Nothing to redo"));
  show_empty();
  update_editor_tools(tools_, [this](std::string_view id) { return why_not(id); });
}

void TypeEditorTab::say(const QString& text, bool error) {
  status_->setText(text);
  QPalette p = status_->palette();
  p.setColor(QPalette::WindowText, error ? theme_color("ui.error", palette().color(QPalette::WindowText)) : palette().color(QPalette::WindowText));
  status_->setPalette(p);
  if (error) QApplication::beep();
}

void TypeEditorTab::act(const std::function<Result<RowSelection>()>& action) {
  if (session_ == nullptr) return;
  if (on_element()) return say(tr("An array's elements change with the array: select the array's row."), true);
  say({});
  // On the structure of the level the selection is in.
  session_->set_focus(model_->focus_of(level()));
  auto done = action();
  if (session_ != nullptr) session_->set_focus(std::nullopt);
  if (!done) return say(qs(done.error().message), true);
  refresh();
  select(*done);
  if (store_.get(keys::type_editor_apply_as_you_type)) apply();
}

void TypeEditorTab::act_void(const std::function<Result<void>()>& action) {
  if (session_ == nullptr) return;
  say({});
  auto done = action();
  if (!done) {
    say(qs(done.error().message), true);
    refresh_header();
    return;
  }
  const RowSelection before = selection();
  refresh();
  select(before);
  if (store_.get(keys::type_editor_apply_as_you_type)) apply();
}

changeset::RowSelection TypeEditorTab::selection() const {
  // The level's rows of the shown rows selected in it, in order, a gap row its bytes.
  RowSelection out;
  const int lv = level();
  QModelIndexList rows = table_->selectionModel()->selectedRows();
  std::ranges::sort(rows, {}, &QModelIndex::row);
  for (const QModelIndex& i : rows) {
    if (i.row() >= model_->shown_count()) continue;
    const auto& s = model_->shown(i.row());
    if (s.element || s.more > 0 || s.level != lv) continue;
    if (!out.ranges.empty() && out.ranges.back().second == s.first) {
      out.ranges.back().second = s.last + 1;
    } else {
      out.ranges.emplace_back(s.first, s.last + 1);
    }
  }
  if (out.ranges.empty() && table_->currentIndex().isValid() && table_->currentIndex().row() < model_->shown_count()) {
    const auto& s = model_->shown(table_->currentIndex().row());
    if (!s.element && s.more == 0 && s.level == lv) out.ranges.emplace_back(s.first, s.last + 1);
  }
  return out;
}

int TypeEditorTab::level() const {
  const int at = model_->level_of(level_key_);
  return at < 0 ? 0 : at;
}

const std::vector<EditorRow>& TypeEditorTab::level_rows() const {
  if (model_->level_count() == 0) return model_->rows();
  return model_->level(level()).rows;
}

bool TypeEditorTab::on_element() const {
  const QModelIndex at = table_->currentIndex();
  if (!at.isValid() || at.row() >= model_->shown_count()) return false;
  const auto& s = model_->shown(at.row());
  return s.element || s.more > 0;
}

int TypeEditorTab::current_row() const {
  const RowSelection s = selection();
  return s.empty() ? -1 : s.first();
}

void TypeEditorTab::select(const RowSelection& rows) {
  if (model_->shown_count() == 0) return;
  int lv = model_->level_of(level_key_);
  if (lv < 0) {
    lv = 0;
    level_key_.clear();
  }
  QItemSelection chosen;
  int first = -1;
  for (const auto& [from, to] : rows.ranges) {
    for (int r = from; r < to; ++r) {
      const int shown = model_->shown_of(r, lv);
      if (first < 0) first = shown;
      chosen.select(model_->index(shown, 0), model_->index(shown, TypeTableModel::Count - 1));
    }
  }
  if (first < 0) first = model_->shown_of(0, lv);
  table_->selectionModel()->select(chosen, QItemSelectionModel::ClearAndSelect);
  // The cell it was in, and the table as far to the side as it was: Qt would bring the cell into
  // view, even in a tab that isn't laid out yet.
  QScrollBar* across = table_->horizontalScrollBar();
  const int side = across->value();
  QModelIndex cell = model_->index(first, column_);
  if (table_->isColumnHidden(column_) || !(cell.flags() & Qt::ItemIsEditable)) cell = model_->index(first, TypeTableModel::Type);
  table_->setAutoScroll(false);
  table_->setCurrentIndex(cell);
  table_->setAutoScroll(true);
  table_->selectionModel()->select(chosen, QItemSelectionModel::ClearAndSelect);
  table_->scrollTo(model_->index(first, 0));
  across->setValue(side);
}

std::optional<int> TypeEditorTab::ask_length(const QString& name, int max, const QString& at) {
  // DataTypeHelper.requestDtSize: the length of a type of no fixed length, at most what fits.
  const bool unlimited = max == std::numeric_limits<int>::max();
  const int most = std::max(1, max);
  Prompt p;
  p.title = tr("How many bytes for the %1 at %2?").arg(name, at);
  p.hint = unlimited ? tr("1 byte or more") : most == 1 ? tr("1 byte fits here") : tr("1 to %1 bytes").arg(most);
  p.accept = tr("Set length");
  return ask_count(this, std::move(p), 1, 1, most, tr("At least 1 byte"), most == 1 ? tr("Only 1 byte fits here") : tr("Up to %1 bytes fit here").arg(most));
}

// --- The actions ----------------------------------------------------------------------------------

void TypeEditorTab::apply() {
  if (session_ == nullptr || !session_->has_changes()) return;
  if (const QString why = target_.read_only_reason(); !why.isEmpty()) return say(why, true);
  // CompEditorModel.apply's step name: Edit, Create, and /Rename.
  const bool fresh = !original();
  const bool renamed = !fresh && target_.editor() != nullptr && target_.editor()->types().find(*original()) != nullptr &&
                       target_.editor()->types().name(*original()) != session_->name();
  // What's typed in C and not taken yet goes in first.
  if (c_view_->dirty() && !take_c()) return;
  if (!session_->has_changes()) return;
  if (store_.get(keys::type_editor_review) && !store_.get(keys::type_editor_apply_as_you_type) && !review()) return;
  changeset::ChangeSet changes;
  changes.label = (fresh ? tr("Create") : tr("Edit")).toStdString() + (renamed ? "/Rename" : "") + " " + (session_->is_union() ? "Union" : "Structure");
  changes.origin = "type editor";
  changes.items.push_back(session_->apply_item());
  const std::string path = session_->path();
  // The members before, for the fields it renames.
  std::vector<program::TypeComponent> before;
  if (!fresh && target_.editor() != nullptr) {
    if (const program::DataTypeRecord* was = target_.editor()->types().find(*original())) before = was->components;
  }
  auto done = target_.apply(changes, sources_);
  if (!done) return say(qs(done.error().message), true);
  // Applied: the editor goes on with the type as it is now (a new one where it was made, its
  // name .conflict if its own was taken).
  edit::Editor* e = target_.editor();
  if (e == nullptr) return;
  const program::DataTypeRecord* now = e->types().listed_named(path);
  if (now == nullptr) now = e->types().listed_named(path + ".conflict");
  if (now == nullptr) return say(tr("Applied, but the type isn't where it was put"), true);
  const std::int64_t id = now->id;
  std::vector<FieldRename> renames = fresh ? std::vector<FieldRename>{} : renamed_fields(before, now->components, now->is_union);
  auto session = changeset::TypeSession::open(*e, id);
  if (!session) return say(qs(session.error().message), true);
  open_session(std::move(*session));
  say(tr("Applied."));
  Q_EMIT applied(qs(path));
  if (!renames.empty()) Q_EMIT fields_renamed(id, renames);
}

std::vector<TypeEditorTab::FieldRename> TypeEditorTab::renamed_fields(const std::vector<program::TypeComponent>& before,
                                                                      const std::vector<program::TypeComponent>& after, bool is_union) {
  std::vector<FieldRename> out;
  for (const program::TypeComponent& c : after) {
    if (c.type == 0) continue;
    const program::TypeComponent* was = nullptr;
    if (c.key != 0) {
      auto it = std::ranges::find_if(before, [&](const program::TypeComponent& b) { return b.key == c.key; });
      if (it != before.end()) was = &*it;
    }
    if (was == nullptr) {
      auto it = std::ranges::find_if(before, [&](const program::TypeComponent& b) {
        return b.type != 0 && (is_union ? b.ordinal == c.ordinal : b.offset == c.offset && b.length == c.length);
      });
      if (it != before.end()) was = &*it;
    }
    if (was == nullptr || was->type == 0) continue;
    const std::string from = was->name.value_or(std::string()), to = c.name.value_or(std::string());
    if (from == to || to.empty()) continue;
    out.push_back(FieldRename{was->offset, was->ordinal, qs(from), qs(to)});
  }
  return out;
}

bool TypeEditorTab::review() {
  // Apply shows the type before and after, and what it touches.
  auto* panes = new QWidget;
  panes->setObjectName(QStringLiteral("TypeEditorReview"));
  auto* layout = new QVBoxLayout(panes);
  layout->setContentsMargins(0, 0, 0, 0);
  auto* sides = new QHBoxLayout;
  program::TypeTextOptions options;
  options.hex = hex_;
  edit::Editor* e = target_.editor();
  QString before = tr("(a new type)");
  if (e != nullptr && original() && e->types().find(*original()) != nullptr) before = qs(program::plain_text(program::type_as_c(e->types(), *original(), options)));
  add_before_after(sides, before, qs(program::plain_text(program::type_as_c(session_->types(), session_->composite(), options))), {260, 240}, true, panes);
  layout->addLayout(sides);
  // What it touches: the types holding it, and in a program its data and functions.
  QStringList touches;
  if (e != nullptr && original()) {
    const program::DataTypeManager& types = e->types();
    std::set<std::int64_t> family{*original()};
    for (bool grew = true; grew;) {
      grew = false;
      for (const program::DataTypeRecord& t : types.all()) {
        if (family.contains(t.id)) continue;
        if ((t.kind == TypeKind::Pointer || t.kind == TypeKind::Array || t.kind == TypeKind::Typedef) && family.contains(t.target)) grew = family.insert(t.id).second || grew;
      }
    }
    int holders = 0;
    for (const program::DataTypeRecord& t : types.all()) {
      if (t.kind != TypeKind::Composite || family.contains(t.id)) continue;
      if (std::ranges::any_of(t.components, [&](const program::TypeComponent& c) { return family.contains(c.type); })) ++holders;
    }
    if (holders > 0) touches << (holders == 1 ? tr("<b>1 type</b> holding it") : tr("<b>%1 types</b> holding it").arg(holders));
  }
  // The nested types edited in place, applied first, innermost first.
  if (const auto nested = session_->changed_nested(); !nested.empty() && e != nullptr) {
    layout->addWidget(new QLabel(tr("Applied first, each as its own Apply would:"), panes));
    auto* tabs = new QTabWidget(panes);
    tabs->setObjectName(QStringLiteral("TypeEditorReviewNested"));
    for (const auto& [mine, theirs] : nested) {
      auto* page = new QWidget(tabs);
      auto* column = new QVBoxLayout(page);
      auto* pair = new QHBoxLayout;
      add_before_after(pair, qs(program::plain_text(program::type_as_c(e->types(), theirs, options))),
                       qs(program::plain_text(program::type_as_c(session_->types(), mine, options))), {240, 140}, false, page);
      column->addLayout(pair);
      const QStringList uses = holders_of(theirs, original());
      column->addWidget(new QLabel(uses.isEmpty() ? tr("Nothing else uses it.") : tr("Also used by %1.").arg(uses.join(QStringLiteral(", "))), page));
      tabs->addTab(page, qs(session_->types().name(mine)));
    }
    layout->addWidget(tabs);
  }
  Ask a;
  a.title = tr("Apply the changes to %1?").arg(qs(session_->name()));
  if (!touches.isEmpty()) a.body = tr("This also changes %1.").arg(touches.join(tr(" and ")));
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

void TypeEditorTab::type_over_range(int first, int bytes, const QString& typed) {
  // A type typed over undefined bytes selected in the map: a line under them, completed
  // as the Type cell completes.
  auto* line = new QLineEdit(map_);
  line->setObjectName(QStringLiteral("TypeEditorMapType"));
  line->setText(typed);
  const QRect at = map_->byte_rect(session_ != nullptr ? model_->rows()[static_cast<std::size_t>(first)].offset : 0);
  line->setGeometry(at.left(), at.top(), std::max(220, at.width() * 4), at.height());
  new Completions(line, type_names());
  line->show();
  line->setFocus();
  connect(line, &QLineEdit::returnPressed, this, [this, line, first, bytes] {
    const QString text = line->text().trimmed();
    line->deleteLater();
    if (text.isEmpty() || session_ == nullptr) return;
    act([this, first, bytes, text]() -> Result<RowSelection> {
      auto done = session_->set_type(first, text.toStdString());
      // A type of no fixed length takes the range's bytes.
      if (!done && done.error().message == "Can't currently add this data type.") return session_->set_type(first, text.toStdString(), bytes);
      return done;
    });
  });
  connect(line, &QLineEdit::editingFinished, line, [line] {
    if (!line->hasFocus()) line->deleteLater();
  });
}

void TypeEditorTab::resize_member(int row, int bytes) {
  // An edge dragged: an array takes as many elements as fit; a type of no fixed length the
  // bytes; others don't change length.
  if (session_ == nullptr || row < 0 || row >= static_cast<int>(model_->rows().size())) return;
  const EditorRow m = model_->rows()[static_cast<std::size_t>(row)];
  const program::DataTypeManager& types = session_->types();
  const program::DataTypeRecord* r = types.find(m.type);
  if (r != nullptr && r->kind == TypeKind::Array && r->count > 0) {
    const int element = m.length / r->count;
    if (element <= 0) return;
    const int count = std::max(1, bytes / element);
    const std::string array = changeset::type_text_of(types, r->target) + "[" + std::to_string(count) + "]";
    act([this, row, array] { return session_->set_type(row, array); });
    return;
  }
  if (m.type_length < 0) {
    act([this, row, m, bytes] { return session_->set_type(row, m.type_path, bytes); });
    return;
  }
  say(tr("Only an array or a type of no fixed length is resized."), true);
}

QStringList TypeEditorTab::type_names() const {
  QStringList names;
  if (session_ == nullptr) return names;
  const program::DataTypeManager& view = session_->types();
  for (const program::DataTypeRecord* t : view.listed()) names << qs(view.path(t->id));
  if (edit::Editor* e = target_.editor()) {
    const program::DataTypeManager& types = e->types();
    for (const program::DataTypeRecord* t : types.listed()) names << qs(types.path(t->id));
  }
  for (const char* b : {"byte", "word", "dword", "qword", "char", "uchar", "short", "ushort", "int", "uint", "long", "ulong", "longlong", "ulonglong", "float",
                        "double", "longdouble", "bool", "pointer", "string", "unicode", "undefined", "undefined1", "undefined2", "undefined4", "undefined8", "wchar_t",
                        "void"}) {
    names << QString::fromLatin1(b);
  }
  names.removeDuplicates();
  return names;
}

bool TypeEditorTab::take_c() {
  // The C view's text into the staged edits, as one step; a problem stops it, shown at its line.
  if (session_ == nullptr || !c_view_->dirty()) return true;
  auto read = changeset::items_from_c(*session_, c_view_->text().toStdString());
  if (!read) {
    c_view_->show_problem(read.error());
    return false;
  }
  c_view_->settle();
  bool ok = true;
  act_void([this, &read, &ok]() -> Result<void> {
    auto done = session_->edit("Edit C", std::move(*read));
    ok = done.has_value();
    return done;
  });
  return ok;
}

void TypeEditorTab::add_bitfield() { bitfield(false); }

void TypeEditorTab::edit_bitfield() { bitfield(true); }

void TypeEditorTab::bitfield(bool editing) {
  // AddBitFieldAction and EditBitFieldAction: a structure that isn't packed.
  if (session_ == nullptr) return;
  if (on_element()) return say(tr("An array's elements change with the array: select the array's row."), true);
  const Focus focus(*this);
  if (session_->is_union() || session_->packed()) {
    return say(tr("Type a bit-field as T:n (int:3) in a packed structure or a union."), true);
  }
  const int row = current_row();
  const std::vector<EditorRow> rows = level_rows();
  if (row < 0 || row >= static_cast<int>(rows.size())) return;
  if (editing && !rows[static_cast<std::size_t>(row)].bitfield) return say(tr("Select a bit-field to edit it."), true);
  BitFieldDialog dialog(rows, editing ? std::optional<int>(row) : std::nullopt, rows[static_cast<std::size_t>(row)].offset,
                        [this](const QString& base) {
                          if (session_ == nullptr) return 0;
                          edit::Editor& e = session_->view().editor();
                          auto spec = e.parse_type(base.toStdString());
                          if (!spec) {
                            edit::Editor* t = target_.editor();
                            if (t == nullptr) return 0;
                            spec = t->parse_type(base.toStdString());
                            return spec ? t->type_length(*spec) : 0;
                          }
                          return e.type_length(*spec);
                        },
                        type_names(), this);
  if (dialog.exec() != QDialog::Accepted) return;
  const BitFieldDialog::Placement p = dialog.placement();
  act([this, editing, row, p] {
    return session_->place_bitfield(editing ? std::optional<int>(row) : std::nullopt, p.byte_offset, p.byte_width, p.bit_offset, p.base, p.bits, p.name, p.comment);
  });
}

void TypeEditorTab::undo() {
  if (session_ == nullptr || !session_->can_undo()) return;
  act_void([this] { return session_->undo(); });
}

void TypeEditorTab::redo() {
  if (session_ == nullptr || !session_->can_redo()) return;
  act_void([this] { return session_->redo(); });
}

void TypeEditorTab::insert_undefined() {
  act([this] { return session_->insert_undefined(selection()); });
}

void TypeEditorTab::move_up() {
  act([this] { return session_->move_up(selection()); });
}

void TypeEditorTab::move_down() {
  act([this] { return session_->move_down(selection()); });
}

void TypeEditorTab::clear() {
  act([this] { return session_->clear(selection()); });
}

void TypeEditorTab::duplicate() {
  act([this] { return session_->duplicate(current_row(), 1); });
}

void TypeEditorTab::duplicate_multiple() {
  if (session_ == nullptr) return;
  if (const QString why = no_field(on_element(), selection(), level_rows()); !why.isEmpty()) return say(why, true);
  const Focus focus(*this);
  const int row = current_row();
  const int max = session_->max_duplicates(row);
  if (max <= 0) return say(tr("There isn't room to duplicate it."), true);
  const auto& rows = level_rows();
  Prompt p;
  p.title = tr("How many copies of %1?").arg(row >= 0 && row < static_cast<int>(rows.size()) ? member_name(rows[static_cast<std::size_t>(row)]) : tr("the member"));
  p.hint = max == 1 ? tr("There's room for 1 copy") : tr("1 to %1 copies").arg(max);
  p.accept = tr("Duplicate");
  const std::optional<int> n = ask_count(this, std::move(p), last_duplicates_, 1, max, tr("At least 1 copy"),
                                         max == 1 ? tr("There's room for 1 copy only") : tr("There's room for %1 copies at most").arg(max));
  if (!n) return;
  last_duplicates_ = *n;
  act([this, row, n = *n] { return session_->duplicate(row, n); });
}

void TypeEditorTab::remove() {
  act([this] { return session_->remove(selection()); });
}

void TypeEditorTab::create_pointer() {
  act([this] { return session_->create_pointer(selection()); });
}

void TypeEditorTab::create_array() {
  if (session_ == nullptr) return;
  if (const QString why = no_field(on_element(), selection(), level_rows()); !why.isEmpty()) return say(why, true);
  const Focus focus(*this);
  const RowSelection rows = selection();
  if (rows.ranges.size() == 1 && rows.ranges.front().second - rows.ranges.front().first > 1) {
    act([this, rows] { return session_->create_array(rows, 0); });
    return;
  }
  const int max = std::max(0, session_->max_elements(rows));
  const auto& here = level_rows();
  const int first = rows.first();
  // NumberInputDialog("elements", 1, 0, max): 0 elements is a flexible array.
  Prompt p;
  p.title = tr("Make %1 an array of how many elements?")
                .arg(first >= 0 && first < static_cast<int>(here.size()) ? member_name(here[static_cast<std::size_t>(first)]) : tr("the member"));
  p.hint = max > 0 ? tr("0 for a flexible array, up to %1").arg(max) : tr("There's room for a flexible array only: 0");
  p.accept = tr("Create array");
  const std::optional<int> n = ask_count(this, std::move(p), std::min(last_elements_, max), 0, max, tr("At least 0"), tr("Up to %1 fit here").arg(max));
  if (!n) return;
  last_elements_ = *n;
  act([this, rows, n = *n] { return session_->create_array(rows, n); });
}

void TypeEditorTab::unpackage() {
  act([this] { return session_->unpackage(current_row()); });
}

void TypeEditorTab::create_structure() {
  if (session_ == nullptr) return;
  if (const QString why = no_field(on_element(), selection(), level_rows(), tr("Select the fields to make a structure of")); !why.isEmpty()) return say(why, true);
  const Focus focus(*this);
  const RowSelection rows = selection();
  // getUniqueDataTypeName: struct, struct_1, ... free in the copy and the target.
  std::string proposed = "struct";
  edit::Editor* e = target_.editor();
  const std::string category = session_->category();
  const auto taken = [&](const std::string& name) {
    const std::string at = (category == "/" ? std::string() : category) + "/" + name;
    return session_->types().listed_named(at) != nullptr || (e != nullptr && e->types().listed_named(at) != nullptr);
  };
  for (int i = 1; taken(proposed); ++i) proposed = "struct_" + std::to_string(i);
  // The fields as the table shows them: a run of undefined bytes one.
  int fields = 0;
  const auto& here = level_rows();
  bool in_gap = false;
  int previous = -2;
  for (const int r : rows.rows()) {
    if (r < 0 || r >= static_cast<int>(here.size()) || here[static_cast<std::size_t>(r)].blank) continue;
    const bool gap = here[static_cast<std::size_t>(r)].undefined;
    if (!gap || !in_gap || r != previous + 1) ++fields;
    in_gap = gap;
    previous = r;
  }
  Prompt p;
  p.title = fields == 1 ? tr("Make a structure of 1 selected field?") : tr("Make a structure of the %1 selected fields?").arg(fields);
  p.value = qs(proposed);
  p.hint = tr("The new structure's name");
  p.accept = tr("Create structure");
  p.check = [&](const QString& typed) -> QString {
    const std::string name = typed.trimmed().toStdString();
    if (name == session_->name()) return tr("That's the name of the structure being edited");
    if (taken(name)) return tr("A type named %1 already exists in %2").arg(typed.trimmed(), qs(category));
    return {};
  };
  const std::optional<QString> name = ui::prompt(this, p);
  if (!name) return;
  act([this, rows, name = *name] { return session_->create_structure(rows, name.trimmed().toStdString()); });
}

void TypeEditorTab::edit_field() {
  const QModelIndex at = table_->currentIndex();
  if (!at.isValid()) return;
  QModelIndex target = at;
  if (!(model_->flags(at) & Qt::ItemIsEditable)) target = model_->index(at.row(), TypeTableModel::Type);
  table_->edit(target);
}

void TypeEditorTab::toggle_hex() {
  hex_ = !hex_;
  const RowSelection rows = selection();
  refresh();
  select(rows);
}

void TypeEditorTab::next_defined() {
  // findNextDefinedRow: past the defined run and the gap after it, in the level's rows.
  const auto& rows = level_rows();
  int at = std::max(0, current_row());
  while (at < static_cast<int>(rows.size()) && !rows[static_cast<std::size_t>(at)].undefined) ++at;
  while (at < static_cast<int>(rows.size()) && rows[static_cast<std::size_t>(at)].undefined) ++at;
  if (at >= static_cast<int>(rows.size()) || rows[static_cast<std::size_t>(at)].blank) {
    QApplication::beep();
    return;
  }
  select(RowSelection::row(at));
}

void TypeEditorTab::previous_defined() {
  const auto& rows = level_rows();
  int at = std::min(current_row(), static_cast<int>(rows.size()) - 1);
  while (at >= 0 && !rows[static_cast<std::size_t>(at)].undefined) --at;
  while (at >= 0 && rows[static_cast<std::size_t>(at)].undefined) --at;
  if (at < 0) {
    QApplication::beep();
    return;
  }
  select(RowSelection::row(at));
}

void TypeEditorTab::jump_to_offset() {
  if (session_ == nullptr) return;
  // 0x for hex; hex without it too while the editor shows hex.
  const auto parse = [hex = hex_](const QString& typed) -> std::optional<int> {
    const QString text = typed.trimmed();
    bool ok = false;
    const int offset = text.startsWith(QStringLiteral("0x"), Qt::CaseInsensitive) ? text.mid(2).toInt(&ok, 16) : text.toInt(&ok, hex ? 16 : 10);
    return ok ? std::optional<int>(offset) : std::nullopt;
  };
  Prompt p;
  p.title = tr("Go to which offset in %1?").arg(qs(session_->name()));
  p.hint = hex_ ? tr("In hex, as the editor shows it") : tr("In decimal, or hex after 0x");
  p.accept = tr("Go");
  p.check = [&parse](const QString& typed) { return parse(typed) ? QString() : tr("Not an offset"); };
  const std::optional<QString> typed = ui::prompt(this, p);
  if (!typed) return;
  const std::optional<int> parsed = parse(*typed);
  if (!parsed) return;
  const int offset = *parsed;
  // getRowForOffset: the edited type's member holding it, else row 0.
  level_key_.clear();
  const auto& rows = model_->rows();
  for (int i = 0; i < static_cast<int>(rows.size()); ++i) {
    const EditorRow& r = rows[static_cast<std::size_t>(i)];
    if (!r.blank && r.length > 0 && offset >= r.offset && offset < r.offset + r.length) return select(RowSelection::row(i));
  }
  select(RowSelection::row(0));
}

void TypeEditorTab::cycle(int group) {
  static const std::vector<std::vector<std::string>> kGroups = {{"byte", "word", "dword", "qword"}, {"float", "double", "longdouble"}, {"char", "string", "unicode"}};
  if (session_ == nullptr || group < 0 || group >= static_cast<int>(kGroups.size())) return;
  const Focus focus(*this);
  const RowSelection rows = selection();
  if (rows.ranges.size() != 1 || rows.ranges.front().second - rows.ranges.front().first != 1) return say(tr("Can only cycle when a single row is selected."), true);
  const int row = rows.first();
  act([this, row, group]() -> Result<RowSelection> {
    auto done = session_->cycle(row, kGroups[static_cast<std::size_t>(group)]);
    if (!done && group == 2) {
      // A string's or unicode's bytes are asked for (getFixedLength).
      const QString at = model_->index(model_->shown_of(row, level()), TypeTableModel::Offset).data().toString();
      const std::optional<int> length = ask_length(tr("string"), session_->max_replace_length(row), at);
      if (!length) return RowSelection::row(row);
      return session_->cycle(row, kGroups[static_cast<std::size_t>(group)], *length);
    }
    return done;
  });
}

void TypeEditorTab::edit_component() {
  // EditComponentAction: the base type of the member (pointers, arrays and typedefs taken off),
  // a structure, union, enum or function definition, opened in its own editor.
  if (session_ == nullptr) return;
  if (on_element()) return say(tr("Can only edit a structure, union, enum or function-definition."), true);
  const int row = current_row();
  const auto& rows = level_rows();
  if (row < 0 || row >= static_cast<int>(rows.size()) || rows[static_cast<std::size_t>(row)].undefined) return;
  const program::DataTypeManager& types = session_->types();
  std::int64_t at = rows[static_cast<std::size_t>(row)].type;
  for (int guard = 0; guard < 64; ++guard) {
    const program::DataTypeRecord* r = types.find(at);
    if (r == nullptr) break;
    if (r->kind == TypeKind::Pointer || r->kind == TypeKind::Array || r->kind == TypeKind::Typedef) {
      at = r->target;
      continue;
    }
    if (r->kind == TypeKind::Composite || r->kind == TypeKind::Enum || r->kind == TypeKind::FunctionDef) {
      Q_EMIT edit_type_requested(qs(types.path(at)));
      return;
    }
    break;
  }
  say(tr("Can only edit a structure, union, enum or function-definition."), true);
}

void TypeEditorTab::field_settings() {
  // isDefaultComponentSettingsAllowed: a program's type (an archive's members have none), one
  // defined member whose type offers a setting.
  if (session_ == nullptr) return;
  if (target_.program == nullptr) return say(tr("Only a program's types keep default settings for their fields"), true);
  if (on_element()) return say(tr("Select a field"), true);
  const Focus focus(*this);
  const int row = current_row();
  const std::vector<EditorRow> rows = level_rows();
  if (row < 0 || row >= static_cast<int>(rows.size()) || rows[static_cast<std::size_t>(row)].undefined) return say(tr("Select a field"), true);
  const EditorRow& r = rows[static_cast<std::size_t>(row)];
  const program::DataTypeManager& types = session_->types();
  const program::DataTypeRecord* composite = types.find(session_->composite());
  if (composite == nullptr) return;
  const auto member = std::ranges::find(composite->components, r.ordinal, &program::TypeComponent::ordinal);
  if (member == composite->components.end()) return say(tr("Select a field"), true);
  const auto defs = program::instance_settings_definitions(types, member->type);
  if (defs.empty()) return say(tr("%1 has no settings").arg(qs(r.type_name)), true);
  auto snapshot = session_->view().editor().snapshot();
  if (!snapshot) return say(qs(snapshot.error().message), true);
  auto settings = program::DataSettings::load_defaults(**snapshot);
  if (!settings) return say(qs(settings.error().message), true);
  auto shown = SettingsDialog::rows_for(types, *settings, defs, program::DataSettings::Level::Component, {}, member->key, member->type);
  const QString title = tr("Default %1 Settings (%2.%3)").arg(qs(r.type_name), qs(session_->name()), qs(r.name.value_or(r.default_name)));
  SettingsDialog dialog(tr("Default settings of %1.%2").arg(qs(session_->name()), qs(r.name.value_or(r.default_name))), std::move(shown), this);
  if (dialog.exec() != QDialog::Accepted) return;
  std::vector<changeset::Item> items;
  for (const SettingsDialog::Edit& e : dialog.edits()) {
    changeset::Item item;
    item.op = "type_setting";
    item.fields = {{"type", changeset::Value::text(session_->path())}, {"ordinal", changeset::Value::integer(r.ordinal)}, {"name", changeset::Value::text(e.key)}};
    if (e.value) {
      if (const auto* n = std::get_if<std::int64_t>(&*e.value)) {
        item.fields.emplace_back("value", changeset::Value::integer(*n));
      } else {
        item.fields.emplace_back("value", changeset::Value::text(std::get<std::string>(*e.value)));
      }
    }
    items.push_back(std::move(item));
  }
  if (items.empty()) return;
  act_void([this, &title, &items]() -> Result<void> { return session_->edit(title.toStdString(), std::move(items)); });
}

void TypeEditorTab::toggle_row(int shown) {
  if (session_ == nullptr || shown < 0 || shown >= model_->shown_count()) return;
  const TypeTableModel::Shown s = model_->shown(shown);
  if (!s.expandable) return;
  model_->set_expanded(s.key, !model_->expanded(s.key));
  refresh();
  // The row toggled stays the current one.
  for (int i = 0; i < model_->shown_count(); ++i) {
    if (model_->shown(i).key != s.key) continue;
    const QModelIndex at = model_->index(i, TypeTableModel::Offset);
    table_->setCurrentIndex(at);
    table_->selectionModel()->select(QItemSelection(at, model_->index(i, TypeTableModel::Count - 1)), QItemSelectionModel::ClearAndSelect);
    table_->scrollTo(at);
    break;
  }
}

void TypeEditorTab::show_offset(int offset) {
  level_key_.clear();
  const auto& rows = model_->rows();
  for (int i = 0; i < static_cast<int>(rows.size()); ++i) {
    const EditorRow& r = rows[static_cast<std::size_t>(i)];
    if (!r.blank && offset >= r.offset && offset < r.offset + std::max(r.length, 1)) return select(RowSelection::row(i));
  }
}

void TypeEditorTab::expand() {
  const QModelIndex at = table_->currentIndex();
  if (session_ == nullptr || !at.isValid() || at.row() >= model_->shown_count()) return;
  const TypeTableModel::Shown& s = model_->shown(at.row());
  if (!s.expandable) return say(tr("Only a structure, union or array shows more under its row."), true);
  if (!model_->expanded(s.key)) toggle_row(at.row());
}

void TypeEditorTab::collapse() {
  // The current row's expansion, else the one it's under.
  const QModelIndex at = table_->currentIndex();
  if (session_ == nullptr || !at.isValid() || at.row() >= model_->shown_count()) return;
  const TypeTableModel::Shown s = model_->shown(at.row());
  if (s.expandable && model_->expanded(s.key)) return toggle_row(at.row());
  std::string under = s.element ? s.key.substr(0, s.key.rfind('/')) : s.more > 0 ? std::string() : model_->level(s.level).key;
  if (s.more > 0) {
    // The rest of an array's elements: under the row above it.
    for (int i = at.row() - 1; i >= 0; --i) {
      if (model_->shown(i).depth < s.depth) {
        under = model_->shown(i).key;
        break;
      }
    }
  }
  if (under.empty()) return;
  for (int i = 0; i < model_->shown_count(); ++i) {
    if (model_->shown(i).key == under) return toggle_row(i);
  }
}

std::optional<std::pair<std::string, int>> TypeEditorTab::copy_target() const {
  // The current row, if it lays out a structure or union; else the row its level is under.
  const QModelIndex at = table_->currentIndex();
  if (session_ == nullptr || !at.isValid() || at.row() >= model_->shown_count()) return std::nullopt;
  const program::DataTypeManager& types = session_->types();
  const TypeTableModel::Shown& s = model_->shown(at.row());
  if (s.more > 0) return std::nullopt;
  if (!s.element) {
    const TypeTableModel::Level& lv = model_->level(s.level);
    const EditorRow& r = lv.rows[static_cast<std::size_t>(s.first)];
    if (!r.undefined && !r.blank && !r.bitfield && laid_out_composite(types, r.type)) return std::pair{lv.key, s.first};
  }
  std::string key = s.element ? s.key : model_->level(s.level).key;
  while (!key.empty()) {
    const std::size_t slash = key.rfind('/');
    if (slash == std::string::npos) return std::nullopt;
    const std::string last = key.substr(slash + 1);
    if (last.starts_with('e')) {
      key.resize(slash);
      continue;
    }
    if (!last.starts_with('m')) return std::nullopt;
    const std::string parent = key.substr(0, slash);
    const int ordinal = std::atoi(last.c_str() + 1);
    const int lv = model_->level_of(parent);
    if (lv < 0) return std::nullopt;
    const auto& rows = model_->level(lv).rows;
    for (int i = 0; i < static_cast<int>(rows.size()); ++i) {
      const EditorRow& r = rows[static_cast<std::size_t>(i)];
      if (r.ordinal != ordinal || r.undefined) continue;
      if (laid_out_composite(types, r.type)) return std::pair{parent, i};
      return std::nullopt;
    }
    return std::nullopt;
  }
  return std::nullopt;
}

QStringList TypeEditorTab::holders_of(std::int64_t original, std::optional<std::int64_t> except) {
  // The target's structures, unions and function definitions holding it (or a pointer, array or
  // typedef of it), but the edited type.
  if (const auto it = holders_.find(original); it != holders_.end()) return it->second;
  QStringList out;
  edit::Editor* e = target_.editor();
  if (e == nullptr) return out;
  const program::DataTypeManager& types = e->types();
  std::set<std::int64_t> family{original};
  for (bool grew = true; grew;) {
    grew = false;
    for (const program::DataTypeRecord& t : types.all()) {
      if (family.contains(t.id)) continue;
      if ((t.kind == TypeKind::Pointer || t.kind == TypeKind::Array || t.kind == TypeKind::Typedef) && family.contains(t.target)) grew = family.insert(t.id).second || grew;
    }
  }
  for (const program::DataTypeRecord& t : types.all()) {
    if (family.contains(t.id) || (except && t.id == *except)) continue;
    bool holds = false;
    if (t.kind == TypeKind::Composite) {
      holds = std::ranges::any_of(t.components, [&](const program::TypeComponent& c) { return family.contains(c.type); });
    } else if (t.kind == TypeKind::FunctionDef) {
      holds = family.contains(t.target) || std::ranges::any_of(t.params, [&](const program::TypeParameter& p) { return family.contains(p.type); });
    }
    if (holds) out << qs(types.name(t.id));
  }
  out.sort(Qt::CaseInsensitive);
  holders_[original] = out;
  return out;
}

void TypeEditorTab::update_shared() {
  // A structure or union shared with other types says where else it's used.
  if (shared_bar_ == nullptr) return;
  const auto target = copy_target();
  const int lv = target ? model_->level_of(target->first) : -1;
  if (!target || lv < 0) {
    shared_bar_->hide();
    return;
  }
  const EditorRow& r = model_->level(lv).rows[static_cast<std::size_t>(target->second)];
  const std::optional<std::int64_t> composite = laid_out_composite(session_->types(), r.type);
  if (!composite) {
    shared_bar_->hide();
    return;
  }
  QStringList uses;
  if (const std::optional<std::int64_t> theirs = session_->view().original_of(*composite)) uses = holders_of(*theirs, original());
  // The edited type itself, more than once.
  int here = 0;
  for (const EditorRow& m : model_->rows()) {
    if (!m.undefined && !m.blank && !m.bitfield && laid_out_composite(session_->types(), m.type) == composite) ++here;
  }
  if (uses.isEmpty() && here <= 1) {
    shared_bar_->hide();
    return;
  }
  constexpr int kNamed = 4;
  // A template's name can go on in the next line, or it would hold the tab as wide as it is.
  static const QRegularExpression kBreak(QStringLiteral("(,|<|::|[^_]_)(?=\\S)"));
  QString list = QStringList(uses.mid(0, kNamed)).join(QStringLiteral(", ")).replace(kBreak, QStringLiteral("\\1\u200b"));
  if (uses.size() > kNamed) list = tr("%1 and %2 more").arg(list).arg(uses.size() - kNamed);
  const QString name = qs(session_->types().name(*composite));
  if (here > 1 && !uses.isEmpty()) {
    shared_text_->setText(tr("%1 is used by %2 fields here and by %3: an edit to it changes it everywhere it's used.").arg(name).arg(here).arg(list));
  } else if (here > 1) {
    shared_text_->setText(tr("%1 is used by %2 fields here: an edit to it changes it in each.").arg(name).arg(here));
  } else {
    shared_text_->setText(tr("%1 is also used by %2: an edit to it here changes it there too.").arg(name, list));
  }
  shared_text_->setToolTip(uses.join(QStringLiteral("\n")));
  shared_bar_->show();
}

void TypeEditorTab::private_copy() {
  if (session_ == nullptr) return;
  const auto target = copy_target();
  if (!target) return say(tr("Make a Private Copy Here takes a field of a structure or union, or of an array or typedef of one."), true);
  level_key_ = target->first;
  const int row = target->second;
  // The row the copy is made for, current while it's made.
  const int lv = model_->level_of(level_key_);
  if (lv >= 0) table_->setCurrentIndex(model_->index(model_->shown_of(row, lv), TypeTableModel::Type));
  act([this, row] { return session_->private_copy(row); });
}

void TypeEditorTab::split_union() {
  if (session_ == nullptr) return;
  const RowSelection rows = selection();
  if (rows.empty()) return say(tr("Select the fields to split into a union of variants."), true);
  act([this, rows] { return session_->split_union(rows); });
}

void TypeEditorTab::reload() {
  edit::Editor* e = target_.editor();
  if (e == nullptr) return;
  std::optional<std::int64_t> id = original();
  if (!id) return;
  if (e->types().find(*id) == nullptr) return show_bar(tr("%1 was deleted.").arg(qs(path())), true);
  auto session = changeset::TypeSession::open(*e, *id);
  if (!session) return say(qs(session.error().message), true);
  open_session(std::move(*session));
}

void TypeEditorTab::show_bar(const QString& text, bool deleted) {
  bar_text_->setText(text);
  bar_keep_->setText(deleted ? tr("Keep editing") : tr("Keep mine"));
  bar_keep_->setToolTip(deleted ? tr("Go on with these edits; Apply makes the type again") : tr("Go on with these edits; Apply replaces the other change"));
  bar_->show();
}

void TypeEditorTab::target_changed() {
  // Nothing staged, the tab follows quietly; else a bar offers Reload or Keep Mine.
  if (session_ == nullptr || !original()) return;
  holders_.clear();
  const std::string now = target_fingerprint();
  // A nested type edited here in place changed there too.
  QStringList nested;
  if (edit::Editor* e = target_.editor()) {
    for (const auto& [mine, theirs] : session_->changed_nested()) {
      const program::DataTypeRecord* t = e->types().find(theirs);
      const auto seen = seen_times_.find(theirs);
      if (t == nullptr || (seen != seen_times_.end() && seen->second != t->last_change)) nested << qs(session_->types().name(mine));
    }
  }
  if (now == seen_ && !nested.isEmpty()) {
    if (keep_mine_) {
      for (auto& [id, when] : seen_times_) {
        if (const program::DataTypeRecord* t = target_.editor()->types().find(id)) when = t->last_change;
      }
      return;
    }
    return show_bar(tr("%1, edited here in place, changed elsewhere too. Reload drops the edits here; Keep Mine goes on, and Apply replaces that change.")
                        .arg(nested.join(QStringLiteral(", "))),
                    false);
  }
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

bool TypeEditorTab::settle() {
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

}  // namespace geryon::ui

namespace geryon::ui {

// --- The evidence view -----------------------------------------------------

void TypeEditorTab::set_evidence_programs(ProgramList programs) {
  evidence_programs_ = std::move(programs);
  if (evidence_toggle_->isChecked() && target_.archive != nullptr) start_evidence();
}

void TypeEditorTab::toggle_evidence() { evidence_toggle_->toggle(); }

bool TypeEditorTab::evidence_running() const { return search_ != nullptr && !search_->settled(); }

void TypeEditorTab::show_auto_create_evidence(std::vector<edit::TypeAccess> accesses) {
  auto_accesses_ = std::move(accesses);
  if (!evidence_toggle_->isChecked()) {
    // Shown for this tab, as Auto Create opens it, not remembered for others.
    evidence_quiet_ = true;
    evidence_toggle_->setChecked(true);
    evidence_quiet_ = false;
  } else {
    refresh();
  }
}

std::optional<std::int64_t> TypeEditorTab::evidence_type(ProgramDocument& program) const {
  if (!original() || !program.loaded()) return std::nullopt;
  if (target_.program != nullptr) return target_.program.get() == &program ? original() : std::nullopt;
  if (target_.archive == nullptr) return std::nullopt;
  return archive_type_in(*target_.archive, *original(), program);
}

void TypeEditorTab::start_evidence() {
  if (search_ != nullptr) {
    search_->stop();
    search_->deleteLater();
    search_ = nullptr;
  }
  if (!evidence_toggle_->isChecked() || session_ == nullptr) return;
  std::shared_ptr<ProgramDocument> program;
  if (target_.program != nullptr) {
    program = target_.program;
  } else {
    // An archive's type: the open programs holding it, one chosen.
    evidence_candidates_.clear();
    QStringList names;
    if (evidence_programs_) {
      for (const std::shared_ptr<ProgramDocument>& p : evidence_programs_()) {
        if (p != nullptr && evidence_type(*p)) {
          evidence_candidates_.push_back(p);
          names << p->name();
        }
      }
    }
    evidence_program_ = std::clamp(evidence_program_, 0, std::max(0, static_cast<int>(names.size()) - 1));
    evidence_->set_programs(names, evidence_program_);
    if (!evidence_candidates_.empty()) program = evidence_candidates_[static_cast<std::size_t>(evidence_program_)];
  }
  if (program != nullptr) {
    if (const auto id = evidence_type(*program)) {
      EvidenceSearch::Options options;
      options.functions = static_cast<int>(store_.get(keys::evidence_functions));
      options.evidence.call_depth = static_cast<int>(store_.get(keys::evidence_call_depth));
      options.evidence.cut_off = store_.get(keys::evidence_cut_off);
      search_ = new EvidenceSearch(program, *id, options, this);
      connect(search_, &EvidenceSearch::changed, this, &TypeEditorTab::evidence_changed);
      search_->run();
    }
  }
  evidence_changed();
}

bool TypeEditorTab::update_evidence() {
  TypeTableModel::Evidence ev;
  ev.on = evidence_toggle_ != nullptr && evidence_toggle_->isChecked() && session_ != nullptr;
  ev.rows = store_.get(keys::evidence_in_table);
  shown_accesses_.clear();
  shown_origin_.clear();
  reading_ = {};
  ProgramDocument* program = search_ != nullptr ? search_->document().get() : target_.program.get();
  edit::Editor* editor = nullptr;
  if (program != nullptr && program->loaded()) {
    if (auto e = program->editor()) editor = *e;
  }
  if (ev.on) {
    // The search's, then Auto Create's own trace where the search didn't find the same.
    if (search_ != nullptr) shown_accesses_ = search_->accesses();
    shown_origin_.assign(shown_accesses_.size(), 1);
    for (const edit::TypeAccess& a : auto_accesses_) {
      bool both = false;
      for (std::size_t i = 0; i < shown_accesses_.size() && i < shown_origin_.size(); ++i) {
        if (shown_accesses_[i].function == a.function && shown_accesses_[i].op == a.op && shown_accesses_[i].offset == a.offset) {
          shown_origin_[i] |= 2;
          both = true;
        }
      }
      if (!both) {
        shown_accesses_.push_back(a);
        shown_origin_.push_back(2);
      }
    }
    if (editor != nullptr) {
      edit::ConflictOptions conflicts;
      conflicts.straddling = store_.get(keys::evidence_straddling);
      conflicts.past_end = store_.get(keys::evidence_past_end);
      conflicts.kind = store_.get(keys::evidence_kind);
      reading_ = edit::read_evidence(*editor, session_->types(), session_->outer(), shown_accesses_, conflicts);
    }
    ev.accesses = shown_accesses_;
    ev.verdicts = reading_.verdicts;
    ev.suggestions = reading_.suggestions;
    ev.type_name = [editor](const edit::TypeSpec& t) { return editor != nullptr ? qs(editor->type_text(t)) : QString(); };
  }
  const bool reshaped = model_->set_evidence(std::move(ev));
  if (!evidence_toggle_->isChecked() || session_ == nullptr) return reshaped;
  // The pane.
  EvidencePane::Shown shown;
  shown.accesses = shown_accesses_;
  shown.origin = shown_origin_;
  shown.reading = reading_;
  shown.hex = hex_;
  const program::DataTypeRecord* record = session_->types().find(session_->outer());
  const std::vector<EditorRow> rows = session_->rows();
  for (const edit::AccessVerdict& v : reading_.verdicts) {
    QString name;
    if (record != nullptr && v.component >= 0 && static_cast<std::size_t>(v.component) < record->components.size()) {
      const int ordinal = record->components[static_cast<std::size_t>(v.component)].ordinal;
      for (const EditorRow& r : rows) {
        if (r.ordinal == ordinal && !r.blank && !r.undefined) name = qs(r.name.value_or(r.default_name));
      }
    }
    shown.member.push_back(name);
  }
  shown.type_name = [editor](const edit::TypeSpec& t) { return editor != nullptr ? qs(editor->type_text(t)) : QString(); };
  shown.function_name = [program](program::Address entry) -> QString {
    if (program == nullptr || !program->loaded()) return {};
    const listing::ListingModel& m = program->listing();
    const program::Function* f = m.function_at(entry);
    return f != nullptr && f->symbol != nullptr ? qs(m.symbols().shown_name(*f->symbol)) : QString::number(entry.offset, 16);
  };
  if (!original()) {
    shown.status = tr("Apply the type first: its uses are searched for once it's in the program.");
  } else if (target_.archive != nullptr && evidence_candidates_.empty()) {
    shown.status = tr("No open program holds this archive's type: open one that has it to see its evidence.");
  } else if (search_ == nullptr || !search_->problem().isEmpty()) {
    shown.status = search_ != nullptr ? search_->problem() : tr("Nothing to search.");
  } else {
    const int listed = search_->listed(), searching = search_->searching(), done = search_->done();
    shown.running = search_->running();
    shown.more = searching < listed;
    QString text = shown.running ? tr("Decompiling: %1 of %2 functions searched").arg(done).arg(searching) : tr("%n function(s) searched", nullptr, done);
    if (listed > searching) text += tr(" (of %1 using it)").arg(listed);
    if (search_->followed() > 0) text += tr(", %n callee(s) followed", nullptr, search_->followed());
    text += tr("; %n access(es)", nullptr, static_cast<int>(shown_accesses_.size()));
    if (!auto_accesses_.empty()) text += tr(", Auto Create's trace beside them");
    if (!reading_.suggestions.empty()) text += tr("; %n suggested field(s)", nullptr, static_cast<int>(reading_.suggestions.size()));
    shown.status = text;
  }
  evidence_->show_evidence(std::move(shown));
  evidence_filter();
  if (evidence_->values_shown()) read_values();
  return reshaped;
}

void TypeEditorTab::evidence_changed() {
  if (session_ == nullptr) return;
  // The rows stay as they are unless a suggestion came or went: the current row is kept by its
  // place in the type.
  const QModelIndex at = table_->currentIndex();
  std::optional<std::pair<int, int>> kept;
  if (at.isValid() && at.row() < model_->shown_count()) kept = std::pair{model_->shown(at.row()).level, model_->shown(at.row()).first};
  if (!update_evidence()) {
    show_map();
    return;
  }
  refresh();
  if (kept && kept->first < model_->level_count()) {
    const int row = model_->shown_of(kept->second, kept->first);
    table_->setCurrentIndex(model_->index(row, at.column()));
  }
}

void TypeEditorTab::evidence_filter() {
  if (evidence_ == nullptr || evidence_->isHidden()) return;
  std::vector<std::pair<std::int64_t, std::int64_t>> ranges;
  std::set<int> members;
  for (const QModelIndex& i : table_->selectionModel()->selectedRows()) {
    if (i.row() >= model_->shown_count()) continue;
    const auto [range, member] = model_->span(i.row());
    if (member >= 0) {
      members.insert(member);
    } else if (range.second > range.first) {
      ranges.push_back(range);
    }
  }
  // One row of the whole type (the blank row) is all of it.
  evidence_->set_filter(std::move(ranges), std::move(members));
}

// --- Ask AI -------------------------------------------------------------

void TypeEditorTab::ask_ai() { Q_EMIT ai_requested(); }

void TypeEditorTab::set_ai_available(bool on) {
  if (evidence_ != nullptr) evidence_->set_ai_available(on);
}

Result<AiTypeSubject> TypeEditorTab::ai_subject() {
  if (session_ == nullptr) return fail(Errc::InvalidArgument, "there's no type here");
  if (!original()) return fail(Errc::InvalidArgument, "apply the type first: Ask AI sends the code using it, found once it's applied");
  if (evidence_toggle_ == nullptr || !evidence_toggle_->isChecked() || search_ == nullptr || !search_->problem().isEmpty()) {
    return fail(Errc::InvalidArgument, "show the evidence view first: Ask AI sends what it finds");
  }
  if (!search_->settled()) return fail(Errc::InvalidArgument, "the evidence search is still running: Ask AI once it's done");
  ProgramDocument* program = search_->document().get();
  if (program == nullptr || !program->loaded()) return fail(Errc::InvalidArgument, "the program the evidence is from isn't open");
  auto editor = program->editor();
  if (!editor) return std::unexpected(editor.error());
  edit::Editor* own = target_.editor();
  if (own == nullptr) return fail(Errc::InvalidArgument, "it's closed");
  AiTypeSubject out;
  out.target.program = target_.program != nullptr ? target_.program->path() : QString();
  out.target.archive = target_.archive != nullptr ? target_.archive->location() : QString();
  const program::DataTypeRecord* stored = own->types().find(*original());
  out.target.path = stored != nullptr ? own->types().path(*original()) : session_->path();
  out.target.universal_id = stored != nullptr ? stored->universal_id : 0;
  out.title = tr("Type %1").arg(qs(session_->name()));
  ai::TypeSubject& subject = out.subject;
  subject.types = &session_->types();
  subject.id = session_->outer();
  subject.path = session_->path();
  subject.accesses = shown_accesses_;
  for (const edit::TypeAccess& a : subject.accesses) subject.access_types.push_back(a.type ? (*editor)->type_text(*a.type) : std::string());
  subject.code = search_->code();
  const listing::ListingModel& m = program->listing();
  for (const edit::TypeAccess& a : subject.accesses) {
    if (subject.names.contains(a.function)) continue;
    const program::Function* f = m.function_at(a.function);
    subject.names[a.function] = f != nullptr && f->symbol != nullptr ? m.symbols().shown_name(*f->symbol) : a.function.str();
  }
  subject.model = &m;
  return out;
}

namespace {

/// An item's "type" made the editor's copy's path.
changeset::Item on_copy(changeset::Item item, const std::string& path) {
  for (auto& [key, value] : item.fields) {
    if (key == "type") value = changeset::Value::text(path);
  }
  return item;
}

}  // namespace

Result<int> TypeEditorTab::stage_proposals(const std::vector<ai::Proposal>& proposals) {
  if (session_ == nullptr) return fail(Errc::InvalidArgument, "there's no type here");
  session_->set_focus(std::nullopt);
  int staged = 0;
  QStringList failed;
  for (const ai::Proposal& p : proposals) {
    Result<void> done;
    if (p.item.op == "type_rename") {
      const changeset::Value* name = p.item.get("name");
      done = name != nullptr && name->as_text() != nullptr ? session_->set_name(*name->as_text()) : Result<void>(fail(Errc::InvalidArgument, "no name"));
    } else {
      std::vector<changeset::Item> items;
      for (const changeset::Item& b : p.before) items.push_back(on_copy(b, session_->path()));
      changeset::Item item = on_copy(p.item, session_->path());
      // A structure's member by its offset: what was staged since may have moved its ordinal.
      if (p.member_offset && item.has("ordinal")) {
        std::optional<int> ordinal;
        if (const program::DataTypeRecord* t = session_->types().find(session_->outer())) {
          for (const program::TypeComponent& c : t->components) {
            if (c.type != 0 && c.offset == *p.member_offset && !ordinal) ordinal = c.ordinal;
          }
        }
        for (auto& [key, value] : item.fields) {
          if (key == "ordinal" && ordinal) value = changeset::Value::integer(*ordinal);
        }
        if (!ordinal) {
          failed << QStringLiteral("%1: %2").arg(qs(p.where), tr("there's no member at %1 now").arg(number(static_cast<int>(*p.member_offset), hex_)));
          continue;
        }
      }
      items.push_back(std::move(item));
      done = session_->edit("AI: " + p.kind, std::move(items));
    }
    if (done) {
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
    say(tr("Staged %n AI proposal(s): Apply keeps them, Undo takes one back", nullptr, staged));
  }
  return staged;
}

void TypeEditorTab::take_suggestion() {
  const QModelIndex at = table_->currentIndex();
  if (!at.isValid() || at.row() >= model_->shown_count() || model_->shown(at.row()).suggestion < 0) {
    return say(tr("Put the cursor on a suggested field's row (the evidence view shows them in the undefined bytes)."), true);
  }
  take_suggestion_at(model_->shown(at.row()).suggestion);
}

void TypeEditorTab::take_suggestion_at(int index) {
  if (session_ == nullptr || index < 0 || index >= static_cast<int>(reading_.suggestions.size())) return;
  const edit::EvidenceSuggestion g = reading_.suggestions[static_cast<std::size_t>(index)];
  ProgramDocument* program = search_ != nullptr ? search_->document().get() : target_.program.get();
  auto editor = program != nullptr ? program->editor() : Result<edit::Editor*>(std::unexpected(Error{Errc::NotFound, "no program"}));
  if (!editor) return say(qs(editor.error().message), true);
  const std::string text = edit::type_path_text(**editor, g.type);
  // The undefined byte it starts at, in the edited type itself.
  const std::vector<EditorRow>& rows = model_->rows();
  int row = -1;
  for (int i = 0; i < static_cast<int>(rows.size()); ++i) {
    const EditorRow& r = rows[static_cast<std::size_t>(i)];
    if (!r.blank && r.undefined && r.offset == g.offset) row = i;
  }
  if (row < 0) return say(tr("The bytes at %1 aren't undefined any more.").arg(number(static_cast<int>(g.offset), hex_)), true);
  level_key_.clear();
  table_->setCurrentIndex(model_->index(model_->shown_of(row, 0), TypeTableModel::Type));
  act([this, row, text]() { return session_->set_type(row, text); });
}

void TypeEditorTab::take_all_suggestions() {
  if (session_ == nullptr || reading_.suggestions.empty()) return;
  // From the last, so that each's row is still where it was.
  const std::vector<edit::EvidenceSuggestion> all = reading_.suggestions;
  ProgramDocument* program = search_ != nullptr ? search_->document().get() : target_.program.get();
  auto editor = program != nullptr ? program->editor() : Result<edit::Editor*>(std::unexpected(Error{Errc::NotFound, "no program"}));
  if (!editor) return say(qs(editor.error().message), true);
  int taken = 0;
  QStringList failed;
  session_->set_focus(std::nullopt);
  for (auto it = all.rbegin(); it != all.rend(); ++it) {
    const std::vector<EditorRow> rows = session_->rows();
    int row = -1;
    for (int i = 0; i < static_cast<int>(rows.size()); ++i) {
      if (!rows[static_cast<std::size_t>(i)].blank && rows[static_cast<std::size_t>(i)].undefined && rows[static_cast<std::size_t>(i)].offset == it->offset) row = i;
    }
    if (row < 0) continue;
    if (auto r = session_->set_type(row, edit::type_path_text(**editor, it->type)); r) {
      ++taken;
    } else {
      failed << number(static_cast<int>(it->offset), hex_);
    }
  }
  refresh();
  say(failed.isEmpty() ? tr("Staged %n suggested field(s).", nullptr, taken)
                       : tr("Staged %n suggested field(s); not those at %1.", nullptr, taken).arg(failed.join(QStringLiteral(", "))),
      !failed.isEmpty());
  if (store_.get(keys::type_editor_apply_as_you_type)) apply();
}

void TypeEditorTab::read_values() {
  if (session_ == nullptr || evidence_ == nullptr || !evidence_->values_shown()) return;
  EvidencePane::Values values;
  ProgramDocument* program = search_ != nullptr ? search_->document().get() : target_.program.get();
  if (program == nullptr || !program->loaded() || search_ == nullptr) {
    values.note = tr("No program to read instances from.");
    return evidence_->show_values(std::move(values));
  }
  auto editor = program->editor();
  if (!editor) {
    values.note = qs(editor.error().message);
    return evidence_->show_values(std::move(values));
  }
  const listing::ListingModel& model = program->listing();
  const edit::TypeLineage lineage = edit::type_lineage(model.types(), search_->type());
  std::vector<program::Address> at = chosen_instances_;
  if (at.empty()) at = edit::type_instances(model, lineage, static_cast<int>(store_.get(keys::evidence_instances)));
  if (at.empty()) {
    values.note = tr("The program has no data of this type.");
    return evidence_->show_values(std::move(values));
  }
  // Read under the staged layout, as the Data Type Preview reads.
  auto preview = edit::ValuePreview::make(**editor);
  if (!preview) {
    values.note = qs(preview.error().message);
    return evidence_->show_values(std::move(values));
  }
  edit::PreviewRow row;
  row.from = "program";
  row.type = session_->path();
  auto id = (*preview)->resolve(row, &session_->types());
  if (!id) {
    values.note = qs(id.error().message);
    return evidence_->show_values(std::move(values));
  }
  values.cells.clear();
  for (std::size_t k = 0; k < at.size(); ++k) {
    const edit::PreviewValue v = (*preview)->read(*id, row, at[k], 150, 16, model.guids());
    values.instances << qs(program::ghidra_address_string(at[k]));
    if (k == 0) {
      for (const edit::PreviewValue& m : v.members) values.members << qs(m.name);
      values.cells.resize(v.members.size());
    }
    for (std::size_t m = 0; m < values.cells.size(); ++m) {
      values.cells[m].push_back(m < v.members.size() ? qs(v.members[m].error ? "?" : v.members[m].value) : QString());
    }
  }
  values.note = tr("%n instance(s), read with the staged layout", nullptr, static_cast<int>(at.size()));
  evidence_->show_values(std::move(values));
}

void TypeEditorTab::pick_instances() {
  ProgramDocument* program = search_ != nullptr ? search_->document().get() : target_.program.get();
  if (program == nullptr || !program->loaded() || search_ == nullptr) return;
  const listing::ListingModel& model = program->listing();
  const std::vector<program::Address> all = edit::type_instances(model, edit::type_lineage(model.types(), search_->type()), 1000);
  // A list to tick, each address with its label or the function holding it, filtered as you type.
  auto* box = new QWidget;
  box->setObjectName(QStringLiteral("TypeEditorInstances"));
  auto* layout = new QVBoxLayout(box);
  layout->setContentsMargins(0, 0, 0, 0);
  auto* filter = new QLineEdit(box);
  filter->setPlaceholderText(tr("Filter…"));
  filter->setClearButtonEnabled(true);
  layout->addWidget(filter);
  auto* list = new QListWidget(box);
  list->setMinimumHeight(260);
  const std::set<program::Address> now(chosen_instances_.begin(), chosen_instances_.end());
  const int first = static_cast<int>(store_.get(keys::evidence_instances));
  std::vector<char> ticked(all.size());
  for (std::size_t i = 0; i < all.size(); ++i) {
    QString where;
    if (const program::Symbol* label = model.primary_symbol(all[i])) {
      where = qs(model.symbols().shown_name(*label));
    } else if (model.has_dynamic_symbol(all[i])) {
      where = qs(model.dynamic_name(all[i]));
    } else if (const program::Function* f = model.function_containing(all[i]); f != nullptr && f->symbol != nullptr) {
      where = qs(model.symbols().shown_name(*f->symbol));
    }
    const QString address = qs(program::ghidra_address_string(all[i]));
    auto* item = new QListWidgetItem(where.isEmpty() ? address : QStringLiteral("%1   %2").arg(address, where), list);
    item->setData(Qt::UserRole, static_cast<qulonglong>(i));
    item->setFlags(item->flags() | Qt::ItemIsUserCheckable);
    ticked[i] = now.empty() ? static_cast<int>(i) < first : now.contains(all[i]);
    item->setCheckState(ticked[i] != 0 ? Qt::Checked : Qt::Unchecked);
  }
  layout->addWidget(list, 1);
  connect(list, &QListWidget::itemChanged, list, [&ticked](QListWidgetItem* item) {
    const auto i = static_cast<std::size_t>(item->data(Qt::UserRole).toULongLong());
    if (i < ticked.size()) ticked[i] = item->checkState() == Qt::Checked;
  });
  connect(filter, &QLineEdit::textChanged, list, [list](const QString& typed) {
    for (int i = 0; i < list->count(); ++i) list->item(i)->setHidden(!list->item(i)->text().contains(typed.trimmed(), Qt::CaseInsensitive));
  });
  Ask a;
  a.title = tr("Show which instances of %1?").arg(qs(session_->name()));
  a.body = tr("The Values tab shows a column for each one ticked.");
  a.accept = tr("Show");
  a.width = AskWidth::Medium;
  a.content = box;
  if (!ui::ask(this, a).accepted()) return;
  chosen_instances_.clear();
  for (std::size_t i = 0; i < all.size(); ++i) {
    if (ticked[i] != 0) chosen_instances_.push_back(all[i]);
  }
  read_values();
}

}  // namespace geryon::ui
