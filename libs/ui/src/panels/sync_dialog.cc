#include "geryon/ui/sync_dialog.hh"
#include "geryon/ui/item_menu.hh"

#include <QAbstractTableModel>
#include <QAction>
#include <QPointer>
#include <QDateTime>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QJsonDocument>
#include <QJsonObject>
#include <QKeyEvent>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QPushButton>
#include <QSortFilterProxyModel>
#include <QSplitter>
#include <QTableView>
#include <QToolButton>
#include <QVBoxLayout>

#include <algorithm>
#include <array>
#include <limits>
#include <map>
#include <memory>

#include "geryon/changeset/changeset.hh"
#include "geryon/program/data_types.hh"
#include "geryon/ui/archive_document.hh"
#include "geryon/edit/editor.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui/messages.hh"
#include "geryon/ui/type_compare.hh"
#include "geryon/ui/words.hh"

namespace geryon::ui {

using edit::SyncState;

namespace {

QString qs(const std::string& s) { return QString::fromStdString(s); }

constexpr std::array kStates = {SyncState::InSync, SyncState::Update, SyncState::Commit, SyncState::Conflict, SyncState::Orphan, SyncState::Unknown};

QString state_name(SyncState s) {
  switch (s) {
    case SyncState::InSync: return SyncDialog::tr("In sync");
    case SyncState::Update: return SyncDialog::tr("Update");
    case SyncState::Commit: return SyncDialog::tr("Commit");
    case SyncState::Conflict: return SyncDialog::tr("Conflict");
    case SyncState::Orphan: return SyncDialog::tr("Orphan");
    case SyncState::Unknown: return SyncDialog::tr("Unknown");
  }
  return {};
}

/// Which rows an operation takes (CommitAction, UpdateAction, RevertAction, DisassociateAction).
bool suits(SyncDialog::Op op, SyncState s) {
  switch (op) {
    case SyncDialog::Op::Update: return s == SyncState::Update || s == SyncState::Conflict;
    case SyncDialog::Op::Commit: return s == SyncState::Commit || s == SyncState::Conflict || s == SyncState::Orphan;
    case SyncDialog::Op::Revert: return s == SyncState::Commit || s == SyncState::Conflict;
    case SyncDialog::Op::Disassociate: return true;
  }
  return false;
}

/// When a type last changed; blank for none.
QString time_text(std::int64_t ms) {
  if (ms <= 0) return {};
  return date_text(QDateTime::fromMSecsSinceEpoch(ms));
}

/// A step an act made on one side: its name as it was made, that side's last step's name as it
/// is now, and that side's undo.
struct Step {
  QString name;
  std::function<QString()> last;
  std::function<Result<void>()> undo;
};

/// The step an act on the archive just made.
Step archive_step(ArchiveDocument* archive) {
  const QPointer<ArchiveDocument> a(archive);
  return Step{archive->undo_name(), [a] { return a != nullptr && a->can_undo() ? a->undo_name() : QString(); },
              [a]() -> Result<void> {
                if (a == nullptr) return fail(Errc::NotFound, "the archive is closed");
                return a->undo();
              }};
}

/// Takes the steps back, the last made first, for an act that failed part way: false if one
/// isn't its side's last step any more, or can't be undone.
bool roll_back(const std::vector<Step>& steps) {
  for (auto it = steps.rbegin(); it != steps.rend(); ++it) {
    if (it->last() != it->name || !it->undo()) return false;
  }
  return true;
}

/// A toast's Undo: the steps taken back, the last made first, each while it's still its side's
/// last step; the first that isn't stops it, said on a toast.
std::function<void()> undo_steps(QWidget* where, std::vector<Step> steps) {
  const QPointer<QWidget> w(where);
  return [w, made = std::move(steps)] {
    for (auto it = made.rbegin(); it != made.rend(); ++it) {
      if (it->last() != it->name) return notify_refusal(w, SyncDialog::tr("%1 isn't the last change any more: undo it from the Edit menu").arg(it->name));
      if (auto undone = it->undo(); !undone) return notify_error(w, SyncDialog::tr("Couldn't undo %1").arg(it->name), qs(undone.error().message));
    }
  };
}

}  // namespace

/// The dialog's rows: each type taken from the archive (DataTypeSyncTableModel).
class SyncTableModel : public QAbstractTableModel {
 public:
  enum Column { Apply, Status, Name, Category, SourceTime, ClientTime, kColumns };
  static constexpr int kStateRole = Qt::UserRole + 1, kIdRole = Qt::UserRole + 2, kSortRole = Qt::UserRole + 3;
  struct Row {
    std::int64_t id = 0;
    std::string path, name, category;
    SyncState state = SyncState::Unknown;
    std::int64_t source_time = 0, client_time = 0;
    bool ticked = false;
  };

  using QAbstractTableModel::QAbstractTableModel;

  void set_rows(std::vector<Row> rows) {
    beginResetModel();
    rows_ = std::move(rows);
    endResetModel();
  }
  [[nodiscard]] const std::vector<Row>& rows() const { return rows_; }
  [[nodiscard]] std::vector<Row>& rows_mutable() { return rows_; }
  void touched(int row) { Q_EMIT dataChanged(index(row, 0), index(row, kColumns - 1)); }

  int rowCount(const QModelIndex& parent = {}) const override { return parent.isValid() ? 0 : static_cast<int>(rows_.size()); }
  int columnCount(const QModelIndex& parent = {}) const override { return parent.isValid() ? 0 : kColumns; }

  QVariant headerData(int section, Qt::Orientation orientation, int role) const override {
    if (orientation != Qt::Horizontal || role != Qt::DisplayRole) return {};
    switch (section) {
      case Apply: return SyncDialog::tr("Apply");
      case Status: return SyncDialog::tr("Status");
      case Name: return SyncDialog::tr("Datatype");
      case Category: return SyncDialog::tr("Category Path");
      case SourceTime: return SyncDialog::tr("Change Time");
      case ClientTime: return SyncDialog::tr("Changed Here");
      default: return {};
    }
  }

  Qt::ItemFlags flags(const QModelIndex& index) const override {
    Qt::ItemFlags f = QAbstractTableModel::flags(index);
    if (index.column() == Apply) f |= Qt::ItemIsUserCheckable;
    return f;
  }

  QVariant data(const QModelIndex& index, int role) const override {
    if (!index.isValid() || index.row() >= static_cast<int>(rows_.size())) return {};
    const Row& r = rows_[static_cast<std::size_t>(index.row())];
    if (role == kStateRole) return static_cast<int>(r.state);
    if (role == kIdRole) return QVariant::fromValue<qint64>(r.id);
    if (role == Qt::CheckStateRole && index.column() == Apply) return r.ticked ? Qt::Checked : Qt::Unchecked;
    // getLastChangeTimeString: the archive's time where it can update, the client's where it can commit.
    const std::int64_t source_time = edit::can_update(r.state) ? r.source_time : 0;
    const std::int64_t client_time = edit::can_commit(r.state) ? r.client_time : 0;
    if (role == kSortRole) {
      switch (index.column()) {
        case Apply: return r.ticked ? 0 : 1;
        case Status: return static_cast<int>(r.state);
        case SourceTime: return QVariant::fromValue<qint64>(source_time > 0 ? source_time : std::numeric_limits<qint64>::max());
        case ClientTime: return QVariant::fromValue<qint64>(client_time > 0 ? client_time : std::numeric_limits<qint64>::max());
        default: break;
      }
    }
    if (role != Qt::DisplayRole && role != kSortRole) return {};
    switch (index.column()) {
      case Status: return state_name(r.state);
      case Name: return qs(r.name);
      case Category: return qs(r.category);
      case SourceTime: return time_text(source_time);
      case ClientTime: return time_text(client_time);
      default: return {};
    }
  }

  bool setData(const QModelIndex& index, const QVariant& value, int role) override {
    if (role != Qt::CheckStateRole || index.column() != Apply || index.row() >= static_cast<int>(rows_.size())) return false;
    rows_[static_cast<std::size_t>(index.row())].ticked = value.toInt() == Qt::Checked;
    Q_EMIT dataChanged(index, index);
    return true;
  }

 private:
  std::vector<Row> rows_;
};

namespace {

/// The text filter and the states shown.
class SyncFilter : public QSortFilterProxyModel {
 public:
  using QSortFilterProxyModel::QSortFilterProxyModel;
  void set_text(const QString& text) {
    text_ = text.trimmed();
    invalidateFilter();
  }
  void set_shown(SyncState s, bool shown) {
    shown_[static_cast<std::size_t>(s)] = shown;
    invalidateFilter();
  }
  [[nodiscard]] bool shown(SyncState s) const { return shown_[static_cast<std::size_t>(s)]; }

 protected:
  bool filterAcceptsRow(int row, const QModelIndex& parent) const override {
    const QModelIndex at = sourceModel()->index(row, 0, parent);
    const auto state = static_cast<SyncState>(at.data(SyncTableModel::kStateRole).toInt());
    if (!shown(state)) return false;
    if (text_.isEmpty()) return true;
    const QString name = sourceModel()->index(row, SyncTableModel::Name, parent).data().toString();
    const QString category = sourceModel()->index(row, SyncTableModel::Category, parent).data().toString();
    return name.contains(text_, Qt::CaseInsensitive) || category.contains(text_, Qt::CaseInsensitive);
  }
  bool lessThan(const QModelIndex& left, const QModelIndex& right) const override {
    const QVariant a = left.data(SyncTableModel::kSortRole), b = right.data(SyncTableModel::kSortRole);
    if (a.typeId() == QMetaType::QString) return QString::compare(a.toString(), b.toString(), Qt::CaseSensitive) < 0;
    if (a.toLongLong() != b.toLongLong()) return a.toLongLong() < b.toLongLong();
    // Ties keep the types' order, by path (DataTypeSyncTableModel's stable sort).
    return left.row() < right.row();
  }

 private:
  QString text_;
  // Every state shown but in sync.
  std::array<bool, 6> shown_ = [] {
    std::array<bool, 6> a{};
    a.fill(true);
    a[static_cast<std::size_t>(SyncState::InSync)] = false;
    return a;
  }();
};

}  // namespace

SyncDialog::SyncDialog(Host host, std::int64_t archive_id, const QFont& code_font, QWidget* parent)
    : FormDialog(parent, QStringLiteral("sync_types"), QSize(1000, 680)), host_(std::move(host)), archive_id_(archive_id) {
  setObjectName(QStringLiteral("sync_dialog"));
  set_beside();
  set_icon("refresh-cw");
  build(code_font);
  reload();
  clean_up();
}

SyncDialog::~SyncDialog() = default;

void SyncDialog::build(const QFont& code_font) {
  QVBoxLayout* layout = body();
  // What can't be done here and why, with what would help at its right; gone while there's none.
  header_row_ = new QWidget(this);
  auto* top = new QHBoxLayout(header_row_);
  top->setContentsMargins(0, 0, 0, 0);
  header_ = new QLabel(this);
  header_->setObjectName(QStringLiteral("sync_header"));
  header_->setWordWrap(true);
  top->addWidget(header_, 1);
  open_ = new QPushButton(tr("Open"), this);
  open_->setToolTip(tr("Open the archive, found by name on the archive paths or in the project"));
  connect(open_, &QPushButton::clicked, this, &SyncDialog::open_source);
  top->addWidget(open_);
  open_editing_ = new QPushButton(tr("Open for editing"), this);
  connect(open_editing_, &QPushButton::clicked, this, &SyncDialog::open_source_for_editing);
  top->addWidget(open_editing_);
  layout->addWidget(header_row_);

  // The filter: text, and the states shown.
  auto* filters = new QHBoxLayout;
  filter_ = form_filter(this);
  filter_->setToolTip(tr("By name or category"));
  filters->addWidget(filter_, 1);
  model_ = new SyncTableModel(this);
  auto* proxy = new SyncFilter(this);
  proxy->setSourceModel(model_);
  proxy->setSortRole(SyncTableModel::kSortRole);
  proxy_ = proxy;
  connect(filter_, &QLineEdit::textChanged, this, [this, proxy](const QString& text) {
    proxy->set_text(text);
    update_empty();
  });
  // What ticks the rows beside the filter; the states shown under it, with room for their names.
  for (const bool tick : {true, false}) {
    auto* all = new QPushButton(tick ? tr("Tick all shown") : tr("Untick all"), this);
    all->setObjectName(tick ? QStringLiteral("sync_tick_shown") : QStringLiteral("sync_untick_all"));
    all->setProperty("quiet", true);
    all->setAutoDefault(false);
    connect(all, &QPushButton::clicked, this, tick ? &SyncDialog::tick_shown : &SyncDialog::untick_all);
    filters->addWidget(all);
  }
  layout->addLayout(filters);
  auto* states = new QHBoxLayout;
  for (const SyncState s : kStates) {
    auto* toggle = new QToolButton(this);  // lint:allow(panel-button): a dialog's
    toggle->setText(state_name(s));
    toggle->setCheckable(true);
    toggle->setChecked(proxy->shown(s));
    toggle->setAutoRaise(true);
    toggle->setObjectName(QStringLiteral("sync_show_") + QString::number(static_cast<int>(s)));
    connect(toggle, &QToolButton::toggled, this, [this, proxy, s](bool on) {
      proxy->set_shown(s, on);
      update_empty();
    });
    states->addWidget(toggle);
    state_toggles_.push_back(toggle);
  }
  states->addStretch(1);
  layout->addLayout(states);

  auto* split = new QSplitter(Qt::Vertical, this);
  table_ = new QTableView;
  table_->setObjectName(QStringLiteral("sync_table"));
  table_->setModel(proxy_);
  table_->setSelectionBehavior(QAbstractItemView::SelectRows);
  table_->setSelectionMode(QAbstractItemView::SingleSelection);
  table_->setSortingEnabled(true);
  table_->sortByColumn(SyncTableModel::Apply, Qt::AscendingOrder);
  table_->verticalHeader()->hide();
  // The path has the room there is; the times are whole.
  table_->horizontalHeader()->setStretchLastSection(false);
  table_->horizontalHeader()->setSectionResizeMode(SyncTableModel::Category, QHeaderView::Stretch);
  const int time = table_->fontMetrics().horizontalAdvance(time_text(QDateTime(QDate(2028, 12, 28), QTime(12, 58)).toMSecsSinceEpoch())) + 2 * space(Space::L);
  table_->setColumnWidth(SyncTableModel::Apply, 60);
  table_->setColumnWidth(SyncTableModel::Status, 80);
  table_->setColumnWidth(SyncTableModel::Name, 180);
  table_->setColumnWidth(SyncTableModel::SourceTime, time);
  table_->setColumnWidth(SyncTableModel::ClientTime, time);
  table_->setContextMenuPolicy(Qt::CustomContextMenu);
  connect(table_, &QTableView::customContextMenuRequested, this, [this](const QPoint& at) {
    // DataTypeSyncDialog's Select All (of the rows shown: Ghidra's ticks the hidden ones too)
    // and Deselect All.
    ItemMenu menu(this);
    menu.addAction(tr("Tick All Shown"), this, &SyncDialog::tick_shown);
    menu.addAction(tr("Untick All"), this, &SyncDialog::untick_all);
    menu.exec(table_->viewport()->mapToGlobal(at));
  });
  connect(table_->selectionModel(), &QItemSelectionModel::currentRowChanged, this, [this] { show_current(); });
  connect(model_, &QAbstractItemModel::dataChanged, this, [this] { update_buttons(); });
  compare_ = new TypeCompareView(code_font, split);
  list_ = new EmptyStack(table_, split);
  split->addWidget(list_);
  split->addWidget(compare_);
  split->setStretchFactor(0, 3);
  split->setStretchFactor(1, 2);
  layout->addWidget(split, 1);

  const QString names[4] = {tr("Update"), tr("Commit"), tr("Revert"), tr("Disassociate")};
  const QString tips[4] = {tr("Take the archive's version of each ticked type that has changed there"),
                           tr("Put each ticked type's version here into the archive"),
                           tr("Throw away the changes made here to each ticked type, taking the archive's version"),
                           tr("Make each ticked type this one's own, no longer taken from the archive")};
  // The one used most at the right, where a dialog's act is.
  for (const int i : {3, 2, 1, 0}) {
    buttons_[i] = add_button(tr("%1 (%2)").arg(names[i]).arg(888));
    // As wide as it gets: a tick doesn't move the buttons.
    buttons_[i]->ensurePolished();
    buttons_[i]->setMinimumWidth(buttons_[i]->sizeHint().width());
    buttons_[i]->setText(names[i]);
    buttons_[i]->setToolTip(tips[i]);
    connect(buttons_[i], &QPushButton::clicked, this, [this, i] { run(static_cast<Op>(i)); });
  }
  refresh_ = add_secondary(tr("Refresh"), false, "refresh-cw");
  refresh_->setToolTip(tr("Find the types whose times say they're in sync but differ (Refresh Sync Indicators)"));
  connect(refresh_, &QPushButton::clicked, this, &SyncDialog::refresh);
  set_enter_cap(cancel_button(), false);
  table_->setFocus();
}

void SyncDialog::keyPressEvent(QKeyEvent* event) {
  if (event->key() == Qt::Key_Return || event->key() == Qt::Key_Enter) {
    table_->setFocus(Qt::ShortcutFocusReason);
    return;
  }
  FormDialog::keyPressEvent(event);
}

void SyncDialog::update_empty() {
  if (proxy_->rowCount() > 0) return list_->show_content();
  if (!filter_->text().trimmed().isEmpty()) {
    auto* clear = new QAction(tr("Clear the Filter"), this);
    connect(clear, &QAction::triggered, filter_, &QLineEdit::clear);
    connect(list_->state(), &QObject::destroyed, clear, &QObject::deleteLater);
    return list_->show_empty(EmptyPicture::Table, tr("Nothing matches"), tr("No type in the states shown has this in its name or category."), {clear});
  }
  const bool in_sync = std::ranges::all_of(model_->rows(), [](const SyncTableModel::Row& r) { return r.state == SyncState::InSync; });
  if (in_sync && !model_->rows().empty()) {
    return list_->show_empty(EmptyPicture::Table, tr("Everything is in sync"), tr("Each type %1 takes from %2 is as it is there.").arg(host_.client_name, source_name()));
  }
  if (model_->rows().empty()) return list_->show_empty(EmptyPicture::Table, tr("No types from here"), tr("%1 takes no types from %2.").arg(host_.client_name, source_name()));
  list_->show_empty(EmptyPicture::Table, tr("None in the states shown"), tr("Choose more states above the list."));
}

QString SyncDialog::source_name() const {
  if (ArchiveDocument* source = host_.source ? host_.source() : nullptr) return source->name();
  if (const program::DataTypeManager* client = host_.client_types ? host_.client_types() : nullptr) {
    if (const auto it = client->source_archives().find(archive_id_); it != client->source_archives().end()) return qs(it->second.name);
  }
  return tr("the archive");
}

std::string SyncDialog::source_ref() const {
  ArchiveDocument* source = host_.source ? host_.source() : nullptr;
  return source != nullptr ? "archive:" + source->location().toStdString() : std::string();
}

void SyncDialog::reload() {
  const program::DataTypeManager* client = host_.client_types ? host_.client_types() : nullptr;
  ArchiveDocument* source = host_.source ? host_.source() : nullptr;
  std::vector<SyncTableModel::Row> rows;
  // Ticks kept for the types still listed in a state that's ticked to start with, as they were.
  std::map<std::int64_t, bool> ticked;
  for (const SyncTableModel::Row& r : model_->rows()) ticked[r.id] = r.ticked;
  if (client != nullptr) {
    std::optional<edit::SyncIndex> index;
    if (source != nullptr) index.emplace(source->types());
    for (const std::int64_t id : edit::associated_types(*client, archive_id_)) {
      const program::DataTypeRecord* t = client->find(id);
      if (t == nullptr) continue;
      SyncTableModel::Row row;
      row.id = id;
      row.path = client->path(id);
      row.name = t->name;
      row.category = client->category_path(t->category);
      row.state = edit::sync_state(*t, index ? &*index : nullptr);
      row.client_time = t->last_change;
      if (index) {
        if (const program::DataTypeRecord* there = index->type_of(*t)) row.source_time = there->last_change;
      }
      // CommitAction and UpdateAction tick their unambiguous states; a conflict or an orphan
      // waits to be ticked.
      const bool fresh = row.state == SyncState::Update || row.state == SyncState::Commit;
      const auto was = ticked.find(id);
      row.ticked = was != ticked.end() ? was->second && row.state != SyncState::InSync : fresh;
      rows.push_back(std::move(row));
    }
  }
  const std::int64_t current = table_->currentIndex().isValid() ? table_->currentIndex().data(SyncTableModel::kIdRole).toLongLong() : 0;
  model_->set_rows(std::move(rows));
  if (current != 0) select(current);
  update_header();
  update_buttons();
  update_empty();
  show_current();
}

void SyncDialog::update_header() {
  ArchiveDocument* source = host_.source ? host_.source() : nullptr;
  // A bar about opening the archive goes once it's open; one about opening it for editing once it
  // is, or it's closed.
  if (notice_ != nullptr && (notice_opening_ ? source != nullptr : source == nullptr || source->editable())) clear_notice();
  set_title(tr("Sync %1 with %2").arg(host_.client_name, source_name()));
  int counts[6] = {};
  for (const SyncTableModel::Row& r : model_->rows()) ++counts[static_cast<int>(r.state)];
  QStringList parts{tr("%n type(s)", nullptr, static_cast<int>(model_->rows().size()))};
  QStringList wants;
  if (source == nullptr) {
    wants << tr("The archive isn't open, so how they stand with it isn't known; they can be disassociated.");
  } else {
    if (counts[static_cast<int>(SyncState::Update)] > 0) parts << tr("%n to update", nullptr, counts[static_cast<int>(SyncState::Update)]);
    if (counts[static_cast<int>(SyncState::Commit)] > 0) parts << tr("%n to commit", nullptr, counts[static_cast<int>(SyncState::Commit)]);
    if (counts[static_cast<int>(SyncState::Conflict)] > 0) parts << tr("%n in conflict", nullptr, counts[static_cast<int>(SyncState::Conflict)]);
    if (counts[static_cast<int>(SyncState::Orphan)] > 0) parts << tr("%n orphaned", nullptr, counts[static_cast<int>(SyncState::Orphan)]);
    if (parts.size() == 1 && !model_->rows().empty()) parts << tr("all in sync");
    if (!source->editable()) wants << tr("The archive is open read-only: committing needs it open for editing.");
  }
  const QString read_only = host_.client_read_only ? host_.client_read_only() : QString();
  if (!read_only.isEmpty()) wants << tr("%1 can't be changed: %2").arg(host_.client_name, read_only);
  set_state(parts.join(QStringLiteral(" · ")));
  header_->setText(wants.join(QLatin1Char(' ')));
  header_row_->setVisible(!wants.isEmpty());
  open_->setVisible(source == nullptr && host_.open_source != nullptr);
  open_->setEnabled(true);
  open_editing_->setVisible(source != nullptr && !source->editable() && source->kind() == ArchiveDocument::Kind::File && host_.open_for_editing != nullptr);
  open_editing_->setEnabled(source != nullptr && source->read_only_reason().isEmpty());
}

void SyncDialog::update_buttons() {
  ArchiveDocument* source = host_.source ? host_.source() : nullptr;
  const bool client_ok = host_.client_read_only ? host_.client_read_only().isEmpty() : true;
  for (int i = 0; i < 4; ++i) {
    const Op op = static_cast<Op>(i);
    int n = 0;
    for (const SyncTableModel::Row& r : model_->rows()) n += r.ticked && suits(op, r.state) ? 1 : 0;
    const QString names[4] = {tr("Update"), tr("Commit"), tr("Revert"), tr("Disassociate")};
    buttons_[i]->setText(n > 0 ? QStringLiteral("%1 (%2)").arg(names[i]).arg(n) : names[i]);
    bool enabled = n > 0 && client_ok;
    if (op != Op::Disassociate) enabled = enabled && source != nullptr;
    if (op == Op::Commit) enabled = enabled && source != nullptr && source->editable();
    buttons_[i]->setEnabled(enabled);
  }
  refresh_->setEnabled(client_ok && source != nullptr);
}

void SyncDialog::show_current() {
  const QModelIndex at = table_->currentIndex();
  const program::DataTypeManager* client = host_.client_types ? host_.client_types() : nullptr;
  ArchiveDocument* source = host_.source ? host_.source() : nullptr;
  if (!at.isValid() || client == nullptr) {
    compare_->clear(host_.client_name, source_name());
    return;
  }
  const std::int64_t id = at.data(SyncTableModel::kIdRole).toLongLong();
  TypeCompareView::Side left{host_.client_name, client, id, {}};
  TypeCompareView::Side right{source_name(), nullptr, 0, {}};
  if (source == nullptr) {
    // MissingArchiveDataTypeHTMLRepresentation.
    right.missing = tr("Could not access data type archive: %1").arg(source_name());
  } else if (const program::DataTypeRecord* t = client->find(id)) {
    const edit::SyncIndex index(source->types());
    if (const program::DataTypeRecord* there = index.type_of(*t)) {
      right.types = &source->types();
      right.id = there->id;
    } else {
      right.missing = tr("Not in %1: committing puts it there again").arg(source_name());
    }
  }
  compare_->set_types(left, right);
}

void SyncDialog::select(std::int64_t id) {
  for (int row = 0; row < proxy_->rowCount(); ++row) {
    const QModelIndex at = proxy_->index(row, 0);
    if (at.data(SyncTableModel::kIdRole).toLongLong() == id) {
      table_->setCurrentIndex(at);
      table_->scrollTo(at);
      return;
    }
  }
}

void SyncDialog::set_ticked(std::int64_t id, bool ticked) {
  auto& rows = model_->rows_mutable();
  for (std::size_t i = 0; i < rows.size(); ++i) {
    if (rows[i].id != id) continue;
    rows[i].ticked = ticked;
    model_->touched(static_cast<int>(i));
  }
  update_buttons();
}

void SyncDialog::tick_shown() {
  // All of them first: a tick told one at a time would move the rows under the walk.
  std::vector<int> shown;
  for (int row = 0; row < proxy_->rowCount(); ++row) shown.push_back(proxy_->mapToSource(proxy_->index(row, 0)).row());
  auto& rows = model_->rows_mutable();
  for (const int row : shown) rows[static_cast<std::size_t>(row)].ticked = true;
  for (const int row : shown) model_->touched(row);
  update_buttons();
}

void SyncDialog::untick_all() {
  auto& rows = model_->rows_mutable();
  for (auto& row : rows) row.ticked = false;
  for (int row = 0; row < static_cast<int>(rows.size()); ++row) model_->touched(row);
  update_buttons();
}

QPushButton* SyncDialog::button(Op op) const { return buttons_[static_cast<int>(op)]; }

QStringList SyncDialog::rows() const {
  QStringList out;
  for (int row = 0; row < proxy_->rowCount(); ++row) {
    const QModelIndex at = proxy_->mapToSource(proxy_->index(row, 0));
    const SyncTableModel::Row& r = model_->rows()[static_cast<std::size_t>(at.row())];
    out << QStringLiteral("%1\t%2\t%3").arg(qs(r.path), state_name(r.state), r.ticked ? QStringLiteral("ticked") : QStringLiteral("-"));
  }
  return out;
}

bool SyncDialog::ask(const Ask& question) {
  if (ask_) return ask_(question.title, question.body);
  return ui::ask(this, question).accepted();
}

void SyncDialog::open_source() {
  if (!host_.open_source) return;
  clear_notice();
  open_->setEnabled(false);
  host_.open_source([self = QPointer<SyncDialog>(this)](Result<ArchiveDocument*> r) {
    if (self == nullptr) return;
    if (!r) {
      // Not found by name: the archive paths offered. Another error's raw message under the title.
      const bool missing = r.error().code == Errc::NotFound;
      QList<QAction*> actions;
      if (missing && self->host_.edit_archive_paths) {
        auto* paths = new QAction(tr("Edit archive paths"), self.data());
        connect(paths, &QAction::triggered, self.data(), [open_paths = self->host_.edit_archive_paths] { open_paths(); });
        actions << paths;
      }
      auto* retry = new QAction(tr("Retry"), self.data());
      connect(retry, &QAction::triggered, self.data(), &SyncDialog::open_source);
      actions << retry;
      self->show_notice(tr("Couldn't open %1: %2").arg(self->source_name(), missing ? qs(r.error().message) : tr("it couldn't be read")),
                        missing ? QString() : qs(r.error().message), actions, true);
    }
    self->reload();
    self->clean_up();
  });
}

void SyncDialog::open_source_for_editing() {
  ArchiveDocument* source = host_.source ? host_.source() : nullptr;
  if (source == nullptr || !host_.open_for_editing) return;
  clear_notice();
  if (auto r = host_.open_for_editing(source); !r) {
    auto* retry = new QAction(tr("Retry"), this);
    connect(retry, &QAction::triggered, this, &SyncDialog::open_source_for_editing);
    show_notice(tr("Couldn't open %1 for editing: %2").arg(source->name(), qs(r.error().message)), {}, {retry}, false);
  }
  reload();
}

void SyncDialog::show_notice(const QString& title, const QString& text, const QList<QAction*>& actions, bool opening) {
  clear_notice();
  notice_ = new NoticeBar("triangle-alert", title, text, actions, false, this);
  for (QAction* a : actions) a->setParent(notice_);
  notice_opening_ = opening;
  body()->insertWidget(1, notice_);
}

void SyncDialog::clear_notice() {
  if (notice_ == nullptr) return;
  // Deleted later: a click on its own Retry may be what clears it.
  notice_->hide();
  notice_->deleteLater();
  notice_ = nullptr;
}

Result<void> SyncDialog::apply_client(const QString& label, const QJsonArray& items) {
  if (!host_.apply_client) return fail(Errc::Unsupported, "nothing to apply it to");
  const QJsonObject set{{QStringLiteral("changeset"), 1}, {QStringLiteral("label"), label}, {QStringLiteral("items"), items}};
  auto changes = changeset::from_json(QJsonDocument(set).toJson(QJsonDocument::Compact).toStdString());
  if (!changes) return std::unexpected(changes.error());
  auto r = host_.apply_client(*changes);
  if (r) Q_EMIT changed();
  return r;
}

Result<void> SyncDialog::apply_source(const QString& label, const QJsonArray& items) {
  ArchiveDocument* source = host_.source ? host_.source() : nullptr;
  if (source == nullptr) return fail(Errc::NotFound, "the archive isn't open");
  const QJsonObject set{{QStringLiteral("changeset"), 1}, {QStringLiteral("label"), label}, {QStringLiteral("items"), items}};
  auto changes = changeset::from_json(QJsonDocument(set).toJson(QJsonDocument::Compact).toStdString());
  if (!changes) return std::unexpected(changes.error());
  auto r = source->apply(*changes, host_.sources);
  if (!r) return std::unexpected(r.error());
  Q_EMIT changed();
  return {};
}

void SyncDialog::clean_up() {
  // SyncAction's first step (removeAndUpdateOutOfSyncInTimeOnlyDataTypes): the types out of sync
  // only by their times synced, and the archive marked synchronized if none is otherwise. Run when
  // it would change something, so opening the dialog adds no empty step.
  ArchiveDocument* source = host_.source ? host_.source() : nullptr;
  const program::DataTypeManager* client = host_.client_types ? host_.client_types() : nullptr;
  if (source == nullptr || client == nullptr || (host_.client_read_only && !host_.client_read_only().isEmpty())) return;
  const bool out_of_sync = std::ranges::any_of(model_->rows(), [](const SyncTableModel::Row& r) { return r.state != SyncState::InSync && r.state != SyncState::Unknown; });
  bool marked = true;
  if (const auto it = client->source_archives().find(archive_id_); it != client->source_archives().end()) {
    const auto own = source->types().source_archives().find(0);
    marked = !it->second.dirty && own != source->types().source_archives().end() && it->second.last_sync == own->second.last_sync;
  }
  if (!out_of_sync && marked) return;
  const QJsonArray items{QJsonObject{{QStringLiteral("op"), QStringLiteral("archive_sync_clean")}, {QStringLiteral("from"), qs(source_ref())}}};
  if (auto r = apply_client(tr("Sync data types"), items); !r) {
    set_problem(tr("Couldn't sync the times: %1").arg(qs(r.error().message)));
    return;
  }
  reload();
}

void SyncDialog::run(Op op) {
  const program::DataTypeManager* client = host_.client_types ? host_.client_types() : nullptr;
  ArchiveDocument* source = host_.source ? host_.source() : nullptr;
  if (client == nullptr) return;
  // SyncAction.actionPerformed's checks: the buttons are off while these hold, and the header
  // says why.
  if (host_.client_read_only && !host_.client_read_only().isEmpty()) return;
  if (op != Op::Disassociate && source == nullptr) return;
  if (op == Op::Commit && !source->editable()) return;
  std::vector<const SyncTableModel::Row*> chosen;
  int conflicts = 0;
  for (const SyncTableModel::Row& r : model_->rows()) {
    if (!r.ticked || !suits(op, r.state)) continue;
    chosen.push_back(&r);
    if (r.state == SyncState::Conflict) ++conflicts;
  }
  if (chosen.empty()) return;
  const int n = static_cast<int>(chosen.size());
  const QString count = QString::number(n);
  const QString archive = source_name();
  // Only a commit over changes made in the archive asks: they're beyond this window's undo. The
  // rest are said on a toast with Undo.
  if (op == Op::Commit && conflicts > 0) {
    Ask a;
    a.kind = AskKind::Warning;
    a.title = conflicts == 1 ? tr("Overwrite the changes to 1 type in %1?").arg(archive)
                             : tr("Overwrite the changes to %1 types in %2?").arg(QString::number(conflicts), archive);
    const QString there = archive.toHtmlEscaped();
    if (n == 1) {
      a.body = tr("It changed in <b>%1</b> after it was last synced; committing the ticked type replaces that change. Undo in %1 brings it "
                  "back until it's saved.")
                   .arg(there);
    } else if (conflicts == 1) {
      a.body = tr("It changed in <b>%1</b> after it was last synced; committing the <b>%2</b> ticked types replaces that change. Undo in %1 "
                  "brings it back until it's saved.")
                   .arg(there, count);
    } else {
      a.body = tr("They changed in <b>%1</b> after they were last synced; committing the <b>%2</b> ticked types replaces those changes. Undo "
                  "in %1 brings them back until it's saved.")
                   .arg(there, count);
    }
    a.accept = tr("Commit %n type(s)", nullptr, static_cast<int>(n));
    if (!ask(a)) return;
  }

  const QString from = qs(source_ref());
  QJsonArray items;
  Result<void> done;
  QString said, failed;
  Tone tone = Tone::Success;
  // The steps made, each side's: the toast's Undo takes them back, and so does a commit that
  // fails part way.
  const bool undoable = host_.client_undo_name && host_.undo_client;
  std::vector<Step> made;
  // A step is made only where something changed: kept when this side's last step is the one named.
  const auto client_made = [&](const QString& label) {
    if (undoable && host_.client_undo_name() == label) made.push_back(Step{label, host_.client_undo_name, host_.undo_client});
  };
  switch (op) {
    case Op::Update:
    case Op::Revert: {
      // info.update() and info.revert(): updateAssumingTransactionsOpen, then the clean-up.
      for (const SyncTableModel::Row* r : chosen) {
        items.append(QJsonObject{{QStringLiteral("op"), QStringLiteral("type_update")}, {QStringLiteral("type"), qs(r->path)}, {QStringLiteral("from"), from}});
      }
      items.append(QJsonObject{{QStringLiteral("op"), QStringLiteral("archive_sync_clean")}, {QStringLiteral("from"), from}});
      const QString label = op == Op::Update ? tr("Update Data Types From Archive") : tr("Revert Data Type Changes");
      done = apply_client(label, items);
      if (done) client_made(label);
      if (op == Op::Revert) {
        said = n == 1 ? tr("Reverted 1 type to %1's version").arg(archive) : tr("Reverted %1 types to %2's version").arg(count, archive);
        failed = tr("Couldn't revert %n type(s)", nullptr, static_cast<int>(n));
        break;
      }
      failed = n == 1 ? tr("Couldn't update 1 type from %1").arg(archive) : tr("Couldn't update %1 types from %2").arg(count, archive);
      if (conflicts == 0) {
        said = n == 1 ? tr("Updated 1 type from %1").arg(archive) : tr("Updated %1 types from %2").arg(count, archive);
      } else {
        // Their changes here were replaced: said, with Undo, rather than asked.
        tone = Tone::Warning;
        if (n == 1) said = tr("Updated 1 type from %1; it lost its changes here").arg(archive);
        else if (conflicts == 1) said = tr("Updated %1 types from %2; 1 lost its changes here").arg(count, archive);
        else said = tr("Updated %1 types from %2; %3 lost their changes here").arg(count, archive, QString::number(conflicts));
      }
      break;
    }
    case Op::Commit: {
      // commitAssumingTransactionsOpen: here, what each holds that's this one's own associated
      // with the archive and its last change marked as the archive's; there, each made the
      // archive's own; then, here, the clean-up, which marks the archive synchronized.
      for (const SyncTableModel::Row* r : chosen) {
        items.append(QJsonObject{{QStringLiteral("op"), QStringLiteral("type_associate")},
                                 {QStringLiteral("type"), qs(r->path)},
                                 {QStringLiteral("archive"), from},
                                 {QStringLiteral("commit"), true}});
        items.append(QJsonObject{{QStringLiteral("op"), QStringLiteral("type_sync_mark")}, {QStringLiteral("type"), qs(r->path)}});
      }
      QJsonArray there;
      for (const SyncTableModel::Row* r : chosen) {
        there.append(QJsonObject{{QStringLiteral("op"), QStringLiteral("type_commit")}, {QStringLiteral("type"), qs(r->path)}, {QStringLiteral("from"), qs(host_.client_ref)}});
      }
      const QString label = tr("Commit Changes To Archive"), cleaned = tr("Sync data types");
      done = apply_client(label, items);
      if (done) {
        client_made(label);
        done = apply_source(label, there);
      }
      if (done) {
        if (undoable && source->can_undo() && source->undo_name() == label) made.push_back(archive_step(source));
        done = apply_client(cleaned, QJsonArray{QJsonObject{{QStringLiteral("op"), QStringLiteral("archive_sync_clean")}, {QStringLiteral("from"), from}}});
        if (done) client_made(cleaned);
      }
      said = n == 1 ? tr("Committed 1 type to %1; save it to keep it").arg(archive) : tr("Committed %1 types to %2; save it to keep them").arg(count, archive);
      failed = n == 1 ? tr("Couldn't commit 1 type to %1").arg(archive) : tr("Couldn't commit %1 types to %2").arg(count, archive);
      break;
    }
    case Op::Disassociate: {
      for (const SyncTableModel::Row* r : chosen) {
        items.append(QJsonObject{{QStringLiteral("op"), QStringLiteral("type_disassociate")}, {QStringLiteral("type"), qs(r->path)}});
      }
      // Every type it took disassociated: the archive's record goes too (DisassociateAction).
      const bool all = n == static_cast<int>(model_->rows().size());
      if (all) {
        items.append(QJsonObject{{QStringLiteral("op"), QStringLiteral("archive_remove_source")},
                                 {QStringLiteral("archive_id"), QString::number(static_cast<quint64>(archive_id_), 16)}});
      }
      const QString label = tr("Disassociate from Archive");
      done = apply_client(label, items);
      if (done) client_made(label);
      if (all) said = tr("%1 no longer takes types from %2").arg(host_.client_name, archive);
      else said = n == 1 ? tr("Disassociated 1 type from %1").arg(archive) : tr("Disassociated %1 types from %2").arg(count, archive);
      failed = n == 1 ? tr("Couldn't disassociate 1 type from %1").arg(archive) : tr("Couldn't disassociate %1 types from %2").arg(count, archive);
      break;
    }
  }
  if (!done) {
    // All or nothing: what a commit did before it failed is taken back.
    QString details = qs(done.error().message);
    if (!made.empty()) {
      details = (roll_back(made) ? tr("Nothing changed.") : tr("Part of it was done before it failed: undo takes it back.")) + QStringLiteral("\n\n") + details;
    }
    notify_error(this, failed, details);
    reload();
    return;
  }
  set_problem({});
  reload();  // what's still out of sync (Ghidra's "Not Synchronized" summary) is in the header's line
  Note note;
  if (!made.empty()) note.undo = undo_steps(this, std::move(made));
  notify(this, said, tone, std::move(note));
}

void SyncDialog::refresh() {
  // SyncRefreshAction: reSyncDataTypes. The button is off while the archive isn't open or this
  // side can't be changed, and the header says why.
  ArchiveDocument* source = host_.source ? host_.source() : nullptr;
  if (source == nullptr || (host_.client_read_only && !host_.client_read_only().isEmpty())) return;
  const QJsonArray items{QJsonObject{{QStringLiteral("op"), QStringLiteral("archive_refresh_sync")}, {QStringLiteral("from"), qs(source_ref())}}};
  if (auto r = apply_client(tr("Sync '%1' data types").arg(source_name()), items); !r) {
    notify_error(this, tr("Couldn't refresh the sync with %1").arg(source_name()), qs(r.error().message));
    return;
  }
  reload();
  notify(this, tr("Looked again at how the types stand with %1").arg(source_name()), Tone::Success);
}

}  // namespace geryon::ui
