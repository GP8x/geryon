// The Data Type Preview: DataTypePreviewPlugin as a docked panel.

#include "geryon/ui/value_preview_panel.hh"
#include "geryon/ui/item_menu.hh"

#include <QImage>
#include <QPixmap>

#include "geryon/ui/data_image.hh"

#include <QAction>
#include <QApplication>
#include <QClipboard>
#include <QDialog>
#include <QDragEnterEvent>
#include <QDropEvent>
#include <QFile>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLabel>
#include <QMenu>
#include <QMimeData>
#include <QSaveFile>
#include <QStandardItemModel>
#include <QTreeView>
#include <QVBoxLayout>

#include <algorithm>
#include <cstdio>
#include <map>
#include <set>

#include "geryon/base/paths.hh"
#include "geryon/edit/data_type.hh"
#include "geryon/edit/editor.hh"
#include "geryon/changeset/changeset.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/data.hh"
#include "geryon/program/data_types.hh"
#include "geryon/program/settings.hh"
#include "geryon/program/symbols.hh"
#include "geryon/project/project.hh"
#include "geryon/ui/archive_document.hh"
#include "geryon/ui/archive_registry.hh"
#include "geryon/ui/messages.hh"
#include "geryon/ui/commands.hh"
#include "geryon/ui/fonts.hh"
#include "geryon/ui/hover_cards.hh"
#include "geryon/ui/icons.hh"
#include "geryon/ui/listing_view.hh"
#include "geryon/ui/panel_bar.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/project_session.hh"
#include "geryon/ui/shell_style.hh"
#include "geryon/ui/type_drag.hh"
#include "geryon/ui_core/ui_settings.hh"
#include "geryon/ui_core/design.hh"
#include "type_editor/settings_dialog.hh"

namespace geryon::ui {

namespace {

QString qs(const std::string& s) { return QString::fromStdString(s); }

constexpr int kRowRole = Qt::UserRole + 1;  ///< a top-level item's row in rows_
constexpr int kCodeRole = Qt::UserRole + 2;  ///< an As code group's "Disassemble here": its mode (field, value), "" for none
constexpr int kCodeGroupRole = Qt::UserRole + 3;  ///< an As code group's top item
enum Column { Name = 0, Preview = 1, Offset = 2, Bytes = 3 };

QString hex_bytes(const std::vector<std::uint8_t>& bytes, int length) {
  QString out;
  for (const std::uint8_t b : bytes) {
    if (!out.isEmpty()) out += QLatin1Char(' ');
    out += QStringLiteral("%1").arg(b, 2, 16, QLatin1Char('0'));
  }
  if (static_cast<int>(bytes.size()) < length) out += bytes.empty() ? QStringLiteral("??") : QStringLiteral(" …");
  return out;
}

/// The tree's view: Data Types items dropped on it are added, and its rows dragged into another
/// order.
class PreviewTree : public QTreeView {
 public:
  using QTreeView::QTreeView;
  std::function<void(const QString& key)> dropped_type;
  std::function<void(int from, int to)> moved;

 protected:
  void dragEnterEvent(QDragEnterEvent* event) override {
    if (!dragged_type_key(event->mimeData()).isEmpty() || event->source() == this) return event->acceptProposedAction();
    event->ignore();
  }
  void dragMoveEvent(QDragMoveEvent* event) override {
    if (!dragged_type_key(event->mimeData()).isEmpty() || event->source() == this) {
      QTreeView::dragMoveEvent(event);
      return event->acceptProposedAction();
    }
    event->ignore();
  }
  void dropEvent(QDropEvent* event) override {
    if (const QString key = dragged_type_key(event->mimeData()); !key.isEmpty()) {
      event->acceptProposedAction();
      if (dropped_type) dropped_type(key);
      return;
    }
    if (event->source() != this) return event->ignore();
    // A row moved: from its top-level row to the one dropped on (or the end).
    const QModelIndex from = currentIndex();
    if (!from.isValid()) return event->ignore();
    QModelIndex top = from;
    while (top.parent().isValid()) top = top.parent();
    QModelIndex onto = indexAt(event->position().toPoint());
    while (onto.isValid() && onto.parent().isValid()) onto = onto.parent();
    const int to = onto.isValid() ? onto.row() : model()->rowCount();
    event->setDropAction(Qt::IgnoreAction);  // the model isn't changed by the view: the rows are
    event->accept();
    if (moved && to != top.row()) moved(top.row(), to);
  }
};

}  // namespace

ValuePreviewPanel::ValuePreviewPanel(settings::Store& store, ArchiveRegistry& archives, ProjectSession& session, QWidget* parent)
    : QWidget(parent), store_(store), archives_(archives), session_(session) {
  setObjectName(QStringLiteral("ValuePreviewPanel"));
  auto* layout = new QVBoxLayout(this);
  layout->setContentsMargins(0, 0, 0, 0);
  layout->setSpacing(0);
  // The bar: each action a button. The actions are the panel's, so they stay with it while the
  // bar rides in its area's title bar.
  QHBoxLayout* bar = bar_layout();
  const auto act = [&](const QString& name, const QString& text, std::string_view icon_name, auto slot) {
    auto* a = new QAction(icon(icon_name), text, this);
    a->setObjectName(name);
    connect(a, &QAction::triggered, this, slot);
    bar->addWidget(bar_button(a, this));
    return a;
  };
  act(QStringLiteral("preview_add"), tr("Add…"), "plus", [this] { add_chosen(); });
  act(QStringLiteral("preview_delete"), tr("Delete"), "minus", [this] { delete_selected(); });
  act(QStringLiteral("preview_copy"), tr("Copy"), "copy", [this] { copy_selected(); });
  act(QStringLiteral("preview_apply"), tr("Apply Here"), "stamp", [this] { apply_here(); });
  act(QStringLiteral("preview_settings"), tr("Settings…"), "sliders-horizontal", [this] { edit_settings(); });
  if (QWidget* rare = bar->itemAt(bar->count() - 1)->widget()) rare->setProperty("rare", true);  // under the ··· menu
  // Where the values are read, and the pin that keeps it there.
  pin_ = new QAction(icon("pin"), tr("Pin the Address"), this);
  pin_->setObjectName(QStringLiteral("preview_pin"));
  pin_->setCheckable(true);
  connect(pin_, &QAction::triggered, this, [this] { set_pinned(pin_->isChecked()); });
  where_ = new PanelAbout(store_, this);
  where_->add_pin(pin_);
  bar->addWidget(where_);
  layout->addLayout(bar);

  model_ = new QStandardItemModel(this);
  model_->setHorizontalHeaderLabels({tr("Name"), tr("Preview"), tr("Offset"), tr("Bytes")});
  auto* tree = new PreviewTree(this);
  view_ = tree;
  view_->setObjectName(QStringLiteral("preview_tree"));
  view_->setModel(model_);
  view_->setSelectionMode(QAbstractItemView::ExtendedSelection);
  view_->setSelectionBehavior(QAbstractItemView::SelectRows);
  view_->setEditTriggers(QAbstractItemView::NoEditTriggers);
  view_->setUniformRowHeights(true);
  view_->setDragEnabled(true);
  view_->setAcceptDrops(true);
  view_->setDropIndicatorShown(true);
  view_->setDragDropMode(QAbstractItemView::DragDrop);
  view_->setContextMenuPolicy(Qt::CustomContextMenu);
  view_->header()->setStretchLastSection(true);
  view_->header()->setContextMenuPolicy(Qt::CustomContextMenu);
  layout->addWidget(view_);
  // An image data item at the cursor: the image under the values.
  image_ = new QLabel(this);
  image_->setAlignment(Qt::AlignCenter);
  image_->hide();
  layout->addWidget(image_);
  tree->dropped_type = [this](const QString& key) {
    if (!drop_mapper_) return;
    if (auto row = drop_mapper_(key)) add_row(*row);
  };
  tree->moved = [this](int from, int to) { move_row(from, to); };
  connect(view_, &QTreeView::activated, this, &ValuePreviewPanel::activate);  // a double click, or Enter
  connect(view_, &QWidget::customContextMenuRequested, this, [this](QPoint at) {
    ItemMenu menu(this);
    menu.addAction(tr("Add…"), this, &ValuePreviewPanel::add_chosen);
    const bool row = selected_row() >= 0;
    menu.addAction(tr("Delete"), this, &ValuePreviewPanel::delete_selected)->setEnabled(row);
    menu.addSeparator();
    menu.addAction(tr("Settings…"), this, &ValuePreviewPanel::edit_settings)->setEnabled(row);
    menu.addAction(tr("Apply Here"), this, &ValuePreviewPanel::apply_here)->setEnabled(row && address_.has_value());
    menu.addAction(tr("Copy"), this, &ValuePreviewPanel::copy_selected)->setEnabled(view_->selectionModel()->hasSelection());
    const QModelIndex index = view_->indexAt(at);
    menu.addAction(tr("Go To Value"), this, [this, index] { activate(index); })->setEnabled(index.isValid());
    menu.exec(view_->viewport()->mapToGlobal(at));
  });
  connect(view_->header(), &QWidget::customContextMenuRequested, this, [this](QPoint at) {
    ItemMenu menu(this);
    QAction* offsets = menu.addAction(tr("Offset"));
    offsets->setCheckable(true);
    offsets->setChecked(store_.get(keys::value_preview_offsets));
    QAction* bytes = menu.addAction(tr("Bytes"));
    bytes->setCheckable(true);
    bytes->setChecked(store_.get(keys::value_preview_bytes));
    QAction* chosen = menu.exec(view_->header()->mapToGlobal(at));
    if (chosen == offsets) (void)store_.set(keys::value_preview_offsets.name, settings::Value(offsets->isChecked()), settings::Scope::User);
    if (chosen == bytes) (void)store_.set(keys::value_preview_bytes.name, settings::Value(bytes->isChecked()), settings::Scope::User);
  });
  subscription_ = store_.subscribe([this](const std::vector<std::string>& changed) {
    for (const std::string& k : changed) {
      if (k == keys::value_preview_offsets.name || k == keys::value_preview_bytes.name) {
        QMetaObject::invokeMethod(this, [this] { apply_columns(); }, Qt::QueuedConnection);
      }
      if (k == keys::value_preview_max_length.name || k == keys::value_preview_array_elements.name) {
        QMetaObject::invokeMethod(this, [this] { rebuild(); }, Qt::QueuedConnection);
      }
    }
  });
  // A program's types or an archive's: read again once shown.
  connect(&archives_, &ArchiveRegistry::changed, this, [this] { program_types_changed(); });
  // The rows are the project's.
  connect(&session_, &ProjectSession::opened, this, [this] { load_rows(); });
  connect(&session_, &ProjectSession::closed, this, [this] { load_rows(); });
  load_rows();
  apply_columns();
  update_title();
}

ValuePreviewPanel::~ValuePreviewPanel() = default;

int ValuePreviewPanel::run_dialog(QDialog& dialog) { return dialog_runner_ ? dialog_runner_(dialog) : dialog.exec(); }

// --- the rows, kept per project ------------------------------------------------------------------

std::filesystem::path ValuePreviewPanel::state_file() const {
  if (session_.is_open() && !session_.is_archive()) return session_.project()->locator().sidecar() / "ui" / "data_type_preview.json";
  return paths::user_state_dir() / "data_type_preview.json";
}

void ValuePreviewPanel::load_rows() {
  rows_.clear();
  QFile in(QString::fromStdString(state_file().string()));
  bool read = false;
  if (in.open(QIODevice::ReadOnly)) {
    const QJsonObject root = QJsonDocument::fromJson(in.readAll()).object();
    if (root.contains(QStringLiteral("rows"))) {
      read = true;
      for (const QJsonValue& v : root.value(QStringLiteral("rows")).toArray()) {
        if (auto row = edit::PreviewRow::from_json(QJsonDocument(v.toObject()).toJson(QJsonDocument::Compact).toStdString())) rows_.push_back(std::move(*row));
      }
    }
  }
  if (!read) rows_ = edit::default_preview_rows();  // DataTypePreviewPlugin.init's
  stale_ = true;
  if (isVisible()) rebuild();
}

void ValuePreviewPanel::save_rows() const {
  QJsonArray rows;
  for (const edit::PreviewRow& r : rows_) rows.append(QJsonDocument::fromJson(QByteArray::fromStdString(r.to_json())).object());
  const QJsonObject root{{QStringLiteral("version"), 1}, {QStringLiteral("rows"), rows}};
  const std::filesystem::path file = state_file();
  std::error_code ec;
  std::filesystem::create_directories(file.parent_path(), ec);
  QSaveFile out(QString::fromStdString(file.string()));
  if (!out.open(QIODevice::WriteOnly)) return;
  out.write(QJsonDocument(root).toJson());
  (void)out.commit();
}

// --- following the program and the cursor ----------------------------------------------------------

void ValuePreviewPanel::set_view(ListingView* view, std::shared_ptr<ProgramDocument> document) {
  if (document != document_) {
    document_ = std::move(document);
    preview_.reset();
    stale_ = true;
    if (pinned_) set_pinned(false);  // another program's address
  }
  listing_ = view;
  if (!pinned_) address_ = cursor_byte();
  if (isVisible()) rebuild();
  update_title();
}

std::optional<program::Address> ValuePreviewPanel::cursor_byte() const {
  if (listing_ == nullptr || document_ == nullptr) return std::nullopt;
  const program::Address a = listing_->cursor_byte_address();
  return a.valid() ? std::optional(a) : std::nullopt;
}

void ValuePreviewPanel::cursor_moved() {
  if (pinned_) return;
  const auto now = cursor_byte();
  if (now == address_) return;
  address_ = now;
  if (isVisible()) refresh_values();
  update_title();
}

void ValuePreviewPanel::program_types_changed() {
  stale_ = true;
  if (isVisible()) rebuild();
}

void ValuePreviewPanel::showEvent(QShowEvent* event) {
  QWidget::showEvent(event);
  if (!pinned_) address_ = cursor_byte();
  rebuild();
  update_title();
}

void ValuePreviewPanel::update_title() {
  // DataTypePreviewPlugin.updateTitle: " at <address>".
  if (!address_) return where_->set({});
  where_->set(pinned_ ? tr("pinned at") : tr("at"), qs(program::ghidra_address_string(*address_)));
}

void ValuePreviewPanel::apply_columns() {
  view_->setColumnHidden(Offset, !store_.get(keys::value_preview_offsets));
  view_->setColumnHidden(Bytes, !store_.get(keys::value_preview_bytes));
}

const program::DataTypeManager* ValuePreviewPanel::source_of(const edit::PreviewRow& row) const {
  if (row.from == "program") return document_ != nullptr && document_->loaded() ? &document_->listing().types() : nullptr;
  if (row.from.starts_with("archive:")) {
    const QString name = qs(row.from.substr(8));
    for (ArchiveDocument* a : archives_.archives()) {
      if (a->name() == name) return &a->types();
    }
  }
  return nullptr;
}

void ValuePreviewPanel::resolve_all() {
  resolved_.assign(rows_.size(), {});
  preview_.reset();
  stale_ = false;
  if (document_ == nullptr || !document_->loaded()) {
    for (Resolved& r : resolved_) r.id = std::unexpected(Error{Errc::NotFound, "No program"});
    return;
  }
  auto editor = document_->editor();
  if (!editor) {
    for (Resolved& r : resolved_) r.id = std::unexpected(editor.error());
    return;
  }
  auto made = edit::ValuePreview::make(**editor);
  if (!made) {
    for (Resolved& r : resolved_) r.id = std::unexpected(made.error());
    return;
  }
  preview_ = std::move(*made);
  for (std::size_t i = 0; i < rows_.size(); ++i) {
    const edit::PreviewRow& row = rows_[i];
    const program::DataTypeManager* source = source_of(row);
    if (row.from != "builtin" && source == nullptr) {
      const std::string why = row.from == "program" ? "not in this program" : "the archive " + row.from.substr(8) + " isn't open";
      resolved_[i].id = std::unexpected(Error{Errc::NotFound, why});
      continue;
    }
    resolved_[i].id = preview_->resolve(row, source);
  }
}

// --- the tree -----------------------------------------------------------------------------------------

namespace {

/// A row's columns as items.
QList<QStandardItem*> items_of(const edit::PreviewValue& v) {
  auto* name = new QStandardItem(qs(v.name));
  auto* value = new QStandardItem(qs(v.value));
  auto* offset = new QStandardItem(QStringLiteral("0x%1").arg(v.offset, 0, 16));
  auto* bytes = new QStandardItem(hex_bytes(v.bytes, v.length));
  for (QStandardItem* i : {name, value, offset, bytes}) i->setFlags(Qt::ItemIsEnabled | Qt::ItemIsSelectable);
  if (v.error) {
    value->setToolTip(qs(v.value));
    QFont f = value->font();
    f.setItalic(true);
    value->setFont(f);
  }
  for (const edit::PreviewValue& m : v.members) name->appendRow(items_of(m));
  if (v.more) {
    auto* more = new QStandardItem(QStringLiteral("…"));
    more->setFlags(Qt::ItemIsEnabled);
    name->appendRow(more);
  }
  return {name, value, offset, bytes};
}

/// The values written into a row's items as they are; false where the shape differs.
bool update_items(QStandardItem* parent, int row, const edit::PreviewValue& v) {
  const auto at = [&](int column) { return parent != nullptr ? parent->child(row, column) : nullptr; };
  QStandardItem* name = at(Name);
  if (name == nullptr) return false;
  if (at(Preview) != nullptr) {
    at(Preview)->setText(qs(v.value));
    at(Preview)->setToolTip(v.error ? qs(v.value) : QString());
  }
  if (at(Bytes) != nullptr) at(Bytes)->setText(hex_bytes(v.bytes, v.length));
  const int expect = static_cast<int>(v.members.size()) + (v.more ? 1 : 0);
  if (name->rowCount() != expect) return false;
  for (std::size_t i = 0; i < v.members.size(); ++i) {
    if (!update_items(name, static_cast<int>(i), v.members[i])) return false;
  }
  return true;
}

}  // namespace

void ValuePreviewPanel::rebuild() {
  if (stale_ || resolved_.size() != rows_.size()) resolve_all();
  // What's expanded, by row and member path, kept.
  std::set<QString> open;
  std::function<void(const QModelIndex&, const QString&)> remember = [&](const QModelIndex& parent, const QString& path) {
    for (int r = 0; r < model_->rowCount(parent); ++r) {
      const QModelIndex i = model_->index(r, 0, parent);
      const QString here = path + QLatin1Char('/') + QString::number(r);
      if (view_->isExpanded(i)) {
        open.insert(here);
        remember(i, here);
      }
    }
  };
  remember({}, {});
  model_->removeRows(0, model_->rowCount());
  const int max_length = static_cast<int>(store_.get(keys::value_preview_max_length));
  const int elements = static_cast<int>(store_.get(keys::value_preview_array_elements));
  for (std::size_t i = 0; i < rows_.size(); ++i) {
    edit::PreviewValue v;
    if (!resolved_[i].id) {
      v.name = rows_[i].type + (rows_[i].from == "builtin" ? std::string() : " (" + rows_[i].from + ")");
      v.value = resolved_[i].id.error().message;
      v.error = true;
    } else if (address_ && preview_ != nullptr) {
      v = preview_->read(*resolved_[i].id, rows_[i], *address_, max_length, elements, document_->listing().guids());
    } else {
      v.name = preview_ != nullptr ? preview_->row_name(*resolved_[i].id, rows_[i]) : rows_[i].type;
    }
    QList<QStandardItem*> items = items_of(v);
    items[Name]->setData(static_cast<int>(i), kRowRole);
    items[Name]->setFlags(items[Name]->flags() | Qt::ItemIsDragEnabled);
    if (!resolved_[i].id) {
      for (QStandardItem* item : items) item->setForeground(palette().brush(QPalette::Disabled, QPalette::Text));
    }
    model_->appendRow(items);
  }
  std::function<void(const QModelIndex&, const QString&)> reopen = [&](const QModelIndex& parent, const QString& path) {
    for (int r = 0; r < model_->rowCount(parent); ++r) {
      const QModelIndex i = model_->index(r, 0, parent);
      const QString here = path + QLatin1Char('/') + QString::number(r);
      if (open.contains(here)) {
        view_->expand(i);
        reopen(i, here);
      }
    }
  };
  append_code_groups();
  reopen({}, {});
  view_->resizeColumnToContents(Name);
  // The values whole, but a long text, which is cut before it takes the bytes' room.
  view_->resizeColumnToContents(Preview);
  view_->setColumnWidth(Preview, std::min(view_->columnWidth(Preview), 40 * view_->fontMetrics().averageCharWidth()));
}

void ValuePreviewPanel::append_code_groups() {
  code_groups_ = 0;
  const int lines = static_cast<int>(store_.get(keys::value_preview_code_lines));
  if (lines <= 0 || document_ == nullptr || !document_->loaded() || !address_) return;
  listing::ListingModel& model = document_->listing();
  std::vector<std::optional<listing::ListingModel::IsaMode>> modes;
  for (const listing::ListingModel::IsaMode& m : model.isa_modes()) modes.emplace_back(m);
  if (modes.empty()) modes.emplace_back(std::nullopt);
  for (const auto& mode : modes) {
    const std::optional<std::pair<std::string, std::uint64_t>> asked = mode ? std::optional(std::pair{mode->field, mode->value}) : std::nullopt;
    auto* group = new QStandardItem(mode ? tr("As code (%1)").arg(qs(mode->name)) : tr("As code"));
    group->setData(true, kCodeGroupRole);
    group->setEditable(false);
    QList<QStandardItem*> top{group};
    for (int c = 1; c <= Bytes; ++c) top << new QStandardItem();
    for (const listing::ListingModel::DecodedLine& l : model.decode_preview(*address_, lines, asked)) {
      QList<QStandardItem*> row{new QStandardItem(qs(program::ghidra_address_string(l.address))), new QStandardItem(qs(l.text)), new QStandardItem(),
                                new QStandardItem(qs(l.bytes))};
      if (l.stop) row[Preview]->setForeground(palette().brush(QPalette::Disabled, QPalette::Text));
      for (QStandardItem* item : row) item->setEditable(false);
      group->appendRow(row);
    }
    if (!model.defined_unit(*address_)) {
      auto* here = new QStandardItem(mode ? tr("Disassemble here as %1").arg(qs(mode->name)) : tr("Disassemble here"));
      here->setData(mode ? qs(mode->field + "=" + std::to_string(mode->value)) : QString(), kCodeRole);
      here->setEditable(false);
      here->setToolTip(tr("Activate (Enter or double-click) to disassemble from here"));
      group->appendRow(QList<QStandardItem*>{here, new QStandardItem(), new QStandardItem(), new QStandardItem()});
    }
    model_->appendRow(top);
    ++code_groups_;
  }
}

QStringList ValuePreviewPanel::code_lines() const {
  QStringList out;
  for (int r = 0; r < model_->rowCount(); ++r) {
    const QModelIndex g = model_->index(r, Name);
    if (!g.data(kCodeGroupRole).toBool()) continue;
    for (int c = 0; c < model_->rowCount(g); ++c) {
      out << g.data().toString() + QStringLiteral(": ") + model_->index(c, Name, g).data().toString() + QLatin1Char(' ') + model_->index(c, Preview, g).data().toString();
    }
  }
  return out;
}

void ValuePreviewPanel::disassemble_here(const std::optional<std::pair<std::string, std::uint64_t>>& mode) {
  if (document_ == nullptr || !address_) return;
  // As Ghidra's Disassemble (ARM, Thumb …): the mode's context at the address, then the code.
  changeset::ChangeSet cs;
  cs.label = tr("Disassemble").toStdString();
  const std::string at = address_->str();
  if (mode) {
    changeset::Item reg;
    reg.op = "register_value";
    reg.fields = {{"address", changeset::Value::text(at)}, {"end", changeset::Value::text(at)}, {"register", changeset::Value::text(mode->first)},
                  {"value", changeset::Value::integer(static_cast<std::int64_t>(mode->second))}};
    cs.items.push_back(std::move(reg));
  }
  changeset::Item dis;
  dis.op = "disassemble";
  dis.fields = {{"address", changeset::Value::text(at)}};
  cs.items.push_back(std::move(dis));
  if (auto r = document_->apply_changeset(cs); !r) Q_EMIT message(QString::fromStdString(r.error().message));
}

void ValuePreviewPanel::show_image() {
  std::optional<DataImage> image;
  if (document_ != nullptr && address_) image = data_image(document_->listing(), *address_);
  if (!image) {
    image_->hide();
    return;
  }
  QImage shown = image->image;
  if (shown.width() > 256 || shown.height() > 256) shown = shown.scaled(256, 256, Qt::KeepAspectRatio, Qt::SmoothTransformation);
  image_->setPixmap(QPixmap::fromImage(shown));
  image_->setToolTip(tr("%1 image, %2 × %3").arg(image->kind).arg(image->image.width()).arg(image->image.height()));
  image_->show();
}

void ValuePreviewPanel::refresh_values() {
  show_image();
  if (stale_ || resolved_.size() != rows_.size() || model_->rowCount() != static_cast<int>(rows_.size()) + code_groups_) return rebuild();
  const int max_length = static_cast<int>(store_.get(keys::value_preview_max_length));
  const int elements = static_cast<int>(store_.get(keys::value_preview_array_elements));
  for (std::size_t i = 0; i < rows_.size(); ++i) {
    if (!resolved_[i].id || preview_ == nullptr) continue;
    edit::PreviewValue v;
    if (address_) {
      v = preview_->read(*resolved_[i].id, rows_[i], *address_, max_length, elements, document_->listing().guids());
    } else {
      v.name = preview_->row_name(*resolved_[i].id, rows_[i]);
    }
    if (!update_items(model_->invisibleRootItem(), static_cast<int>(i), v)) return rebuild();
  }
  // The As code groups, made again at the new byte, open as they were.
  std::vector<bool> open;
  for (int g = 0; g < code_groups_; ++g) open.push_back(view_->isExpanded(model_->index(static_cast<int>(rows_.size()) + g, Name)));
  model_->removeRows(static_cast<int>(rows_.size()), code_groups_);
  append_code_groups();
  for (int g = 0; g < code_groups_ && g < static_cast<int>(open.size()); ++g) {
    if (open[static_cast<std::size_t>(g)]) view_->expand(model_->index(static_cast<int>(rows_.size()) + g, Name));
  }
}

// --- the hover ------------------------------------------------------------------------------------------

std::optional<CardPart> ValuePreviewPanel::hover_part(const listing::ListingModel* model, program::Address a) {
  if (!store_.get(keys::value_preview_hover) || document_ == nullptr || !document_->loaded() || &document_->listing() != model) return std::nullopt;
  if (stale_ || resolved_.size() != rows_.size()) resolve_all();
  if (preview_ == nullptr) return std::nullopt;
  const std::size_t limit = static_cast<std::size_t>(std::max<std::int64_t>(store_.get(keys::value_preview_hover_rows), 0));
  const int max_length = static_cast<int>(store_.get(keys::value_preview_max_length));
  const QString address = qs(program::ghidra_address_string(a));
  CardPart out;
  out.icon = "binary";
  out.head = {card_words(tr("Data Type Preview at ")), card_code(address)};
  // Each row's value; false once there are as many as the card shows.
  const auto line = [&](const QString& name, const std::string& value) {
    if (out.rows.size() >= limit) return false;
    const QString text = qs(value);
    out.rows.push_back(copy_row(name, {card_code(text)}, text));
    return true;
  };
  bool whole = true;
  for (std::size_t i = 0; i < rows_.size() && whole; ++i) {
    if (!resolved_[i].id) continue;
    const edit::PreviewValue v = preview_->read(*resolved_[i].id, rows_[i], a, max_length, 0, document_->listing().guids());
    whole = line(qs(v.name), v.value);
    // A structure to its first-level members.
    for (const edit::PreviewValue& m : v.members) whole = whole && line(QStringLiteral("    .") + qs(m.name), m.value);
  }
  if (!whole) out.rows.push_back({QStringLiteral("…"), {}});
  if (store_.get(keys::value_preview_hover_code) && !document_->listing().defined_unit(a)) {
    const int lines = static_cast<int>(store_.get(keys::value_preview_code_lines));
    listing::ListingModel& m = document_->listing();
    std::vector<std::optional<listing::ListingModel::IsaMode>> modes;
    const auto known = m.isa_modes();
    for (const listing::ListingModel::IsaMode& mode : known) modes.emplace_back(mode);
    if (modes.empty()) modes.emplace_back(std::nullopt);
    if (lines <= 0) modes.clear();
    for (const auto& mode : modes) {
      out.rows.push_back({tr("As code"), mode ? CardLine{card_words(qs(mode->name), "ui.secondary_text")} : CardLine{}});
      const auto asked = mode ? std::optional(std::pair{mode->field, mode->value}) : std::nullopt;
      const std::vector<listing::ListingModel::DecodedLine> decoded = m.decode_preview(a, lines, asked);
      for (const listing::ListingModel::DecodedLine& l : decoded) out.rows.push_back({qs(program::ghidra_address_string(l.address)), {card_code(qs(l.text))}});
    }
  }
  if (out.rows.empty()) return std::nullopt;
  return out;
}

// --- actions ------------------------------------------------------------------------------------

int ValuePreviewPanel::selected_row() const {
  QModelIndex i = view_->currentIndex();
  if (!i.isValid()) {
    const QModelIndexList rows = view_->selectionModel()->selectedRows();
    if (rows.isEmpty()) return -1;
    i = rows.front();
  }
  while (i.parent().isValid()) i = i.parent();
  const QVariant row = model_->index(i.row(), 0).data(kRowRole);
  return row.isValid() ? row.toInt() : -1;
}

std::vector<int> ValuePreviewPanel::selected_rows() const {
  std::set<int> out;
  for (QModelIndex i : view_->selectionModel()->selectedRows()) {
    while (i.parent().isValid()) i = i.parent();
    const QVariant row = model_->index(i.row(), 0).data(kRowRole);
    if (row.isValid()) out.insert(row.toInt());
  }
  return {out.begin(), out.end()};
}

void ValuePreviewPanel::add_row(const edit::PreviewRow& row) {
  // Listed again if it's there already, so that its settings may differ.
  rows_.push_back(row);
  save_rows();
  stale_ = true;
  if (isVisible()) {
    rebuild();
    if (const auto& r = resolved_.back().id; !r) Q_EMIT message(qs(r.error().message));
  }
}

void ValuePreviewPanel::add_chosen() {
  // DataTypeSelectionDialog: a manager (the built-ins, the program, an open archive) and a type
  // as DataTypeParser takes it.
  struct Manager {
    QString name;
    std::string from;
    const program::DataTypeManager* types = nullptr;
  };
  std::vector<Manager> managers{{tr("Built-in types"), "builtin", nullptr}};
  if (document_ != nullptr && document_->loaded()) managers.push_back({document_->name(), "program", &document_->listing().types()});
  for (ArchiveDocument* a : archives_.archives()) managers.push_back({a->name(), "archive:" + a->name().toStdString(), &a->types()});
  // A quick pick of every type there is to preview, its name first and where it's from after;
  // a declaration typed (char[16], int *) is offered as a row of its own, read against the
  // program (or the built-ins with none).
  struct Choice {
    std::size_t manager = 0;
    std::string type;
  };
  std::vector<Choice> choices;
  Pick k;
  k.title = tr("Add which type to the preview?");
  k.placeholder = tr("A type: dword, /geo/point, char[16], int *");
  k.what = tr("type(s)");
  k.icon = "shapes";
  k.code = true;
  if (const compat::Profile* profile = archives_.profile()) {
    for (const compat::BuiltinType& b : profile->builtins) {
      const QString name = QString::fromUtf8(b.name.data(), static_cast<qsizetype>(b.name.size()));
      choices.push_back({0, name.toStdString()});
      k.rows.push_back({name, tr("built-in"), {}});
    }
  }
  for (std::size_t m = 1; m < managers.size(); ++m) {
    const program::DataTypeManager& types = *managers[m].types;
    for (const program::DataTypeRecord* t : types.listed()) {
      const std::string path = types.path(t->id);
      const int length = types.length(t->id);
      choices.push_back({m, path});
      k.rows.push_back({qs(t->name), managers[m].name + QStringLiteral(" · ") + qs(path), length > 0 ? tr("%n byte(s)", nullptr, length) : QString()});
    }
  }
  const std::size_t typed_in = managers.size() > 1 && managers[1].from == "program" ? 1 : 0;
  QString typed_text;
  k.offer = [&](const QString& typed) {
    typed_text = typed;
    const bool declared = typed.contains(QLatin1Char('[')) || typed.contains(QLatin1Char('*'));
    const bool listed = std::ranges::any_of(k.rows, [&](const PickRow& r) { return r.title.contains(typed, Qt::CaseInsensitive) || r.quiet.contains(typed, Qt::CaseInsensitive); });
    if (typed.isEmpty() || (!declared && listed)) return PickRow{};
    return PickRow{tr("Add %1").arg(typed), tr("as typed, read against %1").arg(managers[typed_in].name), {}};
  };
  const std::optional<int> chosen = ui::pick(this, k);
  if (!chosen) return;
  edit::PreviewRow row;
  if (static_cast<std::size_t>(*chosen) == choices.size()) {
    row.from = managers[typed_in].from;
    row.type = typed_text.trimmed().toStdString();
  } else {
    const Choice& c = choices[static_cast<std::size_t>(*chosen)];
    row.from = managers[c.manager].from;
    row.type = c.type;
  }
  add_row(row);
}

void ValuePreviewPanel::delete_selected() {
  const std::vector<int> rows = selected_rows();
  if (rows.empty()) return;
  for (auto it = rows.rbegin(); it != rows.rend(); ++it) {
    if (*it >= 0 && *it < static_cast<int>(rows_.size())) rows_.erase(rows_.begin() + *it);
  }
  save_rows();
  stale_ = true;
  rebuild();
  // DataTypePreviewPlugin.delete: the row where the first was, else the last, selected.
  if (model_->rowCount() > 0) {
    const int at = std::min(rows.front(), model_->rowCount() - 1);
    view_->setCurrentIndex(model_->index(at, 0));
  }
}

void ValuePreviewPanel::move_row(int from, int to) {
  if (from < 0 || from >= static_cast<int>(rows_.size())) return;
  to = std::clamp(to, 0, static_cast<int>(rows_.size()));
  edit::PreviewRow row = rows_[static_cast<std::size_t>(from)];
  rows_.erase(rows_.begin() + from);
  if (to > from) --to;
  rows_.insert(rows_.begin() + to, std::move(row));
  save_rows();
  stale_ = true;
  rebuild();
  view_->setCurrentIndex(model_->index(to, 0));
}

void ValuePreviewPanel::set_pinned(bool pinned) {
  pinned_ = pinned && address_.has_value();
  if (pin_ != nullptr && pin_->isChecked() != pinned_) pin_->setChecked(pinned_);
  if (!pinned_) {
    address_ = cursor_byte();
    if (isVisible()) refresh_values();
  }
  update_title();
}

void ValuePreviewPanel::copy_selected() {
  // Each selected row's name and value, tab-separated, in the tree's order.
  QStringList lines;
  QModelIndexList rows = view_->selectionModel()->selectedRows();
  std::ranges::sort(rows, [](const QModelIndex& a, const QModelIndex& b) {
    // Depth first, as shown.
    std::vector<int> pa, pb;
    for (QModelIndex i = a; i.isValid(); i = i.parent()) pa.insert(pa.begin(), i.row());
    for (QModelIndex i = b; i.isValid(); i = i.parent()) pb.insert(pb.begin(), i.row());
    return pa < pb;
  });
  for (const QModelIndex& i : rows) {
    lines << i.siblingAtColumn(Name).data().toString() + QLatin1Char('\t') + i.siblingAtColumn(Preview).data().toString();
  }
  if (lines.isEmpty()) return;
  QApplication::clipboard()->setText(lines.join(QLatin1Char('\n')));
}

void ValuePreviewPanel::edit_settings() {
  // The row's data settings, as Data Settings shows an instance's.
  const int row = selected_row();
  if (row < 0 || preview_ == nullptr || !resolved_[static_cast<std::size_t>(row)].id) return;
  const std::int64_t type = *resolved_[static_cast<std::size_t>(row)].id;
  const program::DataTypeManager& types = preview_->types();
  const auto definitions = program::instance_settings_definitions(types, type);
  if (definitions.empty()) return Q_EMIT message(tr("%1 has no settings").arg(qs(types.display_name(type))));
  auto defaults = preview_->defaults();
  if (!defaults) return Q_EMIT message(qs(defaults.error().message));
  program::DataSettings settings = **defaults;
  const program::Address at = address_.value_or(program::Address{});
  for (const auto& [key, value] : rows_[static_cast<std::size_t>(row)].settings) {
    program::DataSettings::Value v;
    if (const auto* n = std::get_if<std::int64_t>(&value)) {
      v.number = *n;
    } else {
      v.text = std::get<std::string>(value);
    }
    settings.set_instance(at, key, std::move(v));
  }
  auto shown = SettingsDialog::rows_for(types, settings, definitions, program::DataSettings::Level::Instance, at, 0, type);
  SettingsDialog dialog(tr("Preview settings of %1").arg(qs(preview_->row_name(type, rows_[static_cast<std::size_t>(row)]))), std::move(shown), this);
  dialog.setObjectName(QStringLiteral("preview_settings_dialog"));
  if (run_dialog(dialog) != QDialog::Accepted) return;
  edit::PreviewRow& r = rows_[static_cast<std::size_t>(row)];
  for (const SettingsDialog::Edit& e : dialog.edits()) {
    if (e.value) {
      r.settings[e.key] = *e.value;
    } else {
      r.settings.erase(e.key);
    }
  }
  save_rows();
  rebuild();
}

void ValuePreviewPanel::apply_here() {
  // The row's type created at the address (Create Data), its settings on the new data: a step.
  const int row = selected_row();
  if (row < 0 || !address_ || document_ == nullptr || !document_->loaded()) return;
  if (const QString why = document_->read_only_reason(); !why.isEmpty()) return Q_EMIT message(why);
  const edit::PreviewRow r = rows_[static_cast<std::size_t>(row)];
  const program::DataTypeManager* source = r.from.starts_with("archive:") ? source_of(r) : nullptr;
  if (r.from.starts_with("archive:") && source == nullptr) return Q_EMIT message(tr("The archive %1 isn't open").arg(qs(r.from.substr(8))));
  const program::Address a = *address_;
  auto done = document_->edit(tr("Create Data"), [&](edit::Editor& ed) -> Result<void> {
    std::map<std::int64_t, edit::DataTypePtr> made;
    if (source != nullptr) {
      // An archive's type, cloned in as a drop clones it (dt.clone(program dtm)).
      ed.set_type_fallback([&](std::string_view wanted) -> Result<std::optional<std::int64_t>> {
        const program::DataTypeRecord* found = wanted.starts_with("/") ? source->listed_named(wanted) : nullptr;
        if (found == nullptr) return std::optional<std::int64_t>{};
        auto t = edit::archive_type(*source, found->id, made);
        if (!t) return std::unexpected(t.error());
        auto resolved = ed.resolve(edit::cloned_type(*t), edit::ConflictHandler::Default);
        if (!resolved) return std::unexpected(resolved.error());
        return std::optional<std::int64_t>{*resolved};
      });
    }
    // A built-in by its name whatever the program has of that name.
    Result<edit::TypeSpec> spec = r.from == "builtin" && r.type.find_first_of("*[") == std::string::npos ? ed.builtin_type(r.type) : ed.parse_type(r.type);
    ed.set_type_fallback({});
    edit::release_archive_types(made);
    if (!spec) return std::unexpected(spec.error());
    if (auto c = ed.create_data(a, *spec, document_->listing(), true); !c) return c;
    for (const auto& [key, value] : r.settings) {
      if (auto s = ed.set_data_setting_value(a, key, value); !s) return s;
    }
    return {};
  });
  if (!done) Q_EMIT message(qs(done.error().message));
}

void ValuePreviewPanel::activate(const QModelIndex& index) {
  // An As code group's: Disassemble here, or a decoded line's address.
  if (index.isValid() && index.siblingAtColumn(Name).data(kCodeRole).isValid()) {
    const QString mode = index.siblingAtColumn(Name).data(kCodeRole).toString();
    if (mode.isEmpty()) return disassemble_here(std::nullopt);
    const qsizetype eq = mode.indexOf(QLatin1Char('='));
    return disassemble_here(std::pair{mode.left(eq).toStdString(), mode.mid(eq + 1).toULongLong()});
  }
  if (index.isValid() && index.parent().isValid() && index.parent().siblingAtColumn(Name).data(kCodeGroupRole).toBool()) {
    if (document_ != nullptr) {
      if (auto a = document_->listing().find(index.siblingAtColumn(Name).data().toString().toStdString())) Q_EMIT go_to_requested(*a);
    }
    return;
  }
  // DTPPMouseListener: a double-click goes to the value (GoToService.goToQuery); a pointer's to
  // where it points.
  if (!index.isValid() || document_ == nullptr || !address_ || preview_ == nullptr) return;
  std::vector<int> path;
  for (QModelIndex i = index.siblingAtColumn(Name); i.isValid(); i = i.parent()) path.insert(path.begin(), i.row());
  const QVariant row = model_->index(path.front(), 0).data(kRowRole);
  if (!row.isValid() || !resolved_[static_cast<std::size_t>(row.toInt())].id) return;
  const edit::PreviewValue top = preview_->read(*resolved_[static_cast<std::size_t>(row.toInt())].id, rows_[static_cast<std::size_t>(row.toInt())], *address_,
                                               static_cast<int>(store_.get(keys::value_preview_max_length)),
                                               static_cast<int>(store_.get(keys::value_preview_array_elements)), document_->listing().guids());
  const edit::PreviewValue* v = &top;
  for (std::size_t i = 1; i < path.size() && v != nullptr; ++i) {
    v = path[i] < static_cast<int>(v->members.size()) ? &v->members[static_cast<std::size_t>(path[i])] : nullptr;
  }
  if (v == nullptr) return;
  if (v->target) return Q_EMIT go_to_requested(*v->target);
  const listing::ListingModel& model = document_->listing();
  std::string text = v->value;
  if (auto found = model.find(text)) return Q_EMIT go_to_requested(*found);
  // A number shown as hex ("401000h"), as an address.
  if (text.size() > 1 && text.back() == 'h') {
    if (auto found = model.find("0x" + text.substr(0, text.size() - 1))) return Q_EMIT go_to_requested(*found);
  }
  Q_EMIT message(tr("Nothing to go to for %1").arg(qs(text)));
}

void ValuePreviewPanel::add_commands(CommandRegistry& commands) {
  const QString category = tr("Data Type Preview");
  commands.add(QStringLiteral("data_type_preview.add"), tr("Add Data Type to Preview…"), category, [this] { add_chosen(); }, "plus", view_);
  commands.add(QStringLiteral("data_type_preview.delete"), tr("Delete from Preview"), category, [this] { delete_selected(); }, "trash", view_);
  commands.add(QStringLiteral("data_type_preview.apply_here"), tr("Apply Preview Type Here"), category, [this] { apply_here(); }, "stamp", view_);
  commands.add(QStringLiteral("data_type_preview.pin"), tr("Pin Preview Address"), category, [this] {
    set_pinned(!pinned_);
    if (!isVisible()) notify(window(), pinned_ ? tr("The preview stays where it is") : tr("The preview follows the cursor"));
  }, "pin", view_);
  commands.add(QStringLiteral("data_type_preview.copy"), tr("Copy Preview Values"), category, [this] { copy_selected(); }, "copy", view_);
  commands.add(QStringLiteral("data_type_preview.settings"), tr("Preview Row Settings…"), category, [this] { edit_settings(); }, "sliders-horizontal", view_);
  // What each needs of the rows, said where it can't run.
  commands.set_needs({"data_type_preview.delete", "data_type_preview.apply_here", "data_type_preview.copy", "data_type_preview.settings"}, tr("choose a type in the preview"),
                     [this] { return !selected_rows().empty(); });
  commands.set_needs({"data_type_preview.pin"}, tr("put the cursor on an address first"), [this] { return pinned_ || address_.has_value() || cursor_byte().has_value(); });
}

}  // namespace geryon::ui
