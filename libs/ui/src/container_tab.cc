#include "geryon/ui/container_tab.hh"

#include <QApplication>
#include <QBuffer>
#include <QClipboard>
#include <QFileDialog>
#include <QHBoxLayout>
#include <QImageReader>
#include <QItemSelectionModel>
#include <QLabel>
#include <QLineEdit>
#include <QPlainTextEdit>
#include <QSplitter>
#include <QTimer>
#include <QSignalBlocker>
#include <QToolButton>
#include <QTreeView>
#include <QTreeWidget>
#include <QVBoxLayout>
#include <algorithm>
#include <fstream>
#include <functional>

#include "geryon/base/hash.hh"
#include "geryon/db/database.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui/fonts.hh"
#include "geryon/ui/icons.hh"
#include "geryon/ui/messages.hh"
#include "geryon/ui/table_panel.hh"
#include "geryon/ui_core/ui_settings.hh"
#include "geryon/ui_core/design.hh"
#include "geryon/ui/shell_style.hh"
#include "folding_row.hh"

namespace geryon::ui {

namespace {

namespace fs = std::filesystem;

/// The containers a file can be, by its kind.
bool container_kind(const QString& kind) {
  static const QStringList kinds = {"zip", "tar", "cpio", "7zip", "gzip", "bzip2", "xz", "zstd", "ar"};
  return kinds.contains(kind);
}

std::vector<std::string> parts_of(const QString& path) {
  std::vector<std::string> out;
  for (const QString& p : path.split(QLatin1Char('/'), Qt::SkipEmptyParts)) out.push_back(p.toStdString());
  return out;
}

QString mode_text(std::uint32_t mode) { return mode == 0 ? QString() : QStringLiteral("%1").arg(mode & 07777, 4, 8, QLatin1Char('0')); }

QString size_text(quint64 size) { return QLocale().toString(size); }

/// What an FSRL is matched by against a program's: without the file's own MD5, and the
/// outermost file by its MD5 alone, so that a container moved since its files were imported
/// still finds them.
std::string origin_key(std::string fsrl) {
  const std::size_t last_bar = fsrl.rfind('|');
  if (const std::size_t md5 = fsrl.rfind("?MD5="); md5 != std::string::npos && (last_bar == std::string::npos || md5 > last_bar)) fsrl.erase(md5);
  const std::size_t first_bar = fsrl.find('|');
  if (const std::size_t md5 = fsrl.find("?MD5="); md5 != std::string::npos && (first_bar == std::string::npos || md5 < first_bar)) fsrl.erase(0, md5);
  return fsrl;
}

/// The kinds the preview can show as a picture.
bool picture_kind(const QString& kind) {
  static const QStringList kinds = {"png", "jpeg", "gif", "bmp"};
  return kinds.contains(kind);
}

/// The largest picture the preview decodes, in pixels: one bigger is told, not shown.
constexpr qint64 kMaxPicturePixels = 64LL << 20;

/// Bytes as text when they read as text, else a hex dump of the first of them.
QString shown(std::span<const std::byte> bytes, const QString& kind) {
  if (kind == QStringLiteral("text")) {
    const auto n = std::min<std::size_t>(bytes.size(), 64 * 1024);
    return QString::fromUtf8(reinterpret_cast<const char*>(bytes.data()), static_cast<qsizetype>(n));
  }
  QString out;
  const std::size_t n = std::min<std::size_t>(bytes.size(), 2048);
  for (std::size_t at = 0; at < n; at += 16) {
    QString hex, ascii;
    for (std::size_t i = at; i < at + 16; ++i) {
      if (i < n) {
        const auto b = static_cast<unsigned char>(bytes[i]);
        hex += QStringLiteral("%1 ").arg(b, 2, 16, QLatin1Char('0'));
        ascii += b >= 0x20 && b < 0x7f ? QChar(b) : QLatin1Char('.');
      } else {
        hex += QStringLiteral("   ");
      }
    }
    out += QStringLiteral("%1  %2 %3\n").arg(at, 8, 16, QLatin1Char('0')).arg(hex, ascii);
  }
  return out;
}

}  // namespace

ContainerTab::ContainerTab(settings::Store& store, QString where, QString path, QWidget* parent)
    : EditorTab(parent), store_(store), where_(std::move(where)) {
  auto* layout = new QVBoxLayout(this);
  layout->setContentsMargins(space(Space::XS), space(Space::XS), space(Space::XS), space(Space::XS));
  bar_ = new FoldingRow(this);
  std::vector<QToolButton*> buttons;
  const auto button = [&](std::string_view glyph, const QString& text, std::function<void()> act) {
    auto* b = new QToolButton(bar_);
    b->setText(text);
    b->setIcon(icon(glyph));
    b->setToolButtonStyle(Qt::ToolButtonTextBesideIcon);
    b->setAutoRaise(true);
    connect(b, &QToolButton::clicked, this, std::move(act));
    buttons.push_back(b);
    return b;
  };
  QToolButton* up = button("arrow-up", tr("Up"), [this] { this->up(); });
  up->setToolTip(tr("The folder above, or the container this one is in"));
  bar_->add(up);
  import_ = button("import", tr("Import files…"), [this] {
    const QStringList fsrls = selected_fsrls();
    if (!fsrls.isEmpty()) Q_EMIT import_requested(fsrls);
  });
  copy_ = button("copy", tr("Copy FSRL"), [this] { QApplication::clipboard()->setText(selected_fsrls().join(QLatin1Char('\n'))); });
  QToolButton* extract = button("download", tr("Extract…"), [this] { extract_chosen(); });
  extract->setToolTip(tr("Write the files selected (else the folder's), folders with what's in them, into a folder you choose"));
  QToolButton* again = button("refresh-cw", tr("Refresh"), [this] { refresh(); });
  again->setToolTip(tr("Read the file again and show this folder as it is now"));
  for (QToolButton* b : {import_, copy_, extract, again}) bar_->add_right(b);
  bar_->add_step([buttons](bool given_up) {
    for (QToolButton* b : buttons) b->setToolButtonStyle(given_up ? Qt::ToolButtonIconOnly : Qt::ToolButtonTextBesideIcon);
  });
  layout->addWidget(bar_);
  auto* split = new QSplitter(Qt::Horizontal, this);
  // The folders of the container the folder is in.
  tree_ = new QTreeWidget(split);
  tree_->setHeaderHidden(true);
  connect(tree_, &QTreeWidget::currentItemChanged, this, [this](QTreeWidgetItem* now, QTreeWidgetItem*) {
    if (now == nullptr) return;
    const QString at = now->data(0, Qt::UserRole).toString();
    if (at != path_) open_path(at);
  });
  table_ = new TablePanel(store_, "container", tr("Nothing here"), split);
  // The preview: the password an encrypted file wants, a picture, the file's details and bytes.
  auto* side = new QWidget(split);
  auto* side_layout = new QVBoxLayout(side);
  side_layout->setContentsMargins(0, 0, 0, 0);
  password_row_ = new QWidget(side);
  auto* password_layout = new QHBoxLayout(password_row_);
  password_layout->setContentsMargins(0, 0, 0, 0);
  password_label_ = new QLabel(password_row_);
  password_ = new QLineEdit(password_row_);
  password_->setEchoMode(QLineEdit::Password);
  password_->setPlaceholderText(tr("Password"));
  password_->setToolTip(tr("Kept for this session only, and tried on every encrypted file (Clear Cached Passwords forgets them)"));
  auto* unlock_button = new QToolButton(password_row_);
  unlock_button->setText(tr("Unlock"));
  const auto try_password = [this] {
    const QString given = password_->text();
    password_->clear();
    if (!given.isEmpty() && !unlock(given)) password_label_->setText(tr("That password doesn't open it either"));
  };
  connect(unlock_button, &QToolButton::clicked, this, try_password);
  connect(password_, &QLineEdit::returnPressed, this, try_password);
  password_layout->addWidget(password_label_);
  password_layout->addWidget(password_, 1);
  password_layout->addWidget(unlock_button);
  password_row_->hide();
  picture_ = new QLabel(side);
  picture_->setAlignment(Qt::AlignCenter);
  picture_->hide();
  preview_ = new QPlainTextEdit(side);
  preview_->setReadOnly(true);
  preview_->setFont(code_font(store_));
  preview_->setLineWrapMode(QPlainTextEdit::NoWrap);
  side_layout->addWidget(password_row_);
  side_layout->addWidget(picture_);
  side_layout->addWidget(preview_, 1);
  no_choice_ = new EmptyState(side);
  no_choice_->set_empty(EmptyPicture::Code, tr("Choose a file to see what's in it"));
  side_layout->addWidget(no_choice_, 1);
  split->addWidget(tree_);
  split->addWidget(table_);
  split->addWidget(side);
  split->setStretchFactor(0, 1);
  split->setStretchFactor(1, 3);
  split->setStretchFactor(2, 2);
  layout->addWidget(split, 1);
  status_ = new QLabel(this);
  status_->setWordWrap(true);
  status_->hide();
  layout->addWidget(status_);
  kinds_timer_ = new QTimer(this);
  kinds_timer_->setInterval(100);
  connect(kinds_timer_, &QTimer::timeout, this, &ContainerTab::take_kinds);
  origins_timer_ = new QTimer(this);
  origins_timer_->setInterval(100);
  connect(origins_timer_, &QTimer::timeout, this, &ContainerTab::take_origins);
  connect(table_->view(), &QTreeView::activated, this, [this](const QModelIndex&) {  // a double click, or Enter
    const std::vector<int> rows = table_->selected_rows();
    if (rows.size() == 1) enter(rows.front());
  });

  show_nothing();
  if (open_base() && !open_path(path) && chain_root_ != nullptr) {
    // The folder it was in is gone: the container itself, saying so.
    const QString why = status();
    open_path({});
    say(why);
  }
  if (!opened()) table_->set_empty({status(), {}, {}}, {status(), {}, {}}, EmptyPicture::Tree);
}

void ContainerTab::say(const QString& text) {
  status_->setText(text);
  status_->setVisible(!text.isEmpty());
}

void ContainerTab::show_nothing() {
  preview_->clear();
  preview_->hide();
  picture_->hide();
  password_row_->hide();
  no_choice_->show();
  update_buttons();
}

void ContainerTab::update_buttons() {
  const bool chosen = !table_->selected_rows().empty();
  import_->setEnabled(chosen);
  import_->setToolTip(chosen ? tr("Import the files selected (a container's files with it) through the import dialog") : tr("Choose the files to import first"));
  copy_->setEnabled(chosen);
  copy_->setToolTip(chosen ? tr("Copy the selected files' FSRLs: where each is, as Ghidra names it") : tr("Choose the files whose FSRLs to copy first"));
}

ContainerTab::~ContainerTab() {
  stop_kinds();
  stop_origins();
}

bool ContainerTab::open_base() {
  // The file the tab is of: on disk, or found by its FSRL.
  base_.reset();
  if (where_.startsWith(QStringLiteral("file://"))) {
    auto located = loaders::locate_fsrl(where_.toStdString());
    if (located && located->file) {
      base_ = std::move(*located->file);
    } else {
      say(located ? tr("%1 is a folder, not a file").arg(where_) : QString::fromStdString(located.error().message));
    }
  } else {
    auto opened = loaders::ByteProvider::open(where_.toStdString());
    if (opened) {
      base_ = std::move(*opened);
    } else {
      say(QString::fromStdString(opened.error().message));
    }
  }
  return base_.has_value();
}

void ContainerTab::refresh() {
  stop_kinds();
  const QString was = path_;
  // Everything mounted is let go: the rows point into it.
  rows_.clear();
  show_rows();
  show_nothing();
  folder_ = nullptr;
  tree_for_ = nullptr;
  container_.reset();
  chain_root_.reset();
  nested_.clear();
  nested_paths_.clear();
  kinds_.clear();
  if (!open_base()) return;
  // The folder where it was, else the nearest one above it still there.
  for (QString at = was;; at = at.section(QLatin1Char('/'), 0, -2)) {
    if (open_path(at)) return;
    if (at.isEmpty() || chain_root_ == nullptr) return;
  }
}

QString ContainerTab::title() const {
  const QString file = QString::fromStdString(fs::path(where_.section(QLatin1Char('|'), 0, 0).section(QLatin1Char('?'), 0, 0).toStdString()).filename().string());
  const QString inner = path_.section(QLatin1Char('/'), -1, -1, QString::SectionSkipEmpty);
  return inner.isEmpty() ? file : file + QStringLiteral(" ▸ ") + inner;
}

QString ContainerTab::tip() const { return container_ != nullptr && folder_ != nullptr ? QString::fromStdString(container_->fsrl(*folder_)) : where_; }

QJsonObject ContainerTab::save() const { return {{"kind", "container"}, {"where", where_}, {"path", path_}}; }

bool ContainerTab::open_path(const QString& path) {
  if (!base_) return false;
  stop_kinds();
  // The containers the path walks into are opened once: a folder in one already open is looked
  // up there.
  const std::vector<std::string> parts = parts_of(path);
  struct Level {
    std::size_t depth;  ///< parts consumed to reach its root
    std::shared_ptr<const loaders::Container> container;
  };
  std::vector<Level> chain;
  // The outermost container, mounted once per tab.
  if (container_ == nullptr || !chain_root_) {
    try {
      auto outer = loaders::open_container(*base_);
      if (!outer) {
        plain_file_ = true;
        say(tr("%1 isn't a container").arg(QString::fromStdString(base_->name())));
        return false;
      }
      chain_root_ = std::make_shared<const loaders::Container>(std::move(*outer));
    } catch (const loaders::IoError& e) {
      say(QString::fromStdString(e.what()));
      return false;
    }
  }
  chain.push_back({0, chain_root_});
  for (const auto& [depth, c] : nested_) {
    if (depth <= parts.size() && std::equal(nested_paths_.at(depth).begin(), nested_paths_.at(depth).end(), parts.begin())) chain.push_back({depth, c});
  }
  std::ranges::sort(chain, {}, &Level::depth);
  const Level& start = chain.back();
  std::shared_ptr<const loaders::Container> at_container = start.container;
  const loaders::Container::Entry* at = &at_container->root();
  std::size_t root_depth = start.depth;  // the parts that reach the folder's container's root
  for (std::size_t k = start.depth; k < parts.size(); ++k) {
    const loaders::Container::Entry* next = nullptr;
    for (const std::size_t i : at->listing) {
      if (at_container->entry(i).name == parts[k]) next = &at_container->entry(i);
    }
    if (next == nullptr) {
      say(tr("%1 isn't there").arg(QString::fromStdString(parts[k])));
      return false;
    }
    if (next->directory) {
      at = next;
      continue;
    }
    // A file the path goes into: the container it is, opened in place and kept.
    try {
      auto nested = loaders::open_container(at_container->open(*next));
      if (!nested) {
        say(tr("%1 isn't a container").arg(QString::fromStdString(next->name)));
        return false;
      }
      at_container = std::make_shared<const loaders::Container>(std::move(*nested));
      nested_[k + 1] = at_container;
      nested_paths_[k + 1] = std::vector<std::string>(parts.begin(), parts.begin() + static_cast<std::ptrdiff_t>(k + 1));
      at = &at_container->root();
      root_depth = k + 1;
    } catch (const loaders::IoError& e) {
      say(QString::fromStdString(e.what()));
      return false;
    }
  }
  container_ = at_container;
  folder_ = at;
  QString normal;
  container_prefix_.clear();
  for (std::size_t k = 0; k < parts.size(); ++k) {
    normal += QLatin1Char('/') + QString::fromStdString(parts[k]);
    if (k + 1 == root_depth) container_prefix_ = normal;
  }
  path_ = normal;
  rows_.clear();
  for (const std::size_t i : folder_->listing) {
    const loaders::Container::Entry& e = container_->entry(i);
    Row r;
    r.name = QString::fromStdString(e.name);
    r.path = path_ + QLatin1Char('/') + r.name;
    r.directory = e.directory;
    r.size = e.length;
    r.size_known = e.size_known;
    r.mode = mode_text(e.mode);
    r.link = QString::fromStdString(e.link);
    r.encrypted = e.encrypted;
    r.special = e.special;
    r.fsrl = QString::fromStdString(container_->fsrl(e));
    if (const auto o = origins_.find(origin_key(r.fsrl.toStdString())); !r.directory && o != origins_.end()) r.in_project = o->second;
    r.entry = i;
    if (r.directory) r.kind = tr("folder");
    rows_.push_back(std::move(r));
  }
  std::ranges::stable_partition(rows_, [](const Row& r) { return r.directory; });
  const std::string key = container_->root_fsrl();
  if (const auto known = kinds_.find(key); known != kinds_.end()) {
    for (Row& r : rows_) {
      if (!r.directory && r.entry < known->second.size()) r.kind = known->second[r.entry];
    }
    kinds_done_ = true;
  } else {
    start_kinds();
  }
  show_rows();
  update_crumbs();
  update_tree();
  say({});  // how many there are is told under the table
  show_nothing();
  Q_EMIT title_changed();
  return true;
}

void ContainerTab::up() {
  if (path_.isEmpty()) return;
  open_path(path_.section(QLatin1Char('/'), 0, -2));
}

void ContainerTab::enter(int row) {
  if (row < 0 || row >= static_cast<int>(rows_.size())) return;
  const Row& r = rows_[static_cast<std::size_t>(row)];
  if (r.directory || container_kind(r.kind)) open_path(r.path);
}

void ContainerTab::show_rows() {
  TableRows t;
  t.count = static_cast<int>(rows_.size());
  const auto row = [this](int i) -> const Row& { return rows_[static_cast<std::size_t>(i)]; };
  t.columns.emplace_back("name", tr("Name"), [row](int i) { return row(i).name + (row(i).link.isEmpty() ? QString() : QStringLiteral(" → ") + row(i).link); });
  t.columns.back().mark = [row](int i) { return icon(row(i).directory ? "folder" : container_kind(row(i).kind) ? "archive" : "file"); };
  t.columns.emplace_back("kind", tr("Kind"), [row](int i) { return row(i).encrypted ? row(i).kind + tr(" (encrypted)") : row(i).kind; });
  t.columns.emplace_back(
      "size", tr("Size"), [row](int i) { return row(i).directory ? QString() : row(i).size_known ? size_text(row(i).size) : QStringLiteral("?"); },
      [row](int a, int b) { return row(a).size < row(b).size; }, true);
  t.columns.emplace_back("mode", tr("Mode"), [row](int i) { return row(i).mode; }, std::function<bool(int, int)>{}, false, true);
  t.columns.emplace_back("project", tr("In Project"), [row](int i) { return row(i).in_project; });
  t.columns.emplace_back("fsrl", tr("FSRL"), [row](int i) { return row(i).fsrl; }, std::function<bool(int, int)>{}, false, true);
  t.stretch = "name";
  t.noun = tr("items");
  t.noun_one = tr("item");
  t.address = [](int) -> std::optional<program::Address> { return std::nullopt; };
  t.activate = [this](int i) { enter(i); };
  table_->set_rows(std::move(t));
  // The preview follows what's selected, the view's selection model being the rows' own. (On a click
  // the current row moves first, with the one before it still selected.)
  disconnect(preview_follows_);
  preview_follows_ = connect(table_->view()->selectionModel(), &QItemSelectionModel::selectionChanged, this, [this] {
    const std::vector<int> rows = table_->selected_rows();
    if (rows.empty()) return show_nothing();
    update_buttons();
    show_preview(rows.front());
  });
}

void ContainerTab::show_preview(int index) {
  if (index < 0 || index >= static_cast<int>(rows_.size())) return;
  password_row_->hide();
  picture_->hide();
  picture_->clear();
  no_choice_->hide();
  preview_->show();
  const Row& r = rows_[static_cast<std::size_t>(index)];
  const loaders::Container::Entry& e = container_->entry(r.entry);
  QString text = r.path + QLatin1Char('\n');
  if (r.directory) {
    preview_->setPlainText(text + tr("A folder of %n item(s)", nullptr, static_cast<int>(e.listing.size())));
    return;
  }
  // Its kind, until the background pass tells it, from the bytes read here.
  QString kind = r.kind;
  const qsizetype kind_at = text.size();
  if (!r.mode.isEmpty()) text += tr("Mode: %1\n").arg(r.mode);
  if (!r.link.isEmpty()) text += tr("Links to: %1\n").arg(r.link);
  const auto put = [&] { preview_->setPlainText(text.insert(kind_at, tr("Kind: %1\n").arg(kind.isEmpty() ? tr("(working it out)") : kind))); };
  if (r.special) {
    text += tr("A device, a FIFO or a socket: it has no bytes.");
    put();
    return;
  }
  try {
    // Small enough, it's read whole (its SHA-256 shown); else its first bytes.
    const quint64 whole = static_cast<quint64>(std::max<std::int64_t>(store_.get(keys::container_preview_whole_mb), 0)) << 20;
    if (r.size_known && r.size <= whole) {
      const loaders::ByteProvider bytes = container_->open(e);
      if (kind.isEmpty()) kind = QString::fromLatin1(loaders::file_kind(bytes.bytes()));
      text += tr("Size: %1 bytes\nSHA-256: %2\nFSRL: %3\n\n")
                  .arg(size_text(bytes.length()), QString::fromStdString(sha256_hex(bytes.bytes())), QString::fromStdString(bytes.qualified_fsrl()));
      bool pictured = false;
      if (picture_kind(kind) && store_.get(keys::container_preview_images)) {
        // A picture, its size checked before it's decoded; one too big, or that won't decode, is told.
        QByteArray raw = QByteArray::fromRawData(reinterpret_cast<const char*>(bytes.bytes().data()), static_cast<qsizetype>(bytes.length()));
        QBuffer buffer(&raw);
        buffer.open(QIODevice::ReadOnly);
        QImageReader reader(&buffer);
        reader.setAutoTransform(true);
        const QSize size = reader.size();
        if (size.isValid() && static_cast<qint64>(size.width()) * size.height() > kMaxPicturePixels) {
          text += tr("A picture of %1 × %2: too big to show\n\n").arg(size.width()).arg(size.height());
        } else if (const QImage image = reader.read(); !image.isNull()) {
          const QSize box(std::max(preview_->width(), 320), 320);
          const QPixmap pixmap = QPixmap::fromImage(image);
          picture_->setPixmap(image.width() > box.width() || image.height() > box.height() ? pixmap.scaled(box, Qt::KeepAspectRatio, Qt::SmoothTransformation) : pixmap);
          picture_->show();
          text += tr("A picture of %1 × %2\n").arg(image.width()).arg(image.height());
          pictured = true;
        } else {
          text += tr("It doesn't read as a picture: %1\n\n").arg(reader.errorString());
        }
      }
      if (!pictured) text += shown(bytes.bytes(), kind);
    } else {
      const std::vector<std::byte> first = container_->peek(e, 2048);
      if (kind.isEmpty()) kind = QString::fromLatin1(loaders::file_kind(first));
      text += tr("Size: %1\nFSRL: %2\n\nIts first bytes:\n").arg(r.size_known ? size_text(r.size) : tr("not known until it's unpacked"), r.fsrl);
      text += shown(first, kind);
    }
  } catch (const loaders::IoError& err) {
    text += QStringLiteral("\n") + QString::fromStdString(err.what());
    // An encrypted file no password known opens: the row asking for one.
    if (r.encrypted) {
      password_label_->setText(tr("%1 is encrypted:").arg(r.name));
      password_row_->show();
    }
  }
  put();
}

bool ContainerTab::unlock(const QString& password) {
  if (password.isEmpty()) return !password_wanted();
  loaders::add_container_passwords({password.toStdString()});
  if (container_ == nullptr) return true;
  // The kinds of the files it opens are worked out again.
  stop_kinds();
  kinds_.clear();
  for (Row& r : rows_) {
    if (!r.directory) r.kind.clear();
  }
  table_->cells_changed("kind");
  table_->cells_changed("name");  // a container has its own icon
  start_kinds();
  const std::vector<int> rows = table_->selected_rows();
  if (rows.size() == 1) show_preview(rows.front());
  return !password_wanted();
}

bool ContainerTab::password_wanted() const { return !password_row_->isHidden(); }

bool ContainerTab::picture_shown() const { return !picture_->isHidden(); }

void ContainerTab::start_kinds() {
  kinds_done_ = false;
  kinds_stop_ = false;
  kinds_found_.reset();
  std::shared_ptr<const loaders::Container> c = container_;
  kinds_for_key_ = c->root_fsrl();
  kinds_thread_ = std::thread([this, c] {
    // Every file's kind by its first bytes, the container read once.
    const std::vector<std::vector<std::byte>> first = c->peek_all(512, &kinds_stop_);
    std::vector<QString> kinds(first.size());
    for (std::size_t i = 0; i < first.size(); ++i) {
      if (c->entry(i).directory) continue;
      kinds[i] = c->entry(i).special ? QStringLiteral("special") : QString::fromLatin1(loaders::file_kind(first[i]).data());
    }
    const std::lock_guard lock(kinds_lock_);
    kinds_found_ = std::move(kinds);
  });
  kinds_timer_->start();
}

void ContainerTab::stop_kinds() {
  kinds_stop_ = true;
  if (kinds_thread_.joinable()) kinds_thread_.join();
  kinds_timer_->stop();
}

void ContainerTab::take_kinds() {
  std::optional<std::vector<QString>> found;
  {
    const std::lock_guard lock(kinds_lock_);
    found.swap(kinds_found_);
  }
  if (!found) return;
  kinds_timer_->stop();
  if (kinds_thread_.joinable()) kinds_thread_.join();
  kinds_[kinds_for_key_] = *found;
  if (container_ == nullptr || container_->root_fsrl() != kinds_for_key_) return;
  for (Row& r : rows_) {
    if (!r.directory && r.entry < found->size()) r.kind = (*found)[r.entry];
  }
  kinds_done_ = true;
  table_->cells_changed("kind");
  table_->cells_changed("name");  // a container has its own icon
  const std::vector<int> rows = table_->selected_rows();
  if (rows.size() == 1) show_preview(rows.front());
}

void ContainerTab::update_tree() {
  if (container_ == nullptr) return;
  if (tree_for_ != container_.get()) {
    // Another container: its folders, under its own name.
    const QSignalBlocker quiet(tree_);
    tree_for_ = container_.get();
    tree_->clear();
    tree_items_.clear();
    const QString name = container_prefix_.isEmpty() ? QString::fromStdString(base_->name()) : container_prefix_.section(QLatin1Char('/'), -1);
    auto* root = new QTreeWidgetItem(tree_, {name});
    root->setIcon(0, icon("archive"));
    root->setData(0, Qt::UserRole, container_prefix_);
    tree_items_[container_prefix_] = root;
    std::function<void(const loaders::Container::Entry&, QTreeWidgetItem*)> add = [&](const loaders::Container::Entry& dir, QTreeWidgetItem* under) {
      for (const std::size_t i : dir.listing) {
        const loaders::Container::Entry& e = container_->entry(i);
        if (!e.directory) continue;
        auto* item = new QTreeWidgetItem(under, {QString::fromStdString(e.name)});
        item->setIcon(0, icon("folder"));
        const QString at = container_prefix_ + QString::fromStdString(e.path);
        item->setData(0, Qt::UserRole, at);
        tree_items_[at] = item;
        add(e, item);
      }
    };
    add(container_->root(), root);
    root->setExpanded(true);
  }
  if (const auto it = tree_items_.find(path_); it != tree_items_.end()) {
    const QSignalBlocker quiet(tree_);
    for (QTreeWidgetItem* up = it->second->parent(); up != nullptr; up = up->parent()) up->setExpanded(true);
    tree_->setCurrentItem(it->second);
  }
}

void ContainerTab::set_project_programs(std::vector<ProjectProgram> programs) {
  stop_origins();
  origins_stop_ = false;
  origins_done_ = false;
  {
    const std::lock_guard lock(origins_lock_);
    origins_found_.reset();
  }
  origins_thread_ = std::thread([this, programs = std::move(programs)] {
    // Each program's Program Information FSRL, as its options table keeps it.
    std::map<std::string, QString> found;
    for (const ProjectProgram& p : programs) {
      if (origins_stop_) break;
      auto opened = db::Database::open(p.item_dir);
      if (!opened) continue;
      const db::TableInfo* options = (*opened)->find_table("Property Table");
      if (options == nullptr) continue;
      std::string fsrl;
      (void)(*opened)->scan(*options, [&](const db::Record& r) {
        if (r.key.bytes == "Program Information.FSRL" && !r.values.empty()) fsrl = r.values.front().bytes;
        return true;
      });
      if (fsrl.find('|') != std::string::npos) found.emplace(origin_key(fsrl), p.path);
    }
    const std::lock_guard lock(origins_lock_);
    origins_found_ = std::move(found);
  });
  origins_timer_->start();
}

void ContainerTab::stop_origins() {
  origins_stop_ = true;
  if (origins_thread_.joinable()) origins_thread_.join();
  origins_timer_->stop();
}

void ContainerTab::take_origins() {
  std::optional<std::map<std::string, QString>> found;
  {
    const std::lock_guard lock(origins_lock_);
    found.swap(origins_found_);
  }
  if (!found) return;
  origins_timer_->stop();
  if (origins_thread_.joinable()) origins_thread_.join();
  origins_ = std::move(*found);
  origins_done_ = true;
  for (Row& r : rows_) {
    const auto o = origins_.find(origin_key(r.fsrl.toStdString()));
    r.in_project = !r.directory && o != origins_.end() ? o->second : QString();
  }
  table_->cells_changed("project");
}

void ContainerTab::update_crumbs() {
  for (QToolButton* b : crumbs_) delete b;
  crumbs_.clear();
  const QString file = QString::fromStdString(base_->name());
  const auto crumb = [this](const QString& text, const QString& path) {
    auto* b = new QToolButton(bar_);
    b->setText(b->fontMetrics().elidedText(text, Qt::ElideMiddle, 160));
    if (b->text() != text) b->setToolTip(text);
    b->setAutoRaise(true);
    // Later: it goes as the folder it names opens.
    connect(b, &QToolButton::clicked, this, [this, path] { open_path(path); }, Qt::QueuedConnection);
    bar_->add(b);
    crumbs_.push_back(b);
  };
  crumb(file, QString());
  QString at;
  for (const QString& part : path_.split(QLatin1Char('/'), Qt::SkipEmptyParts)) {
    at += QLatin1Char('/') + part;
    crumb(QStringLiteral("▸ ") + part, at);
  }
}

std::vector<int> ContainerTab::chosen_rows() const {
  std::vector<int> rows = table_->selected_rows();
  return rows;
}

QStringList ContainerTab::selected_fsrls() const {
  QStringList out;
  for (const int i : chosen_rows()) {
    const Row& r = rows_[static_cast<std::size_t>(i)];
    if (!r.directory && !r.special && r.link.isEmpty()) out << r.fsrl;
  }
  return out;
}

namespace {

/// Whether something is at `to` on disk, a link not followed.
bool there(const fs::path& to) {
  std::error_code ec;
  return fs::exists(fs::symlink_status(to, ec));
}

}  // namespace

std::vector<int> ContainerTab::rows_to_write() const {
  std::vector<int> rows = chosen_rows();
  if (rows.empty()) {
    for (int i = 0; i < static_cast<int>(rows_.size()); ++i) rows.push_back(i);
  }
  return rows;
}

std::vector<fs::path> ContainerTab::extract_clashes(const fs::path& into) const {
  std::vector<fs::path> out;
  if (container_ == nullptr) return out;
  std::function<void(const loaders::Container::Entry&, const fs::path&)> walk = [&](const loaders::Container::Entry& e, const fs::path& to) {
    if (e.directory) {
      for (const std::size_t i : e.listing) walk(container_->entry(i), to / container_->entry(i).name);
    } else if (!e.special && e.link.empty() && there(to)) {
      out.push_back(to);
    }
  };
  for (const int i : rows_to_write()) {
    const Row& r = rows_[static_cast<std::size_t>(i)];
    walk(container_->entry(r.entry), into / r.name.toStdString());
  }
  return out;
}

Result<int> ContainerTab::extract_selected(const fs::path& into) {
  if (container_ == nullptr) return fail(Errc::InvalidArgument, "nothing to extract");
  std::error_code ec;
  fs::create_directories(into, ec);
  if (ec) return fail(Errc::Io, "can't make " + into.string() + ": " + ec.message());
  int written = 0;
  std::string problems;
  std::function<void(const loaders::Container::Entry&, const fs::path&)> write = [&](const loaders::Container::Entry& e, const fs::path& to) {
    // A link on disk where a file or folder goes is never written through.
    if (fs::is_symlink(fs::symlink_status(to, ec))) {
      if (e.directory) {
        problems += to.string() + " is a link: nothing written into it\n";
        return;
      }
      if (!e.special && e.link.empty()) fs::remove(to, ec);
    }
    if (e.directory) {
      fs::create_directories(to, ec);
      if (ec) {
        problems += "can't make " + to.string() + ": " + ec.message() + "\n";
        return;
      }
      for (const std::size_t i : e.listing) write(container_->entry(i), to / container_->entry(i).name);
      return;
    }
    if (e.special || !e.link.empty()) return;  // devices, FIFOs and links aren't written
    try {
      const loaders::ByteProvider bytes = container_->open(e);
      std::ofstream f(to, std::ios::binary | std::ios::trunc);
      f.write(reinterpret_cast<const char*>(bytes.bytes().data()), static_cast<std::streamsize>(bytes.length()));
      f.close();
      if (!f) {
        problems += "can't write " + to.string() + "\n";
        return;
      }
      if (e.mode != 0) fs::permissions(to, static_cast<fs::perms>(e.mode & 0777), ec);
      ++written;
    } catch (const loaders::IoError& err) {
      problems += std::string(err.what()) + "\n";
    }
  };
  for (const int i : rows_to_write()) {
    const Row& r = rows_[static_cast<std::size_t>(i)];
    write(container_->entry(r.entry), into / r.name.toStdString());
  }
  // Any file not written is told, with how many were.
  if (!problems.empty()) return fail(Errc::Io, std::to_string(written) + " file(s) extracted; not these:\n" + problems);
  return written;
}

void ContainerTab::extract_chosen() {
  if (container_ == nullptr) return;
  const QString dir = QFileDialog::getExistingDirectory(this, tr("Extract To"));
  if (dir.isEmpty()) return;
  const fs::path into = dir.toStdString();
  if (const std::vector<fs::path> clashes = extract_clashes(into); !clashes.empty()) {
    QString listed;
    for (std::size_t i = 0; i < clashes.size() && i < 200; ++i) listed += QString::fromStdString(clashes[i].string()) + QLatin1Char('\n');
    if (clashes.size() > 200) listed += tr("and %n more", nullptr, static_cast<int>(clashes.size() - 200));
    const bool one = clashes.size() == 1;
    Ask a;
    a.kind = AskKind::Destructive;
    a.title = one ? tr("Replace 1 file in %1?").arg(dir) : tr("Replace %1 files in %2?").arg(clashes.size()).arg(dir);
    a.body = one ? tr("Extracting writes over it on disk; undo can't bring it back.") : tr("Extracting writes over them on disk; undo can't bring them back.");
    a.details = listed;
    a.accept = one ? tr("Replace 1 file") : tr("Replace %1 files").arg(clashes.size());
    a.width = AskWidth::Medium;
    if (!ask(this, a).accepted()) return;
  }
  const Result<int> done = extract_selected(into);
  if (done) {
    say(tr("%n file(s) extracted to %1", nullptr, *done).arg(dir));
  } else {
    say(QString::fromStdString(done.error().message).section(QLatin1Char('\n'), 0, 0));
    notify_error(this, tr("Some files couldn't be extracted to %1").arg(dir), QString::fromStdString(done.error().message));
  }
}

QString ContainerTab::preview_text() const { return preview_->toPlainText(); }

QString ContainerTab::status() const { return status_->text(); }

}  // namespace geryon::ui
