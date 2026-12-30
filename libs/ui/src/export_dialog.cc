#include "export_dialog.hh"

#include <QAbstractButton>
#include <QAbstractItemView>
#include <QApplication>
#include <QButtonGroup>
#include <QClipboard>
#include <QCoreApplication>
#include <QDesktopServices>
#include <QDir>
#include <QEvent>
#include <QFileInfo>
#include <QFormLayout>
#include <QFrame>
#include <QGuiApplication>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QLocale>
#include <QPointer>
#include <QPushButton>
#include <QScrollArea>
#include <QSpinBox>
#include <QStyle>
#include <QStyledItemDelegate>
#include <QTimer>
#include <QTreeWidget>
#include <QUrl>
#include <QVBoxLayout>
#include <fcntl.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <cmath>
#include <filesystem>
#include <functional>
#include <iterator>
#include <optional>
#include <system_error>
#include <utility>

#include "geryon/base/paths.hh"
#include "geryon/db/buffer_file.hh"
#include "geryon/db/database.hh"
#include "geryon/db/db_settings.hh"
#include "geryon/db/store.hh"
#include "geryon/decomp/decomp_settings.hh"
#include "geryon/decomp/decompiler.hh"
#include "geryon/decomp/pool.hh"
#include "geryon/edit/editor.hh"
#include "geryon/ghidra_env/ghidra_env.hh"
#include "geryon/listing/layout.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/symbols.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui/fonts.hh"
#include "geryon/ui/listing_view.hh"
#include "geryon/ui/messages.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/shell_style.hh"
#include "geryon/ui/theme_manager.hh"
#include "geryon/ui_core/design.hh"
#include "geryon/ui_core/ui_settings.hh"
#include "form_split.hh"
#include "listing_pdf.hh"

namespace geryon::ui {

namespace {

QString qs(std::string_view s) { return QString::fromUtf8(s.data(), static_cast<qsizetype>(s.size())); }

/// The window's theme as an export's palette.
std::optional<exporting::Palette> theme_palette() {
  const ThemeManager* themes = ThemeManager::instance();
  if (themes == nullptr) return std::nullopt;
  exporting::Palette p;
  p.background = themes->color("code.background").name().toStdString();
  p.foreground = themes->color("code.text").name().toStdString();
  for (int i = 0; i <= static_cast<int>(listing::Style::DiffReject); ++i) p.styles.push_back(themes->color(style_token(static_cast<listing::Style>(i))).name().toStdString());
  return p;
}

/// Ghidra's Title Case name of an option in the app's sentence case ("Memory Blocks": "Memory
/// blocks").
QString sentence_case(std::string_view title) {
  const QString s = qs(title);
  return s.left(1) + s.mid(1).toLower();
}

/// What an XML section holds, as a line of its own, where its title doesn't say it already ("the
/// comments" of Comments).
QString section_about(const keys::XmlExportOption& section) {
  constexpr std::array<std::string_view, 7> kSaid{"memory_blocks", "comments", "entry_points", "equates", "relocations", "external_libraries", "bookmarks"};
  if (std::ranges::find(kSaid, section.option) != kSaid.end()) return {};
  QString s = qs(section.about);
  if (!s.isEmpty()) s[0] = s[0].toUpper();
  return s;
}

/// Draws a row's fill alone (its hover and selection): the widget on it shows the rest.
class RowFill final : public QStyledItemDelegate {
 public:
  using QStyledItemDelegate::QStyledItemDelegate;

  void paint(QPainter* p, const QStyleOptionViewItem& option, const QModelIndex& index) const override {
    QStyleOptionViewItem opt = option;
    initStyleOption(&opt, index);
    opt.text.clear();
    const QWidget* view = opt.widget;
    (view != nullptr ? view->style() : QApplication::style())->drawControl(QStyle::CE_ItemViewItem, &opt, p, view);
  }
};

/// A format's row in the list: its name, and a chip when Ghidra reads it back.
QWidget* format_row(const QString& name, const QString& about, bool ghidra_reads, QWidget* parent) {
  auto* row = new QWidget(parent);
  row->setObjectName(QStringLiteral("ExportFormatRow"));
  row->setToolTip(about);
  auto* line = new QHBoxLayout(row);
  line->setContentsMargins(split_row_pad(), 0, space(Space::S), 0);
  line->setSpacing(space(Space::S));
  auto* label = new QLabel(name, row);
  label->setObjectName(QStringLiteral("ExportFormatRowName"));
  label->setTextFormat(Qt::PlainText);
  label->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
  line->addWidget(label, 1);
  if (ghidra_reads) {
    auto* chip = new Chip(QObject::tr("Ghidra reads it"), Tone::Neutral, row);
    chip->setObjectName(QStringLiteral("ExportGhidraReads"));
    chip->setToolTip(QObject::tr("Ghidra imports it back"));
    line->addWidget(chip);
  }
  return row;
}

/// A line cut short at its end to the room it has, whole in its tooltip.
class ElidedLine final : public QLabel {
 public:
  explicit ElidedLine(QWidget* parent) : QLabel(parent) {
    setTextFormat(Qt::PlainText);
    setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
  }

  void set_full(const QString& text) {
    full_ = text;
    setToolTip(text);
    fit();
  }

 protected:
  void resizeEvent(QResizeEvent* event) override {
    QLabel::resizeEvent(event);
    fit();
  }
  void changeEvent(QEvent* event) override {
    QLabel::changeEvent(event);
    if (event->type() == QEvent::FontChange) fit();
  }

 private:
  void fit() {
    const QString shown = fontMetrics().elidedText(full_, Qt::ElideRight, std::max(0, width()));
    if (shown != text()) setText(shown);
  }

  QString full_;
};

// --- The export in the background ----------------------------------------------------------

/// The format as an export's title names it: "Exporting hello as raw bytes".
QString format_word(const std::string& id, const QString& name) {
  if (id == "gzf") return QObject::tr("GZF");
  if (id == "original") return QObject::tr("its original file");
  if (id == "raw") return QObject::tr("raw bytes");
  if (id == "ihex") return QObject::tr("Intel HEX");
  if (id == "srec") return QObject::tr("S-records");
  if (id == "text") return QObject::tr("text");
  if (id == "html") return QObject::tr("HTML");
  if (id == "xml") return QObject::tr("XML");
  if (id == "c") return QObject::tr("C");
  if (id == "pdf") return QObject::tr("PDF");
  return name;
}

/// The folder a file was written to, in the desktop's file manager.
void show_in_folder(const QString& path) { QDesktopServices::openUrl(QUrl::fromLocalFile(QFileInfo(path).absolutePath())); }

/// An export's toast once it's written: what went where, and Show in Folder.
void say_exported(QWidget* where, const QString& program, const QString& path) {
  Note folder;
  folder.action = QObject::tr("Show in Folder");
  folder.act = [path] { show_in_folder(path); };
  folder.details = QFileInfo(path).absoluteFilePath();
  notify(where, QObject::tr("Exported %1 to %2").arg(program, QFileInfo(path).fileName()), Tone::Success, std::move(folder));
}

/// What a stopped export comes to, as the exporters say it.
std::unexpected<Error> stopped_export() { return fail(Errc::Canceled, "The export was stopped"); }

/// Removes a file as it goes out of scope.
struct RemovedAfter {
  std::filesystem::path path;
  ~RemovedAfter() {
    std::error_code ec;
    std::filesystem::remove(path, ec);
  }
};

/// An export as its thread has it: plain data, taken from the dialog and the window as Export was
/// pressed.
struct Plan {
  std::string format;
  std::filesystem::path out;
  std::map<std::string, std::string> options;
  std::optional<program::AddressSet> within;  ///< in the document's addresses
  std::optional<exporting::Palette> palette;
  std::string status;             ///< the row's line under its title
  std::filesystem::path scratch;  ///< GZF: where the copy's buffer file is written to be packed
  /// C: what its decompilers are opened with, each function's own setup (by address_key), and how
  /// the store the types are read through is set up.
  decomp::DecompilerPool::Options decompiler;
  std::map<std::string, std::shared_ptr<const decomp::DecompileSetup>> setups;
  db::StoreOptions store;
};

/// What the export's own decompilers are opened with: what the document's are, from the same
/// settings, but sharing nothing with them (processes of their own, no cache).
Result<decomp::DecompilerPool::Options> decompiler_options(const settings::Store& store, const settings::Context& context) {
  const ghidra_env::Discovery discovery = ghidra_env::discover(store);
  if (!discovery.selected) return std::unexpected(discovery.error.value_or(Error{Errc::NotFound, "no Ghidra install"}));
  decomp::DecompilerPool::Options options = decomp::pool_options(store, context);
  for (const ghidra_env::NativeTool& tool : ghidra_env::native_tools()) {
    if (tool.name == "decompile") options.binary = ghidra_env::find_native(*discovery.selected, tool).path.value_or(std::filesystem::path());
  }
  if (options.binary.empty()) return fail(Errc::NotFound, "the Ghidra install has no decompile");
  options.cache_key.clear();
  return options;
}

/// The commit a copy reads, written out whole as a buffer file at `to` (what a GZF packs). It only
/// reads the commit, as a recovery snapshot does on a thread of its own: the program's store is as
/// it was.
Result<void> write_commit(const db::Database& commit, const std::filesystem::path& to) {
  std::error_code ec;
  std::filesystem::create_directories(to.parent_path(), ec);
  const int fd = ::open(to.c_str(), O_CREAT | O_TRUNC | O_RDWR | O_CLOEXEC, 0644);
  if (fd < 0) return fail(Errc::Io, "can't write " + to.string() + ": " + std::error_code(errno, std::generic_category()).message());
  auto written = commit.store()->write_file(commit.file(), fd);
  ::close(fd);
  return written;
}

/// An editor of the copy, for what is read through one (C's types header): the copy reads through
/// a store of its own over the same commit from here on, so nothing reaches the program's store.
Result<std::unique_ptr<edit::Editor>> reading_editor(program::Program& copy, const db::StoreOptions& options) {
  const std::shared_ptr<const db::Database> base = copy.database();
  const db::Snapshot& commit = base->file();
  auto own = db::Store::open(db::BufferFile::over(commit, base, commit.description(), commit.file_id(), commit.block_size(), commit.free_buffers(), commit.parameters()),
                             options);
  if (!own) return std::unexpected(own.error());
  auto database = db::Database::open(*own);
  if (!database) return std::unexpected(database.error());
  copy.adopt(std::shared_ptr<const db::Database>(std::move(*database)));
  return edit::Editor::open(copy, {}, options);
}

/// GZF: the copy's commit as a buffer file, packed beside the destination and put in place only if
/// the export wasn't stopped meanwhile, as packing has nowhere to stop part way.
Result<exporting::Report> export_gzf(CopyWork& work, const Plan& plan, exporting::Source source, exporting::Request request) {
  const RemovedAfter scratch{plan.scratch};
  const std::filesystem::path part = plan.out.string() + ".part";
  const std::shared_ptr<const db::Database> commit = work.copy().program().database();
  constexpr double kWritten = 0.3;  // of the whole, once the buffer file is written: packing is the rest
  source.buffer_file = [&]() -> Result<std::filesystem::path> {
    if (auto written = write_commit(*commit, plan.scratch); !written) return std::unexpected(written.error());
    work.progress(kWritten);
    if (work.stopped()) return stopped_export();
    return plan.scratch;
  };
  request.out = part;
  auto report = exporting::run(source, request);
  if (report && work.stopped()) report = stopped_export();
  std::error_code ec;
  if (!report) {
    std::filesystem::remove(part, ec);
    return report;
  }
  std::filesystem::rename(part, plan.out, ec);
  if (ec) {
    const std::string why = ec.message();
    std::filesystem::remove(part, ec);
    return fail(Errc::Io, "Can't put the export in place at " + plan.out.string() + ": " + why);
  }
  work.progress(1.0);
  return report;
}

/// The export, on its thread, over the copy: what it wrote, or why it didn't. What's written goes
/// beside the destination first and is renamed into place, so a stopped or failed export leaves
/// whatever was there.
Result<exporting::Report> export_copy(CopyWork& work, const Plan& plan) {
  const ProgramCopy& copy = work.copy();
  work.status(plan.status);
  exporting::Source source;
  source.program = &copy.program();
  source.model = &copy.listing();
  source.palette = plan.palette;
  exporting::Request request;
  request.format = plan.format;
  request.out = plan.out;
  request.options = plan.options;
  if (plan.within) request.within = copy.from_document(*plan.within);
  request.progress = [&work](double done) {
    work.progress(done);
    return !work.stopped();
  };
  if (plan.format == "gzf") return export_gzf(work, plan, std::move(source), std::move(request));
  if (plan.format != "c") return exporting::run(source, request);
  // C: decompilers of its own over the copy, and the types header written through an editor of
  // the copy's own; the window's decompilers and editor aren't touched from here.
  Result<std::unique_ptr<edit::Editor>> editor = reading_editor(copy.program(), plan.store);
  std::unique_ptr<decomp::DecompilerPool> pool;  // goes first: its processes read the copy
  source.decompiler = [&]() -> Result<decomp::DecompilerPool*> {
    if (pool == nullptr) {
      auto opened = decomp::DecompilerPool::open(copy.listing(), plan.decompiler);
      if (!opened) return std::unexpected(opened.error());
      pool = std::move(*opened);
    }
    return pool.get();
  };
  source.decompile_setup = [&plan](const program::Function& f) -> std::shared_ptr<const decomp::DecompileSetup> {
    const auto own = plan.setups.find(decomp::ProgramScopes::address_key(f.entry));
    return own != plan.setups.end() ? own->second : nullptr;
  };
  source.editor = [&editor]() -> Result<edit::Editor*> {
    if (!editor) return std::unexpected(editor.error());
    return editor->get();
  };
  return exporting::run(source, request);
}

/// An export over, on the window's thread: the toast that says it's written, or why it failed (its
/// row says so too). A stop says nothing more: it was asked for, and the row says Stopped.
void exported(CopyDone<exporting::Report>& done, QWidget* where, const QString& program, const QString& path) {
  if (!done.result) {
    if (done.result.error().code == Errc::Canceled) return;
    const QString raw = qs(done.result.error().message);
    const QString why = write_cause(raw, path);
    done.said = why;
    notify_failure(where, QObject::tr("Couldn't export %1").arg(program), why, raw, {}, false);
    return;
  }
  QStringList notes;
  for (const std::string& n : done.result->notes) notes << qs(n);
  done.said = notes.join(QLatin1Char(' '));
  say_exported(where, program, path);
}

}  // namespace

ExportDialog::ExportDialog(settings::Store& store, std::shared_ptr<ProgramDocument> document, program::AddressSet selection, QWidget* parent)
    : FormDialog(parent, QStringLiteral("export"), QSize(820, 560)), store_(store), document_(std::move(document)), selection_(std::move(selection)) {
  set_title(tr("Export %1").arg(document_ != nullptr ? QString::fromStdString(document_->program().name()) : QString()));
  set_icon("file-output");
  for (const exporting::Format& f : exporting::formats()) {
    entries_.push_back({std::string(f.id), std::string(f.name), std::string(f.about), std::string(f.extension), f.ghidra_reads, f.selection, false});
  }
  // The listing as PDF, beside the listing's other two.
  Entry pdf{"pdf", tr("Listing as PDF").toStdString(), tr("The listing as it shows, on pages to read or print; made by the window, not the command line.").toStdString(),
            ".pdf", false, true, true};
  const auto html = std::ranges::find(entries_, std::string("html"), &Entry::id);
  entries_.insert(html == entries_.end() ? html : std::next(html), std::move(pdf));
  // The functions the selection holds the entries of: what C exports of it.
  if (document_ != nullptr && document_->loaded()) {
    const auto& entries = document_->listing().functions().entries();
    for (const program::AddressSet::Range& r : selection_.ranges()) {
      for (auto it = entries.lower_bound(r.first); it != entries.end() && !(r.last < it->first); ++it) ++selected_functions_;
    }
  }

  set_body_flush(true);
  // The formats.
  formats_ = new QTreeWidget(this);
  formats_->setObjectName(QStringLiteral("FormList"));
  formats_->setHeaderHidden(true);
  formats_->setRootIsDecorated(false);
  formats_->setIndentation(0);
  formats_->setFrameShape(QFrame::NoFrame);
  formats_->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
  formats_->setSelectionMode(QAbstractItemView::SingleSelection);
  formats_->setItemDelegate(new RowFill(formats_));
  for (const Entry& f : entries_) {
    // The row's words are for the keys and the tests; its widget draws them.
    auto* item = new QTreeWidgetItem(formats_, {qs(f.name)});
    item->setData(0, Qt::UserRole, qs(f.id));
    item->setToolTip(0, qs(f.about));
    QWidget* row = format_row(qs(f.name), qs(f.about), f.ghidra_reads, formats_);
    formats_->setItemWidget(item, 0, row);
    item->setSizeHint(0, QSize(0, row_height(Density::Comfortable)));
  }

  // The one chosen: what it is, what it covers and where it goes; its options under them; the
  // command line at the foot.
  auto* right = new QWidget(this);
  auto* column = new QVBoxLayout(right);
  column->setContentsMargins(0, 0, 0, 0);
  column->setSpacing(0);
  const QMargins margins = body_margins();
  auto* head = new QWidget(right);
  auto* head_column = new QVBoxLayout(head);
  head_column->setContentsMargins(margins.left(), margins.top(), margins.right(), space(Space::S));
  head_column->setSpacing(space(Space::S));
  format_name_ = new QLabel(head);
  format_name_->setObjectName(QStringLiteral("ExportFormatName"));
  format_name_->setTextFormat(Qt::PlainText);
  set_text_role(format_name_, TextRole::Strong);
  head_column->addWidget(format_name_);
  format_about_ = new QLabel(head);
  format_about_->setObjectName(QStringLiteral("ExportFormatAbout"));
  format_about_->setTextFormat(Qt::PlainText);
  format_about_->setWordWrap(true);
  format_about_->setProperty("quiet", true);
  head_column->addWidget(format_about_);
  head_column->addSpacing(space(Space::XS));
  QFormLayout* rows = form_rows(head_column);
  QButtonGroup* scope = nullptr;
  QWidget* segments = segmented_switch({tr("The whole program"), tr("The selection")}, head, scope);
  whole_ = scope->button(0);
  selected_ = scope->button(1);
  auto* scope_row = new QHBoxLayout;
  scope_row->addWidget(segments);
  scope_row->addStretch(1);
  rows->addRow(tr("What"), scope_row);
  output_ = new QLineEdit(head);
  output_->setObjectName(QStringLiteral("ExportOutput"));
  rows->addRow(tr("To"), path_control(output_, PathKind::Save));
  column->addWidget(head);
  options_ = new QScrollArea(right);
  options_->setObjectName(QStringLiteral("FormPane"));
  options_->setWidgetResizable(true);
  options_->setFrameShape(QFrame::NoFrame);
  options_->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
  options_->viewport()->setAutoFillBackground(false);
  column->addWidget(options_, 1);
  form_rule(column);
  auto* foot = new QWidget(right);
  auto* foot_column = new QVBoxLayout(foot);
  foot_column->setContentsMargins(margins.left(), space(Space::S), margins.right(), space(Space::S));
  auto* command = new ElidedLine(foot);
  command->setObjectName(QStringLiteral("ExportCommand"));
  command->setProperty("quiet", true);
  set_text_role(command, TextRole::Small);
  command->setFont(code_face(command->font()));
  command_ = command;
  foot_column->addWidget(command_);
  column->addWidget(foot);
  form_split(body(), formats_, nullptr, right, 2, 3);

  copy_ = add_secondary(tr("Copy command line"), false, "terminal");
  copy_->setObjectName(QStringLiteral("ExportCopyCommand"));
  connect(copy_, &QPushButton::clicked, this, [this] {
    if (QClipboard* clip = QGuiApplication::clipboard()) clip->setText(command_line());
    copy_->setMinimumWidth(copy_->width());  // the buttons beside it stay where they are
    copy_->setText(tr("Copied"));
    QTimer::singleShot(1500, copy_, [this] { copy_->setText(tr("Copy command line")); });
  });
  set_accept(tr("Export"));
  set_accept_check([this] { return export_now(); });

  connect(formats_, &QTreeWidget::currentItemChanged, this, &ExportDialog::format_changed);
  connect(output_, &QLineEdit::textChanged, this, &ExportDialog::refresh);
  connect(whole_, &QAbstractButton::toggled, this, &ExportDialog::refresh);
  set_format(QString::fromStdString(store_.get(keys::export_last_format)));
  if (formats_->currentItem() == nullptr && formats_->topLevelItemCount() > 0) formats_->setCurrentItem(formats_->topLevelItem(0));
  formats_->setFocus();
}

QString ExportDialog::format() const {
  const QTreeWidgetItem* item = formats_->currentItem();
  return item != nullptr ? item->data(0, Qt::UserRole).toString() : QString();
}

QString ExportDialog::output() const { return output_->text(); }

void ExportDialog::set_format(const QString& id) {
  for (int i = 0; i < formats_->topLevelItemCount(); ++i) {
    QTreeWidgetItem* item = formats_->topLevelItem(i);
    if (item->data(0, Qt::UserRole).toString() == id) formats_->setCurrentItem(item);
  }
}

void ExportDialog::set_output(const QString& path) { output_->setText(path); }

void ExportDialog::set_selection_only(bool on) { (on ? selected_ : whole_)->setChecked(true); }

const ExportDialog::Entry* ExportDialog::entry(const std::string& id) const {
  const auto it = std::ranges::find(entries_, id, &Entry::id);
  return it == entries_.end() ? nullptr : &*it;
}

/// A file of that name in `dir` that isn't there yet: with a number after it, if it is.
static QString free_path(const QString& dir, const QString& name, const QString& extension) {
  QString path = QDir(dir).filePath(name + extension);
  for (int n = 2; QFileInfo::exists(path); ++n) path = QDir(dir).filePath(QStringLiteral("%1 %2%3").arg(name).arg(n).arg(extension));
  return path;
}

void ExportDialog::format_changed() {
  const std::string id = format().toStdString();
  const Entry* f = entry(id);
  if (f == nullptr) return;
  (void)store_.set(keys::export_last_format.name, settings::Value(id), settings::Scope::User);
  selected_->setEnabled(f->selection && !selection_.empty());
  selected_->setToolTip(selection_.empty() ? tr("Nothing is selected") : f->selection ? QString() : tr("%1 is always the whole program").arg(qs(f->name)));
  if (!f->selection) whole_->setChecked(true);
  format_name_->setText(qs(f->name));
  format_about_->setText(qs(f->about));
  // The output's name follows the format's extension while it's the program's.
  const QString name = document_ != nullptr ? QString::fromStdString(document_->program().name()) : QStringLiteral("program");
  QFileInfo now(output_->text());
  const QString last = QString::fromStdString(store_.get(keys::export_last_folder));
  const QString dir = !output_->text().isEmpty() ? now.absolutePath() : !last.isEmpty() && QDir(last).exists() ? last : QDir::homePath();
  if (output_->text().isEmpty() || output_->text() == offered_ || now.completeBaseName() == name || now.fileName() == name) {
    offered_ = free_path(dir, name, qs(f->extension));
    output_->setText(offered_);
  }
  // The format's options, in place of the last one's: gone at once, so that only the chosen
  // format's controls are there.
  QWidget* page = options_page(*f);
  QWidget* old = options_->takeWidget();
  options_->setWidget(page);
  guard_wheels(page);
  page->setAutoFillBackground(false);  // the card shows through, as setWidget would fill it
  page->show();                        // set on a scroll area that's shown, it isn't by itself
  delete old;
  refresh();
}

QWidget* ExportDialog::options_page(const Entry& f) {
  auto* page = new QWidget;
  page->setObjectName(QStringLiteral("FormPaneContent"));
  auto* column = new QVBoxLayout(page);
  const QMargins margins = body_margins();
  column->setContentsMargins(margins.left(), 0, margins.right(), space(Space::S));
  column->setSpacing(space(Space::XS));
  const auto heading = [&](const QString& text) { column->addWidget(form_heading(text, page)); };
  const auto row = [&](const QString& title, const QString& about, QWidget* control) { column->addWidget(option_row(title, about, control, page)); };
  const auto on_off = [&](const settings::Key<bool>& key) -> QWidget* {
    auto* turned = new Switch(page);
    turned->setChecked(store_.get(key));
    connect(turned, &Switch::toggled, this, [this, name = std::string(key.name)](bool on) { keep(name, settings::Value(on)); });
    return turned;
  };
  const auto number = [&](const settings::Key<std::int64_t>& key, int lo, int hi) -> QWidget* {
    auto* spin = new QSpinBox(page);
    spin->setRange(lo, hi);
    spin->setValue(static_cast<int>(store_.get(key)));
    connect(spin, &QSpinBox::valueChanged, this, [this, name = std::string(key.name)](int v) { keep(name, settings::Value(static_cast<std::int64_t>(v))); });
    return spin;
  };
  // One of a few values, by their words; a value stored that isn't among them shows the first.
  const auto one_of = [&](const settings::Key<std::string>& key, const std::vector<std::pair<std::string, QString>>& values) -> QWidget* {
    QStringList labels;
    std::vector<std::string> ids;
    int current = 0;
    const std::string now = store_.get(key);
    for (const auto& [value, words] : values) {
      if (value == now) current = static_cast<int>(ids.size());
      labels << words;
      ids.push_back(value);
    }
    return choice_control(labels, current, page,
                          [this, name = std::string(key.name), ids](int i) { keep(name, settings::Value(ids[static_cast<std::size_t>(i)])); });
  };
  const std::string& id = f.id;
  if (id == "original") {
    heading(tr("Options"));
    row(tr("With its patches"), tr("The bytes as changed here, relocations put back; off, the file as imported"), on_off(keys::export_original_modified));
    row(tr("Every file source, into a folder"), tr("Written as name.0, name.1 …; off, the first source alone"), on_off(keys::export_original_directory));
  } else if (id == "raw") {
    heading(tr("Options"));
    row(tr("Loaded memory only"), tr("Off: every initialized block, as Ghidra writes them"), on_off(keys::export_raw_loaded_only));
  } else if (id == "ihex") {
    heading(tr("Options"));
    row(tr("Record size"), tr("Bytes in each record, 1 to 255"), number(keys::export_ihex_record_size, 1, 255));
    row(tr("Leave out short records"), tr("Records shorter than the record size (Ghidra's Align To Record Size)"), on_off(keys::export_ihex_align));
  } else if (id == "srec") {
    heading(tr("Options"));
    row(tr("Record size"), tr("Bytes in each record, 1 to 250"), number(keys::export_srec_record_size, 1, 250));
  } else if (id == "html") {
    heading(tr("Options"));
    row(tr("Colors"), tr("The window's theme, or dark text on white for print"),
        one_of(keys::export_html_theme, {{"current", tr("Window theme")}, {"print", tr("For print")}}));
    row(tr("References as links"), tr("Each reference links to what it refers to, where that's exported too"), on_off(keys::export_html_links));
  } else if (id == "pdf") {
    heading(tr("Pages"));
    row(tr("Colors"), tr("The window's theme, or dark text on white for print"),
        one_of(keys::export_pdf_theme, {{"current", tr("Window theme")}, {"print", tr("For print")}}));
    row(tr("Page size"), tr("The paper the pages are laid out for"),
        one_of(keys::export_pdf_page, {{"A4", QStringLiteral("A4")}, {"Letter", QStringLiteral("Letter")}, {"A3", QStringLiteral("A3")}, {"Legal", QStringLiteral("Legal")}}));
    row(tr("Landscape"), tr("Wider pages, which fit the listing's columns in a larger type"), on_off(keys::export_pdf_landscape));
  } else if (id == "xml") {
    // XmlProgramOptions' sections, then the file's own.
    heading(tr("Sections"));
    for (const keys::XmlExportOption& x : keys::kXmlExportOptions) row(sentence_case(x.ghidra), section_about(x), on_off(x.key));
    heading(tr("The file"));
    row(tr("Name who wrote it"), tr("Your user name in the file, as Ghidra writes it; off, left out"), on_off(keys::export_xml_user));
  } else if (id == "c") {
    // What's written, then which functions.
    heading(tr("What's written"));
    row(tr("Header file"), tr("Types, equates and prototypes in a .h beside the .c; off, at the top of the .c"), on_off(keys::export_c_header));
    row(tr("Data types and equates"), tr("The program's types, and its equates as #defines"), on_off(keys::export_c_types));
    row(tr("Globals used"), tr("Declares the globals the functions use, typed as the program's data"), on_off(keys::export_c_globals));
    row(tr("Decompiler helpers"), tr("Defines CONCAT44, ZEXT48 and the rest that the functions use"), on_off(keys::export_c_helpers));
    row(tr("Addresses"), tr("A comment with each function's name and address, and each global's address"), on_off(keys::export_c_addresses));
    row(tr("Compilable types"), tr("Types as a compiler takes them, some renamed; the C keeps the program's names"), on_off(keys::export_c_compilable));
    row(tr("Comments"), tr("As the decompiler writes them, or in C's or C++'s style"),
        one_of(keys::export_c_comment_style, {{"decompiler", tr("Decompiler's")}, {"c", QStringLiteral("/* C */")}, {"cplusplus", QStringLiteral("// C++")}}));
    heading(tr("Which functions"));
    auto* tags = new QLineEdit(QString::fromStdString(store_.get(keys::export_c_tags)), page);
    tags->setObjectName(QStringLiteral("ExportTags"));
    tags->setPlaceholderText(tr("None"));
    tags->setMinimumWidth(20 * fontMetrics().averageCharWidth());
    connect(tags, &QLineEdit::textChanged, this, [this](const QString& text) { keep(keys::export_c_tags.name, settings::Value(text.toStdString())); });
    row(tr("Function tags"), tr("Comma separated; a tag the program hasn't filters nothing"), tags);
    row(tr("Leave out the tagged functions"), tr("Off: only the tagged functions are written"), on_off(keys::export_c_exclude_tags));
    row(tr("Leave out library code"), tr("Thunks, and the functions Function ID named"), on_off(keys::export_c_skip_library));
  } else {
    auto* none = new QLabel(tr("No options to set."), page);
    none->setObjectName(QStringLiteral("ExportNoOptions"));
    none->setProperty("quiet", true);
    column->addWidget(none);
  }
  column->addStretch(1);
  return page;
}

void ExportDialog::keep(std::string_view name, const settings::Value& value) {
  (void)store_.set(name, value, settings::Scope::User);
  refresh();
}

QString ExportDialog::covers() const {
  if (!selected_->isChecked()) return tr("the whole program");
  const QLocale locale;
  if (format() == QLatin1String("c")) {
    if (selected_functions_ == 0) return tr("no functions selected");
    return tr("%n function(s) selected", nullptr, static_cast<int>(selected_functions_));
  }
  const std::uint64_t bytes = selection_.count();
  return tr("%n byte(s) selected", nullptr, static_cast<int>(bytes));
}

void ExportDialog::refresh() {
  if (const Entry* f = entry(format().toStdString())) set_state(qs(f->name) + QStringLiteral(" · ") + covers());
  const QString line = command_line();
  static_cast<ElidedLine*>(command_)->set_full(line.isEmpty() ? tr("Only the window makes this format: there's no command line for it") : line);
  copy_->setEnabled(!line.isEmpty());
  copy_->setToolTip(line.isEmpty() ? QString() : tr("Copy the geryon-cli line that exports the same"));
  // Export waits for somewhere it can write, and says what it would write over.
  const QString to = output_->text().trimmed();
  const QString wrong = output_problem();
  const bool there = wrong.isEmpty() && !to.isEmpty() && QFileInfo(to).isFile();
  set_field_problem(output_, wrong);
  if (to.isEmpty()) {
    set_waiting(tr("Choose where to write it"));
  } else {
    set_check(there ? tr("%1 is there already: this replaces it").arg(QFileInfo(to).fileName()) : QString(), false);
  }
  if (accept_button() != nullptr) {
    accept_button()->setText(there ? tr("Replace") : tr("Export"));
    accept_button()->setEnabled(!to.isEmpty() && wrong.isEmpty());
  }
}

QString ExportDialog::output_problem() const {
  const QString to = output_->text().trimmed();
  if (to.isEmpty()) return {};
  // The original's file sources are the one export that's a folder.
  const bool folder = format() == QLatin1String("original") && store_.get(keys::export_original_directory);
  if (!folder && (to.endsWith(QLatin1Char('/')) || QFileInfo(to).isDir())) return tr("That's a folder: give the file a name");
  QString why = unwritable_cause(to);
  if (why.endsWith(QLatin1Char('.'))) why.chop(1);
  return why;
}

bool ExportDialog::export_now() {
  const QString problem = start();
  if (problem.isEmpty()) return true;
  // Why, in plain words where there are some, the raw message in its tip; the dialog stays for
  // another place.
  const QString why = write_cause(problem, output_->text().trimmed());
  set_problem(why.isEmpty() ? problem : why);
  if (!why.isEmpty() && why != problem) set_check_tip(problem);
  return false;
}

std::map<std::string, std::string> ExportDialog::options() const {
  const std::string id = format().toStdString();
  const auto yes = [](bool b) { return std::string(b ? "true" : "false"); };
  if (id == "original") return {{"modified", yes(store_.get(keys::export_original_modified))}, {"directory", yes(store_.get(keys::export_original_directory))}};
  if (id == "raw") return {{"loaded_only", yes(store_.get(keys::export_raw_loaded_only))}};
  if (id == "ihex") return {{"record_size", std::to_string(store_.get(keys::export_ihex_record_size))}, {"align", yes(store_.get(keys::export_ihex_align))}};
  if (id == "srec") return {{"record_size", std::to_string(store_.get(keys::export_srec_record_size))}};
  if (id == "html") return {{"theme", store_.get(keys::export_html_theme)}, {"links", yes(store_.get(keys::export_html_links))}};
  if (id == "c") {
    std::map<std::string, std::string> out = {
        {"header", yes(store_.get(keys::export_c_header))},       {"types", yes(store_.get(keys::export_c_types))},
        {"globals", yes(store_.get(keys::export_c_globals))},     {"helpers", yes(store_.get(keys::export_c_helpers))},
        {"addresses", yes(store_.get(keys::export_c_addresses))}, {"compilable", yes(store_.get(keys::export_c_compilable))},
        {"comment_style", store_.get(keys::export_c_comment_style)}, {"exclude_tags", yes(store_.get(keys::export_c_exclude_tags))},
        {"skip_library", yes(store_.get(keys::export_c_skip_library))},
    };
    if (const std::string tags = store_.get(keys::export_c_tags); !tags.empty()) out.emplace("tags", tags);
    return out;
  }
  if (id == "xml") {
    std::map<std::string, std::string> out{{"user", yes(store_.get(keys::export_xml_user))}};
    for (const keys::XmlExportOption& x : keys::kXmlExportOptions) out.emplace(std::string(x.option), yes(store_.get(x.key)));
    return out;
  }
  return {};
}

QString ExportDialog::command_line() const {
  if (document_ == nullptr) return {};
  if (const Entry* e = entry(format().toStdString()); e != nullptr && e->window_only) return {};
  QStringList parts{QStringLiteral("geryon-cli"), QStringLiteral("export"), QStringLiteral("PROJECT.gpr"), document_->path(), QStringLiteral("--format"), format(),
                    QStringLiteral("-o"), output_->text()};
  if (selected_->isChecked()) {
    for (const auto& r : selection_.ranges()) {
      parts << QStringLiteral("--within") << QString::fromStdString(r.first.str() + ".." + r.last.str());
    }
  }
  for (const auto& [k, v] : options()) parts << QStringLiteral("--set") << QString::fromStdString(k + "=" + v);
  for (QString& p : parts) {
    if (p.contains(QLatin1Char(' '))) p = QLatin1Char('\'') + p + QLatin1Char('\'');
  }
  return parts.join(QLatin1Char(' '));
}

QString ExportDialog::start() {
  task_ = 0;
  if (document_ == nullptr || !document_->loaded()) return tr("No program is open");
  const QString out = output_->text().trimmed();
  if (out.isEmpty()) return tr("Say where to write it");
  // What would keep the file from being written, where it can be seen now: the dialog stays open
  // on it, rather than closing on an export that fails.
  if (const QString why = unwritable_cause(out); !why.isEmpty()) return why;
  (void)store_.set(keys::export_last_folder.name, settings::Value(QFileInfo(out).absolutePath().toStdString()), settings::Scope::User);
  if (format() == QLatin1String("pdf")) return run_pdf(out);
  return start_in_background(out);
}

QString ExportDialog::start_in_background(const QString& out) {
  const std::string id = format().toStdString();
  const Entry* f = entry(id);
  const QString program = document_->name();
  Plan plan;
  plan.format = id;
  plan.out = out.toStdString();
  plan.options = options();
  if (selected_->isChecked()) plan.within = selection_;
  plan.palette = theme_palette();
  plan.status = tr("To %1").arg(QFileInfo(out).fileName()).toStdString();
  if (id == "gzf") {
    // A name of its own, as another program's export may be packing at the same time.
    static std::uint64_t packed = 0;
    plan.scratch = paths::user_cache_dir() / "export" /
                   (document_->program().name() + "-" + std::to_string(QCoreApplication::applicationPid()) + "-" + std::to_string(++packed) + ".gbf");
  }
  if (id == "c") {
    auto decompiler = decompiler_options(store_, document_->settings_context());
    if (!decompiler) return tr("C is written by the decompiler, which can't be started: %1").arg(qs(decompiler.error().message));
    plan.decompiler = std::move(*decompiler);
    for (const auto& [at, function] : document_->listing().functions().entries()) {
      if (auto own = document_->function_setup(*function)) plan.setups.emplace(decomp::ProgramScopes::address_key(at), std::move(own));
    }
    plan.store = db::store_options(store_);
  }
  // The window hears how it went: the task goes with it, not with this dialog, which closes now.
  QWidget* window = parentWidget() != nullptr ? parentWidget()->window() : nullptr;
  const QPointer<QWidget> where(window);
  const CopyTaskId started = start_copy_task<exporting::Report>({
      .programs = {document_.get()},
      .title = tr("Exporting %1 as %2").arg(program, format_word(id, f != nullptr ? qs(f->name) : format())),
      .kind = TaskKind::Export,
      .context = window,
      .body = [plan = std::move(plan)](CopyWork& work) { return export_copy(work, plan); },
      .done = [where, program, out](CopyDone<exporting::Report>& done) { exported(done, where.data(), program, out); },
      .action = tr("Show in Folder"),
      .act = [out] { show_in_folder(out); },
  });
  if (started == 0) return tr("No program is open");
  task_ = started;
  return {};
}

QString ExportDialog::run_pdf(const QString& out) {
  ListingPdf o;
  o.title = QString::fromStdString(document_->program().name());
  o.font = code_font(store_);
  o.page = QString::fromStdString(store_.get(keys::export_pdf_page));
  o.landscape = store_.get(keys::export_pdf_landscape);
  const std::optional<exporting::Palette> theme = store_.get(keys::export_pdf_theme) == "current" ? theme_palette() : std::nullopt;
  o.palette = theme ? *theme : exporting::Palette::print();
  std::optional<program::AddressSet> within;
  if (selected_->isChecked()) within = selection_;
  // The pages are drawn from a copy of the program as it is now, on a thread of their own. The
  // listing's painter takes each style's weight from the window's theme as it draws, so the window
  // is held under a card meanwhile, where nothing can change the theme from the window.
  Progress shown;
  shown.title = tr("Exporting %1 as PDF").arg(document_->name());
  shown.subject = tr("To %1").arg(QFileInfo(out).fileName());
  shown.icon = "file-output";
  shown.what = tr("percent");
  ProgressCard card(this, shown);
  /// What the drawing and the card share: how far it is, and once it's over, what it came to.
  struct Drawing {
    std::atomic<int> percent = 0;
    std::optional<QString> problem;  ///< on the window's thread; empty once the file is written
  };
  const auto drawing = std::make_shared<Drawing>();
  const CopyTaskId id = start_copy_task<QString>({
      .programs = {document_.get()},
      .title = shown.title,
      .kind = TaskKind::Export,
      .context = this,
      .body = [drawing, o, within, out](CopyWork& work) -> Result<QString> {
        const ProgramCopy& copy = work.copy();
        std::optional<program::AddressSet> in_copy;
        if (within) in_copy = copy.from_document(*within);
        const auto tell = [&drawing, &work](double done) {
          drawing->percent = static_cast<int>(std::lround(done * 100));
          return !work.stopped();
        };
        return write_listing_pdf(copy.listing(), in_copy, out, o, tell);
      },
      .done =
          [drawing](CopyDone<QString>& done) {
            if (done.result) {
              drawing->problem = std::move(*done.result);
            } else {
              drawing->problem = done.result.error().code == Errc::Canceled ? tr("The export was stopped") : qs(done.result.error().message);
            }
          },
      .quiet = true,  // the card shows it
  });
  if (id == 0) return tr("No program is open");
  // The card follows the drawing, and its Stop stops it, waiting or under way.
  QTimer follow;
  follow.setInterval(100);
  connect(&follow, &QTimer::timeout, &follow, [&] {
    if (card.stopped()) stop_copy_task(id);
    const std::optional<TaskState> state = copy_task_state(id);
    // Over, or gone without a word (the program was closed meanwhile).
    if (drawing->problem || !state) return card.finish();
    if (state == TaskState::Queued) return card.step(tr("Waiting its turn"), 0, 0);
    card.step(tr("Drawing the pages"), drawing->percent, 100);
  });
  follow.start();
  card.wait();
  follow.stop();
  if (!drawing->problem) {
    // The card went before the drawing was over (closed from outside it, or the program was):
    // stopped, and the drawing leaves no file.
    stop_copy_task(id);
    return tr("The export was stopped");
  }
  if (!drawing->problem->isEmpty()) return *drawing->problem;
  say_exported(parentWidget() != nullptr ? parentWidget()->window() : nullptr, document_->name(), out);
  return {};
}

}  // namespace geryon::ui
