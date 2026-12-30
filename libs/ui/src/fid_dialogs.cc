// Function ID's dialogs: see fid_dialogs.hh.

#include "geryon/ui/fid_dialogs.hh"

#include <QComboBox>
#include <QFileDialog>
#include <QFormLayout>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QPlainTextEdit>
#include <QPointer>
#include <QPushButton>
#include <QRadioButton>
#include <QSignalBlocker>
#include <QTableWidget>
#include <QTreeWidget>
#include <QVBoxLayout>
#include <algorithm>
#include <cinttypes>
#include <cstdio>

#include "geryon/analysis/fid.hh"
#include "geryon/analysis/settings.hh"
#include "geryon/formats/fid/fid.hh"
#include "geryon/formats/fid/fid_writer.hh"
#include "geryon/settings/store.hh"
#include "geryon/ui/fonts.hh"
#include "geryon/ui/icons.hh"
#include "geryon/ui/messages.hh"
#include "geryon/ui/shell_style.hh"
#include "geryon/ui/words.hh"

namespace geryon::ui {

namespace {

QString qs(const std::string& s) { return QString::fromStdString(s); }

QString hex(std::int64_t v) {
  char buf[24];
  std::snprintf(buf, sizeof buf, "%016" PRIx64, static_cast<std::uint64_t>(v));
  return QString::fromLatin1(buf);
}

constexpr int kFileRole = Qt::UserRole + 1;
constexpr int kInstalledRole = Qt::UserRole + 2;

}  // namespace

// --- The databases in use ---------------------------------------------------------------------

FidDatabasesDialog::FidDatabasesDialog(settings::Store& store, std::filesystem::path install, QWidget* parent)
    : FormDialog(parent, QStringLiteral("fid_databases"), QSize(760, 460)), store_(store), install_(std::move(install)) {
  setObjectName(QStringLiteral("FidDatabasesDialog"));
  set_title(tr("Function ID databases"));
  set_icon("fingerprint-pattern");
  list_ = new QTreeWidget(this);
  list_->setObjectName(QStringLiteral("FidDatabasesList"));
  list_->setHeaderLabels({tr("Database"), tr("Libraries"), tr("Kind")});
  list_->setRootIsDecorated(false);
  // Each column as wide as what's in it; the libraries, which can be many, take what's left.
  list_->header()->setStretchLastSection(false);
  list_->header()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
  list_->header()->setSectionResizeMode(1, QHeaderView::Stretch);
  list_->header()->setSectionResizeMode(2, QHeaderView::ResizeToContents);
  body()->addWidget(list_, 1);
  QPushButton* create = add_secondary(tr("Create…"));
  create->setToolTip(tr("Make a new, empty database and add it"));
  QPushButton* attach = add_secondary(tr("Attach…"));
  attach->setToolTip(tr("Add a database file (.fidb) made here or by Ghidra"));
  QPushButton* detach = add_secondary(tr("Detach"));
  QPushButton* open = add_secondary(tr("Open"));
  open->setToolTip(tr("Open the database in a tab, to look into it, flag its records or populate it"));
  connect(create, &QPushButton::clicked, this, &FidDatabasesDialog::create);
  connect(attach, &QPushButton::clicked, this, &FidDatabasesDialog::attach_asked);
  connect(detach, &QPushButton::clicked, this, &FidDatabasesDialog::detach);
  connect(open, &QPushButton::clicked, this, &FidDatabasesDialog::open_current);
  // The install's own databases stay: Detach is off while one is current, its tip saying why.
  const auto of_row = [detach, open](QTreeWidgetItem* item) {
    const bool installed = item != nullptr && item->data(0, kInstalledRole).toBool();
    open->setEnabled(item != nullptr);
    detach->setEnabled(item != nullptr && !installed);
    detach->setToolTip(installed ? tr("The Ghidra install's own databases can't be detached: untick one to stop using it")
                                 : tr("Stop using an added database; the file stays"));
  };
  connect(list_, &QTreeWidget::currentItemChanged, this, of_row);
  connect(list_, &QTreeWidget::itemChanged, this, [this] { say_used(); });
  set_accept(tr("Use these"));
  set_accept_check([this] {
    apply();
    return true;
  });
  // The settings' paths, as the files they name: those added (opening or not), and those of the
  // list switched off.
  for (const analysis::FidFileInfo& f : analysis::fid_files(install_, store_.get(analysis::keys::fid_added), store_.get(analysis::keys::fid_inactive))) {
    if (!f.installed) added_.push_back(f.file);
    if (!f.active && f.error.empty()) inactive_.push_back(f.file);
  }
  fill();
  of_row(list_->currentItem());
}

void FidDatabasesDialog::fill() {
  const QSignalBlocker quiet(list_);
  list_->clear();
  for (const analysis::FidFileInfo& f : analysis::fid_files(install_, added_, {})) {
    auto* item = new QTreeWidgetItem(list_);
    item->setText(0, qs(std::filesystem::path(f.file).filename().string()));
    item->setToolTip(0, qs(f.file));
    item->setData(0, kFileRole, qs(f.file));
    item->setData(0, kInstalledRole, f.installed);
    QStringList names;
    for (const formats::fid::LibraryRecord& l : f.libraries) names << qs(l.str());
    item->setText(1, names.join(QStringLiteral(", ")));
    item->setToolTip(1, names.join(QStringLiteral("\n")));
    item->setText(2, f.installed ? tr("Ghidra's") : tr("added"));
    if (!f.error.empty()) {
      // It can still be detached, so its row can be chosen; it has no tick.
      const QString why = tr("Doesn't open: %1").arg(qs(f.error));
      item->setText(1, why);
      item->setToolTip(1, why);
      item->setIcon(1, icon("triangle-alert", "ui.warning"));
      continue;
    }
    item->setFlags(item->flags() | Qt::ItemIsUserCheckable);
    item->setCheckState(0, std::ranges::find(inactive_, f.file) == inactive_.end() ? Qt::Checked : Qt::Unchecked);
  }
  say_used();
}

void FidDatabasesDialog::say_used() {
  int used = 0;
  const int all = list_->topLevelItemCount();
  for (int i = 0; i < all; ++i) {
    const QTreeWidgetItem* item = list_->topLevelItem(i);
    if (item->data(0, Qt::CheckStateRole).isValid() && item->checkState(0) == Qt::Checked) ++used;
  }
  set_state(tr("The Function ID analyzer looks functions up in %1 of these %2").arg(used).arg(all));
}

void FidDatabasesDialog::read_ticks() {
  inactive_.clear();
  for (int i = 0; i < list_->topLevelItemCount(); ++i) {
    const QTreeWidgetItem* item = list_->topLevelItem(i);
    if (item->data(0, Qt::CheckStateRole).isValid() && item->checkState(0) == Qt::Unchecked) inactive_.push_back(item->data(0, kFileRole).toString().toStdString());
  }
}

void FidDatabasesDialog::apply() {
  // FidFileManager.saveToPreferences: the files added, and those not active, as paths Ghidra
  // writes them.
  read_ticks();
  settings::StringList added, inactive;
  for (const std::string& f : added_) added.push_back(analysis::fid_setting_path(f, install_));
  for (const std::string& f : inactive_) inactive.push_back(analysis::fid_setting_path(f, install_));
  (void)store_.set(analysis::keys::fid_added.name, added, settings::Scope::User);
  (void)store_.set(analysis::keys::fid_inactive.name, inactive, settings::Scope::User);
}

void FidDatabasesDialog::attach(const std::filesystem::path& file) {
  const std::string f = std::filesystem::absolute(file).lexically_normal().string();
  read_ticks();  // those changed here are kept as the list is made again
  if (std::ranges::find(added_, f) == added_.end()) added_.push_back(f);
  std::erase(inactive_, f);
  fill();
  for (int i = 0; i < list_->topLevelItemCount(); ++i) {
    if (list_->topLevelItem(i)->data(0, kFileRole).toString().toStdString() == f) list_->setCurrentItem(list_->topLevelItem(i));
  }
}

void FidDatabasesDialog::create() {
  // The chooser doesn't ask to replace a file: an existing one is refused below, .fidb added or not.
  const QString to = QFileDialog::getSaveFileName(this, tr("New Function ID Database"), QString(), tr("Function ID databases (*.fidb)"), nullptr,
                                                  QFileDialog::DontConfirmOverwrite);
  if (to.isEmpty()) return;
  std::filesystem::path file = to.toStdString();
  if (file.extension() != ".fidb") file += ".fidb";
  // Told over this dialog, with the chooser again a click away.
  Note again;
  again.action = tr("Choose another file");
  again.act = [self = QPointer<FidDatabasesDialog>(this)] {
    if (self != nullptr) self->create();
  };
  std::error_code ec;
  if (std::filesystem::exists(file, ec)) {
    again.details = qs(file.string());
    notify(this, tr("%1 already exists, so no database was made").arg(qs(file.filename().string())), Tone::Error, std::move(again));
    return;
  }
  auto made = formats::fid::Writer::create();
  if (made) {
    if (auto r = made->save_packed(file); !r) made = std::unexpected(r.error());
  }
  if (!made) {
    notify_error(this, tr("Couldn't create %1").arg(qs(file.filename().string())), tr("%1: %2").arg(qs(file.string()), qs(made.error().message)), std::move(again));
    return;
  }
  attach(file);
}

void FidDatabasesDialog::attach_asked() {
  const QString file = QFileDialog::getOpenFileName(this, tr("Attach Function ID Database"), QString(), tr("Function ID databases (*.fidb)"));
  if (!file.isEmpty()) attach(file.toStdString());
}

void FidDatabasesDialog::detach() {
  QTreeWidgetItem* item = list_->currentItem();
  if (item == nullptr) return;
  if (item->data(0, kInstalledRole).toBool()) return;  // Detach is off for them
  const std::string f = item->data(0, kFileRole).toString().toStdString();
  const int at = list_->indexOfTopLevelItem(item);
  read_ticks();
  std::erase(added_, f);
  std::erase(inactive_, f);
  fill();
  if (list_->topLevelItemCount() > 0) list_->setCurrentItem(list_->topLevelItem(std::min(at, list_->topLevelItemCount() - 1)));
}

void FidDatabasesDialog::open_current() {
  QTreeWidgetItem* item = list_->currentItem();
  if (item == nullptr) return;
  to_open_.emplace_back(item->data(0, kFileRole).toString().toStdString());
  apply();
  accept();
}

// --- Populate -----------------------------------------------------------------------------------

FidPopulateDialog::FidPopulateDialog(const std::vector<std::string>& libraries, const std::vector<std::string>& folders, const std::vector<std::string>& languages,
                                     QWidget* parent)
    : FormDialog(parent, QStringLiteral("fid_populate"), QSize(640, 700)) {
  setObjectName(QStringLiteral("FidPopulateDialog"));
  set_title(tr("Populate a Function ID database"));
  set_state(tr("The functions of a library's programs or files become its records"));
  set_icon("fingerprint-pattern");
  QFormLayout* form = form_rows(body());
  family_ = new QLineEdit(this);
  version_ = new QLineEdit(this);
  variant_ = new QLineEdit(this);
  family_->setPlaceholderText(tr("libgcc"));
  version_->setPlaceholderText(tr("13"));
  variant_->setPlaceholderText(tr("x86_64-w64-mingw32"));
  form->addRow(tr("Library family"), family_);
  form->addRow(tr("Version"), version_);
  form->addRow(tr("Variant"), variant_);
  base_ = new QComboBox(this);
  base_->addItem(tr("None"), QString());
  for (const std::string& l : libraries) base_->addItem(qs(l), qs(l));
  base_->setToolTip(tr("A library already in the database that callees may be found in by name"));
  form->addRow(tr("Base library"), base_);
  language_ = new QComboBox(this);
  language_->setEditable(true);
  for (const std::string& l : languages) language_->addItem(qs(l));
  language_->setCurrentText(QStringLiteral("x86:LE:64:default"));
  form->addRow(tr("Language"), language_);
  specs_ = new QLineEdit(this);
  specs_->setPlaceholderText(tr("any (or: gcc, windows)"));
  form->addRow(tr("Compiler specs"), specs_);
  sources_ = new QLineEdit(this);
  sources_->setPlaceholderText(tr("any (or: c, c++)"));
  form->addRow(tr("Source languages"), sources_);

  from_files_ = new QRadioButton(tr("From files: object files, static libraries and folders, analyzed in memory"), this);
  from_project_ = new QRadioButton(tr("From the project folder's programs, as they're stored"), this);
  body()->addWidget(from_files_);
  files_ = new QListWidget(this);
  files_->setObjectName(QStringLiteral("FidPopulateFiles"));
  body()->addWidget(files_, 1);
  auto* file_buttons = new QHBoxLayout;
  file_buttons->setSpacing(space(Space::S));
  auto* add_files = new QPushButton(tr("Add files…"), this);
  auto* add_folder = new QPushButton(tr("Add folder…"), this);
  auto* remove = new QPushButton(tr("Remove"), this);
  for (QPushButton* b : {add_files, add_folder, remove}) file_buttons->addWidget(b);
  file_buttons->addStretch(1);
  body()->addLayout(file_buttons);
  body()->addWidget(from_project_);
  folder_ = new QComboBox(this);
  for (const std::string& f : folders) folder_->addItem(qs(f));
  body()->addWidget(folder_);
  if (folders.empty()) {
    from_project_->setEnabled(false);
    from_project_->setToolTip(tr("No project is open"));
  }
  from_files_->setChecked(true);
  body()->addWidget(new QLabel(tr("Common symbols, one a line: callees too common to tell callers apart"), this));
  common_ = new QPlainTextEdit(this);
  common_->setObjectName(QStringLiteral("FidPopulateCommon"));
  common_->setMaximumHeight(90);  // lint:allow(raw-size): a few lines, the list above them having the room
  body()->addWidget(common_);
  set_accept(tr("Populate"));
  connect(add_files, &QPushButton::clicked, this, [this] {
    const QStringList chosen = QFileDialog::getOpenFileNames(this, tr("Add files"), QString(), tr("Objects and static libraries (*.o *.obj *.a *.lib);;All files (*)"));
    files_->addItems(chosen);
    check();
  });
  connect(add_folder, &QPushButton::clicked, this, [this] {
    const QString d = QFileDialog::getExistingDirectory(this, tr("Add a folder"));
    if (!d.isEmpty()) files_->addItem(d);
    check();
  });
  connect(remove, &QPushButton::clicked, this, [this] {
    delete files_->currentItem();
    check();
  });
  // Each source's controls only while it's the one chosen; Remove while a file is.
  const auto of_source = [this, add_files, add_folder, remove] {
    const bool files = from_files_->isChecked();
    for (QWidget* w : {static_cast<QWidget*>(files_), static_cast<QWidget*>(add_files), static_cast<QWidget*>(add_folder)}) w->setEnabled(files);
    remove->setEnabled(files && files_->currentItem() != nullptr);
    folder_->setEnabled(!files);
  };
  connect(files_, &QListWidget::currentItemChanged, this, of_source);
  connect(from_files_, &QRadioButton::toggled, this, of_source);
  of_source();
  for (QLineEdit* e : {family_, version_, variant_}) connect(e, &QLineEdit::textChanged, this, &FidPopulateDialog::check);
  connect(language_, &QComboBox::currentTextChanged, this, &FidPopulateDialog::check);
  connect(from_files_, &QRadioButton::toggled, this, &FidPopulateDialog::check);
  check();
}

QString FidPopulateDialog::problem() const {
  // IngestTask.checkArgumentValidity's.
  if (family_->text().trimmed().isEmpty()) return tr("Name the library's family");
  if (version_->text().trimmed().isEmpty()) return tr("Give the library's version");
  if (variant_->text().trimmed().isEmpty()) return tr("Give the library's variant");
  if (language_->currentText().trimmed().isEmpty()) return tr("Choose a language");
  if (from_files_->isChecked() && files_->count() == 0) return tr("Add the files to populate from");
  if (from_project_->isChecked() && folder_->currentText().isEmpty()) return tr("Choose the project folder");
  return {};
}

void FidPopulateDialog::check() {
  if (accept_button() != nullptr) set_waiting(problem());
}

FidPopulateRequest FidPopulateDialog::request() const {
  FidPopulateRequest r;
  r.family = family_->text().trimmed().toStdString();
  r.version = version_->text().trimmed().toStdString();
  r.variant = variant_->text().trimmed().toStdString();
  r.language = language_->currentText().trimmed().toStdString();
  r.compiler_specs = specs_->text().toStdString();
  r.source_languages = sources_->text().toStdString();
  r.base_library = base_->currentData().toString().toStdString();
  r.from_project = from_project_->isChecked();
  r.folder = folder_->currentText().toStdString();
  for (int i = 0; i < files_->count(); ++i) r.files.emplace_back(files_->item(i)->text().toStdString());
  for (const QString& line : common_->toPlainText().split(QLatin1Char('\n'))) {
    if (!line.trimmed().isEmpty()) r.common_symbols.push_back(line.trimmed().toStdString());
  }
  return r;
}

void FidPopulateDialog::set_request(const FidPopulateRequest& r) {
  family_->setText(qs(r.family));
  version_->setText(qs(r.version));
  variant_->setText(qs(r.variant));
  language_->setCurrentText(qs(r.language));
  specs_->setText(qs(r.compiler_specs));
  sources_->setText(qs(r.source_languages));
  if (const int i = base_->findData(qs(r.base_library)); i >= 0) base_->setCurrentIndex(i);
  (r.from_project ? from_project_ : from_files_)->setChecked(true);
  folder_->setCurrentText(qs(r.folder));
  files_->clear();
  for (const auto& f : r.files) files_->addItem(qs(f.string()));
  QStringList common;
  for (const std::string& s : r.common_symbols) common << qs(s);
  common_->setPlainText(common.join(QLatin1Char('\n')));
  check();
}

// --- A populate's result ------------------------------------------------------------------------

FidResultAnswer ask_fid_result(const analysis::FidPopulateResult& result, const std::vector<std::string>& skipped, const QString& database, QWidget* parent) {
  const int added = result.count(analysis::FidDisposition::Included);
  const int excluded = result.attempted() - added;
  // What's under the body: the counts, the most called names to check, and what was left out.
  auto* content = new QWidget;
  auto* layout = new QVBoxLayout(content);
  layout->setContentsMargins(0, 0, 0, 0);
  QString counts = QObject::tr("%1 left out by the language or compiler spec. %2 visited:").arg(count_text(result.programs_filtered, "program(s)"), count_text(result.attempted(), "function(s)"));
  counts += QStringLiteral("<ul>");
  for (std::size_t d = 1; d < analysis::kFidDispositions; ++d) {
    const auto disposition = static_cast<analysis::FidDisposition>(d);
    counts += QStringLiteral("<li>%1: %2</li>").arg(qs(std::string(analysis::fid_disposition_name(disposition)))).arg(result.count(disposition));
  }
  counts += QStringLiteral("</ul>") + QObject::tr("%n callee name(s) no record was found for.", nullptr, static_cast<int>(result.unresolved.size()));
  auto* text = new QLabel(counts, content);
  text->setWordWrap(true);
  layout->addWidget(text);
  std::vector<std::string> common;
  if (!result.most_called.empty()) {
    layout->addWidget(new QLabel(QObject::tr("Most called names; those checked become common symbols for Populate again:"), content));
    auto* called = new QListWidget(content);
    called->setObjectName(QStringLiteral("FidResultCalled"));
    for (const auto& c : result.most_called) {
      auto* item = new QListWidgetItem(QStringLiteral("%1  %2%3").arg(c.count, 5).arg(qs(c.name), c.very_common ? QObject::tr(" (common)") : QString()), called);
      item->setData(Qt::UserRole, qs(c.name));
      item->setFlags(item->flags() | Qt::ItemIsUserCheckable);
      item->setCheckState(Qt::Unchecked);
    }
    called->setMaximumHeight(200);
    // The card goes with its list: the names checked are kept as they change.
    QObject::connect(called, &QListWidget::itemChanged, called, [called, &common] {
      common.clear();
      for (int i = 0; i < called->count(); ++i) {
        if (called->item(i)->checkState() == Qt::Checked) common.push_back(called->item(i)->data(Qt::UserRole).toString().toStdString());
      }
    });
    layout->addWidget(called);
  }
  QStringList left;
  for (const auto& f : result.failures) {
    left << QStringLiteral("%1  %2 @%3: %4").arg(qs(f.domain_path), qs(f.name), hex(static_cast<std::int64_t>(f.entry)), qs(std::string(analysis::fid_disposition_name(f.disposition))));
  }
  for (const std::string& s : skipped) left << QObject::tr("skipped: %1").arg(qs(s));
  if (!left.isEmpty()) {
    layout->addWidget(new QLabel(QObject::tr("Left out:"), content));
    auto* list = new QPlainTextEdit(left.join(QLatin1Char('\n')), content);
    list->setReadOnly(true);
    list->setMaximumHeight(140);
    layout->addWidget(list);
  }
  Ask a;
  a.title = QObject::tr("Keep the library %1 in %2?").arg(result.library ? qs(result.library->str()) : QString(), database);
  const QString functions = QObject::tr("<b>%n</b> function(s)", nullptr, static_cast<int>(added));
  const QString programs = QObject::tr("<b>%n</b> program(s)", nullptr, static_cast<int>(result.programs));
  a.body = QObject::tr("%1 from %2; %3 left out.").arg(functions, programs, QString::number(excluded));
  if (!result.most_called.empty()) a.body += QLatin1Char(' ') + QObject::tr("Check names below to treat them as common symbols and populate again.");
  a.content = content;
  a.accept = QObject::tr("Keep");
  // Undo can't bring a discarded populate back: the red way out on the left.
  a.lose = QObject::tr("Discard");
  a.other = QObject::tr("Populate again");
  a.width = AskWidth::Large;
  const Answered answered = ask(parent, a);
  FidResultAnswer out;
  switch (answered.answer) {
    case Answer::Accept: out.choice = FidResultAnswer::Choice::Keep; break;
    case Answer::Other: out.choice = FidResultAnswer::Choice::Again; break;
    case Answer::Lose: out.choice = FidResultAnswer::Choice::Discard; break;
    // Escape and closing it only put it off.
    case Answer::Cancel: out.choice = FidResultAnswer::Choice::Later; break;
  }
  out.common_symbols = std::move(common);
  return out;
}

// --- Explain Function ID ------------------------------------------------------------------------

void show_fid_explanation(const analysis::FidExplanation& e, const QString& function, QWidget* parent) {
  auto* dialog = new FormDialog(parent, QStringLiteral("fid_explain"), QSize(860, e.candidates.empty() ? 0 : 420));
  dialog->setObjectName(QStringLiteral("FidExplainDialog"));
  dialog->set_beside();
  dialog->set_title(QObject::tr("Function ID of %1").arg(function));
  dialog->set_icon("fingerprint-pattern");
  if (!e.problem.empty()) {
    dialog->set_state(QObject::tr("Nothing to look up: %1").arg(qs(e.problem)));
  } else {
    dialog->set_state(qs(e.outcome));
    QString said = QObject::tr("Hash: %1 code units, full %2, specific %3 (+%4). %5 callee hash(es), %6 caller hash(es).\n"
                               "Instruction count threshold %7, multiple match threshold %8.")
                       .arg(e.hash->code_unit_size)
                       .arg(hex(e.hash->full_hash), hex(e.hash->specific_hash))
                       .arg(static_cast<int>(e.hash->specific_hash_additional_size))
                       .arg(e.children)
                       .arg(e.parents)
                       .arg(static_cast<double>(e.threshold))
                       .arg(static_cast<double>(e.multi_threshold));
    if (e.candidates.empty()) said += QLatin1Char('\n') + QObject::tr("No database has a function of this full hash.");
    auto* label = new QLabel(said, dialog);
    label->setTextFormat(Qt::PlainText);
    label->setWordWrap(true);
    label->setTextInteractionFlags(Qt::TextSelectableByMouse);
    dialog->body()->addWidget(label);
  }
  if (!e.candidates.empty()) {
    auto* table = new QTableWidget(static_cast<int>(e.candidates.size()), 9, dialog);
    table->setObjectName(QStringLiteral("FidExplainCandidates"));
    table->setHorizontalHeaderLabels({QObject::tr("Name"), QObject::tr("Library"), QObject::tr("Verdict"), QObject::tr("Score"), QObject::tr("Function"),
                                      QObject::tr("Callees"), QObject::tr("Callers"), QObject::tr("Specific"), QObject::tr("Domain path")});
    table->setEditTriggers(QAbstractItemView::NoEditTriggers);
    table->verticalHeader()->hide();
    for (int i = 0; i < static_cast<int>(e.candidates.size()); ++i) {
      const auto& c = e.candidates[static_cast<std::size_t>(i)];
      const QStringList cells = {qs(c.name),
                                 qs(c.library),
                                 qs(c.verdict),
                                 QString::number(static_cast<double>(c.overall()), 'f', 2),
                                 QString::number(static_cast<double>(c.function_score), 'f', 2),
                                 QString::number(static_cast<double>(c.child_score), 'f', 0),
                                 QString::number(static_cast<double>(c.parent_score), 'f', 0),
                                 c.specific ? QObject::tr("matches") : QObject::tr("differs"),
                                 qs(c.domain_path)};
      for (int col = 0; col < cells.size(); ++col) table->setItem(i, col, new QTableWidgetItem(cells[col]));
      table->item(i, 0)->setFont(code_font());  // a function's name
    }
    table->resizeColumnsToContents();
    table->horizontalHeader()->setStretchLastSection(true);
    dialog->body()->addWidget(table, 1);
  }
  dialog->show();
}

}  // namespace geryon::ui
