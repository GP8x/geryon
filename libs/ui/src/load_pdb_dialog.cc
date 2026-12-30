#include "geryon/ui/load_pdb_dialog.hh"

#include <QAbstractButton>
#include <QButtonGroup>
#include <QComboBox>
#include <QFileDialog>
#include <QFormLayout>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLayoutItem>
#include <QLineEdit>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QSignalBlocker>
#include <QTreeWidget>
#include <QVBoxLayout>

#include <algorithm>
#include <string_view>

#include "geryon/program/program.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui/icons.hh"
#include "geryon/ui_core/design.hh"
#include "icon_label.hh"

namespace geryon::ui {

namespace {

QString qs(const std::string& s) { return QString::fromStdString(s); }

/// Where a file chosen from disk was found: it stays through a search again.
constexpr std::string_view kChosen = "chosen";

/// The index a choice_control() shows.
int choice_of(const QWidget* control) {
  if (const auto* box = qobject_cast<const QComboBox*>(control)) return box->currentIndex();
  if (const auto* group = control->findChild<QButtonGroup*>()) return group->checkedId();
  return 0;
}

/// Shows `index` in a choice_control() without telling its listener.
void set_choice(QWidget* control, int index) {
  if (auto* box = qobject_cast<QComboBox*>(control)) {
    const QSignalBlocker quiet(box);
    box->setCurrentIndex(index);
  } else if (auto* group = control->findChild<QButtonGroup*>()) {
    if (QAbstractButton* segment = group->button(index)) segment->setChecked(true);
  }
}

/// What an identifier is: a GUID's 32 hex digits, or an older PDB's 8-digit signature.
QString id_word(const std::string& id) { return id.size() <= 8 ? QObject::tr("signature") : QObject::tr("GUID"); }

/// A file's name, from a path as the program records it (a Windows one too).
QString base_name(const std::string& path) {
  const std::size_t cut = path.find_last_of("/\\");
  return qs(cut == std::string::npos ? path : path.substr(cut + 1));
}

/// How near a file is to what the program records, in words.
QString match_words(const std::string& match) {
  if (match == "exact") return QObject::tr("matches");
  if (match == "age differs") return QObject::tr("age differs");
  if (match == "GUID differs") return QObject::tr("GUID differs");
  if (match == "chosen") return QObject::tr("chosen");
  return qs(match);
}

/// A file found or chosen that isn't the program's own: its GUID or age differs.
bool mismatched(const analysis::PdbFound& f) { return f.match != "exact" && f.match != "chosen"; }

/// A line of the warnings: its mark, then what it says.
enum class Mark : std::uint8_t { Warning, Info, Error };
QWidget* warning_line(Mark mark, const QString& text, QWidget* parent) {
  auto* line = new QWidget(parent);
  line->setObjectName(QStringLiteral("LoadPdbWarning"));
  auto* row = new QHBoxLayout(line);
  row->setContentsMargins(0, 0, 0, 0);
  row->setSpacing(space(Space::S));
  auto* glyph = new QLabel(line);
  const int px = icon_px(IconSize::Row);
  const char* name = mark == Mark::Warning ? "triangle-alert" : mark == Mark::Error ? "circle-x" : "info";
  const char* tone = mark == Mark::Warning ? "ui.warning" : mark == Mark::Error ? "ui.error" : "ui.secondary_text";
  set_label_icon(glyph, name, px, tone);
  row->addWidget(glyph, 0, Qt::AlignTop);
  auto* words = new QLabel(text, line);
  words->setObjectName(QStringLiteral("LoadPdbWarningText"));
  words->setTextFormat(Qt::RichText);
  words->setWordWrap(true);
  row->addWidget(words, 1);
  return line;
}

}  // namespace

LoadPdbDialog::LoadPdbDialog(const program::Program& program, Where where, QWidget* parent)
    : FormDialog(parent, QStringLiteral("load_pdb"), QSize(780, 0)), program_(program), where_(std::move(where)), identity_(analysis::pdb_identity(program)) {
  const QString program_name = qs(program.name());
  const QString id = identity_ ? id_word(identity_->unique_id) : tr("GUID");
  set_title(tr("Load symbols for %1 from a PDB").arg(program_name));
  set_icon("file-input");

  set_state(identity_ ? tr("The program records %1, %2 %3, age %4").arg(base_name(identity_->file), id, qs(identity_->unique_id)).arg(identity_->age)
                      : tr("The program records no PDB"));

  // The files found, the likely one chosen.
  body()->addWidget(form_heading(tr("Files found"), this));
  list_ = new QTreeWidget(this);
  list_->setObjectName(QStringLiteral("FormList"));
  list_->setHeaderLabels({tr("File"), tr("Found in"), id, tr("Age"), tr("Match")});
  list_->setRootIsDecorated(false);
  list_->setFrameShape(QFrame::NoFrame);
  list_->setSelectionMode(QAbstractItemView::SingleSelection);
  list_->setUniformRowHeights(true);
  list_->setTextElideMode(Qt::ElideMiddle);
  list_->header()->setStretchLastSection(false);
  list_->header()->setSectionResizeMode(QHeaderView::ResizeToContents);
  list_->header()->setSectionResizeMode(0, QHeaderView::Stretch);
  fit_to_rows(list_, 2, 8);
  body()->addWidget(list_);
  connect(list_, &QTreeWidget::itemSelectionChanged, this, &LoadPdbDialog::update_warnings);
  // In its place while there's none: what else would find one, and a file from disk.
  nothing_ = new QWidget(this);
  nothing_->setObjectName(QStringLiteral("LoadPdbNothing"));
  auto* none = new QVBoxLayout(nothing_);
  none->setContentsMargins(0, 0, 0, 0);
  none->setSpacing(space(Space::XS));
  none->addWidget(new QLabel(tr("No PDB found where Geryon looks"), nothing_));
  advice_ = new QLabel(nothing_);
  advice_->setObjectName(QStringLiteral("LoadPdbAdvice"));
  advice_->setProperty("quiet", true);
  advice_->setWordWrap(true);
  none->addWidget(advice_);
  auto* from_disk = new QPushButton(icon("folder-open"), tr("Choose a file…"), nothing_);
  from_disk->setToolTip(tr("A PDB from disk, whether it matches or not"));
  from_disk->setAutoDefault(false);
  connect(from_disk, &QPushButton::clicked, this, &LoadPdbDialog::browse);
  none->addSpacing(space(Space::XS));
  none->addWidget(from_disk, 0, Qt::AlignLeft);
  body()->addWidget(nothing_);

  // How to look: searched again as either changes (a segment clicked again searches again too).
  scope_ = choice_control({tr("Local"), tr("All")}, 1, this, [this](int) { search_again(); });
  body()->addWidget(option_row(tr("Search"), tr("The store and folders only, or every location; servers on the web are never asked"), scope_, this));
  match_ = choice_control({tr("%1 and age").arg(id), id, tr("Name")}, 0, this, [this](int) { search_again(); });
  body()->addWidget(option_row(tr("Match by"), tr("A looser match finds the files of other builds too, which load with a warning"), match_, this));

  // What the load does.
  body()->addWidget(form_heading(tr("Loading"), this));
  apply_ = choice_control({tr("All"), tr("Data types"), tr("Public symbols")}, 0, this, {});
  body()->addWidget(option_row(tr("Apply"), tr("Everything the PDB holds, or only its data types or its public symbols"), apply_, this));
  source_lines_ = new Switch(this);
  source_lines_->setChecked(true);
  body()->addWidget(option_row(tr("Source lines"), tr("Which source file and line each address comes from"), source_lines_, this));
  record_ = new Switch(this);
  body()->addWidget(option_row(tr("Remember the file"), tr("Kept in the program's PDB File option, for later analysis and Ghidra"), record_, this));

  // The warnings, as they come and go.
  auto* warnings = new QWidget(this);
  warnings->setObjectName(QStringLiteral("LoadPdbWarnings"));
  warnings_ = new QVBoxLayout(warnings);
  warnings_->setContentsMargins(0, 0, 0, 0);
  warnings_->setSpacing(space(Space::XS));
  body()->addWidget(warnings);
  body()->addStretch(1);

  choose_ = add_secondary(tr("Choose a file…"), false, "folder-open");
  choose_->setToolTip(tr("A PDB from disk, whether it matches or not"));
  connect(choose_, &QPushButton::clicked, this, &LoadPdbDialog::browse);
  QPushButton* locations = add_secondary(tr("Where to look…"), false, "search");
  locations->setToolTip(tr("The local store and the search locations"));
  connect(locations, &QPushButton::clicked, this, &LoadPdbDialog::edit_locations);
  set_accept(tr("Load"));
  search(false, false, false);
}

void LoadPdbDialog::search(bool local_only, bool ignore_age, bool ignore_guid) {
  // Ignoring the GUID matches by name alone, whatever the age.
  set_choice(scope_, local_only ? 0 : 1);
  set_choice(match_, ignore_guid ? 2 : ignore_age ? 1 : 0);
  problem_.clear();
  // What was chosen from disk stays.
  std::vector<analysis::PdbFound> kept;
  for (analysis::PdbFound& f : found_) {
    if (f.location == kChosen) kept.push_back(std::move(f));
  }
  found_ = analysis::find_pdb_files(program_, where_.storage, where_.search, false, ignore_age, ignore_guid, local_only);
  for (analysis::PdbFound& f : kept) found_.push_back(std::move(f));
  fill();
  // The first exact one is the likely choice.
  const auto exact = std::ranges::find(found_, std::string("exact"), &analysis::PdbFound::match);
  if (exact != found_.end()) list_->setCurrentItem(list_->topLevelItem(static_cast<int>(exact - found_.begin())));
  update_found();
  update_warnings();
}

void LoadPdbDialog::search_again() {
  const int match = choice_of(match_);
  search(choice_of(scope_) == 0, match >= 1, match == 2);
}

void LoadPdbDialog::fill() {
  const QSignalBlocker quiet(list_);
  list_->clear();
  for (const analysis::PdbFound& f : found_) {
    const QString place = f.location == kChosen ? tr("chosen from disk") : f.location == "." ? tr("beside the program") : qs(f.location);
    auto* item = new QTreeWidgetItem(list_, {qs(f.file.string()), f.compressed ? tr("%1, compressed").arg(place) : place, qs(f.unique_id), QString::number(f.age),
                                             match_words(f.match)});
    item->setToolTip(0, qs(f.file.string()));
    if (mismatched(f)) item->setIcon(4, icon("triangle-alert", "ui.warning"));
  }
}

void LoadPdbDialog::choose(const std::filesystem::path& file) {
  for (std::size_t i = 0; i < found_.size(); ++i) {
    if (found_[i].file == file) list_->setCurrentItem(list_->topLevelItem(static_cast<int>(i)));
  }
  update_warnings();
}

std::optional<analysis::PdbFound> LoadPdbDialog::chosen() const {
  const QList<QTreeWidgetItem*> picked = list_->selectedItems();
  if (picked.isEmpty()) return std::nullopt;
  const int row = list_->indexOfTopLevelItem(picked.front());
  if (row < 0 || static_cast<std::size_t>(row) >= found_.size()) return std::nullopt;
  return found_[static_cast<std::size_t>(row)];
}

analysis::PdbLoadOptions LoadPdbDialog::options() const {
  analysis::PdbLoadOptions o;
  const int apply = choice_of(apply_);
  o.control = apply == 1 ? analysis::PdbControl::DataTypesOnly : apply == 2 ? analysis::PdbControl::PublicSymbolsOnly : analysis::PdbControl::All;
  o.source_lines = source_lines_->isChecked();
  o.record = record_->isChecked();
  return o;
}

void LoadPdbDialog::update_found() {
  const bool none = found_.empty();
  list_->setVisible(!none);
  choose_->setVisible(!none);
  nothing_->setVisible(none);
  // Only what isn't chosen yet, and only where the program says what to look for.
  QStringList more;
  if (identity_ && choice_of(scope_) == 0) more << tr("Searching all looks in the other locations too.");
  if (identity_ && choice_of(match_) == 0) more << tr("Matching by %1 or by name alone also finds other builds' files.").arg(id_word(identity_->unique_id));
  if (identity_ && choice_of(match_) == 1) more << tr("Matching by name alone also finds other builds' files.");
  advice_->setText(more.join(QLatin1Char(' ')));
  advice_->setVisible(!more.isEmpty());
}

void LoadPdbDialog::update_warnings() {
  // The lines of the last time go: they're words alone, nothing of theirs is acting now.
  while (QLayoutItem* item = warnings_->takeAt(0)) {
    delete item->widget();
    delete item;
  }
  const auto c = chosen();
  const bool differs = c && mismatched(*c);
  const bool analyzed = identity_ && identity_->analyzed;
  QWidget* holder = warnings_->parentWidget();
  const auto add = [&](Mark mark, const QString& text) { warnings_->addWidget(warning_line(mark, text, holder)); };
  if (!problem_.isEmpty()) add(Mark::Error, problem_);
  if (differs) {
    add(Mark::Warning, tr("<b>The file doesn't match the program (%1):</b> its %2 %3, age %4.")
                           .arg(match_words(c->match), id_word(c->unique_id), qs(c->unique_id).toHtmlEscaped())
                           .arg(c->age));
  }
  if (analyzed) add(Mark::Warning, tr("The program is analyzed already: loading a PDB after analysis may give poorer results than having it found at the start."));
  if (identity_ && identity_->loaded) add(Mark::Warning, tr("A PDB is loaded already: this one is applied again over it."));
  if (c && c->compressed) add(Mark::Info, tr("A compressed file: what it holds is unpacked into Geryon's container cache and loaded from there."));
  // A load that may not fit is never taken silently: the button says so too.
  QPushButton* load = set_accept(differs || analyzed ? tr("Load anyway") : tr("Load"));
  load->setEnabled(c.has_value());
}

void LoadPdbDialog::browse() {
  const QString file = QFileDialog::getOpenFileName(this, tr("Choose a PDB for %1").arg(qs(program_.name())), QString(), tr("PDB files (*.pdb *.PDB);;All files (*)"));
  if (file.isEmpty()) return;
  auto picked = analysis::pdb_file_identity(file.toStdString());
  if (!picked) {
    problem_ = tr("<b>%1 isn't a PDB that can be read.</b>").arg(file.toHtmlEscaped());
    update_warnings();
    return;
  }
  problem_.clear();
  picked->location = std::string(kChosen);
  picked->match = !identity_                                 ? "chosen"
                  : picked->unique_id != identity_->unique_id ? "GUID differs"
                  : picked->age != identity_->age             ? "age differs"
                                                              : "exact";
  found_.push_back(std::move(*picked));
  fill();
  update_found();
  choose(file.toStdString());
}

void LoadPdbDialog::edit_locations() {
  // Symbol Server Config: the store, then the search locations in order.
  FormDialog box(this, QStringLiteral("pdb_symbol_locations"), QSize(600, 440));
  box.set_title(tr("Where to look for PDBs"));
  box.set_state(tr("Kept in your settings once a PDB is loaded"));
  box.set_icon("search");
  QFormLayout* rows = form_rows(box.body());
  auto* storage = new QLineEdit(qs(where_.storage), &box);
  storage->setObjectName(QStringLiteral("SymbolStorage"));
  storage->setPlaceholderText(tr("Beside the program (its import location)"));
  rows->addRow(tr("Local store"), path_control(storage, PathKind::Folder));
  auto* places = new QWidget(&box);
  auto* column = new QVBoxLayout(places);
  column->setContentsMargins(0, 0, 0, 0);
  column->setSpacing(space(Space::XS));
  auto* searched = new QPlainTextEdit(places);
  searched->setObjectName(QStringLiteral("SymbolSearch"));
  QStringList lines;
  for (const std::string& s : where_.search) lines << qs(s);
  searched->setPlainText(lines.join(QLatin1Char('\n')));
  column->addWidget(searched, 1);
  auto* under = new QHBoxLayout;
  under->setSpacing(space(Space::S));
  auto* hint = new QLabel(tr("One a line: a folder, \".\" for the program's own, or a server's URL, kept but never asked"), places);
  hint->setProperty("quiet", true);
  hint->setWordWrap(true);
  set_text_role(hint, TextRole::Small);
  under->addWidget(hint, 1);
  auto* add = new QPushButton(tr("Add a folder…"), places);
  add->setObjectName(QStringLiteral("SymbolSearchAdd"));
  connect(add, &QPushButton::clicked, &box, [searched, &box] {
    const QString folder = QFileDialog::getExistingDirectory(&box, tr("Choose a folder to look in"));
    if (folder.isEmpty()) return;
    const QString now = searched->toPlainText();
    searched->setPlainText(now.isEmpty() || now.endsWith(QLatin1Char('\n')) ? now + folder : now + QLatin1Char('\n') + folder);
  });
  under->addWidget(add, 0, Qt::AlignTop);
  column->addLayout(under);
  rows->addRow(tr("Search"), places);
  box.set_accept(tr("Search"));
  if (box.exec() != QDialog::Accepted) return;
  where_.storage = storage->text().trimmed().toStdString();
  where_.search.clear();
  for (const QString& line : searched->toPlainText().split(QLatin1Char('\n'), Qt::SkipEmptyParts)) {
    if (const QString place = line.trimmed(); !place.isEmpty()) where_.search.push_back(place.toStdString());
  }
  where_changed_ = true;
  // Everywhere, matched as the controls ask.
  const int match = choice_of(match_);
  this->search(false, match >= 1, match == 2);
}

}  // namespace geryon::ui
