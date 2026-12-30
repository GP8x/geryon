#include "geryon/ui/import_dialog.hh"
#include "geryon/ui/drop_down.hh"

#include <QComboBox>
#include <QFileDialog>
#include <QFileInfo>
#include <QFormLayout>
#include <QListWidget>
#include <QLocale>
#include <QPushButton>
#include <QVBoxLayout>

#include <cstdint>
#include <string_view>
#include <system_error>

#include "geryon/compat/compat.hh"
#include "geryon/project/project.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui/words.hh"

namespace geryon::ui {

namespace {

QString text(std::string_view s) { return QString::fromUtf8(s.data(), static_cast<qsizetype>(s.size())); }

/// How wide a combo of long names is drawn, in characters: its longest item would make the form
/// as wide as itself.
constexpr int kComboChars = 30;

void fit_combo(QComboBox* box) {
  box->setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon);
  box->setMinimumContentsLength(kComboChars);
}

}  // namespace

ImportDialog::ImportDialog(const project::Project& project, const ghidra_env::Install& install, std::string folder, bool analyze,
                           std::vector<std::filesystem::path> files, QWidget* parent)
    : FormDialog(parent, QStringLiteral("import_with_ghidra"), QSize(640, files.size() > 1 ? 580 : 460)), project_(project), version_(install.version) {
  set_icon("import");
  // With several files, the list of them; a single file is the title's.
  files_ = new QListWidget(this);
  files_->setObjectName(QStringLiteral("ImportFiles"));
  files_->setSelectionMode(QAbstractItemView::ExtendedSelection);
  for (const auto& f : files) files_->addItem(QString::fromStdString(f.string()));
  body()->addWidget(files_, 1);

  QFormLayout* where = form_rows(body());
  folder_ = new QComboBox(this);
  folder_->setObjectName(QStringLiteral("ImportFolder"));
  folder_->setEditable(true);
  folder_->setToolTip(tr("The project folder they go in; one that isn't there is made"));
  (void)project_.walk([this](std::string_view f, const std::vector<project::FileEntry>&) { folder_->addItem(text(f)); });
  folder_->setCurrentText(QString::fromStdString(folder));
  where->addRow(tr("Folder"), folder_);

  analyze_ = new Switch(this);
  analyze_->setObjectName(QStringLiteral("ImportAnalyze"));
  analyze_->setChecked(analyze);
  body()->addWidget(option_row(tr("Analyze"), tr("Ghidra analyzes each program as it imports it, which takes longer"), analyze_, this));

  // Overrides: Ghidra decides unless one is chosen.
  language_ = new QComboBox(this);
  language_->setObjectName(QStringLiteral("ImportLanguage"));
  language_->setEditable(true);
  language_->setInsertPolicy(QComboBox::NoInsert);
  fit_combo(language_);
  language_->addItem(tr("Automatic (Ghidra chooses)"), QString());
  if (auto reg = lang::LanguageRegistry::scan(ghidra_env::processors_dir(install))) {
    languages_ = std::move(*reg);
    for (const auto& l : languages_->all()) {
      if (l.deprecated) continue;
      language_->addItem(QStringLiteral("%1 — %2").arg(QString::fromStdString(l.id), QString::fromStdString(l.description)), QString::fromStdString(l.id));
    }
  }
  new Completions(language_);
  body()->addWidget(option_row(tr("Language"), tr("Ghidra chooses one for each file unless it's set here"), language_, this));
  cspec_ = new QComboBox(this);
  cspec_->setObjectName(QStringLiteral("ImportCompiler"));
  fit_combo(cspec_);
  body()->addWidget(option_row(tr("Compiler"), tr("The language's default unless it's set here"), cspec_, this));
  loader_ = new QComboBox(this);
  loader_->setObjectName(QStringLiteral("ImportLoader"));
  fit_combo(loader_);
  loader_->addItem(tr("Automatic (Ghidra chooses)"), QString());
  if (install.profile != nullptr) {
    for (const compat::NameEntry& l : install.profile->loaders) {
      loader_->addItem(QStringLiteral("%1 (%2)").arg(text(l.name), text(l.value)), text(l.value));
    }
  }
  body()->addWidget(option_row(tr("Loader"), tr("Ghidra chooses the one that takes each file unless it's set here"), loader_, this));
  body()->addStretch();

  QPushButton* add = add_secondary(tr("Add files…"), false, "plus");
  remove_ = add_secondary(tr("Remove"), false, "minus");
  remove_->setToolTip(tr("Take the selected files off the list"));
  set_note(tr("Geryon shows the project read-only while Ghidra imports"));
  set_accept(tr("Import"));
  connect(add, &QPushButton::clicked, this, &ImportDialog::add_files);
  connect(remove_, &QPushButton::clicked, this, [this] {
    qDeleteAll(files_->selectedItems());
    validate();
  });
  connect(language_, &QComboBox::currentIndexChanged, this, &ImportDialog::language_changed);
  connect(folder_, &QComboBox::currentTextChanged, this, &ImportDialog::validate);
  language_changed();
  validate();
}

void ImportDialog::add_files() {
  const QStringList picked = QFileDialog::getOpenFileNames(this, tr("Choose files to import"));
  for (const QString& f : picked) files_->addItem(f);
  validate();
}

void ImportDialog::language_changed() {
  cspec_->clear();
  const QString id = language_->currentData().toString();
  const lang::LanguageDescription* l = (languages_ && !id.isEmpty()) ? languages_->find(id.toStdString()) : nullptr;
  cspec_->setEnabled(l != nullptr);
  cspec_->addItem(tr("Default"), QString());
  if (l != nullptr) {
    for (const auto& c : l->compiler_specs) cspec_->addItem(QString::fromStdString(c.name + " (" + c.id + ")"), QString::fromStdString(c.id));
  }
}

void ImportDialog::validate() {
  const int n = files_->count();
  if (n == 1) {
    set_title(tr("Import %1 with Ghidra").arg(QFileInfo(files_->item(0)->text()).fileName()));
  } else if (n == 0) {
    set_title(tr("Import files with Ghidra"));
  } else {
    set_title(tr("Import %1 files with Ghidra").arg(n));
  }
  files_->setVisible(n != 1);
  remove_->setVisible(n > 1);
  // How much there is, and who reads it: Ghidra recognizes the files as it imports them.
  QStringList state;
  if (n > 1) state << tr("%1 files").arg(n);
  std::uintmax_t bytes = 0;
  bool sized = false;
  for (int i = 0; i < n; ++i) {
    std::error_code ec;
    const std::uintmax_t size = std::filesystem::file_size(files_->item(i)->text().toStdString(), ec);
    if (ec) continue;
    bytes += size;
    sized = true;
  }
  if (sized) state << size_text(static_cast<std::int64_t>(bytes));
  const QString ghidra = version_.empty() ? tr("Ghidra") : tr("Ghidra %1").arg(text(version_));
  if (n > 0) state << (n == 1 ? tr("%1's headless import reads it") : tr("%1's headless import reads them")).arg(ghidra);
  set_state(state.join(QStringLiteral(" · ")));
  const bool ok = n > 0 && folder_->currentText().startsWith(QLatin1Char('/'));
  accept_button()->setEnabled(ok);
}

fallback::ImportRequest ImportDialog::request() const {
  fallback::ImportRequest r;
  r.project = project_.locator();
  r.folder = folder_->currentText().toStdString();
  for (int i = 0; i < files_->count(); ++i) r.files.emplace_back(files_->item(i)->text().toStdString());
  r.analyze = analyze_->isChecked();
  r.language = language_->currentData().toString().toStdString();
  r.compiler_spec = cspec_->currentData().toString().toStdString();
  r.loader = loader_->currentData().toString().toStdString();
  return r;
}

}  // namespace geryon::ui
