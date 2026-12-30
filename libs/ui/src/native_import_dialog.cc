#include "geryon/ui/native_import_dialog.hh"

#include <QGuiApplication>
#include <QClipboard>
#include <QAbstractButton>
#include <QAction>
#include <QCheckBox>
#include <QComboBox>
#include <QCoreApplication>
#include <QDateTime>
#include <QFileDialog>
#include <QFileInfo>
#include <QFormLayout>
#include <QDropEvent>
#include <QFrame>
#include <QGridLayout>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QLocale>
#include <QMimeData>
#include <QPointer>
#include <QPushButton>
#include <QRegularExpression>
#include <QScrollArea>
#include <QSignalBlocker>
#include <QSpinBox>
#include <QTextBlock>
#include <QTextBrowser>
#include <QTextCursor>
#include <QTextDocument>
#include <QTextOption>
#include <QTreeWidget>
#include <QUrl>
#include <QVBoxLayout>

#include <algorithm>
#include <array>
#include <atomic>
#include <climits>
#include <cstdint>
#include <functional>
#include <map>
#include <mutex>
#include <system_error>
#include <thread>

#include "geryon/importer/importer_settings.hh"
#include "geryon/importer/packed.hh"
#include "geryon/program/program.hh"
#include "geryon/project/naming.hh"
#include "geryon/project/project_state.hh"
#include "geryon/settings/files.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui/drop_down.hh"
#include "geryon/ui/fonts.hh"
#include "geryon/ui/form_dialog.hh"
#include "geryon/ui/icons.hh"
#include "geryon/ui/main_window.hh"
#include "geryon/ui/messages.hh"
#include "geryon/ui/option_editors.hh"
#include "geryon/ui/set_language_dialog.hh"
#include "geryon/ui/theme_manager.hh"
#include "geryon/ui/words.hh"
#include "geryon/ui/workspace.hh"
#include "geryon/ui_core/design.hh"
#include "geryon/ui_core/tasks.hh"

namespace geryon::ui {

namespace {

enum Column { kFile, kFormat, kLanguage, kImporter };

QString text(std::string_view s) { return QString::fromUtf8(s.data(), static_cast<qsizetype>(s.size())); }

/// The format combo's items that aren't a loader.
constexpr int kGhidra = -1, kContainer = -2, kNone = -3, kOpenArchive = -4, kAddArchive = -5;
/// The language combo's item that opens the picker of every installed language.
const QString kAllLanguages = QStringLiteral("*");
/// LocalFileSystem's getMaxNameLength, which isNameTooLong takes as already too long.
constexpr int kMaxNameLength = 254;

using LanguagePair = std::pair<std::string, std::string>;

/// isLanguageNeeded: any of the loader's specs needs one.
bool requires_language(const loaders::SupportedSpecs& s) {
  return std::ranges::any_of(s.specs, [](const loaders::LoadSpec& spec) { return spec.requires_language; });
}

/// getPreferredLanguage: the language of the loader's one preferred spec; none if it has none or
/// several.
std::optional<LanguagePair> preferred_language(const loaders::SupportedSpecs& s) {
  std::optional<LanguagePair> found;
  for (const loaders::LoadSpec& spec : s.specs) {
    if (!spec.preferred) continue;
    if (found) return std::nullopt;
    found = LanguagePair{spec.language, spec.compiler_spec};
  }
  return found;
}

/// getSelectedLoadSpec: the loader, its first spec's image base, and the language chosen.
loaders::LoadSpec selected_spec(const loaders::SupportedSpecs& s, const std::optional<LanguagePair>& language) {
  loaders::LoadSpec spec;
  spec.loader = std::string(s.loader->name());
  spec.image_base = s.specs.empty() ? 0 : s.specs.front().image_base;
  spec.requires_language = requires_language(s);
  if (language) {
    spec.language = language->first;
    spec.compiler_spec = language->second;
  }
  return spec;
}

/// A language and its compiler, by the names the language picker has for them.
QString pair_text(const lang::LanguageRegistry& languages, const loaders::LoadSpec& s) {
  return text(s.language) + QStringLiteral(" · ") + compiler_name(languages.find(s.language), s.compiler_spec);
}

/// The same for a file's row, which says when it's the pair its loader recommends.
QString spec_text(const lang::LanguageRegistry& languages, const loaders::LoadSpec& s) {
  if (s.language.empty()) return QObject::tr("(choose a language)");
  const QString both = pair_text(languages, s);
  return s.preferred ? QObject::tr("%1 · recommended").arg(both) : both;
}

/// The pair as a choice: the recommended one says so quietly at its row's end.
void add_pair(QComboBox& box, const lang::LanguageRegistry& languages, const loaders::LoadSpec& s) {
  DropRow row;
  row.text = pair_text(languages, s);
  box.addItem(row.text, QStringList{text(s.language), text(s.compiler_spec)});
  if (!s.preferred) return;
  row.quiet = QObject::tr("recommended");
  box.setItemData(box.count() - 1, QVariant::fromValue(row), DropRows::RowRole);
}

/// A loader by the name it's known by: the letters in its brackets ("Executable and Linking
/// Format (ELF)" is ELF), else its whole name.
QString short_format(std::string_view loader) {
  const QString name = text(loader);
  const qsizetype open = name.lastIndexOf(QLatin1Char('('));
  if (open > 0 && name.endsWith(QLatin1Char(')')) && name.size() - open > 2) return name.mid(open + 1, name.size() - open - 2);
  return name;
}

/// A language in words: "x86 64-bit little endian".
QString language_words(const lang::LanguageDescription& d) {
  return QObject::tr("%1 %2-bit %3 endian").arg(text(d.processor)).arg(d.size).arg(text(d.endian));
}

QString file_name(const std::filesystem::path& file) { return QString::fromStdString(file.filename().string()); }

/// A file's size on disk; none for one that isn't there as itself (a file in a container).
std::optional<std::uintmax_t> size_of(const std::filesystem::path& file) {
  std::error_code ec;
  const std::uintmax_t size = std::filesystem::file_size(file, ec);
  if (ec) return std::nullopt;
  return size;
}

/// The raw message behind a strip's Details: in a card over `parent`, open and copyable.
void show_details(QWidget* parent, const QString& title, const QString& details) {
  Ask a;
  a.kind = AskKind::Error;
  a.title = title;
  a.details = details;
  a.details_open = true;
  a.cancel = QObject::tr("Close");
  a.width = AskWidth::Medium;
  (void)ask(parent, a);
}

/// A strip at the top of `into`, a column of `dialog`, saying what failed, its raw message behind
/// Details, in place of `old`; none for an empty title. The dialog stays usable under it.
QWidget* problem_strip(QWidget* dialog, QVBoxLayout* into, QWidget* old, const QString& title, const QString& details) {
  if (old != nullptr) {
    old->hide();
    old->deleteLater();  // it may be its own button's click that brings this
  }
  if (title.isEmpty()) return nullptr;
  auto* more = new QAction(QObject::tr("Details"), dialog);
  auto* strip = new NoticeBar("circle-x", title, QString(), {more}, false, dialog);
  strip->setObjectName(QStringLiteral("ProblemStrip"));
  more->setParent(strip);
  QObject::connect(more, &QAction::triggered, strip, [dialog, title, details] { show_details(dialog, title, details); });
  if (into != nullptr) into->insertWidget(0, strip);
  strip->show();
  return strip;
}

}  // namespace

/// LibraryPathsDialog: the project's library search paths in order, in PathnameTablePanel's
/// table: Up and Down (the first going last), Add (a folder, a file to look in, or the program's
/// import location "." if it isn't there) at the top, Remove, and Defaults, which fills the list
/// with them. Only Save paths saves the list (setLibraryPaths's LinkedHashSet: each path once),
/// with the project.
void edit_library_paths(QWidget* parent, const project::Project& project, const std::vector<std::string>& default_paths) {
  const auto defaults = [&] { return !default_paths.empty() ? default_paths : importer::ghidra_default_search_paths(); };
  const auto load = [&] {
    auto saved = project::saved_strings(project.locator(), project::kLoaderOptionsState, project::kLibrarySearchPaths);
    return saved && *saved ? **saved : defaults();
  };
  const QString unsaved = QObject::tr("The library search paths couldn't be saved");
  QString failure;              // why the last save failed, behind the strip's Details
  std::function<void()> again;  // the save, done again by Retry
  FormDialog box(parent, QStringLiteral("library_paths"), QSize(600, 440));
  box.set_title(QObject::tr("Library search paths for %1").arg(QString::fromStdString(project.locator().name)));
  box.set_icon("folder-tree");
  NoticeBar* failed = nullptr;  // over the list while a save has failed
  // Whether it was saved: if not, a strip says so and the dialog stays with the list as it is.
  const auto save = [&](const std::vector<std::string>& paths) {
    project::SavedValue list{"string", std::nullopt, std::vector<std::string>{}};
    for (const std::string& path : paths) {
      if (std::ranges::find(*list.values, path) == list.values->end()) list.values->push_back(path);
    }
    if (auto r = project::save_state(project.locator(), project::kLoaderOptionsState, {{std::string(project::kLibrarySearchPaths), list}}); !r) {
      failure = QString::fromStdString(r.error().message);
      if (failed == nullptr) {
        auto* retry = new QAction(QObject::tr("Retry"), &box);
        auto* details = new QAction(QObject::tr("Details"), &box);
        failed = new NoticeBar("circle-x", unsaved, QString(), {retry, details}, true, &box);
        failed->setObjectName(QStringLiteral("LibraryPathsUnsaved"));
        box.body()->insertWidget(0, failed);
        QObject::connect(retry, &QAction::triggered, &box, [&] {
          if (again) again();
        });
        QObject::connect(details, &QAction::triggered, &box, [&] { show_details(&box, unsaved, failure); });
      }
      failed->show();
      return false;
    }
    if (failed != nullptr) failed->hide();
    return true;
  };
  auto* table = new QTreeWidget(&box);
  table->setObjectName(QStringLiteral("LibraryPaths"));
  table->setHeaderLabels({QObject::tr("Path")});
  table->setHeaderHidden(true);
  table->setRootIsDecorated(false);
  table->setSelectionMode(QAbstractItemView::ExtendedSelection);
  table->setAccessibleName(QObject::tr("Library search paths"));
  const auto fill = [&](const std::vector<std::string>& paths, int select) {
    table->clear();
    for (const std::string& path : paths) {
      // The program's own folder in words, as Load Libraries says it.
      const bool own = path == ".";
      auto* item = new QTreeWidgetItem({own ? QObject::tr("beside the program") : QString::fromStdString(path)});
      item->setData(0, Qt::UserRole, QString::fromStdString(path));
      item->setToolTip(0, own ? QObject::tr("The folder each program was imported from") : QString::fromStdString(path));
      table->addTopLevelItem(item);
    }
    if (select >= 0 && select < table->topLevelItemCount()) table->setCurrentItem(table->topLevelItem(select));
    // How many, and that their order is the order they're searched in.
    box.set_state(QObject::tr("%n path(s), searched from the top", nullptr, table->topLevelItemCount()));
  };
  const auto paths = [&] {
    std::vector<std::string> out;
    for (int i = 0; i < table->topLevelItemCount(); ++i) out.push_back(table->topLevelItem(i)->data(0, Qt::UserRole).toString().toStdString());
    return out;
  };
  fill(load(), -1);
  const auto button = [&](const char* glyph, const QString& tip) {
    auto* b = new QPushButton(icon(glyph), QString(), &box);
    b->setToolTip(tip);
    return b;
  };
  auto* up = button("arrow-up", QObject::tr("Move the selected path up"));
  auto* down = button("arrow-down", QObject::tr("Move the selected path down"));
  auto* add = button("plus", QObject::tr("Add a path"));
  auto* remove = button("x", QObject::tr("Take the selected paths off the list"));
  QPushButton* reset = box.add_secondary(QObject::tr("Defaults"), false, "rotate-ccw");
  reset->setToolTip(QObject::tr("Fill the list with the default paths; nothing is saved until you save it"));
  // getSelectedRow: the first selected row.
  const auto selected_row = [&] {
    int first = -1;
    for (QTreeWidgetItem* item : table->selectedItems()) {
      const int row = table->indexOfTopLevelItem(item);
      if (first < 0 || row < first) first = row;
    }
    return first;
  };
  const auto move = [&](bool upward) {
    std::vector<std::string> list = paths();
    const int row = selected_row();
    if (row < 0 || row >= static_cast<int>(list.size())) return;
    const std::string path = list[static_cast<std::size_t>(row)];
    list.erase(list.begin() + row);
    // PathnameTableModel.moveUp and moveDown: past either end, to the other.
    int to = upward ? row - 1 : row + 1;
    if (to < 0) to = static_cast<int>(list.size());
    if (to > static_cast<int>(list.size())) to = 0;
    list.insert(list.begin() + to, path);
    fill(list, to);
  };
  QObject::connect(up, &QPushButton::clicked, &box, [&] { move(true); });
  QObject::connect(down, &QPushButton::clicked, &box, [&] { move(false); });
  QObject::connect(add, &QPushButton::clicked, &box, [&] {
    std::vector<std::string> list = paths();
    // GhidraFileChooser in FILES_AND_DIRECTORIES mode, which no system's chooser has: which of
    // the two is asked first. A file is a container to look in.
    Pick k;
    k.title = QObject::tr("Add which path?");
    k.rows = {{QObject::tr("A folder…"), QString()}, {QObject::tr("A file…"), QObject::tr("A container to look in, such as a zip")}};
    if (std::ranges::find(list, ".") == list.end()) k.rows.push_back({QObject::tr("Beside the program"), QObject::tr("The folder each program was imported from")});
    const std::optional<int> how = pick(&box, k);
    if (!how) return;
    QString path = QStringLiteral(".");
    if (*how == 0) path = QFileDialog::getExistingDirectory(&box, QObject::tr("Add a library path"));
    if (*how == 1) path = QFileDialog::getOpenFileName(&box, QObject::tr("Add a library path"));
    if (path.isEmpty()) return;
    list.insert(list.begin(), *how == 2 ? path.toStdString() : QFileInfo(path).absoluteFilePath().toStdString());
    fill(list, 0);
  });
  QObject::connect(remove, &QPushButton::clicked, &box, [&] {
    std::vector<int> rows;
    for (QTreeWidgetItem* item : table->selectedItems()) rows.push_back(table->indexOfTopLevelItem(item));
    if (rows.empty()) return;
    std::ranges::sort(rows);
    std::vector<std::string> list = paths();
    // PathnameTableModel.remove: each selected path by its value, the first that's equal going.
    std::vector<std::string> removed;
    for (const int row : rows) removed.push_back(list[static_cast<std::size_t>(row)]);
    for (const std::string& path : removed) {
      if (const auto it = std::ranges::find(list, path); it != list.end()) list.erase(it);
    }
    // The row after what went, else the last.
    int next = rows.back() + 1 - static_cast<int>(rows.size());
    if (next >= static_cast<int>(list.size())) next = static_cast<int>(list.size()) - 1;
    fill(list, next);
  });
  QObject::connect(reset, &QPushButton::clicked, &box, [&] { fill(defaults(), -1); });
  // updateButtonsEnabled: Up and Down for one selected row of several, Remove for any selected.
  const auto enable = [&] {
    const int selected = static_cast<int>(table->selectedItems().size());
    up->setEnabled(table->topLevelItemCount() > 1 && selected == 1);
    down->setEnabled(table->topLevelItemCount() > 1 && selected == 1);
    remove->setEnabled(selected > 0);
  };
  QObject::connect(table, &QTreeWidget::itemSelectionChanged, &box, enable);
  enable();
  auto* side = new QVBoxLayout;
  side->setSpacing(space(Space::XS));
  for (QPushButton* b : {up, down, add, remove}) side->addWidget(b);
  side->addStretch();
  auto* row = new QHBoxLayout;
  row->setSpacing(space(Space::S));
  row->addWidget(table, 1);
  row->addLayout(side);
  box.body()->addLayout(row, 1);
  box.set_accept(QObject::tr("Save paths"));
  // Save paths keeps the dialog while the list can't be saved; Retry on the strip tries again.
  again = [&] {
    if (save(paths())) box.accept();
  };
  box.set_accept_check([&] { return save(paths()); });
  box.exec();
}

namespace {

/// Calls `changed` as what `editor` holds changes, whatever kind of field it is.
void on_change(QWidget* editor, const std::function<void()>& changed) {
  QList<QWidget*> all = editor->findChildren<QWidget*>();
  all.prepend(editor);
  for (QWidget* w : all) {
    if (auto* line = qobject_cast<QLineEdit*>(w)) {
      QObject::connect(line, &QLineEdit::textChanged, editor, changed);
    } else if (auto* combo = qobject_cast<QComboBox*>(w)) {
      QObject::connect(combo, &QComboBox::currentIndexChanged, editor, changed);
    } else if (auto* button = qobject_cast<QAbstractButton*>(w); button != nullptr && button->isCheckable()) {
      QObject::connect(button, &QAbstractButton::toggled, editor, changed);
    } else if (auto* list = qobject_cast<QListWidget*>(w)) {
      QObject::connect(list, &QListWidget::itemChanged, editor, changed);
    }
  }
}

/// What a dialog's options couldn't do: what failed, and the raw message behind it.
using OptionsFailed = std::function<void(const QString& title, const QString& details)>;

/// A loader's options (OptionsDialog) for `file` loaded with `spec`, each a described row: what
/// `options_io` holds, else what the project remembers over the defaults; true, with
/// `options_io` as it was left, if they're taken. Where they can't be shown, `failed` says why.
bool edit_loader_options(QWidget* parent, const project::Project& project, const importer::Importer& importer, const std::vector<std::string>& default_paths,
                         const std::filesystem::path& file, const loaders::LoadSpec& spec, std::optional<std::vector<loaders::Option>>& options_io,
                         const loaders::ExistingProgram* into, const OptionsFailed& failed) {
  const QString name = file_name(file);
  auto provider = loaders::ByteProvider::open(file);
  if (!provider) {
    failed(QObject::tr("Couldn't read %1, so its options can't be shown").arg(name), QString::fromStdString(provider.error().message));
    return false;
  }
  // The language parses what's typed for an address.
  std::unique_ptr<loaders::Language> language;
  if (const lang::LanguageDescription* d = importer.environment().languages.find(spec.language)) {
    if (auto opened = loaders::Language::open(*d, spec.compiler_spec)) language = std::move(*opened);
  }
  std::vector<loaders::Option> options;
  if (options_io) {
    options = *options_io;
  } else if (auto o = importer.options_for(project, spec, *provider, into)) {
    options = std::move(*o);
  } else {
    failed(QObject::tr("Couldn't get %1's options for %2").arg(text(spec.loader), name), QString::fromStdString(o.error().message));
    return false;
  }
  const loaders::Loader* loader = loaders::find_loader(spec.loader);
  FormDialog box(parent, QStringLiteral("loader_options"), QSize(620, 560));
  box.set_title(QObject::tr("%1 options for %2").arg(short_format(spec.loader), name));
  box.set_state(spec.language.empty() ? text(spec.loader) : text(spec.loader) + QStringLiteral(" · ") + spec_text(importer.environment().languages, spec));
  box.set_icon("sliders-horizontal");
  // The options in a pane that scrolls: a loader can have twenty.
  box.set_body_flush(true);
  auto* pane = new QScrollArea(&box);
  pane->setObjectName(QStringLiteral("FormPane"));
  pane->setWidgetResizable(true);
  pane->setFrameShape(QFrame::NoFrame);
  pane->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
  pane->viewport()->setAutoFillBackground(false);
  auto* page = new QWidget;
  page->setObjectName(QStringLiteral("FormPaneContent"));
  auto* column = new QVBoxLayout(page);
  column->setContentsMargins(FormDialog::body_margins());
  column->setSpacing(space(Space::M));
  struct Field {
    std::size_t index;
    QWidget* editor;
  };
  std::vector<Field> editors;
  // An editor's value into `o`, and why it isn't one if it isn't.
  const auto take_one = [&](QWidget* editor, loaders::Option& o) {
    if (auto* on = qobject_cast<Switch*>(editor)) {
      o.value = on->isChecked();
      return QString();
    }
    if (auto* number = qobject_cast<QSpinBox*>(editor)) {
      o.value = std::int64_t{number->value()};
      return QString();
    }
    return take_option_value(editor, o, language.get());
  };
  const auto problem_of = [&](std::size_t i, QWidget* editor) {
    loaders::Option as_typed = options[i];
    return take_one(editor, as_typed);
  };
  // What the loader says of the options together, in the foot; Use options waits while anything
  // is wrong.
  std::function<void()> judge;
  std::vector<std::size_t> shown;
  for (std::size_t i = 0; i < options.size(); ++i) {
    if (!options[i].hidden) shown.push_back(i);
  }
  std::ranges::stable_sort(shown, {}, [&options](std::size_t i) { return option_rank(options[i].name); });
  for (const std::size_t i : shown) {
    loaders::Option& o = options[i];
    const OptionWords words = option_words(o);
    if (o.name == loaders::kLibrarySearchPathsOption) {
      // LibrarySearchPathDummyOption: the paths are the project's, set in a dialog of their own.
      auto* edit = new QPushButton(QObject::tr("Edit paths…"), page);
      edit->setObjectName(QStringLiteral("LibraryPathsEdit"));
      QObject::connect(edit, &QPushButton::clicked, &box, [&] { edit_library_paths(&box, project, default_paths); });
      column->addWidget(option_row(words.title, words.description, edit, page));
      continue;
    }
    // AddressOption's editor: no address is the default space's 0.
    if (o.kind == loaders::Option::Kind::Address && language != nullptr) {
      if (auto* a = std::get_if<std::optional<loaders::AddressValue>>(&o.value); a != nullptr && !*a) *a = loaders::AddressValue{language->default_space().name, 0};
    }
    // On and off is a switch, a whole number a stepper; the rest are the option editors' fields.
    QWidget* editor = nullptr;
    if (o.kind == loaders::Option::Kind::Boolean) {
      auto* on = new Switch(page);
      on->setChecked(o.as_bool());
      on->setAccessibleName(words.title);
      editor = on;
    } else if (o.kind == loaders::Option::Kind::Integer) {
      auto* number = new QSpinBox(page);
      number->setRange(0, INT_MAX);
      number->setValue(static_cast<int>(std::clamp<std::int64_t>(o.as_long(), 0, INT_MAX)));
      number->setAccessibleName(words.title);
      editor = number;
    } else {
      editor = make_option_editor(o, language.get(), project, page);
    }
    column->addWidget(option_row(words.title, words.description, editor, page));
    // What can't be taken is said as it's typed, under its row.
    on_change(editor, [&, i, editor] {
      set_field_problem(editor, problem_of(i, editor));
      judge();
    });
    editors.push_back({i, editor});
  }
  if (shown.empty()) {
    auto* none = new QLabel(QObject::tr("%1 has no options to set.").arg(text(spec.loader)), page);
    none->setProperty("quiet", true);
    none->setWordWrap(true);
    column->addWidget(none);
  }
  column->addStretch(1);
  pane->setWidget(page);
  page->setAutoFillBackground(false);  // the card shows through, as setWidget would fill it
  box.body()->addWidget(pane, 1);
  // The editors' values into `into_options`, whether all were taken.
  const auto take = [&](std::vector<loaders::Option>& into_options) {
    bool all = true;
    for (const Field& field : editors) all = take_one(field.editor, into_options[field.index]).isEmpty() && all;
    return all;
  };
  std::vector<loaders::Option> accepted_options;
  QPushButton* use = box.set_accept(QObject::tr("Use options"));
  // OptionsDialog's OK: the values, then the loader's validator.
  judge = [&] {
    std::vector<loaders::Option> edited = options;
    const bool taken = take(edited);
    QString wrong;
    if (taken && loader != nullptr && language != nullptr) {
      if (auto v = loader->validate_options(*provider, spec, edited, *language, into)) wrong = QString::fromStdString(*v);
    }
    box.set_check(wrong);
    use->setEnabled(taken && wrong.isEmpty());
  };
  judge();
  box.set_accept_check([&] {
    std::vector<loaders::Option> edited = options;
    if (!take(edited)) return false;
    accepted_options = std::move(edited);
    return true;
  });
  const std::vector<loaders::Option> before = options;
  const bool accepted = box.exec() == QDialog::Accepted;
  std::vector<loaders::Option> left = accepted ? std::move(accepted_options) : options;
  if (!accepted) (void)take(left);  // what was changed, as far as it parses
  // Ghidra's option editors put what's changed in the project's state as it changes, whether the
  // dialog's then accepted or not.
  std::vector<loaders::Option> changed;
  for (std::size_t i = 0; i < left.size(); ++i) {
    if (left[i].value != before[i].value) changed.push_back(left[i]);
  }
  if (auto r = importer.remember(project, changed); !r) {
    notify_error(parent, QObject::tr("Couldn't keep %1's changed options in the project").arg(text(spec.loader)), QString::fromStdString(r.error().message));
  }
  if (!accepted) return false;
  options_io = std::move(left);
  return true;
}

/// The form's size with a list of several files, and the rows the list shows at least.
constexpr QSize kSeveral(760, 580);
constexpr int kFileRows = 5;
/// The least of the file's name, and of the format and the language, that a narrow list shows.
constexpr int kLeastName = 160, kLeastWords = 120;

/// The list's columns at their words' widths where they fit. Where they don't, the format and the
/// language give way, the longer first, then the file's name down to its least.
void fit_files(QTreeWidget* list) {
  const QHeaderView* header = list->header();
  std::array<int, 4> want{};
  for (int c = 0; c < static_cast<int>(want.size()); ++c) {
    int widest = header->sectionSizeHint(c);
    for (int i = 0; i < list->topLevelItemCount(); ++i) {
      widest = std::max(widest, list->fontMetrics().horizontalAdvance(list->topLevelItem(i)->text(c)) + 2 * space(Space::M));
    }
    want[static_cast<std::size_t>(c)] = widest;
  }
  want[kFile] = std::max(want[kFile], kLeastName);
  int over = -list->viewport()->width();
  for (const int w : want) over += w;
  if (over > 0) {
    // The longer down to the shorter first, then both by as much.
    const int shorter = std::max(std::min(want[kFormat], want[kLanguage]), kLeastWords);
    int& longer = want[kFormat] >= want[kLanguage] ? want[kFormat] : want[kLanguage];
    const int first = std::clamp(over, 0, std::max(0, longer - shorter));
    longer -= first;
    over -= first;
    for (const Column c : {kFormat, kLanguage}) {
      int& w = want[static_cast<std::size_t>(c)];
      const int less = std::clamp(c == kFormat ? (over + 1) / 2 : over, 0, std::max(0, w - kLeastWords));
      w -= less;
      over -= less;
    }
    if (over > 0) want[kFile] = std::max(kLeastName, want[kFile] - over);
  } else {
    want[kFile] -= over;
  }
  for (int c = 0; c < static_cast<int>(want.size()); ++c) list->setColumnWidth(c, want[static_cast<std::size_t>(c)]);
}

/// Calls `fit` as what it watches is given another size.
class Refit final : public QObject {
 public:
  Refit(std::function<void()> fit, QObject* parent) : QObject(parent), fit_(std::move(fit)) {}

 protected:
  bool eventFilter(QObject* watched, QEvent* event) override {
    if (event->type() == QEvent::Resize) fit_();
    return QObject::eventFilter(watched, event);
  }

 private:
  std::function<void()> fit_;
};

/// The files among what's dragged; none for anything else.
std::vector<std::filesystem::path> dropped_files(const QMimeData& data) {
  std::vector<std::filesystem::path> files;
  const QList<QUrl> urls = data.urls();
  for (const QUrl& url : urls) {
    if (const QFileInfo file(url.toLocalFile()); url.isLocalFile() && file.isFile()) files.emplace_back(file.absoluteFilePath().toStdString());
  }
  return files;
}

}  // namespace

NativeImportDialog::NativeImportDialog(const project::Project& project, const importer::Importer& importer, std::string engine,
                                       std::vector<std::string> default_search_paths, std::string folder, std::vector<std::filesystem::path> files,
                                       QWidget* parent)
    // A single file's form is short; a list of several wants room. Each is remembered at its size.
    : FormDialog(parent, files.size() > 1 ? QStringLiteral("import_files") : QStringLiteral("import"), files.size() > 1 ? kSeveral : QSize(600, 440)),
      project_(project),
      importer_(importer),
      engine_(std::move(engine)),
      default_paths_(std::move(default_search_paths)) {
  set_icon("import");
  // With several files, each one's format, language and importer at a glance; the rows under the
  // list set the one chosen.
  list_ = new QTreeWidget(this);
  list_->setObjectName(QStringLiteral("ImportFiles"));
  list_->setColumnCount(4);
  list_->setHeaderLabels({tr("File"), tr("Format"), tr("Language"), tr("Importer")});
  list_->setRootIsDecorated(false);
  list_->setUniformRowHeights(true);
  list_->setSelectionMode(QAbstractItemView::ExtendedSelection);
  list_->setTextElideMode(Qt::ElideMiddle);
  // The file's name keeps its room; the format and the language give way after it (fit_files).
  list_->header()->setStretchLastSection(false);
  list_->setMinimumHeight(kFileRows * row_height(current_density()) + list_->header()->sizeHint().height() + 2 * list_->frameWidth());
  list_->viewport()->installEventFilter(new Refit([this] { fit_files(list_); }, list_));
  body()->addWidget(list_, 1);
  empty_ = new EmptyState(this);
  empty_->setObjectName(QStringLiteral("ImportEmpty"));
  empty_->setMinimumHeight(kFileRows * row_height(current_density()) + list_->header()->sizeHint().height());
  auto* choose = new QAction(icon("plus"), tr("Add files…"), this);
  connect(choose, &QAction::triggered, this, &NativeImportDialog::choose_files);
  empty_->set_empty(EmptyPicture::Tree, tr("Drop files here, or add them"), {}, {choose});
  body()->addWidget(empty_, 1);
  setAcceptDrops(true);

  // Where it goes: a single file's name, and the folder they all go in.
  where_ = form_rows(body());
  name_ = new QLineEdit(this);
  name_->setObjectName(QStringLiteral("ImportName"));
  name_->setToolTip(tr("The program's name in the project; folders before it, with /, are made under the folder"));
  folder_ = new QComboBox(this);
  folder_->setObjectName(QStringLiteral("ImportFolder"));
  folder_->setEditable(true);
  folder_->setToolTip(tr("The project folder it goes in; one that isn't there is made"));
  (void)project_.walk([this](std::string_view f, const std::vector<project::FileEntry>&) { folder_->addItem(text(f)); });
  folder_->setCurrentText(QString::fromStdString(folder));
  where_->addRow(tr("Name"), name_);
  where_->addRow(tr("Folder"), folder_);

  depth_ = new QSpinBox(this);
  depth_->setObjectName(QStringLiteral("ImportDepth"));
  depth_->setRange(1, 16);
  depth_->setToolTip(tr("1: a container's own files; 2: also those of a container among them (a rootfs.tar.gz in a firmware zip); and so on"));
  depth_row_ = option_row(tr("Containers deep"), tr("1 imports a container's own files, 2 also those of a container in it"), depth_, this);
  body()->addWidget(depth_row_);

  // How the chosen file is read: under its name when there are several.
  current_ = new QLabel(this);
  current_->setObjectName(QStringLiteral("ImportCurrent"));
  current_->setTextFormat(Qt::PlainText);
  set_text_role(current_, TextRole::Strong);
  body()->addWidget(current_);
  format_ = new QComboBox(this);
  format_->setObjectName(QStringLiteral("ImportFormat"));
  format_->setSizeAdjustPolicy(QComboBox::AdjustToContents);
  // What import.engine sends where: only the Apple inputs Geryon leaves to Ghidra go there unasked.
  format_->setToolTip(engine_ == "ghidra"   ? tr("Every file goes to Ghidra's headless import (import.engine); choose a loader to import it natively.")
                      : engine_ == "native" ? tr("Every file imports natively (import.engine).")
                                            : tr("A dyld shared cache or a kernelcache goes to Ghidra's headless import; choose it here to send another file there."));
  format_row_ = option_row(tr("Format"), tr("The loader that reads it, or Ghidra's headless import"), format_, this);
  body()->addWidget(format_row_);
  language_ = new QComboBox(this);
  language_->setObjectName(QStringLiteral("ImportLanguage"));
  language_->setSizeAdjustPolicy(QComboBox::AdjustToContents);
  language_row_ = option_row(tr("Language"), tr("The processor and compiler it's read as"), language_, this);
  body()->addWidget(language_row_);
  // The loader's options: its defaults until they're set, in a dialog of their own.
  auto* options = new QWidget(this);
  auto* options_line = new QHBoxLayout(options);
  options_line->setContentsMargins(0, 0, 0, 0);
  options_line->setSpacing(space(Space::M));
  options_state_ = new QLabel(options);
  options_state_->setObjectName(QStringLiteral("ImportOptionsState"));
  options_state_->setProperty("quiet", true);
  options_button_ = new QPushButton(tr("Set…"), options);
  options_button_->setObjectName(QStringLiteral("ImportOptions"));
  options_line->addWidget(options_state_);
  options_line->addWidget(options_button_);
  options_row_ = option_row(tr("Loader options"), tr("The loader's defaults until they're set for this import"), options, this);
  body()->addWidget(options_row_);

  body()->addStretch();

  add_button_ = add_secondary(tr("Add files…"), false, "plus");
  remove_button_ = add_secondary(tr("Remove"), false, "minus");
  remove_button_->setToolTip(tr("Take the selected files off the list"));
  // A container's files browsed rather than imported.
  browse_button_ = add_secondary(tr("Open as container"), false, "folder-open");
  browse_button_->setToolTip(tr("Browse its files in a Container tab instead of importing them"));
  ok_ = set_accept(tr("Import"));
  set_accept_check([this] {
    validate();
    return problem_.isEmpty();
  });

  connect(add_button_, &QPushButton::clicked, this, &NativeImportDialog::choose_files);
  connect(remove_button_, &QPushButton::clicked, this, &NativeImportDialog::remove_selected);
  connect(options_button_, &QPushButton::clicked, this, &NativeImportDialog::edit_options);
  connect(list_, &QTreeWidget::currentItemChanged, this, &NativeImportDialog::show_row);
  connect(format_, &QComboBox::currentIndexChanged, this, &NativeImportDialog::choose_format);
  connect(language_, &QComboBox::currentIndexChanged, this, &NativeImportDialog::choose_language);
  connect(browse_button_, &QPushButton::clicked, this, [this] { browse_row(current_row()); });
  // keyTyped: the user's own name is kept while it's a good one.
  connect(name_, &QLineEdit::textEdited, this, [this] {
    user_named_ = true;
    validate();
  });
  connect(folder_, &QComboBox::currentTextChanged, this, &NativeImportDialog::validate);
  add_files(files);
  // With no file yet that's the one thing to do.
  if (rows_.empty()) empty_->buttons().front()->setFocus();
}

void NativeImportDialog::choose_files() {
  std::vector<std::filesystem::path> more;
  const QStringList chosen = QFileDialog::getOpenFileNames(this, tr("Choose files to import"));
  for (const QString& f : chosen) more.emplace_back(f.toStdString());
  if (!more.empty()) add_files(more);
}

void NativeImportDialog::dragEnterEvent(QDragEnterEvent* event) {
  if (!dropped_files(*event->mimeData()).empty()) event->acceptProposedAction();
}

void NativeImportDialog::dropEvent(QDropEvent* event) {
  const std::vector<std::filesystem::path> files = dropped_files(*event->mimeData());
  if (files.empty()) return;
  event->acceptProposedAction();
  add_files(files);
}

std::string NativeImportDialog::folder() const {
  std::string f = folder_->currentText().trimmed().toStdString();
  if (f.empty()) f = "/";
  // FSUtilities.appendPath(projectRootPath, the name's own folders).
  if (names_one()) {
    const QString n = typed_name();
    const int slash = static_cast<int>(n.lastIndexOf(QLatin1Char('/')));
    QString under = slash < 0 ? QString() : n.left(slash);
    while (under.startsWith(QLatin1Char('/'))) under.remove(0, 1);
    if (!under.isEmpty()) f += (f.ends_with('/') ? "" : "/") + under.toStdString();
  }
  return f;
}

std::string NativeImportDialog::name() const {
  if (!names_one()) return {};
  const QString n = typed_name();
  return n.mid(n.lastIndexOf(QLatin1Char('/')) + 1).toStdString();
}

bool NativeImportDialog::names_one() const { return rows_.size() == 1 && !rows_.front().plan.container && !rows_.front().ghidra && !rows_.front().archive; }

QString NativeImportDialog::typed_name() const { return name_->text().trimmed(); }

int NativeImportDialog::row_of(QTreeWidgetItem* item) const { return list_->indexOfTopLevelItem(item); }

int NativeImportDialog::current_row() const {
  QTreeWidgetItem* item = list_->currentItem();
  const int index = item != nullptr ? row_of(item) : -1;
  return index >= 0 && index < static_cast<int>(rows_.size()) ? index : -1;
}

int NativeImportDialog::container_depth() const { return depth_->value(); }

void NativeImportDialog::set_container_depth(int depth) { depth_->setValue(depth); }

void NativeImportDialog::browse_row(int row) {
  if (row < 0 || row >= static_cast<int>(rows_.size()) || !rows_[static_cast<std::size_t>(row)].plan.container) return;
  browse_ = rows_[static_cast<std::size_t>(row)].plan.file;
  done(kBrowse);
}

void NativeImportDialog::update_name_row() {
  const bool one = names_one();
  where_->setRowVisible(name_, one);
  const bool containers = std::ranges::any_of(rows_, [](const Row& r) { return r.plan.container; });
  depth_row_->setVisible(containers);
  // The list for several files; a single one is the title's, and with none there's how to add some.
  list_->setVisible(rows_.size() > 1);
  const bool filled = !rows_.empty() && empty_->isAncestorOf(focusWidget());  // by its button: the keyboard goes on
  empty_->setVisible(rows_.empty());
  add_button_->setVisible(!rows_.empty());
  remove_button_->setVisible(rows_.size() > 1);
  if (filled) (one ? static_cast<QWidget*>(name_) : list_)->setFocus();
  if (one) {
    const Row& row = rows_.front();
    const std::filesystem::path& file = row.plan.file;
    if (file != named_for_) {
      // Another file: the name typed was for the one before.
      named_for_ = file;
      user_named_ = false;
    }
    // setName: getSuggestedName (the format's Loader.getPreferredFileName, else the file's name),
    // unless the user's own name is a good one.
    if (!user_named_ || !name_problem().isEmpty()) {
      const std::string base = file.filename().string();
      const loaders::Loader* loader = row.loader >= 0 ? row.plan.supported[static_cast<std::size_t>(row.loader)].loader : nullptr;
      name_->setText(QString::fromStdString(loader != nullptr ? loader->preferred_file_name(base) : base));
    }
  }
  validate();
}

QString NativeImportDialog::folder_problem() const {
  // Typed, where Ghidra's is picked from the project's tree: a path a project can hold.
  const QString f = folder_->currentText().trimmed();
  if (!f.isEmpty() && !f.startsWith(QLatin1Char('/'))) return tr("A folder's path starts with /");
  for (const QString& part : f.split(QLatin1Char('/'), Qt::SkipEmptyParts)) {
    if (auto r = project::check_item_name(part.toStdString()); !r) return tr("A folder can't be called %1").arg(part);
  }
  return {};
}

QString NativeImportDialog::name_problem() const {
  // validateName.
  const QString n = typed_name();
  const QString last = n.mid(n.lastIndexOf(QLatin1Char('/')) + 1);
  if (n.isEmpty()) return {};  // missing, not wrong
  for (const QChar c : n) {
    const char16_t u = c.unicode();
    if (u != u'/' && (u < 0x20 || u > 0xff || QStringLiteral("\\'`\"*:<>?|").contains(c))) return tr("A name can't have %1 in it").arg(c);
  }
  if (last.trimmed().isEmpty()) return tr("The program's name comes after the last /");
  // A name the project has isn't a problem here: the import asks what to do with it.
  if (std::ranges::any_of(n.split(QLatin1Char('/')), [](const QString& part) { return part.size() >= kMaxNameLength; })) {
    return tr("A name has %1 characters at most").arg(kMaxNameLength - 1);
  }
  return {};
}

void NativeImportDialog::validate() {
  // What's typed and wrong is said under its field; what's still to be chosen waits in the foot.
  const QString folder_wrong = folder_problem();
  const QString name_wrong = names_one() ? name_problem() : QString();
  set_field_problem(folder_, folder_wrong);
  set_field_problem(name_, name_wrong);
  QString waiting;
  for (const Row& r : rows_) {
    if (r.ghidra || r.plan.container || r.archive) continue;
    const QString file = file_name(r.plan.file);
    if (r.loader < 0) {
      waiting = engine_ == "native" ? tr("%1 is in no format Geryon reads").arg(file) : tr("Choose how %1 is read").arg(file);
    } else if (!r.spec || !r.spec->complete()) {
      waiting = tr("Choose a language for %1").arg(file);
    }
    if (!waiting.isEmpty()) break;
  }
  if (waiting.isEmpty() && names_one() && typed_name().isEmpty()) waiting = tr("Type a name for the program");
  set_waiting(waiting);
  problem_ = !waiting.isEmpty() ? waiting : !folder_wrong.isEmpty() ? folder_wrong : name_wrong;
  if (problem_.isEmpty() && rows_.empty()) problem_ = tr("Add a file to import");  // the empty list says it
  ok_->setEnabled(problem_.isEmpty());
  update_options();
  update_header();
}

QString NativeImportDialog::recognized(const Row& row) const {
  QStringList parts;
  if (row.archive) {
    parts << tr("Data type archive");
  } else if (row.plan.container) {
    parts << tr("A container: the files in it are imported");
  } else {
    if (row.plan.ghidra) {
      parts << tr("Left to Ghidra: %1").arg(text(*row.plan.ghidra));
    } else if (!row.plan.native) {
      parts << tr("No format recognized");
    } else if (row.loader >= 0) {
      parts << short_format(row.plan.supported[static_cast<std::size_t>(row.loader)].loader->name());
    }
    if (!row.ghidra && row.spec && !row.spec->language.empty()) {
      if (const lang::LanguageDescription* d = importer_.environment().languages.find(row.spec->language)) parts << language_words(*d);
    }
    if (row.ghidra && !row.plan.ghidra) parts << tr("for Ghidra's headless import");
  }
  if (const auto size = size_of(row.plan.file)) parts << size_text(static_cast<std::int64_t>(*size));
  return parts.join(QStringLiteral(" · "));
}

void NativeImportDialog::update_header() {
  const std::size_t n = rows_.size();
  if (n == 0) {
    set_title(tr("Import files"));
    set_state({});
    return;
  }
  if (n == 1) {
    set_title(tr("Import %1").arg(file_name(rows_.front().plan.file)));
    set_state(recognized(rows_.front()));
    return;
  }
  set_title(tr("Import %1 files").arg(n));
  // How many of them are known for what they are, and how much there is.
  const auto known = static_cast<std::size_t>(
      std::ranges::count_if(rows_, [](const Row& r) { return r.archive || r.plan.container || r.plan.native || r.plan.ghidra.has_value(); }));
  QString state = known == n ? tr("%1 files, all recognized").arg(n) : tr("%1 files · %2 recognized").arg(n).arg(known);
  std::uintmax_t bytes = 0;
  bool sized = false;
  for (const Row& r : rows_) {
    if (const auto size = size_of(r.plan.file)) {
      bytes += *size;
      sized = true;
    }
  }
  if (sized) state += QStringLiteral(" · ") + size_text(static_cast<std::int64_t>(bytes));
  set_state(state);
}

QString NativeImportDialog::options_problem() const {
  const int index = current_row();
  if (index < 0) return tr("Add a file to set its loader's options");
  const Row& row = rows_[static_cast<std::size_t>(index)];
  if (row.archive) return tr("A data type archive has no options");
  if (row.ghidra || row.plan.container || !row.spec || !row.spec->complete()) return tr("Choose a native format and language first");
  return {};
}

void NativeImportDialog::update_options() {
  if (options_button_ == nullptr) return;
  // Set… for one file with a native loader and language; why not, when it's off.
  const QString why = options_problem();
  options_button_->setEnabled(why.isEmpty());
  options_button_->setToolTip(why);
  const bool set = why.isEmpty() && rows_[static_cast<std::size_t>(current_row())].options.has_value();
  options_state_->setText(!why.isEmpty() ? QString() : set ? tr("Set for this import") : tr("Defaults"));
  options_button_->setText(set ? tr("Change…") : tr("Set…"));
}

void NativeImportDialog::show_problem(const QString& title, const QString& details) {
  problem_strip_ = problem_strip(this, body(), problem_strip_, title, details);
}

void NativeImportDialog::add_files(const std::vector<std::filesystem::path>& files) {
  {
    // The rows' controls follow once all are in.
    const QSignalBlocker quiet(list_);
    for (const std::filesystem::path& f : files) {
      Row row;
      row.plan = importer_.plan(f);
      // A data type archive is no program: it opens in Data Types, or is copied in (GdtLoader).
      row.archive = importer::is_packed_archive(f);
      // import.engine: Ghidra's for everything, native only, or native first, where only the
      // Apple inputs Geryon leaves to Ghidra go to it unasked; another format Geryon has no loader
      // for goes there when its row says so.
      row.ghidra = !row.archive && (engine_ == "ghidra" || (engine_ == "native_first" && row.plan.ghidra.has_value()));
      if (!row.archive && !row.plan.container && !row.plan.supported.empty()) {
        row.loader = 0;  // the first loader, as the dialog's combo starts
        row.spec = selected_spec(row.plan.supported.front(), preferred_language(row.plan.supported.front()));
      }
      rows_.push_back(std::move(row));
      (void)new QTreeWidgetItem(list_);
      describe(static_cast<int>(rows_.size()) - 1);
    }
    if (list_->currentItem() == nullptr && list_->topLevelItemCount() > 0) list_->setCurrentItem(list_->topLevelItem(0));
  }
  if (rows_.size() > 1) grow_to(kSeveral);
  show_row();
  update_name_row();
}

void NativeImportDialog::remove_selected() {
  std::vector<int> gone;
  for (QTreeWidgetItem* item : list_->selectedItems()) gone.push_back(row_of(item));
  if (gone.empty() && current_row() >= 0) gone.push_back(current_row());
  std::ranges::sort(gone, std::greater<>());
  {
    // The list and the rows stay in step while both shrink: the controls follow after.
    const QSignalBlocker quiet(list_);
    for (const int i : gone) {
      if (i < 0 || i >= static_cast<int>(rows_.size())) continue;
      delete list_->takeTopLevelItem(i);
      rows_.erase(rows_.begin() + i);
    }
    if (list_->currentItem() == nullptr && list_->topLevelItemCount() > 0) list_->setCurrentItem(list_->topLevelItem(0));
  }
  show_row();
  update_name_row();
}

void NativeImportDialog::describe(int index) {
  QTreeWidgetItem* item = list_->topLevelItem(index);
  if (item == nullptr || index < 0 || index >= static_cast<int>(rows_.size())) return;
  const Row& row = rows_[static_cast<std::size_t>(index)];
  item->setText(kFile, file_name(row.plan.file));
  item->setToolTip(kFile, QString::fromStdString(row.plan.file.string()));
  const loaders::SupportedSpecs* s = row.loader >= 0 ? &row.plan.supported[static_cast<std::size_t>(row.loader)] : nullptr;
  QString format, language;
  if (row.archive) {
    format = row.add_archive ? tr("Data type archive: add a copy to the project") : tr("Data type archive: open it in Data Types");
    language = tr("(none needed)");
  } else if (row.ghidra) {
    format = tr("Ghidra's headless import");
    language = tr("Ghidra chooses");
  } else if (row.plan.container) {
    format = tr("Archive: each file in it, in a folder named for it");
    language = tr("each file's own");
  } else if (s != nullptr) {
    format = text(s->loader->name());
    language = !requires_language(*s) ? tr("(none needed)") : row.spec ? spec_text(importer_.environment().languages, *row.spec) : tr("(choose a language)");
  } else {
    format = tr("(no native loader takes it)");
  }
  item->setText(kFormat, format);
  item->setText(kLanguage, language);
  item->setText(kImporter, row.ghidra ? tr("Ghidra (headless)") : tr("Native"));
  item->setToolTip(kImporter, row.archive ? tr("A data type archive") : QString::fromStdString(row.plan.reason));
  item->setToolTip(kFormat, format);
  item->setToolTip(kLanguage, language);
  fit_files(list_);
}

void NativeImportDialog::show_row() {
  const int index = current_row();
  const bool any = index >= 0;
  current_->setVisible(any && rows_.size() > 1);
  for (QWidget* w : {format_row_, language_row_, options_row_}) w->setVisible(any);
  browse_button_->setVisible(any && rows_[static_cast<std::size_t>(index)].plan.container);
  if (!any) {
    update_options();
    return;
  }
  const Row& row = rows_[static_cast<std::size_t>(index)];
  current_->setText(file_name(row.plan.file));
  // Filled for this row without telling the row it was chosen.
  const QSignalBlocker quiet_format(format_);
  const QSignalBlocker quiet_language(language_);
  format_->clear();
  language_->clear();
  language_->setEnabled(true);
  if (row.archive) {
    format_->addItem(tr("Data type archive: open it in Data Types"), kOpenArchive);
    format_->addItem(tr("Data type archive: add a copy to the project"), kAddArchive);
    format_->setItemData(0, tr("Opens the file in the Data Types panel as it is; nothing's copied"), Qt::ToolTipRole);
    format_->setItemData(1, tr("Saves its types into the project as a project archive named for the file"), Qt::ToolTipRole);
    format_->setCurrentIndex(row.add_archive ? 1 : 0);
    language_->addItem(tr("(none needed)"));
    language_->setEnabled(false);
    update_options();
    return;
  }
  if (row.plan.container) {
    format_->addItem(tr("Archive: each file in it, in a folder named for it"), kContainer);
  } else {
    for (std::size_t i = 0; i < row.plan.supported.size(); ++i) format_->addItem(text(row.plan.supported[i].loader->name()), static_cast<int>(i));
  }
  if (engine_ != "native") format_->addItem(tr("Ghidra's headless import"), kGhidra);
  if (format_->count() == 0) format_->addItem(tr("(no native loader takes it)"), kNone);
  const int want = row.ghidra ? kGhidra : row.plan.container ? kContainer : row.loader >= 0 ? row.loader : kNone;
  int current = 0;
  for (int i = 0; i < format_->count(); ++i) {
    if (format_->itemData(i).toInt() == want) current = i;
  }
  format_->setCurrentIndex(current);
  if (!row.ghidra && row.loader >= 0) {
    const loaders::SupportedSpecs& s = row.plan.supported[static_cast<std::size_t>(row.loader)];
    if (!requires_language(s)) {
      // A loader that needs no language has nothing to choose.
      language_->addItem(tr("(none needed)"));
      language_->setEnabled(false);
    } else {
      // Each item holds its language and compiler spec: the loader's, then one chosen from every
      // installed language, then the way to choose another in the language picker.
      language_->addItem(tr("(choose a language)"), QStringList{});
      bool named = false;
      for (const loaders::LoadSpec& spec : s.specs) {
        if (spec.language.empty()) continue;
        add_pair(*language_, importer_.environment().languages, spec);
        named = true;
      }
      const auto has = [this](const QStringList& pair) {
        for (int i = 0; i < language_->count(); ++i) {
          if (language_->itemData(i).toStringList() == pair) return i;
        }
        return -1;
      };
      if (row.spec && !row.spec->language.empty()) {
        const QStringList now{text(row.spec->language), text(row.spec->compiler_spec)};
        if (has(now) < 0) add_pair(*language_, importer_.environment().languages, *row.spec);
      }
      // NewLanguagePanel's "Show Only Recommended" let go of: every installed pair, in the picker.
      language_->addItem(named ? tr("Other language…") : tr("Choose a language…"), QStringList{kAllLanguages});
      const int selected = row.spec && !row.spec->language.empty() ? has({text(row.spec->language), text(row.spec->compiler_spec)}) : 0;
      language_->setCurrentIndex(std::max(0, selected));
    }
  } else {
    language_->addItem(row.plan.container ? tr("each file's own") : row.ghidra ? tr("Ghidra chooses") : QString());
    language_->setEnabled(false);
  }
  update_options();
}

void NativeImportDialog::choose_format(int i) {
  const int index = current_row();
  if (index < 0 || i < 0) return;
  Row& row = rows_[static_cast<std::size_t>(index)];
  const int which = format_->itemData(i).toInt();
  if (row.archive) {
    row.add_archive = which == kAddArchive;
    describe(index);
    validate();
    return;
  }
  // selectedLoaderChanged: the preferred language, and the loader's own options.
  row.ghidra = which == kGhidra;
  row.options.reset();
  row.loader = which >= 0 ? which : -1;
  row.spec.reset();
  if (which >= 0) {
    const loaders::SupportedSpecs& s = row.plan.supported[static_cast<std::size_t>(which)];
    row.spec = selected_spec(s, preferred_language(s));
  }
  describe(index);
  // The languages are the format's: filled again once the combo whose signal this is is done.
  QMetaObject::invokeMethod(this, [this] {
    show_row();
    update_name_row();
  }, Qt::QueuedConnection);
}

void NativeImportDialog::choose_language(int i) {
  const int index = current_row();
  if (index < 0 || i < 0) return;
  Row& row = rows_[static_cast<std::size_t>(index)];
  if (row.loader < 0) return;
  const QStringList pair = language_->itemData(i).toStringList();
  if (pair == QStringList{kAllLanguages}) {
    // Once the combo's signal is done: the picker is modal.
    QMetaObject::invokeMethod(this, [this, index] { pick_language(index); }, Qt::QueuedConnection);
    return;
  }
  // setSelectedLanguage leaves the options as they are.
  const loaders::SupportedSpecs& s = row.plan.supported[static_cast<std::size_t>(row.loader)];
  row.spec = selected_spec(s, pair.size() == 2 ? std::optional(LanguagePair{pair[0].toStdString(), pair[1].toStdString()}) : std::nullopt);
  describe(index);
  validate();
}

void NativeImportDialog::pick_language(int index) {
  if (index < 0 || index >= static_cast<int>(rows_.size()) || rows_[static_cast<std::size_t>(index)].loader < 0 || rows_[static_cast<std::size_t>(index)].ghidra) {
    show_row();
    return;
  }
  const Row& row = rows_[static_cast<std::size_t>(index)];
  const loaders::SupportedSpecs& s = row.plan.supported[static_cast<std::size_t>(row.loader)];
  const lang::LanguageRegistry& languages = importer_.environment().languages;
  std::optional<LanguagePair> now;
  if (row.spec && !row.spec->language.empty()) now = LanguagePair{row.spec->language, row.spec->compiler_spec};
  // The processor of the language it has, else of one its loader names: its languages first.
  std::string named = now ? now->first : std::string();
  for (const loaders::LoadSpec& spec : s.specs) {
    if (named.empty() && !spec.language.empty()) named = spec.language;
  }
  const lang::LanguageDescription* known = named.empty() ? nullptr : languages.find(named);
  Picker k;
  k.title = tr("Which language and compiler for %1?").arg(file_name(row.plan.file));
  k.body = tr("Read as <b>%1</b>").arg(text(s.loader->name()).toHtmlEscaped());
  k.icon = "cpu";
  k.accept = tr("Choose language");
  const LanguageRows all = language_rows(k, languages, known != nullptr ? known->processor : std::string(), now);
  if (const std::optional<PickedRow> picked = pick_in_dialog(this, k)) {
    // setSelectedLanguage leaves the options as they are.
    const auto [language, compiler] = all.at(picked->row, picked->choice);
    rows_[static_cast<std::size_t>(index)].spec = selected_spec(s, LanguagePair{language, compiler});
  }
  describe(index);
  show_row();
  validate();
}

void NativeImportDialog::edit_options() {
  // Set… is off, saying why, where there are none to set.
  if (!options_problem().isEmpty()) return;
  Row& row = rows_[static_cast<std::size_t>(current_row())];
  // As they're set now; a Cancel leaves them so.
  auto options = row.options;
  show_problem({}, {});
  if (edit_loader_options(this, project_, importer_, default_paths_, row.plan.file, *row.spec, options, nullptr,
                          [this](const QString& title, const QString& details) { show_problem(title, details); })) {
    row.options = std::move(options);
  }
  update_options();
}

AddToProgramDialog::AddToProgramDialog(const project::Project& project, const importer::Importer& importer, std::vector<std::string> default_search_paths,
                                       const program::Program& program, const QString& program_path, std::filesystem::path file, bool analyze,
                                       QWidget* parent)
    : FormDialog(parent, QStringLiteral("add_to_program"), QSize(600, 0)), project_(project), importer_(importer), default_paths_(std::move(default_search_paths)) {
  set_title(tr("Add %1 to %2").arg(QString::fromStdString(file.filename().string()), program_path.section(QLatin1Char('/'), -1)));
  set_state(QString::fromStdString(file.string()));
  set_icon("import");
  plan_ = importer_.plan_into(file, program);
  existing_ = importer::existing_program(program);
  if (auto p = loaders::ByteProvider::open(file)) provider_.emplace(std::move(*p));
  if (const lang::LanguageDescription* d = importer_.environment().languages.find(program.language_id())) {
    if (auto opened = loaders::Language::open(*d, program.compiler_spec_id())) language_ = std::move(*opened);
  }
  format_ = new QComboBox(this);
  for (const loaders::SupportedSpecs& s : plan_.supported) format_->addItem(text(s.loader->name()));
  // The rest is the program's, and can't be changed.
  auto* language = new QLineEdit(text(program.language_id()) + QStringLiteral(" (") + text(program.compiler_spec_id()) + QStringLiteral(")"), this);
  language->setEnabled(false);
  const int slash = static_cast<int>(program_path.lastIndexOf(QLatin1Char('/')));
  auto* folder = new QLineEdit(slash <= 0 ? QStringLiteral("/") : program_path.left(slash), this);
  folder->setEnabled(false);
  auto* name = new QLineEdit(program_path.mid(slash + 1), this);
  name->setEnabled(false);
  analyze_ = new QCheckBox(tr("Analyze"), this);
  analyze_->setChecked(analyze);
  auto* options = new QPushButton(tr("Options…"), this);
  status_ = new QLabel(this);
  status_->setWordWrap(true);
  QVBoxLayout* layout = body();
  QFormLayout* form = form_rows(layout);
  form->addRow(tr("Format"), format_);
  form->addRow(tr("Language"), language);
  form->addRow(tr("Folder"), folder);
  form->addRow(tr("Program"), name);
  auto* row = new QHBoxLayout;
  row->addWidget(analyze_);
  row->addStretch();
  row->addWidget(options);
  layout->addLayout(row);
  layout->addWidget(status_);
  set_accept(tr("Add"));
  connect(format_, &QComboBox::currentIndexChanged, this, [this] {
    // selectedLoaderChanged: the options go back to the loader's.
    options_.reset();
    validate();
  });
  connect(options, &QPushButton::clicked, this, [this] {
    const auto s = spec();
    if (!s) return;
    // AddToProgramDialog.getOptions: the defaults afresh, and a Cancel keeps what was accepted.
    std::optional<std::vector<loaders::Option>> fresh;
    problem_strip_ = problem_strip(this, body(), problem_strip_, {}, {});
    const auto failed = [this](const QString& title, const QString& details) {
      problem_strip_ = problem_strip(this, body(), problem_strip_, title, details);
    };
    if (edit_loader_options(this, project_, importer_, default_paths_, plan_.file, *s, fresh, &existing_, failed)) {
      options_ = std::move(fresh);
      validate();
    }
  });
  validate();
}

AddToProgramDialog::~AddToProgramDialog() = default;

std::optional<loaders::LoadSpec> AddToProgramDialog::spec() const {
  const int i = format_->currentIndex();
  if (i < 0 || i >= static_cast<int>(plan_.supported.size())) return std::nullopt;
  return plan_.supported[static_cast<std::size_t>(i)].specs.front();
}

bool AddToProgramDialog::analyze() const { return analyze_->isChecked(); }

void AddToProgramDialog::validate() {
  QPushButton* ok = accept_button();
  ok->setEnabled(false);
  const auto s = spec();
  if (!s) {
    status_->setText(plan_.reason.empty() ? tr("Choose a format") : QString::fromStdString(plan_.reason));
    return;
  }
  if (!provider_ || language_ == nullptr) {
    status_->setText(tr("The file or the program's language can't be read."));
    return;
  }
  const loaders::Loader* loader = plan_.supported[static_cast<std::size_t>(format_->currentIndex())].loader;
  const std::vector<loaders::Option> options = options_ ? *options_ : loader->default_options(*provider_, *s, language_.get(), &existing_);
  if (auto wrong = loader->validate_options(*provider_, *s, options, *language_, &existing_)) {
    status_->setText(QString::fromStdString(*wrong));
    return;
  }
  status_->clear();
  ok->setEnabled(true);
}

Result<std::shared_ptr<const ImportServices>> import_services(const std::filesystem::path& root, const compat::Profile* profile) {
  static std::mutex lock;
  static std::map<std::filesystem::path, std::shared_ptr<const ImportServices>> cache;
  std::lock_guard guard(lock);
  if (auto it = cache.find(root); it != cache.end()) return it->second;
  if (profile == nullptr) return fail(Errc::Unsupported, "no compatibility profile for the Ghidra at " + root.string());
  auto languages = lang::LanguageRegistry::scan(root / "Ghidra" / "Processors");
  if (!languages) return std::unexpected(languages.error());
  auto opinions = lang::read_opinions(root / "Ghidra");
  if (!opinions) return std::unexpected(opinions.error());
  auto services = std::make_shared<ImportServices>(ImportServices{std::move(*languages), {}, profile, root});
  services->opinions = lang::OpinionService::build(*opinions, services->languages);
  cache.emplace(root, services);
  return std::shared_ptr<const ImportServices>(std::move(services));
}

NativeRun run_native_imports(QWidget* parent, project::Project& project, const importer::Importer& importer, std::vector<NativeJob> jobs,
                             TaskRegistry* tasks) {
  // A card holds the project while the worker imports into it; the task list has the same row.
  Progress shown;
  shown.title = jobs.size() == 1 ? QObject::tr("Importing %1").arg(QString::fromStdString(jobs.front().request.file.filename().string()))
                                 : QObject::tr("Importing %1 files").arg(jobs.size());
  shown.subject = QObject::tr("Into %1").arg(QString::fromStdString(project.locator().name));
  shown.icon = "import";
  shown.what = QObject::tr("files");
  ProgressCard progress(parent, shown);
  NativeRun run;
  TaskRegistry::Id task = 0;
  if (tasks != nullptr && !jobs.empty()) {
    Task t;
    t.kind = TaskKind::Import;
    t.title = jobs.size() == 1 ? QObject::tr("Importing %1").arg(QString::fromStdString(jobs.front().request.file.filename().string())).toStdString()
                               : QObject::tr("Importing %n file(s)", nullptr, static_cast<int>(jobs.size())).toStdString();
    t.subject = jobs.front().request.file.string();
    t.origin = "import";
    t.state = TaskState::Running;
    TaskRegistry::Controls controls;
    controls.cancel = [&progress] { progress.stop(); };
    task = tasks->add(std::move(t), std::move(controls));
  }
  std::thread worker([&] {
    const std::atomic<bool>& canceled = progress.stopped();
    for (std::size_t i = 0; i < jobs.size() && !canceled; ++i) {
      NativeJob& job = jobs[i];
      job.request.canceled = &canceled;
      const QString file = QString::fromStdString(job.request.file.filename().string());
      const auto n = static_cast<std::int64_t>(jobs.size());
      progress.step(QObject::tr("Importing %1").arg(file), static_cast<std::int64_t>(i), n);
      if (task != 0) {
        QMetaObject::invokeMethod(QCoreApplication::instance(), [file, i, tasks, task, n] { tasks->progress(task, static_cast<std::int64_t>(i), n, file.toStdString()); }, Qt::QueuedConnection);
      }
      if (job.archive) {
        // GdtLoader: the archive saved into the project as a project archive.
        const loaders::Environment env = importer.environment();
        auto saved = importer::import_archive(project, job.request.file, job.request.folder, env.profile, importer.store(), job.request.name, job.request.conflict());
        Result<importer::ImportResult> result = saved.transform([](const importer::PackedImport& p) {
          importer::ImportResult r;
          r.log.push_back("Added the data type archive " + p.path);
          return r;
        });
        run.items.push_back({job.request.file.string(), job.request.folder, false, false, std::move(result)});
      } else if (job.container) {
        importer::BatchOptions batch;
        batch.recursive = true;
        batch.depth = job.depth;
        for (importer::BatchItem& item : importer.import_batch(project, job.request, batch)) {
          const bool stopped = !item.result && importer::is_cancellation(item.result.error());
          run.items.push_back({std::move(item.source), std::move(item.folder), item.skipped, stopped, std::move(item.result)});
        }
      } else {
        auto result = importer.import(project, job.request);
        const bool stopped = !result && importer::is_cancellation(result.error());
        run.items.push_back({job.request.file.string(), job.request.folder, false, stopped, std::move(result)});
      }
    }
    progress.finish();
  });
  progress.wait();
  worker.join();
  run.canceled = progress.stopped();
  if (task != 0) {
    const auto failed = std::ranges::count_if(run.items, [](const NativeImported& item) { return !item.result && !item.canceled; });
    const auto made = std::ranges::count_if(run.items, [](const NativeImported& item) { return item.result.has_value(); });
    const TaskState state = run.canceled ? TaskState::Canceled : failed > 0 && made == 0 ? TaskState::Failed : TaskState::Succeeded;
    QString said = QObject::tr("Imported %n file(s)", nullptr, static_cast<int>(made));
    if (failed > 0) said += QObject::tr(", %n failed", nullptr, static_cast<int>(failed));
    tasks->progress(task, static_cast<std::int64_t>(jobs.size()), static_cast<std::int64_t>(jobs.size()));
    tasks->finish(task, state, said.toStdString());
  }
  return run;
}

std::string ask_import_conflict(QWidget* parent, const QStringList& paths) {
  const int count = static_cast<int>(paths.size());
  if (count == 0) return "keep_both";
  const auto name_of = [](const QString& path) { return path.mid(path.lastIndexOf(QLatin1Char('/')) + 1); };
  const auto folder_of = [](const QString& path) {
    const int slash = static_cast<int>(path.lastIndexOf(QLatin1Char('/')));
    return slash <= 0 ? QStringLiteral("/") : path.left(slash);
  };
  const QString name = name_of(paths.front());
  Ask a;
  a.kind = AskKind::Question;
  a.title = count == 1 ? QObject::tr("The project has %1 already: keep both, replace it or skip it?").arg(name)
                       : QObject::tr("The project has %1 of these files already: keep both, replace or skip?").arg(count);
  // The names, each with its folder quiet beside it, the first twelve.
  auto* list = new QWidget;
  auto* grid = new QGridLayout(list);
  grid->setContentsMargins(0, 0, 0, 0);
  const auto label = [list](const QString& words, bool quiet) {
    auto* l = new QLabel(words, list);
    l->setTextFormat(Qt::PlainText);
    l->setProperty("quiet", quiet);
    return l;
  };
  const int shown = std::min(count, 12);
  for (int i = 0; i < shown; ++i) {
    grid->addWidget(label(name_of(paths[i]), false), i, 0);
    grid->addWidget(label(folder_of(paths[i]), true), i, 1);
  }
  if (count > shown) grid->addWidget(label(QObject::tr("… and %1 more").arg(count - shown), true), shown, 0, 1, 2);
  grid->setColumnStretch(1, 1);
  a.content = list;
  const QString example = count == 1 ? name : QObject::tr("name");
  a.rows = {{QObject::tr("Keep both"), QObject::tr("Each new one is saved beside it as %1.0, %1.1 …, and so are libraries found taken").arg(example)},
            {QObject::tr("Replace"),
             count == 1 ? QObject::tr("The one in the project goes, its libraries too; undo can't bring it back")
                        : QObject::tr("The ones in the project go, their libraries too; undo can't bring them back"),
             true, count == 1 ? QObject::tr("Replace %1").arg(name) : QObject::tr("Replace %1 files").arg(count)},
            {QObject::tr("Skip"), count == 1 ? QObject::tr("It isn't imported; the rest are") : QObject::tr("These aren't imported; the rest are")}};
  a.accept = QObject::tr("Import");
  a.width = AskWidth::Medium;
  // The tick sets import.on_conflict to the way chosen, in the user's settings the window keeps.
  MainWindow* window = parent != nullptr ? qobject_cast<MainWindow*>(parent->window()) : nullptr;
  if (window != nullptr) {
    a.tick = QObject::tr("Don't ask again");
    a.tick_setting = QStringLiteral("import.on_conflict");
  }
  const Answered r = ask(parent, a);
  if (!r.accepted()) return {};
  static constexpr std::array<const char*, 3> kWays = {"keep_both", "replace", "skip"};
  const std::string way = r.row >= 0 && r.row < static_cast<int>(kWays.size()) ? kWays[static_cast<std::size_t>(r.row)] : kWays[0];
  if (r.ticked && window != nullptr) {
    settings::Store& store = window->workspace().store();
    if (store.set(importer::keys::on_conflict.name, way, settings::Scope::User)) (void)settings::save_scope(store, settings::Scope::User, window->workspace().config_dir());
  }
  return way;
}

namespace {

/// A fact's name in a program's own list ("# of Memory Blocks") in the window's words ("Memory
/// blocks"): names and short forms keep their capitals.
QString fact_name(const std::string& key) {
  QString name = QString::fromStdString(key).simplified();
  if (name.startsWith(QLatin1String("# of "))) name.remove(0, 5);
  QStringList words = name.split(QLatin1Char(' '));
  for (qsizetype i = 1; i < words.size(); ++i) {
    QString& word = words[i];
    if (word != QLatin1String("Ghidra") && word.mid(1) == word.mid(1).toLower()) word = word.toLower();
  }
  return words.join(QLatin1Char(' '));
}

/// Its value: a day and time, a count or a yes as the window writes them, else as it's stored.
QString fact_value(const std::string& key, const std::string& value) {
  const QString text = QString::fromStdString(value);
  if (key == "Last Modified" || key == "Date Created") {
    // Java's Date.toString(), in local time: "Thu Dec 24 21:04:05 GMT 2026".
    static const QRegularExpression kDate(QStringLiteral(R"(^\w+ (\w+ +\d+ [\d:]+) .*?(\d{4})$)"));
    if (const auto m = kDate.match(text); m.hasMatch()) {
      const QDateTime when = QLocale::c().toDateTime(m.captured(1).simplified() + QLatin1Char(' ') + m.captured(2), QStringLiteral("MMM d HH:mm:ss yyyy"));
      if (when.isValid()) return date_text(when);
    }
    return text;
  }
  bool number = false;
  const qlonglong count = text.toLongLong(&number);
  if (number && key.starts_with("# of ")) return number_text(count);
  if (number && key == "Address Size") return count_text(count, "bit(s)");
  if (text == QLatin1String("true")) return QObject::tr("yes");
  if (text == QLatin1String("false")) return QObject::tr("no");
  return text;
}

/// Whether a fact's value is an address, a hash or an id, in the code face everywhere.
bool fact_in_code(const std::string& key) {
  return key.ends_with(" Address") || key.ends_with("Image Base") || key.ends_with("MD5") || key.ends_with("SHA256") || key == "FSRL" || key == "Language ID" ||
         key == "Compiler ID" || key.ends_with("Location");
}

}  // namespace

void show_import_summary(QWidget* parent, const std::vector<std::pair<std::string, std::vector<std::pair<std::string, std::string>>>>& programs,
                         const std::vector<std::string>& log, const std::vector<std::string>& problems) {
  FormDialog box(parent, QStringLiteral("import_summary"), QSize(760, 560));
  box.setObjectName(QStringLiteral("ImportSummary"));
  box.set_title(programs.empty()       ? QObject::tr("Nothing imported")
                : programs.size() == 1 ? QObject::tr("Imported %1").arg(QString::fromStdString(programs.front().first).section(QLatin1Char('/'), -1))
                                       : QObject::tr("Imported %1 programs").arg(programs.size()));
  box.set_icon("import");
  // A row a fact, its name quiet; what the loader said last. The same as plain lines, to copy.
  const ThemeManager* themes = ThemeManager::instance();
  const QString quiet = (themes != nullptr ? themes->color("ui.secondary_text") : box.palette().color(QPalette::PlaceholderText)).name();
  const QString code = code_font().family();
  QString html;
  QStringList lines;
  const auto heading = [&](const QString& words) {
    html += QStringLiteral("<p style=\"margin-top:%1px; margin-bottom:%2px\"><b>%3</b></p>").arg(html.isEmpty() ? 0 : space(Space::L)).arg(space(Space::XS)).arg(words.toHtmlEscaped());
    if (!lines.isEmpty()) lines << QString();
    lines << words;
  };
  const auto said = [&](const std::vector<std::string>& all) {
    for (const std::string& line : all) {
      const QString words = QString::fromStdString(line);
      html += QStringLiteral("<p style=\"margin-top:0; margin-bottom:0; white-space:pre-wrap\">%1</p>").arg(words.toHtmlEscaped());
      lines << words;
    }
  };
  // What went wrong is what this was opened for.
  if (!problems.empty()) {
    heading(QObject::tr("What went wrong"));
    said(problems);
  }
  int names = 0;  // one width for every program's
  for (const auto& [path, rows] : programs) {
    for (const auto& [key, value] : rows) names = std::max(names, words_width(fact_name(key), box.font()));
  }
  const QString cell = QStringLiteral("<td style=\"padding:%1px %2px %1px 0\"").arg(space(Space::XS) / 2).arg(space(Space::L));
  for (const auto& [path, rows] : programs) {
    if (programs.size() > 1 || !problems.empty()) heading(QString::fromStdString(path));
    html += QStringLiteral("<table cellspacing=\"0\" cellpadding=\"0\">");
    for (const auto& [key, value] : rows) {
      const QString shown = fact_value(key, value);
      if (shown.isEmpty()) continue;
      html += QStringLiteral("<tr>%1 width=\"%2\"><span style=\"color:%3\">%4</span></td>").arg(cell).arg(names + space(Space::L)).arg(quiet, fact_name(key).toHtmlEscaped());
      html += cell + (fact_in_code(key) ? QStringLiteral("><span style=\"font-family:'%1'\">%2</span></td></tr>").arg(code, shown.toHtmlEscaped())
                                        : QStringLiteral(">%1</td></tr>").arg(shown.toHtmlEscaped()));
      lines << QStringLiteral("%1: %2").arg(fact_name(key), shown);
    }
    html += QStringLiteral("</table>");
  }
  if (!log.empty()) {
    heading(QObject::tr("What the loader said"));
    said(log);
  }
  auto* browser = new QTextBrowser(&box);
  browser->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
  browser->setWordWrapMode(QTextOption::WrapAtWordBoundaryOrAnywhere);  // a hash or a path has no spaces
  browser->document()->setDocumentMargin(0);
  browser->setHtml(html);
  // A document that begins with a table has an empty line before it, which takes no room.
  if (QTextCursor first(browser->document()); first.block().text().isEmpty()) {
    QTextBlockFormat none = first.blockFormat();
    none.setLineHeight(1, QTextBlockFormat::FixedHeight);
    first.setBlockFormat(none);
  }
  browser->setFrameShape(QFrame::NoFrame);
  browser->viewport()->setAutoFillBackground(false);
  // The form gets no narrower than the names and a day or a count beside them.
  constexpr int kValueChars = 24;
  browser->setMinimumWidth(names + 2 * space(Space::L) + kValueChars * box.fontMetrics().averageCharWidth());
  box.body()->addWidget(browser, 1);
  QPushButton* copy = box.add_secondary(QObject::tr("Copy"), false, "copy");
  QObject::connect(copy, &QPushButton::clicked, &box, [text = lines.join(QLatin1Char('\n'))] { QGuiApplication::clipboard()->setText(text); });
  box.exec();
}

}  // namespace geryon::ui
