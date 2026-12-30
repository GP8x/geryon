#include "geryon/ui/option_editors.hh"

#include <QCheckBox>
#include <QComboBox>
#include <QHBoxLayout>
#include <QLineEdit>
#include <QListWidget>
#include <QPushButton>

#include <algorithm>
#include <array>
#include <cstdint>
#include <string>

#include "geryon/program/address.hh"
#include "geryon/project/filesystem.hh"
#include "geryon/project/project.hh"
#include "geryon/ui/messages.hh"

namespace geryon::ui {

namespace {

QString text(const std::string& s) { return QString::fromStdString(s); }

// What each editor is, for take_option_value: a property, as the editors are plain widgets.
constexpr const char* kEditorKind = "geryonOptionEditor";

/// AddressInput.setAddressFactory: the loaded memory spaces, the default first.
std::vector<const program::AddressSpace*> address_spaces(const loaders::Language& language) {
  std::vector<const program::AddressSpace*> out{&language.default_space()};
  for (const auto& s : language.addresses().spaces()) {
    if (s->is_loaded() && !s->is_overlay() && s.get() != &language.default_space()) out.push_back(s.get());
  }
  return out;
}

/// IntegerTextField's text: decimal, or hex after "0x".
std::optional<std::int64_t> integer_text(const QString& t) {
  bool ok = false;
  QString s = t.trimmed();
  const bool minus = s.startsWith(QLatin1Char('-'));
  if (minus) s.remove(0, 1);
  if (s.isEmpty() || !s.front().isDigit()) return std::nullopt;  // one sign
  const qlonglong v = s.startsWith(QStringLiteral("0x"), Qt::CaseInsensitive) ? s.mid(2).toLongLong(&ok, 16) : s.toLongLong(&ok, 10);
  return ok ? std::optional<std::int64_t>(minus ? -v : v) : std::nullopt;
}

/// The words of the options the formats have, by the loader's names for them.
struct Said {
  std::string_view name;
  const char* title;
  const char* description;
};
constexpr std::array kSaid{
    // What every loader has.
    Said{loaders::kApplyLabelsOption, QT_TRANSLATE_NOOP("QObject", "Processor labels"),
         QT_TRANSLATE_NOOP("QObject", "Labels at the addresses the processor gives a meaning, such as its reset vector")},
    Said{loaders::kAnchorLabelsOption, QT_TRANSLATE_NOOP("QObject", "Keep processor labels in place"),
         QT_TRANSLATE_NOOP("QObject", "They stay where they are when the image base or a memory block moves")},
    Said{loaders::kOrdinalLookupOption, QT_TRANSLATE_NOOP("QObject", "Names for imports by number"),
         QT_TRANSLATE_NOOP("QObject", "An import known by its ordinal alone gets the name the library exports it under")},
    // The libraries'.
    Said{loaders::kLoadLibrariesOption, QT_TRANSLATE_NOOP("QObject", "Load libraries from disk"),
         QT_TRANSLATE_NOOP("QObject", "The libraries a program names, found in the search paths, are imported with it")},
    Said{loaders::kLibrarySearchPathsOption, QT_TRANSLATE_NOOP("QObject", "Search paths"),
         QT_TRANSLATE_NOOP("QObject", "Where libraries are looked for, in order; kept with the project")},
    Said{loaders::kLibraryDepthOption, QT_TRANSLATE_NOOP("QObject", "Depth"),
         QT_TRANSLATE_NOOP("QObject", "1 loads the libraries listed; more loads the libraries they name too, found as they load")},
    Said{loaders::kMirrorLayoutOption, QT_TRANSLATE_NOOP("QObject", "Mirror the disk's folders"),
         QT_TRANSLATE_NOOP("QObject", "New libraries are saved under the folders they have on disk")},
    Said{loaders::kLinkExistingOption, QT_TRANSLATE_NOOP("QObject", "Link libraries the project has"),
         QT_TRANSLATE_NOOP("QObject", "A library already in the project is linked, not loaded again")},
    // A raw file's.
    Said{"Overlay", QT_TRANSLATE_NOOP("QObject", "As an overlay"),
         QT_TRANSLATE_NOOP("QObject", "The bytes go into a block of their own, over the memory that's there")},
    Said{"Block Name", QT_TRANSLATE_NOOP("QObject", "Block name"),
         QT_TRANSLATE_NOOP("QObject", "The memory block the bytes go into; empty names it for you")},
    Said{"Base Address", QT_TRANSLATE_NOOP("QObject", "Base address"),
         QT_TRANSLATE_NOOP("QObject", "Where the first byte is loaded")},
    Said{"File Offset", QT_TRANSLATE_NOOP("QObject", "Offset in the file"),
         QT_TRANSLATE_NOOP("QObject", "The first byte that's loaded")},
    Said{"Length", QT_TRANSLATE_NOOP("QObject", "Length"),
         QT_TRANSLATE_NOOP("QObject", "How many bytes are loaded")},
    // The formats' own.
    Said{"Perform Symbol Relocations", QT_TRANSLATE_NOOP("QObject", "Apply relocations"),
         QT_TRANSLATE_NOOP("QObject", "Addresses in the program are filled in as its relocations say")},
    Said{"Apply Undefined Symbol Data", QT_TRANSLATE_NOOP("QObject", "Data at data symbols"),
         QT_TRANSLATE_NOOP("QObject", "The bytes a data symbol covers are marked as undefined data of its size")},
    Said{"Image Base", QT_TRANSLATE_NOOP("QObject", "Image base"),
         QT_TRANSLATE_NOOP("QObject", "The address the program is loaded at")},
    Said{"Data Image Base", QT_TRANSLATE_NOOP("QObject", "Data image base"),
         QT_TRANSLATE_NOOP("QObject", "The address its data is loaded at, in the data space")},
    Said{"Import Non-Loaded Data", QT_TRANSLATE_NOOP("QObject", "Import what isn't loaded"),
         QT_TRANSLATE_NOOP("QObject", "Sections that take no memory when the program runs get blocks outside it")},
    Said{"Max Zero-Segment Discard Size", QT_TRANSLATE_NOOP("QObject", "Largest segment of zeros to leave out"),
         QT_TRANSLATE_NOOP("QObject", "In bytes; larger ones are kept")},
    Said{"Apply PC Bias to relative relocations", QT_TRANSLATE_NOOP("QObject", "PC bias in relative relocations"),
         QT_TRANSLATE_NOOP("QObject", "How far the program counter runs ahead of the instruction is counted in")},
    Said{"Parse CLI headers (if present)", QT_TRANSLATE_NOOP("QObject", "Read .NET headers"),
         QT_TRANSLATE_NOOP("QObject", "A .NET program's metadata is read, where there is some")},
    Said{"Show Debug Line Number Comments", QT_TRANSLATE_NOOP("QObject", "Line numbers as comments"),
         QT_TRANSLATE_NOOP("QObject", "The debug information's line numbers are put beside the instructions")},
    Said{"Perform Reexports", QT_TRANSLATE_NOOP("QObject", "Follow re-exports"),
         QT_TRANSLATE_NOOP("QObject", "What a library passes on from another is among its exports")},
    Said{"Attempt to link sections located at 0x0", QT_TRANSLATE_NOOP("QObject", "Lay out sections at address 0"),
         QT_TRANSLATE_NOOP("QObject", "An object file's sections, which all begin at 0, get addresses of their own")},
};

/// "Memory Contents" as a sentence begins: "Memory contents". Names in capitals stay.
QString sentence_case(const QString& name) {
  QStringList words = name.split(QLatin1Char(' '));
  for (qsizetype i = 1; i < words.size(); ++i) {
    QString& word = words[i];
    if (word.size() > 1 && word.at(0).isUpper() && word.at(1).isLower()) word[0] = word.at(0).toLower();
  }
  return words.join(QLatin1Char(' '));
}

}  // namespace

OptionWords option_words(const loaders::Option& o, bool several) {
  // A folder of the project: whose own it is when there's none.
  const QString own = several ? QObject::tr("each program's own") : QObject::tr("the program's own");
  if (o.name == loaders::kLibraryDestinationOption) return {QObject::tr("Save new libraries in"), QObject::tr("A folder of the project; %1 when empty").arg(own)};
  if (o.name == loaders::kLinkSearchFolderOption) return {QObject::tr("Look for them in"), QObject::tr("The folder of the project they're looked for in; %1 when empty").arg(own)};
  const auto said = std::ranges::find(kSaid, std::string_view(o.name), &Said::name);
  if (said != kSaid.end()) return {QObject::tr(said->title), QObject::tr(said->description)};
  QString description = text(o.description).trimmed();
  if (description.endsWith(QLatin1Char('.')) && description.count(QStringLiteral(". ")) == 0) description.chop(1);
  return {sentence_case(text(o.name)), description};
}

std::size_t option_rank(std::string_view name) {
  constexpr std::array<std::string_view, 7> order{loaders::kLoadLibrariesOption, loaders::kLibrarySearchPathsOption, loaders::kLibraryDepthOption,
                                                  loaders::kLibraryDestinationOption, loaders::kMirrorLayoutOption,
                                                  loaders::kLinkExistingOption, loaders::kLinkSearchFolderOption};
  const auto at = std::ranges::find(order, name);
  return at == order.end() ? 0 : static_cast<std::size_t>(at - order.begin()) + 1;
}

QWidget* make_option_editor(const loaders::Option& o, const loaders::Language* language, const project::Project& project, QWidget* parent) {
  using OptionKind = loaders::Option::Kind;
  QWidget* editor = nullptr;
  switch (o.kind) {
    case OptionKind::Boolean: {
      auto* check = new QCheckBox(parent);
      check->setChecked(o.as_bool());
      editor = check;
      break;
    }
    case OptionKind::Integer:
    case OptionKind::HexLong: {
      // IntegerTextField, in decimal or (HexLongOption) hex. It takes any text: what isn't a
      // number is said (take_option_value) rather than dropped as it's typed.
      auto* line = new QLineEdit(text(o.shown()), parent);
      editor = line;
      break;
    }
    case OptionKind::Address: {
      // AddressInput: the space to choose when there's more than one, and the offset in hex.
      auto* box = new QWidget(parent);
      auto* row = new QHBoxLayout(box);
      row->setContentsMargins(0, 0, 0, 0);
      const auto value = o.as_address();
      auto* offset = new QLineEdit(box);
      offset->setObjectName(QStringLiteral("offset"));
      if (language != nullptr) {
        const auto spaces = address_spaces(*language);
        if (spaces.size() > 1) {
          auto* space = new QComboBox(box);
          space->setObjectName(QStringLiteral("space"));
          for (const program::AddressSpace* s : spaces) space->addItem(text(s->name));
          if (value) space->setCurrentText(text(value->space));
          row->addWidget(space);
        }
      }
      if (value) offset->setText(QString::number(value->offset, 16).rightJustified(8, QLatin1Char('0')));
      row->addWidget(offset, 1);
      editor = box;
      break;
    }
    case OptionKind::AddressSpace: {
      // AddressSpaceOption: the factory's memory spaces.
      auto* combo = new QComboBox(parent);
      if (language != nullptr) {
        for (const auto& s : language->addresses().spaces()) {
          if (s->is_memory() && !s->is_overlay()) combo->addItem(text(s->name));
        }
      }
      combo->setCurrentText(text(o.as_string()));
      editor = combo;
      break;
    }
    case OptionKind::DomainFolder: {
      // DomainFolderOption: the path, not typed but chosen from the project's tree.
      auto* box = new QWidget(parent);
      box->setObjectName(QStringLiteral("PathControl"));  // with a line to itself in an option's row
      auto* row = new QHBoxLayout(box);
      row->setContentsMargins(0, 0, 0, 0);
      auto* path = new QLineEdit(text(o.as_string()), box);
      path->setObjectName(QStringLiteral("path"));
      path->setPlaceholderText(QObject::tr("The program's folder"));
      path->setReadOnly(true);
      auto* browse = new QPushButton(QObject::tr("Choose…"), box);
      QObject::connect(browse, &QPushButton::clicked, box, [path, browse, &project] {
        const QString chosen = choose_project_folder(project, path->text().isEmpty() ? QStringLiteral("/") : path->text(), browse->window());
        if (!chosen.isEmpty()) path->setText(chosen);
      });
      row->addWidget(path, 1);
      row->addWidget(browse);
      editor = box;
      break;
    }
    case OptionKind::String:
      editor = new QLineEdit(text(o.as_string()), parent);
      break;
    case OptionKind::Choices: {
      // A checklist of the choices, the chosen ones checked.
      auto* list = new QListWidget(parent);
      const QStringList chosen = text(o.as_string()).split(QLatin1Char('|'), Qt::SkipEmptyParts);
      for (const std::string& c : o.choices) {
        auto* item = new QListWidgetItem(text(c), list);
        item->setFlags(item->flags() | Qt::ItemIsUserCheckable);
        item->setCheckState(chosen.contains(text(c)) ? Qt::Checked : Qt::Unchecked);
      }
      list->setMaximumHeight(list->sizeHintForRow(0) * std::min<int>(std::max<int>(static_cast<int>(o.choices.size()), 1), 6) + 2 * list->frameWidth() + 4);
      editor = list;
      break;
    }
  }
  editor->setProperty(kEditorKind, static_cast<int>(o.kind));
  editor->setToolTip(option_words(o).description);
  return editor;
}

QString take_option_value(QWidget* editor, loaders::Option& o, const loaders::Language* language) {
  using OptionKind = loaders::Option::Kind;
  const auto wrong = [&](const QString& shown) { return QObject::tr("\"%1\" isn't a value %2 can take").arg(shown, option_words(o).title); };
  switch (o.kind) {
    case OptionKind::Boolean:
      if (auto* check = qobject_cast<QCheckBox*>(editor)) o.value = check->isChecked();
      return {};
    case OptionKind::Integer: {
      auto* line = qobject_cast<QLineEdit*>(editor);
      const auto v = line != nullptr ? integer_text(line->text()) : std::nullopt;
      if (!v) return QObject::tr("A whole number, such as 16 or 0x10");
      if (*v < INT32_MIN || *v > INT32_MAX) return QObject::tr("%1 is the most it takes").arg(INT32_MAX);
      o.value = *v;
      return {};
    }
    case OptionKind::Address: {
      auto* offset = editor->findChild<QLineEdit*>(QStringLiteral("offset"));
      auto* space = editor->findChild<QComboBox*>(QStringLiteral("space"));
      if (offset == nullptr) return {};
      QString typed = offset->text().trimmed();
      if (typed.startsWith(QStringLiteral("0x"), Qt::CaseInsensitive)) typed = typed.mid(2);
      // AddressInput: no offset is no address, which AddressOption leaves as the default space's 0.
      if (typed.isEmpty() && language != nullptr) {
        o.value = loaders::AddressValue{language->default_space().name, 0};
        return {};
      }
      const QString full = space != nullptr ? space->currentText() + QLatin1Char(':') + typed : typed;
      if (o.parse(full.toStdString(), language)) return {};
      const bool hex = std::ranges::all_of(typed, [](QChar c) { return c.isDigit() || (c.toLower() >= QLatin1Char('a') && c.toLower() <= QLatin1Char('f')); });
      return hex ? QObject::tr("Past the last address of %1").arg(space != nullptr ? space->currentText() : QObject::tr("the processor's memory"))
                 : QObject::tr("An address in hex, such as 00001000");
    }
    case OptionKind::AddressSpace: {
      auto* combo = qobject_cast<QComboBox*>(editor);
      return combo != nullptr && !o.parse(combo->currentText().toStdString(), language) ? wrong(combo->currentText()) : QString();
    }
    case OptionKind::DomainFolder: {
      if (auto* path = editor->findChild<QLineEdit*>(QStringLiteral("path"))) o.value = path->text().toStdString();
      return {};
    }
    case OptionKind::HexLong:
    case OptionKind::String: {
      auto* line = qobject_cast<QLineEdit*>(editor);
      if (line == nullptr || o.parse(line->text().trimmed().toStdString(), language)) return {};
      return o.kind == OptionKind::HexLong ? QObject::tr("A number in hex, such as 0x1000") : wrong(line->text());
    }
    case OptionKind::Choices: {
      auto* list = qobject_cast<QListWidget*>(editor);
      if (list == nullptr) return {};
      QStringList chosen;
      for (int i = 0; i < list->count(); ++i) {
        if (list->item(i)->checkState() == Qt::Checked) chosen << list->item(i)->text();
      }
      const QString joined = chosen.join(QLatin1Char('|'));
      return o.parse(joined.toStdString(), language) ? QString() : wrong(joined);
    }
  }
  return {};
}

QString choose_project_folder(const project::Project& project, const QString& start, QWidget* parent) {
  // The project's folders as a quick pick, the project's top first: each by its name, where it
  // is after it, the one chosen now lit.
  const QString project_name = text(project.locator().name);
  std::vector<std::string> paths{"/"};
  (void)project.walk([&](std::string_view folder, const std::vector<project::FileEntry>&) {
    if (folder != "/") paths.emplace_back(folder);
  });
  const std::string now = start.toStdString();
  Pick k;
  k.title = QObject::tr("Choose a folder in %1").arg(project_name);
  k.what = QObject::tr("folder(s)");
  for (std::size_t i = 0; i < paths.size(); ++i) {
    const std::string& path = paths[i];
    PickRow row;
    if (path == "/") {
      row.title = project_name;
      row.quiet = QObject::tr("the project's top folder");
    } else {
      const auto [up, name] = project::split_path(path);
      row.title = text(name);
      row.quiet = text(up);
      row.path = true;
    }
    if (path == now) {
      row.trail = QObject::tr("in use");
      k.current = static_cast<int>(i);
    }
    k.rows.push_back(std::move(row));
  }
  const std::optional<int> chosen = ui::pick(parent, k);
  if (!chosen) return {};
  return text(paths[static_cast<std::size_t>(*chosen)]);
}

}  // namespace geryon::ui
